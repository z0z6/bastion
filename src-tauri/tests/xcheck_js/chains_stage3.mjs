// Weryfikacja krzyżowa IOTA (Rebased) i Cardano z oficjalnymi bibliotekami.
// Użycie: node chains_stage3.mjs /tmp/bastion_chain_vectors.json
import fs from 'node:fs';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { Ed25519Keypair } from '@iota/iota-sdk/keypairs/ed25519';
import { Transaction, Inputs } from '@iota/iota-sdk/transactions';
import { verifyTransactionSignature, verifyPersonalMessageSignature } from '@iota/iota-sdk/verify';
import { fromBase64 } from '@iota/iota-sdk/utils';
import { Mnemonic } from 'ethers';
// entropia BIP-39 z frazy (ethers jest już instalowany w CI dla XDC)
const mnemonicToEntropy = (m) => Buffer.from(Mnemonic.fromPhrase(m).entropy.slice(2), 'hex');

const require = createRequire(import.meta.url);
const C = require('@emurgo/cardano-serialization-lib-nodejs');
const MS = require('@emurgo/cardano-message-signing-nodejs');

const V = JSON.parse(fs.readFileSync(process.argv[2] || '/tmp/bastion_chain_vectors.json', 'utf8'));
let n = 0;
const ok = (m) => { n++; console.log('  ✓', m); };
const hex = (b) => Buffer.from(b).toString('hex');

// ---------------- IOTA ----------------
console.log('IOTA');
{
  const x = V.iota;
  const kp = Ed25519Keypair.deriveKeypair(x.mnemonic);
  assert.equal(x.address, kp.getPublicKey().toIotaAddress()); ok("m/44'/4218'/0'/0'/0' adres = @iota/iota-sdk");
  const ref = (i) => Inputs.ObjectRef({ objectId: x.coins[i].objectId, version: String(x.coins[i].version), digest: x.coins[i].digest });
  const build = (f) => {
    const tx = new Transaction();
    tx.setSender(x.address);
    tx.setGasOwner(x.address);
    tx.setGasPayment([x.coins[0], x.coins[1]].map((c) => ({ objectId: c.objectId, version: String(c.version), digest: c.digest })));
    tx.setGasPrice(1000);
    tx.setGasBudget(5000000);
    f(tx);
    return tx;
  };
  const specs = [
    (tx) => { const [c] = tx.splitCoins(tx.gas, [1234567890]); tx.transferObjects([c], x.to); },
    (tx) => { tx.transferObjects([tx.gas], x.to); },
    (tx) => { const o = tx.object(ref(2)); const [c] = tx.splitCoins(o, [42]); tx.transferObjects([c], x.to); },
    (tx) => { const a = tx.object(ref(3)); tx.mergeCoins(a, [tx.object(ref(4)), tx.object(ref(5))]); const [c] = tx.splitCoins(a, [1000000]); tx.transferObjects([c], x.to); },
  ];
  const names = ['IOTA (SplitCoins z gazu)', 'całe saldo (TransferObjects GasCoin)', 'token – 1 moneta', 'token – scalenie 3 monet'];
  for (const [i, f] of specs.entries()) {
    const tx = build(f);
    const bytes = await tx.build();
    const t = x.txs[i];
    assert.equal(Buffer.from(bytes).toString('base64'), t.bytes);
    assert.equal(await tx.getDigest(), t.digest);
    const pk = await verifyTransactionSignature(fromBase64(t.bytes), t.sig);
    assert.equal(pk.toIotaAddress(), x.address);
    const sdkSig = (await kp.signTransaction(bytes)).signature;
    assert.equal(sdkSig, t.sig);
    ok(`tx ${i}: ${names[i]} – BCS bajt w bajt, skrót, podpis identyczny z SDK`);
  }
  const pk = await verifyPersonalMessageSignature(new TextEncoder().encode('Bastion'), x.personal_sig);
  assert.equal(pk.toIotaAddress(), x.address); ok('podpis wiadomości osobistej');
}

// ---------------- Cardano ----------------
console.log('Cardano');
{
  const x = V.ada;
  const H = (i) => (0x80000000 + i) >>> 0;
  for (const a of x.accounts) {
    const ent = mnemonicToEntropy(a.mnemonic);
    const root = C.Bip32PrivateKey.from_bip39_entropy(ent, Buffer.from(a.pass, 'utf8'));
    const acct = root.derive(H(1852)).derive(H(1815)).derive(H(0));
    const pub = acct.to_public();
    assert.equal(hex(pub.as_bytes()), a.xpub);
    const pay = pub.derive(0).derive(0).to_raw_key().hash();
    const stk = pub.derive(2).derive(0).to_raw_key().hash();
    const base = C.BaseAddress.new(1, C.Credential.from_keyhash(pay), C.Credential.from_keyhash(stk)).to_address().to_bech32();
    assert.equal(base, a.base0);
    assert.equal(C.RewardAddress.new(1, C.Credential.from_keyhash(stk)).to_address().to_bech32(), a.stake);
    assert.equal(hex(acct.derive(1).derive(5).to_raw_key().to_public().as_bytes()), a.pay1_5);
    ok(`Icarus CIP-1852 (${a.mnemonic.split(' ').length} słów${a.pass ? ', hasło' : ''}): xpub, adres bazowy, stake, klucz reszty = CSL`);
  }
  const tx = C.FixedTransaction.from_hex(x.tx);
  assert.equal(hex(tx.transaction_hash().to_bytes()), x.tx_id); ok('identyfikator transakcji = CSL');
  const ws = tx.witness_set().vkeys();
  assert.equal(ws.len(), 2);
  for (let i = 0; i < ws.len(); i++) {
    const w = ws.get(i);
    assert.ok(w.vkey().public_key().verify(Buffer.from(x.tx_id, 'hex'), w.signature()));
  }
  ok('2 podpisy (adres 0 i 1) weryfikują się w CSL');
  const full = C.Transaction.from_hex(x.tx);
  const minFee = BigInt(C.min_fee(full, C.LinearFee.new(C.BigNum.from_str('44'), C.BigNum.from_str('155381'))).to_str());
  assert.ok(BigInt(x.fee) >= minFee, `fee ${x.fee} < ${minFee}`);
  ok(`opłata ${x.fee} ≥ minimum CSL ${minFee}`);
  const outs = full.body().outputs();
  for (let i = 0; i < outs.len(); i++) {
    const o = outs.get(i);
    const min = BigInt(C.min_ada_for_output(o, C.DataCost.new_coins_per_byte(C.BigNum.from_str('4310'))).to_str());
    assert.ok(BigInt(o.amount().coin().to_str()) >= min);
  }
  ok('każde wyjście ≥ minimum ADA (CSL min_ada_for_output)');
  // bilans: wejścia = wyjścia + opłata
  const sumOut = [...Array(outs.len()).keys()].reduce((s, i) => s + BigInt(outs.get(i).amount().coin().to_str()), 0n);
  assert.equal(sumOut + BigInt(x.fee), 26400000n); ok('bilans ADA zachowany');
  const ma = outs.get(0).amount().multiasset();
  assert.equal(ma.get_asset(C.ScriptHash.from_hex('279c909f348e533da5808898f87f9a14bb2c3dfbbacccd631d927a3f'), C.AssetName.new(Buffer.from('SNEK'))).to_str(), '1234');
  ok('token SNEK 1234 w wyjściu odbiorcy');
  // CIP-8
  const s1 = MS.COSESign1.from_bytes(Buffer.from(x.sign_data.cose, 'hex'));
  const key = MS.COSEKey.from_bytes(Buffer.from(x.sign_data.key, 'hex'));
  const pkb = key.header(MS.Label.new_int(MS.Int.new_negative(MS.BigNum.from_str('2')))).as_bytes();
  const sigStruct = s1.signed_data(undefined, undefined).to_bytes();
  const pk = C.PublicKey.from_bytes(pkb);
  assert.ok(pk.verify(sigStruct, C.Ed25519Signature.from_bytes(s1.signature())));
  const addrHdr = s1.headers().protected().deserialized_headers().header(MS.Label.new_text('address')).as_bytes();
  assert.equal(hex(addrHdr), x.sign_data.address);
  assert.equal(hex(s1.payload()), x.sign_data.payload);
  ok('CIP-8 COSE_Sign1 + COSE_Key (cardano-message-signing)');
}
console.log(`\nOK – ${n} sprawdzeń`);

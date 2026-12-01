// Weryfikacja krzyżowa Stellar / XRPL / Hedera z oficjalnymi SDK.
// Użycie: node chains.mjs /tmp/bastion_chain_vectors.json
import fs from 'node:fs';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import * as St from '@stellar/stellar-sdk';
import HdW from 'stellar-hd-wallet';
import * as xrpl from 'xrpl';
import * as codec from 'ripple-binary-codec';
import * as kp from 'ripple-keypairs';
import * as H from '@hiero-ledger/sdk';
import protoPkg from '@hiero-ledger/proto';
import * as E from 'ethers';

const { proto } = protoPkg;
const V = JSON.parse(fs.readFileSync(process.argv[2] || '/tmp/bastion_chain_vectors.json', 'utf8'));
let n = 0;
const ok = (m) => { n++; console.log('  ✓', m); };

// ---------------- Stellar ----------------
console.log('Stellar');
{
  const x = V.xlm;
  const W = (HdW.default || HdW).fromMnemonic(x.mnemonic);
  assert.equal(x.address, W.getPublicKey(0)); ok('SEP-0005 adres = stellar-hd-wallet');
  assert.equal(x.secret, W.getSecret(0)); ok('SEP-0005 klucz tajny');
  const k = St.Keypair.fromSecret(x.secret);
  // SEP-53
  const h = crypto.createHash('sha256').update(Buffer.concat([Buffer.from('Stellar Signed Message:\n'), Buffer.from('Hello, World!')])).digest();
  assert.ok(k.verify(h, Buffer.from(x.message_sig, 'base64'))); ok('SEP-53 podpis wiadomości');
  for (const [i, t] of x.txs.entries()) {
    const tx = St.TransactionBuilder.fromXDR(t.envelope, St.Networks.PUBLIC);
    assert.equal(Buffer.from(tx.hash()).toString('hex'), t.hash);
    assert.equal(tx.signatures.length, 1);
    const signer = i === 3 ? k : k;
    assert.ok(signer.verify(tx.hash(), (typeof tx.signatures[0].signature === 'function' ? tx.signatures[0].signature() : tx.signatures[0].signature)));
    // ponowna serializacja przez SDK = te same bajty
    assert.equal(tx.toEnvelope().toXDR('base64'), t.envelope);
    ok(`tx ${i}: ${tx.operations.map((o) => o.type).join('+')} – hash, podpis, XDR bajt w bajt`);
  }
  // budowa tej samej płatności w SDK
  const acc = new St.Account(x.address, '123456789011');
  const tb = new St.TransactionBuilder(acc, { fee: '100', networkPassphrase: St.Networks.PUBLIC, timebounds: { minTime: 0, maxTime: 1900000000 } })
    .addOperation(St.Operation.payment({ destination: 'GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN', asset: St.Asset.native(), amount: '1.2345678' }))
    .addMemo(St.Memo.text('bastion')).build();
  tb.sign(k);
  assert.equal(tb.toEnvelope().toXDR('base64'), x.txs[0].envelope); ok('płatność zbudowana w SDK identyczna z Bastion');
  const rot = St.TransactionBuilder.fromXDR(x.txs[3].envelope, St.Networks.PUBLIC).operations[0];
  assert.equal(rot.type, 'setOptions'); assert.equal(rot.masterWeight, 0); assert.equal(rot.signer.ed25519PublicKey, x.rot_address);
  assert.equal(rot.lowThreshold, 1); assert.equal(rot.medThreshold, 1); assert.equal(rot.highThreshold, 1);
  ok('rotacja: signer = klucz rotacji, waga główna 0, progi 1/1/1');
}

// ---------------- XRPL ----------------
console.log('XRPL');
{
  const x = V.xrp;
  const w = xrpl.Wallet.fromMnemonic(x.mnemonic);
  assert.equal(x.address, w.classicAddress); assert.equal(x.public, w.publicKey); ok('BIP-44 m/44\'/144\'/0\'/0/0 = xrpl.Wallet.fromMnemonic');
  const fs1 = kp.deriveKeypair(x.family_secp.seed);
  assert.equal(fs1.publicKey, x.family_secp.public); assert.equal(kp.deriveAddress(fs1.publicKey), x.family_secp.address); ok('ziarno rodzinne secp256k1 = ripple-keypairs');
  const fe = kp.deriveKeypair(x.family_ed.seed);
  assert.equal(fe.publicKey, x.family_ed.public); assert.equal(kp.deriveAddress(fe.publicKey), x.family_ed.address); ok('ziarno rodzinne Ed25519 = ripple-keypairs');
  assert.equal(kp.deriveAddress(x.rot_public), x.rot_address); ok('adres klucza zwykłego (Regular Key)');
  const { Account: SN } = await import('@xrplf/secret-numbers');
  const sn = new SN(x.secret_numbers, 'ecdsa-secp256k1');
  assert.equal(sn.getFamilySeed(), x.family_secp.seed); ok('liczby tajne Xaman = @xrplf/secret-numbers');
  for (const [i, t] of x.txs.entries()) {
    assert.equal(codec.encode(t.tx), t.encoded, `encode tx ${i}`);
    assert.equal(codec.encode(t.signed).replace(/./g, (c) => c), t.blob);
    const dec = codec.decode(t.blob);
    const pub = dec.SigningPubKey;
    const msg = codec.encodeForSigning(dec);
    assert.ok(kp.verify(msg, dec.TxnSignature, pub), `podpis tx ${i}`);
    assert.equal(xrpl.hashes.hashSignedTx(t.blob), t.hash);
    ok(`tx ${i} ${t.tx.TransactionType}: kodek bajt w bajt, podpis, hash${t.blocked ? ' (od dAppa: zablokowana)' : ''}`);
  }
  assert.ok(x.txs[4].blocked && x.txs[5].blocked && !x.txs[0].blocked); ok('SetRegularKey / wyłączenie klucza głównego blokowane w przeglądzie dAppów');
}

// ---------------- Hedera ----------------
console.log('Hedera');
{
  const x = V.hbar;
  const m = await H.Mnemonic.fromString(x.mnemonic);
  const ed = await m.toStandardEd25519PrivateKey('', 0);
  assert.equal(ed.publicKey.toStringRaw(), x.ed_public); ok('Ed25519 m/44\'/3030\'/0\'/0\'/0\' = SDK toStandardEd25519PrivateKey');
  const ec = await m.toStandardECDSAsecp256k1PrivateKey('', 0);
  assert.equal(ec.publicKey.toStringRaw(), x.ecdsa_public); ok('ECDSA m/44\'/3030\'/0\'/0/0 = SDK toStandardECDSAsecp256k1PrivateKey');
  assert.equal(x.ecdsa_evm, '0x' + ec.publicKey.toEvmAddress()); ok('adres EVM');
  assert.equal(x.ed_alias, ed.publicKey.toAccountId(0, 0).toString()); ok('alias konta (auto-utworzenie)');
  const rot = H.PublicKey.fromStringED25519(x.rot_public);
  for (const [i, t] of x.txs.entries()) {
    const body = Buffer.from(t.body, 'hex');
    const tx = H.Transaction.fromBytes(Buffer.from(t.tx, 'hex'));
    const sigs = proto.SignedTransaction.decode(proto.Transaction.decode(Buffer.from(t.tx, 'hex')).signedTransactionBytes).sigMap.sigPair;
    const key = i === 4 ? ec.publicKey : ed.publicKey;
    assert.ok(key.verify(body, i === 4 ? sigs[0].ECDSASecp256k1 : sigs[0].ed25519), `podpis ${i}`);
    if (i === 3) assert.ok(rot.verify(body, sigs[1].ed25519), 'podpis nowego klucza');
    assert.equal(Buffer.from(await tx.getTransactionHash()).toString('hex'), t.hash);
    assert.equal(tx.transactionId.toString(), t.txid);
    const b = proto.TransactionBody.decode(body);
    const S = (v) => (v == null ? v : v.toString());
    ok(`tx ${i} ${t.method}: SDK odczytał, hash SHA-384, ID, podpis${t.blocked ? ' (od dAppa: zablokowana)' : ''}`);
    if (i === 0) {
      assert.equal(S(b.cryptoTransfer.transfers.accountAmounts[0].amount), '-150000000');
      assert.equal(S(b.transactionFee), '200000000');
      assert.equal(b.memo, 'bastion');
      assert.equal(S(b.transactionValidDuration.seconds), '120');
    }
    if (i === 1) {
      assert.equal(tx.tokenTransfers.get('0.0.456858').get('0.0.4242424').toString(), '-2500000');
      assert.equal(b.cryptoTransfer.tokenTransfers[0].expectedDecimals.value, 6);
    }
    if (i === 2) assert.deepEqual(tx.tokenIds.map(String), ['0.0.834116', '0.0.731861']);
    if (i === 3) assert.equal(tx.key.toStringRaw(), x.rot_public);
    if (i === 4) assert.equal(S(b.cryptoTransfer.transfers.accountAmounts[1].accountID.accountNum), '1234');
  }
  assert.ok(x.txs[3].blocked && !x.txs[0].blocked); ok('zmiana klucza konta blokowana w przeglądzie dAppów');
  const sm = proto.SignatureMap.decode(Buffer.from(x.message_sigmap, 'base64'));
  const pref = Buffer.from('\x19Hedera Signed Message:\n' + x.message.length + x.message);
  assert.ok(ed.publicKey.verify(pref, sm.sigPair[0].ed25519)); ok('hedera_signMessage (prefiks jak hedera-wallet-connect)');
}

// ---------------- XDC (EVM) ----------------
console.log('XDC');
{
  const x = V.xdc;
  const w = E.HDNodeWallet.fromPhrase(x.mnemonic, '', "m/44'/550'/0'/0/0");
  assert.equal(x.address_xdc_path, w.address); ok("m/44'/550'/0'/0/0 = ethers HDNodeWallet");
  assert.equal(x.address_xdc_prefixed, 'xdc' + w.address.slice(2)); ok('prefiks xdc + EIP-55');
  assert.equal(x.address_eth_path, E.HDNodeWallet.fromPhrase(x.mnemonic, '', "m/44'/60'/0'/0/0").address); ok("m/44'/60'/0'/0/0 (MetaMask)");
  for (const [i, t] of x.txs.entries()) {
    const tx = E.Transaction.from(t.raw);
    assert.equal(tx.from, w.address); assert.equal(Number(tx.chainId), 50); assert.equal(tx.hash, t.hash);
    // ponowne podpisanie przez ethers (RFC 6979) = te same bajty
    const re = E.Transaction.from({ ...tx.toJSON(), signature: null }); re.signature = w.signingKey.sign(re.unsignedHash);
    assert.equal(re.serialized, t.raw);
    ok(`tx ${i}: typ ${tx.type}, nadawca, chainId 50, hash, bajty = ethers`);
  }
  assert.equal(E.verifyMessage(x.message, x.message_sig), w.address); ok('personal_sign (EIP-191)');
  const ty = { ...x.typed.types }; delete ty.EIP712Domain;
  assert.equal(E.TypedDataEncoder.hash(x.typed.domain, ty, x.typed.message), x.typed_hash); ok('EIP-712 hash (struktury zagnieżdżone, tablice, int64, bytes4, uint256 max)');
  assert.equal(E.verifyTypedData(x.typed.domain, ty, x.typed.message, x.typed_sig), w.address); ok('podpis EIP-712');
}

console.log(`\nOK – ${n} sprawdzeń zgodnych z oficjalnymi SDK`);

// Generuje transakcje „od dAppa” zbudowane przez CSL (dla testu parsera Bastion).
// Użycie: node ada_dapp_gen.mjs /tmp/bastion_chain_vectors.json > ../data/ada_dapp_txs.json
import fs from 'node:fs';
import { createRequire } from 'node:module';
import { Mnemonic } from 'ethers';
// entropia BIP-39 z frazy (ethers jest już instalowany w CI dla XDC)
const mnemonicToEntropy = (m) => Buffer.from(Mnemonic.fromPhrase(m).entropy.slice(2), 'hex');
const require = createRequire(import.meta.url);
const C = require('@emurgo/cardano-serialization-lib-nodejs');
const V = JSON.parse(fs.readFileSync(process.argv[2] || '/tmp/bastion_chain_vectors.json', 'utf8'));
const a = V.ada.accounts[1];
const H = (i) => (0x80000000 + i) >>> 0;
const acct = C.Bip32PrivateKey.from_bip39_entropy(mnemonicToEntropy(a.mnemonic), Buffer.from('')).derive(H(1852)).derive(H(1815)).derive(H(0)).to_public();
const payH = acct.derive(0).derive(0).to_raw_key().hash();
const stkH = acct.derive(2).derive(0).to_raw_key().hash();
const me = C.BaseAddress.new(1, C.Credential.from_keyhash(payH), C.Credential.from_keyhash(stkH)).to_address();
const script = C.ScriptHash.from_hex('1eae96baf29e27682ea3f815aba361a0c6059d45e4bfbe95bbd2f44a');
const scriptAddr = C.EnterpriseAddress.new(1, C.Credential.from_scripthash(script)).to_address();
const other = C.BaseAddress.new(1, C.Credential.from_keyhash(C.Ed25519KeyHash.from_hex('11'.repeat(28))), C.Credential.from_keyhash(C.Ed25519KeyHash.from_hex('22'.repeat(28)))).to_address();
const bn = (x) => C.BigNum.from_str(String(x));
const inp = (h, i) => C.TransactionInput.new(C.TransactionHash.from_hex(h.repeat(32)), i);
const pool = C.Ed25519KeyHash.from_hex('aa'.repeat(28));
const stakeCred = C.Credential.from_keyhash(stkH);

function body1() {
  // swap: wejście nasze, wyjście do skryptu z datumem, reszta do nas, wybicie tokenu, collateral, wymagany podpis
  const ins = C.TransactionInputs.new(); ins.add(inp('a1', 0)); ins.add(inp('b2', 1));
  const outs = C.TransactionOutputs.new();
  const o1 = C.TransactionOutput.new(scriptAddr, C.Value.new(bn(52000000)));
  o1.set_plutus_data(C.PlutusData.new_integer(C.BigInt.from_str('7')));
  outs.add(o1);
  outs.add(C.TransactionOutput.new(me, C.Value.new(bn(7300000))));
  const b = C.TransactionBody.new_tx_body(ins, outs, bn(412345));
  b.set_ttl(bn(999999999));
  const col = C.TransactionInputs.new(); col.add(inp('c3', 2)); b.set_collateral(col);
  const req = C.Ed25519KeyHashes.new(); req.add(payH); b.set_required_signers(req);
  const mint = C.Mint.new(); const ma = C.MintAssets.new(); ma.insert(C.AssetName.new(Buffer.from('LP')), C.Int.new_i32(-5)); mint.insert(script, ma); b.set_mint(mint);
  b.set_network_id(C.NetworkId.mainnet());
  return b;
}
function body2() {
  // staking: rejestracja + delegowanie + wypłata nagród
  const ins = C.TransactionInputs.new(); ins.add(inp('a1', 0));
  const outs = C.TransactionOutputs.new(); outs.add(C.TransactionOutput.new(me, C.Value.new(bn(57500000))));
  const b = C.TransactionBody.new_tx_body(ins, outs, bn(190000));
  const certs = C.Certificates.new();
  certs.add(C.Certificate.new_stake_registration(C.StakeRegistration.new(stakeCred)));
  certs.add(C.Certificate.new_stake_delegation(C.StakeDelegation.new(stakeCred, pool)));
  b.set_certs(certs);
  const w = C.Withdrawals.new(); w.insert(C.RewardAddress.new(1, stakeCred), bn(1234567)); b.set_withdrawals(w);
  return b;
}
function body3() {
  // podejrzane: testnet + nic naszego
  const ins = C.TransactionInputs.new(); ins.add(inp('dd', 9));
  const outs = C.TransactionOutputs.new(); outs.add(C.TransactionOutput.new(other, C.Value.new(bn(2000000))));
  const b = C.TransactionBody.new_tx_body(ins, outs, bn(170000));
  b.set_network_id(C.NetworkId.testnet());
  return b;
}
const wrap = (b) => C.Transaction.new(b, C.TransactionWitnessSet.new(), undefined).to_hex();
const res = {
  me: me.to_bech32(),
  owned: { [`${'a1'.repeat(32)}#0`]: [me.to_bech32(), 60000000], [`${'b2'.repeat(32)}#1`]: [me.to_bech32(), 0], [`${'c3'.repeat(32)}#2`]: [me.to_bech32(), 5000000] },
  txs: [body1(), body2(), body3()].map((b) => ({ tx: wrap(b), hash: C.FixedTransaction.from_hex(wrap(b)).transaction_hash().to_hex() })),
};
console.log(JSON.stringify(res, null, 1));

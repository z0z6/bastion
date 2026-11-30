// Porównanie natywnych kont Falcon (v5) z algosdk 3.9:
//   node pq.mjs /tmp/bastion_pq_vectors.json   (z katalogu z zainstalowanym algosdk)
import fs from 'node:fs';
import algosdk from 'algosdk';
const v = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const hex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const eq = (a, b, what) => { if (a !== b) { console.error('MISMATCH', what, '\n', a, '\n', b); process.exit(1); } console.log('OK', what); };

const seed = algosdk.pq25WordMnemonicToSeed(v.words, algosdk.FALCON_1024_SCHEME);
// klucz publiczny i podpis bierzemy z wektora Bastiona (algosdk nie zawiera implementacji Falcona)
for (const [txnHex, signedHex, label] of [[v.txn_hex, v.signed_hex, 'pq self'], [v.txn2_hex, v.signed2_hex, 'pq rekeyed']]) {
  const ours = algosdk.decodeSignedTransaction(hex(signedHex));
  const txn = algosdk.decodeUnsignedTransaction(hex(txnHex));
  eq(Buffer.from(txn.toByte()).toString('hex'), txnHex, label + ': kanoniczne kodowanie txn');
  const pk = ours.pqsig.pk;
  const { address, salt } = algosdk.addressFromPQKey(algosdk.FALCON_1024_SCHEME, pk);
  eq(address.toString(), v.address, label + ': adres PQ z klucza (algosdk)');
  eq(salt, ours.pqsig.slt ?? 0, label + ': salt');
  const stxn = new algosdk.SignedTransaction({ txn, pqsig: { sch: algosdk.FALCON_1024_SCHEME, slt: salt, pk, sig: ours.pqsig.sig },
    sgnr: txn.sender.equals(address) ? undefined : address });
  eq(Buffer.from(algosdk.encodeMsgpack(stxn)).toString('hex'), signedHex, label + ': SignedTxn bajt w bajt');
  eq(Buffer.from(txn.bytesToSign()).toString('hex').slice(0, 4), '5458', label + ': prefiks TX');
}
console.log('seed(pq25WordMnemonicToSeed) =', Buffer.from(seed).toString('hex').slice(0, 16) + '…');
eq(algosdk.mnemonicToSecretKey(v.words).addr.toString(), v.ed_address, 'adres Ed25519 z tej samej frazy');

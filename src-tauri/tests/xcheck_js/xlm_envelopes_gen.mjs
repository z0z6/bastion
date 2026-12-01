// Generator wektorów tests/data/xlm_dapp_envelopes.json (@stellar/stellar-sdk 17).
import * as St from '@stellar/stellar-sdk';
import fs from 'node:fs';
const kp = St.Keypair.fromRawEd25519Seed(Buffer.alloc(32, 7));
const acc = new St.Account(kp.publicKey(), '100');
const contract = St.StrKey.encodeContract(Buffer.alloc(32, 9));
const op = St.Operation.invokeContractFunction({ contract, function: 'swap', args: [St.nativeToScVal(5, { type: 'i128' }), St.Address.fromString(kp.publicKey()).toScVal()] });
const sd = new St.SorobanDataBuilder().setResourceFee(12345).build();
const tx = new St.TransactionBuilder(acc, { fee: '50000', networkPassphrase: St.Networks.PUBLIC }).setTimeout(300).addOperation(op).setSorobanData(sd).build();
const unsigned = tx.toEnvelope().toXDR('base64');
tx.sign(kp);
const signed = tx.toEnvelope().toXDR('base64');
const mk = (ops) => { const b = new St.TransactionBuilder(new St.Account(kp.publicKey(), '100'), { fee: '100', networkPassphrase: St.Networks.PUBLIC }).setTimeout(300); ops.forEach((o) => b.addOperation(o)); return b.build().toEnvelope().toXDR('base64'); };
const merge = mk([St.Operation.accountMerge({ destination: contract.startsWith('C') ? 'GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN' : '' })]);
const classic = mk([St.Operation.pathPaymentStrictSend({ sendAsset: St.Asset.native(), sendAmount: '10', destination: kp.publicKey(), destAsset: new St.Asset('USDC', 'GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN'), destMin: '1.5', path: [] }),
  St.Operation.manageSellOffer({ selling: St.Asset.native(), buying: new St.Asset('AQUA', 'GBNZILSTVQZ4R7IKQDGHYGY2QXL5QOFJYQMXPKWRRM5PAV7Y4M67AQUA'), amount: '3', price: '0.25' }),
  St.Operation.createClaimableBalance({ asset: St.Asset.native(), amount: '2', claimants: [new St.Claimant('GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN', St.Claimant.predicateNot(St.Claimant.predicateBeforeRelativeTime('100')))] }),
  St.Operation.changeTrust({ asset: new St.LiquidityPoolAsset(St.Asset.native(), new St.Asset('USDC', 'GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN'), 30) }),
  St.Operation.manageData({ name: 'x', value: 'y' })]);
const setopt = mk([St.Operation.setOptions({ signer: { ed25519PublicKey: 'GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN', weight: 1 } })]);
fs.writeFileSync(process.argv[2] || 'xlm_dapp_envelopes.json', JSON.stringify({ account: kp.publicKey(), contract, soroban_unsigned: unsigned, soroban_signed: signed, soroban_hash: Buffer.from(tx.hash()).toString('hex'), merge, classic, classic_hash: Buffer.from(St.TransactionBuilder.fromXDR(classic, St.Networks.PUBLIC).hash()).toString('hex'), setopt }, null, 1));
console.log('ok');

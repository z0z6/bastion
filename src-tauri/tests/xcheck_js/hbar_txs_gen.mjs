// Generator wektorów tests/data/hbar_dapp_txs.json (@hiero-ledger/sdk) – transakcje „od dAppa”.
import * as H from '@hiero-ledger/sdk';
import fs from 'node:fs';
const me = H.AccountId.fromString('0.0.4242424');
const nodes = [new H.AccountId(3), new H.AccountId(4), new H.AccountId(5)];
const txid = H.TransactionId.withValidStart(me, new H.Timestamp(1800000000, 42));
const fin = (t) => Buffer.from(t.setTransactionId(txid).setNodeAccountIds(nodes).freeze().toBytes()).toString('base64');
const out = {
  me: me.toString(),
  transfer: fin(new H.TransferTransaction().addHbarTransfer(me, H.Hbar.fromTinybars(-250000000)).addHbarTransfer('0.0.800', H.Hbar.fromTinybars(250000000)).addTokenTransferWithDecimals('0.0.456858', me, -1500000, 6).addTokenTransferWithDecimals('0.0.456858', '0.0.98', 1500000, 6).setTransactionMemo('saucer')),
  contract: fin(new H.ContractExecuteTransaction().setContractId('0.0.3949434').setGas(3000000).setPayableAmount(H.Hbar.fromTinybars(25000000000)).setFunctionParameters(Buffer.from('5ae401dc0000', 'hex')).setMaxTransactionFee(new H.Hbar(2))),
  allowance: fin(new H.AccountAllowanceApproveTransaction().approveTokenAllowance('0.0.731861', me, '0.0.3949434', 1000000).approveTokenNftAllowanceAllSerials('0.0.1350444', me, '0.0.3949434')),
  update_key: fin(new H.AccountUpdateTransaction().setAccountId(me).setKey(H.PrivateKey.fromStringED25519('0'.repeat(63) + '2').publicKey)),
  delete: fin(new H.AccountDeleteTransaction().setAccountId(me).setTransferAccountId('0.0.800')),
  eth: fin(new H.EthereumTransaction().setEthereumData(Buffer.from('02', 'hex'))),
  associate: fin(new H.TokenAssociateTransaction().setAccountId(me).setTokenIds(['0.0.834116'])),
};
fs.writeFileSync(process.argv[2] || 'hbar_dapp_txs.json', JSON.stringify(out, null, 1));
console.log('ok', Object.keys(out).length);

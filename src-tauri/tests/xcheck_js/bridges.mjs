// Mosty (CCTP, USDT0/LayerZero): porównanie bajt w bajt z oficjalnymi SDK.
//   cargo test --lib bridge::tests::export_bridge_vectors  -> /tmp/bastion_bridge_vectors.json
//   node bridges.mjs /tmp/bastion_bridge_vectors.json
import fs from 'node:fs';
import { Account, Address, Contract, Networks, TransactionBuilder, nativeToScVal, xdr } from '@stellar/stellar-sdk';
import { Interface, zeroPadValue, getBytes } from 'ethers';
import { AccountId, ContractExecuteTransaction, ContractId, Hbar, Timestamp, TransactionId } from '@hiero-ledger/sdk';

const v = JSON.parse(fs.readFileSync(process.argv[2] || '/tmp/bastion_bridge_vectors.json', 'utf8'));
let ok = 0, bad = 0;
const check = (name, a, b) => {
  const eq = Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
  console.log(`${eq ? '  ✓' : '  ✗'} ${name}`);
  if (!eq) { bad++; console.log('    rdzeń:', Buffer.from(a).toString('hex').slice(0, 400)); console.log('    SDK  :', Buffer.from(b).toString('hex').slice(0, 400)); } else ok++;
};

const ST_TMM = 'CAE2G5Z77UP7GYPYGFOWFGW7C7J6I4YP2AFGSADRKQY62SYUFLPNFTXL';
const ST_FWD = 'CBZL2IH7F6BIDAA3WBNXYKIXSATJGMSW7K5P5MJ6STX5RXN47TZJDF5T';
const ST_USDC_SAC = 'CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75';
const ST_OFT = 'CBOWOLFSDM5PZXNFIVDMP5NZ7U2GSIHED6H6R446QOHF266XINKUMMF6';
const XDC_USDC = '0xfA2958CB79b0491CC627c1557F441eF849Ca8eb1';
const HB_OFT = '0xe3119e23fC2371d1E6b01775ba312035425A53d6';
const EVM_TO = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
const me = v.me;
const contractHash = (c) => Buffer.from(Address.fromString(c).toBuffer());

console.log('Stellar / Soroban');
{
  // CCTP deposit_for_burn – cała transakcja (przed symulacją)
  const args = [
    new Address(me).toScVal(), nativeToScVal(25_000_000n, { type: 'i128' }), nativeToScVal(18, { type: 'u32' }),
    xdr.ScVal.scvBytes(Buffer.from(zeroPadValue(EVM_TO, 32).slice(2), 'hex')), new Address(ST_USDC_SAC).toScVal(),
    xdr.ScVal.scvBytes(Buffer.alloc(32)), nativeToScVal(1000n, { type: 'i128' }), nativeToScVal(2000, { type: 'u32' }),
  ];
  const tx = new TransactionBuilder(new Account(me, '776'), { fee: '12345', networkPassphrase: Networks.PUBLIC, timebounds: { minTime: 0, maxTime: 1_800_000_000 } })
    .addOperation(new Contract(ST_TMM).call('deposit_for_burn', ...args)).build();
  check('CCTP deposit_for_burn: transakcja = TransactionBuilder', Buffer.from(v.burn_tx, 'base64'), tx.tx.toXDR());

  // USDT0 OFT send – SendParam (struktura -> mapa posortowana) i argumenty wywołania
  // adres long-zero konta 0.0.4242424 (20 B) dopełniony do 32 B
  const to = Buffer.alloc(32); to.writeBigUInt64BE(4242424n, 24);
  const sp = nativeToScVal(
    { dst_eid: 30316, to, amount_ld: 25_000_000n, min_amount_ld: 24_000_000n, extra_options: Buffer.alloc(0), compose_msg: Buffer.alloc(0), oft_cmd: Buffer.alloc(0) },
    { type: { dst_eid: ['symbol', 'u32'], to: ['symbol', 'bytes'], amount_ld: ['symbol', 'i128'], min_amount_ld: ['symbol', 'i128'], extra_options: ['symbol', 'bytes'], compose_msg: ['symbol', 'bytes'], oft_cmd: ['symbol', 'bytes'] } },
  );
  check('OFT SendParam = nativeToScVal (klucze posortowane)', Buffer.from(v.oft_send_param, 'base64'), sp.toXDR());
  const fee = nativeToScVal({ native_fee: 5_000_000n, zro_fee: 0n }, { type: { native_fee: ['symbol', 'i128'], zro_fee: ['symbol', 'i128'] } });
  const ica = new xdr.InvokeContractArgs({ contractAddress: Address.fromString(ST_OFT).toScAddress(), functionName: 'send', args: [new Address(me).toScVal(), sp, fee, new Address(me).toScVal()] });
  check('OFT send: InvokeContractArgs = xdr SDK', Buffer.from(v.oft_send_args, 'base64'), ica.toXDR());
}

console.log('XDC / EVM (ABI)');
{
  const tm = new Interface(['function depositForBurnWithHook(uint256,uint32,bytes32,address,bytes32,uint256,uint32,bytes)', 'function receiveMessage(bytes,bytes)']);
  const fwd = '0x' + contractHash(ST_FWD).toString('hex');
  const hook = Buffer.alloc(32); hook.writeUInt32BE(me.length, 28);
  const hookData = Buffer.concat([hook, Buffer.from(me, 'utf8')]);
  check('CCTP depositForBurnWithHook = ethers', getBytes(v.dfb), getBytes(tm.encodeFunctionData('depositForBurnWithHook', [2_500_000n, 27, fwd, XDC_USDC, fwd, 250n, 2000, hookData])));
  check('CCTP receiveMessage = ethers', getBytes(v.recv), getBytes(tm.encodeFunctionData('receiveMessage', [new Uint8Array([1, 2, 3]), new Uint8Array(65).fill(9)])));
  const oft = new Interface([
    'function quoteSend((uint32 dstEid, bytes32 to, uint256 amountLD, uint256 minAmountLD, bytes extraOptions, bytes composeMsg, bytes oftCmd) p, bool payInLzToken)',
    'function send((uint32 dstEid, bytes32 to, uint256 amountLD, uint256 minAmountLD, bytes extraOptions, bytes composeMsg, bytes oftCmd) p, (uint256 nativeFee, uint256 lzTokenFee) fee, address refund)',
  ]);
  const sp = [30600, '0x' + Buffer.from(Address.fromString(me).toBuffer()).toString('hex'), 2_500_000n, 2_400_000n, '0x', '0x', '0x'];
  check('OFT quoteSend = ethers', getBytes(v.quote_send), getBytes(oft.encodeFunctionData('quoteSend', [sp, false])));
  check('OFT send = ethers', getBytes(v.oft_send), getBytes(oft.encodeFunctionData('send', [sp, [123456789n, 0n], EVM_TO])));
}

console.log('Hedera (ContractCall)');
{
  const mk = (contractId, gas, tinybar, params, fee) => {
    const t = new ContractExecuteTransaction().setContractId(contractId).setGas(gas).setFunctionParameters(new Uint8Array(params))
      .setTransactionId(TransactionId.withValidStart(AccountId.fromString('0.0.4242424'), new Timestamp(1_800_000_000, 5)))
      .setNodeAccountIds([AccountId.fromString('0.0.3')]).setMaxTransactionFee(Hbar.fromTinybars(fee)).setTransactionValidDuration(120);
    if (tinybar) t.setPayableAmount(Hbar.fromTinybars(tinybar));
    return t.freeze()._signedTransactions.get(0).bodyBytes;
  };
  check('wywołanie OFT (adres EVM, wartość) = ContractExecuteTransaction', Buffer.from(v.hb_call_body, 'base64'), mk(ContractId.fromEvmAddress(0, 0, HB_OFT), 900000, 123456789, [1, 2, 3, 4], 2_000_000_000));
  check('wywołanie tokenu HTS (long-zero -> 0.0.10282787) = ContractExecuteTransaction', Buffer.from(v.hb_call_body_lz, 'base64'), mk(ContractId.fromString('0.0.10282787'), 50000, 0, [9], 100_000_000));
}

console.log(bad ? `\nBŁĘDY: ${bad} (zgodnych ${ok})` : `\nOK – ${ok} sprawdzeń zgodnych z oficjalnymi SDK`);
process.exit(bad ? 1 : 0);

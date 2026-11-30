// dApp testowy na oficjalnym @walletconnect/sign-client, połączony z lokalnym relayem.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { SignClient } from '@walletconnect/sign-client';
const CHAIN = 'algorand:wGHE2Pwdvd7S12BL5FaOP20EGYesN73k';
const uriFile = path.join(os.tmpdir(), 'bastion_wc_uri.txt');
try { fs.unlinkSync(uriFile); } catch {}
const client = await SignClient.init({
  projectId: '0123456789abcdef0123456789abcdef', relayUrl: 'ws://127.0.0.1:8787',
  metadata: { name: 'Test dApp', description: 'e2e', url: 'https://example.org', icons: [] },
  storageOptions: { database: path.join(os.tmpdir(), 'wc-dapp-' + process.pid + '.db') },
});
const { uri, approval } = await client.connect({ requiredNamespaces: { algorand: { chains: [CHAIN], methods: ['algo_signTxn'], events: [] } } });
fs.writeFileSync(uriFile, uri);
console.log('URI zapisany');
const session = await approval();
console.log('SESJA OK, konta:', session.namespaces.algorand.accounts);
const txn = 'iaNhbXTOABLWh6NmZWXNA+iiZnbOAvrwgKNnZW6sbWFpbm5ldC12MS4womdoxCDAYcTY/B293tLXYEvkVo4/bQQZh6w3veS2ILWrOZSK36Jsds4C+vRoo3JjdsQgpysBVrxvPt9Sk8TcMwu7ueZETLvVSeZ+233f2mow3/GjzW5kxCCpd8FGu/Jlr/YdrX86ka0dlGQMLeNrA2/tUGArlkbHmKR0eXBlo3BheQ==';
const res = await client.request({ topic: session.topic, chainId: CHAIN, request: { method: 'algo_signTxn', params: [[{ txn }]] } });
console.log('WYNIK PODPISU:', JSON.stringify(res));
await new Promise((r) => setTimeout(r, 2500));
console.log('aktywne sesje po rozłączeniu przez portfel:', client.session.getAll().length);
process.exit(res[0] === 'U0lHTkVE' ? 0 : 1);

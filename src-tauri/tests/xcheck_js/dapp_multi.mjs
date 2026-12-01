// dApp testowy (oficjalny @walletconnect/sign-client): Stellar + XRPL + Hedera w jednej sesji.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { SignClient } from '@walletconnect/sign-client';
const uriFile = path.join(os.tmpdir(), 'bastion_wc_uri_multi.txt');
try { fs.unlinkSync(uriFile); } catch {}
const client = await SignClient.init({
  projectId: '0123456789abcdef0123456789abcdef', relayUrl: 'ws://127.0.0.1:8787',
  metadata: { name: 'Multi dApp', description: 'e2e', url: 'https://multi.example.org', icons: [] },
  storageOptions: { database: path.join(os.tmpdir(), 'wc-dapp-multi-' + process.pid + '.db') },
});
const { uri, approval } = await client.connect({
  optionalNamespaces: {
    stellar: { chains: ['stellar:pubnet'], methods: ['stellar_signXDR', 'stellar_signAndSubmitXDR'], events: [] },
    xrpl: { chains: ['xrpl:0'], methods: ['xrpl_signTransaction'], events: [] },
    hedera: { chains: ['hedera:mainnet', 'hedera:testnet'], methods: ['hedera_getNodeAddresses', 'hedera_signMessage'], events: ['chainChanged'] },
    eip155: { chains: ['eip155:50', 'eip155:295'], methods: ['eth_sendTransaction', 'personal_sign', 'wallet_switchEthereumChain'], events: ['chainChanged'] },
  },
});
fs.writeFileSync(uriFile, uri);
console.log('URI zapisany');
const s = await approval();
const ns = s.namespaces;
console.log('SESJA OK:', JSON.stringify(Object.fromEntries(Object.entries(ns).map(([k, v]) => [k, v.accounts]))));
if (!ns.stellar || !ns.xrpl || !ns.hedera || !ns.eip155 || ns.eip155.chains.join() !== 'eip155:50') { console.log('złe przestrzenie nazw'); process.exit(1); }
const nodes = await client.request({ topic: s.topic, chainId: 'hedera:mainnet', request: { method: 'hedera_getNodeAddresses', params: undefined } });
console.log('węzły Hedera:', nodes.nodes.length);
const acc = ns.stellar.accounts[0];
const r1 = await client.request({ topic: s.topic, chainId: 'stellar:pubnet', request: { method: 'stellar_signXDR', params: { xdr: 'AAAA', chain: 'stellar:pubnet', account: acc } } });
console.log('stellar_signXDR:', JSON.stringify(r1));
const xa = ns.xrpl.accounts[0].split(':')[2];
const r2 = await client.request({ topic: s.topic, chainId: 'xrpl:0', request: { method: 'xrpl_signTransaction', params: { tx_json: { TransactionType: 'Payment', Account: xa, Destination: 'rGm7WCVp9gb4jZHWTEtGUr4dd74z2XuWhE', Amount: '1' }, submit: false } } });
console.log('xrpl_signTransaction:', JSON.stringify(r2));
const sw = await client.request({ topic: s.topic, chainId: 'eip155:50', request: { method: 'wallet_switchEthereumChain', params: [{ chainId: '0x32' }] } });
console.log('przełączenie na 0x32:', sw);
let swBad = false;
try { await client.request({ topic: s.topic, chainId: 'eip155:50', request: { method: 'wallet_switchEthereumChain', params: [{ chainId: '0x1' }] } }); } catch (e) { swBad = true; }
console.log('przełączenie na 0x1 odrzucone:', swBad);
const ea = ns.eip155.accounts[0].split(':')[2];
const r3 = await client.request({ topic: s.topic, chainId: 'eip155:50', request: { method: 'personal_sign', params: ['0x48656c6c6f', ea] } });
console.log('personal_sign:', r3);
let refused = false;
try { await client.request({ topic: s.topic, chainId: 'eip155:295', request: { method: 'eth_sendTransaction', params: [] } }); } catch (e) { refused = true; }
console.log('Hedera EVM (295) odrzucone:', refused);
process.exit(r1.signedXDR === 'U0lHTkVE' && r2.tx_json && nodes.nodes.length > 10 && sw === null && swBad && r3 === '0xabcd' && refused ? 0 : 1);

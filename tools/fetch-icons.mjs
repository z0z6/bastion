#!/usr/bin/env node
// Pobiera ikony sieci z API CoinGecko do src/icons/net-<sieć>.png.
// Uruchamiane RAZ (lokalnie albo przez .github/workflows/icons.yml) – aplikacja
// nie łączy się z CoinGecko: ikony są plikami w paczce (CSP img-src 'self').
// Kontrole: zgodny symbol monety, adres obrazu z domeny CoinGecko po HTTPS,
// poprawny plik PNG o rozsądnych wymiarach i rozmiarze.
//   node tools/fetch-icons.mjs            (opcjonalnie COINGECKO_API_KEY=… – klucz „demo”)
import { writeFileSync, mkdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const OUT = join(dirname(fileURLToPath(import.meta.url)), '..', 'src', 'icons');
// sieć w Bastion -> [id CoinGecko, oczekiwany symbol]
const COINS = {
  algo: ['algorand', 'algo'],
  xlm: ['stellar', 'xlm'],
  xrp: ['ripple', 'xrp'],
  hbar: ['hedera-hashgraph', 'hbar'],
  xdc: ['xdce-crowd-sale', 'xdc'],
  iota: ['iota', 'iota'],
  ada: ['cardano', 'ada'],
};
const IMG_HOSTS = ['assets.coingecko.com', 'coin-images.coingecko.com'];
const MAX_BYTES = 512 * 1024;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const headers = { accept: 'application/json', 'user-agent': 'bastion-wallet-icons' };
if (process.env.COINGECKO_API_KEY) headers['x-cg-demo-api-key'] = process.env.COINGECKO_API_KEY;

async function getJson(url) {
  for (let i = 0; i < 4; i++) {
    const r = await fetch(url, { headers, redirect: 'error' });
    if (r.status === 429) { await sleep(15000 * (i + 1)); continue; }
    if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`);
    return r.json();
  }
  throw new Error(`${url}: limit zapytań CoinGecko – spróbuj później albo podaj COINGECKO_API_KEY`);
}

function checkPng(buf) {
  const sig = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
  if (buf.length < 33 || !sig.every((b, i) => buf[i] === b)) throw new Error('to nie jest plik PNG');
  if (buf.toString('ascii', 12, 16) !== 'IHDR') throw new Error('uszkodzony PNG');
  const w = buf.readUInt32BE(16), h = buf.readUInt32BE(20);
  if (w < 32 || h < 32 || w > 1024 || h > 1024) throw new Error(`nietypowe wymiary ${w}×${h}`);
  return [w, h];
}

mkdirSync(OUT, { recursive: true });
let failed = 0;
for (const [net, [id, sym]] of Object.entries(COINS)) {
  try {
    const c = await getJson(`https://api.coingecko.com/api/v3/coins/${id}?localization=false&tickers=false&market_data=false&community_data=false&developer_data=false&sparkline=false`);
    if ((c.symbol || '').toLowerCase() !== sym) throw new Error(`symbol ${c.symbol} ≠ ${sym}`);
    const src = new URL(c.image && (c.image.large || c.image.small));
    if (src.protocol !== 'https:' || !IMG_HOSTS.includes(src.hostname)) throw new Error(`obraz spoza CoinGecko: ${src}`);
    const r = await fetch(src, { headers: { 'user-agent': headers['user-agent'] }, redirect: 'error' });
    if (!r.ok) throw new Error(`obraz: HTTP ${r.status}`);
    const buf = Buffer.from(await r.arrayBuffer());
    if (buf.length > MAX_BYTES) throw new Error(`obraz za duży (${buf.length} B)`);
    const [w, h] = checkPng(buf);
    writeFileSync(join(OUT, `net-${net}.png`), buf);
    console.log(`OK  ${net.padEnd(5)} ${w}×${h} ${String(buf.length).padStart(6)} B  sha256 ${createHash('sha256').update(buf).digest('hex')}  (${c.name})`);
  } catch (e) {
    failed++;
    console.error(`BŁĄD ${net}: ${e.message}`);
  }
  await sleep(2500); // darmowe API CoinGecko: ~30 zapytań/min
}
process.exit(failed ? 1 : 0);

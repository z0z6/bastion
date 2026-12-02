Ikony sieci na górnym pasku: `net-<sieć>.png|jpg|webp` dla algo, xlm, xrp, hbar, xdc, iota, ada
(format taki, w jakim projekt wgrał logo do CoinGecko – np. Stellar ma JPEG).

Pobiera je `tools/fetch-icons.mjs` z CoinGecko – automatycznie przy każdym buildzie
(job `icons` w `build.yml`), a lokalnie przed `npx tauri dev`: `node tools/fetch-icons.mjs`.
Pliki wgrane tutaj na stałe mają pierwszeństwo tylko lokalnie; w CI są nadpisywane
świeżo pobranymi. Brakujący plik = kolorowa kropka sieci. Logotypy należą do właścicieli projektów.

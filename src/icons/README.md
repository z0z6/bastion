Ikony sieci na górnym pasku: `net-algo.png`, `net-xlm.png`, `net-xrp.png`, `net-hbar.png`,
`net-xdc.png`, `net-iota.png`, `net-ada.png`.

Pobiera je `tools/fetch-icons.mjs` z CoinGecko – automatycznie przy każdym buildzie
(job `icons` w `build.yml`), a lokalnie przed `npx tauri dev`: `node tools/fetch-icons.mjs`.
Pliki wgrane tutaj na stałe mają pierwszeństwo tylko lokalnie; w CI są nadpisywane
świeżo pobranymi. Brakujący plik = kolorowa kropka sieci. Logotypy należą do właścicieli projektów.

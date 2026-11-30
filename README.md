# Bastion – kwantoodporny portfel ALGO i USDC

Portfel Algorand **MainNet** (ALGO + USDC, ASA `31566704`) na **Androida** (APK) i **Linuksa** (AppImage, .deb).
Konta są chronione podpisem post-kwantowym **Falcon-1024**, weryfikowanym przez samą sieć Algorand
(opcode `falcon_verify`, AVM v12). Interfejs: motyw „Orange”.

## Co tu jest kwantowo-odporne (i co nie)

| Warstwa | Mechanizm | Odporność kwantowa |
|---|---|---|
| Autoryzacja wydatków na łańcuchu | **Falcon-1024** (deterministyczny, NIST poziom 5) w koncie LogicSig | ✔ – sieć odrzuci transakcję bez podpisu Falcon |
| Adres konta Falcon | dobierany tak, by **nie był punktem krzywej Ed25519** | ✔ – nie istnieje żaden klucz Ed25519 do tego adresu |
| Stare konta Ed25519 (Pera/Defly) | import 25 słów + **rekey na Falcon** (adres się nie zmienia) | ✔ po rekey; ✘ przed rekey |
| Sejf z kluczami | Argon2id → HKDF-SHA3-512 → **AES-256-GCM-SIV + XChaCha20-Poly1305** (kaskada) + commitment HMAC-SHA3-256 | ✔ – klucze 256-bit (Grover ⇒ ≥128 bit) |
| Połączenia z węzłem | TLS 1.3, wymiana kluczy **X25519MLKEM768** (ML-KEM, FIPS 203) preferowana | ✔ przy serwerze z ML-KEM, inaczej klasyczne X25519 |
| Konsensus Algorand (VRF, podpisy uczestnictwa) | poza kontrolą portfela | wg [roadmapy Algorand](https://algorand.co/blog/algorand-targets-broad-quantum-resilience-by-2027) |

Szyfrowanie symetryczne z 256-bitowym kluczem jest już kwantowo-odporne – ML-KEM jest potrzebny tylko
tam, gdzie jest wymiana klucza (TLS), i tam go używamy.

## Zgodność i weryfikacja

* Format konta Falcon jest **identyczny** z narzędziem Algorand Foundation
  [`falcon-signatures`](https://github.com/algorandfoundation/falcon-signatures): ten sam program TEAL,
  ten sam licznik, ta sama fraza 24 słów (BIP-39 → PBKDF2 → HKDF-SHA512 → ziarno 48 B).
  Środki da się odzyskać ich CLI: `falcon create --from-mnemonic "…"`.
* Implementacja Falcona to biblioteka C z [`algorand/falcon`](https://github.com/algorand/falcon) (MIT) –
  ta sama, której używa `go-algorand` do weryfikacji, z emulacją FP (podpisy bit-identyczne na każdym CPU).
* `cargo test --lib` sprawdza:
  * wektory KAT z `falcon-signatures` (ziarno → klucz publiczny → adres, predykat krzywej),
  * **bajt w bajt** podpisane grupy transakcji wobec oficjalnego `go-algorand-sdk` + `falcon-signatures`
    (przelew ALGO z konta Falcon, włączenie USDC, przelew Ed25519, rekey, wydatek po rekey) –
    generator: `src-tauri/tests/xcheck_go/`.

## Model bezpieczeństwa

**Klucze nigdy nie trafiają do WebView.** Interfejs (HTML/JS) widzi tylko adresy i salda; podpisy
i szyfrowanie robi rdzeń w Rust. Sekrety są odszyfrowywane **tylko na czas podpisu** (każda transakcja
wymaga hasła), trzymane w buforach `mlock` (bez swap), zerowane po użyciu; stos po kodzie C Falcona
jest czyszczony.

Ochrona przed słabościami systemu:

| Zagrożenie | Linux | Android |
|---|---|---|
| Kradzież pliku sejfu | Argon2id 256 MiB / t=3 | Argon2id 128 MiB **+ sekret z Android Keystore/StrongBox** (plik bezużyteczny poza telefonem) |
| Odczyt pamięci przez inny proces | `PR_SET_DUMPABLE=0` (brak ptrace i `/proc/pid/mem`), brak core dump | izolacja UID/SELinux, wykrywanie roota |
| Zrzuty/nagrywanie ekranu | ostrzeżenie dla sesji X11 (zalecany Wayland) | `FLAG_SECURE`, brak podglądu w „ostatnich” |
| Nakładki (tapjacking) | – | `filterTouchesWhenObscured` |
| Podstawiony CA w systemie / MITM | wbudowane korzenie Mozilla (webpki-roots), **nie** magazyn systemowy | jw. – „user CA” nie działa |
| Złośliwy/podmieniony węzeł | weryfikacja genesis hash MainNet, sprawdzenie TxID odpowiedzi | jw. |
| Kopia zapasowa systemu | sejf `0600` w katalogu `0700` | `allowBackup=false` |
| Atak na WebView (XSS) | ścisłe CSP, brak `unsafe-inline`, `freezePrototype`, zero uprawnień wtyczek; JS nie ma komendy do podpisu bez hasła | jw. + wtyczka natywna nie wystawia komend dla JS |
| Podmiana adresu w schowku | walidacja sumy kontrolnej, wyróżnienie pierwszych/ostatnich 6 znaków | jw. |
| Zgadywanie hasła w aplikacji | wykładnicza blokada po 3 błędach | jw. |
| Auto-blokada | 5 min bezczynności, 60 s w tle | jw. |

**Ograniczenia (uczciwie):** żaden portfel programowy nie obroni się przed systemem z rootem/keyloggerem
działającym z uprawnieniami jądra; do dużych kwot używaj urządzenia przeznaczonego tylko do portfela.
Kod nie przeszedł zewnętrznego audytu.

## Budowanie

```bash
npm ci
npm test                     # testy kryptografii
npm run build:linux          # → src-tauri/target/release/bundle/{deb,appimage}
npx tauri android init --ci && npm run build:android   # wymaga Android SDK + NDK 27
```

GitHub Actions (`.github/workflows/build.yml`) buduje wszystko i – po tagu `v*` – publikuje wydanie
z sumami SHA-256 i atestacją pochodzenia (SLSA). Stały klucz podpisu APK: sekrety
`ANDROID_KEYSTORE_B64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`.

## Opłaty

Transakcja z konta Falcon to grupa 4 transakcji (podpis Falcon ~1,2 KB + program 1,8 KB nie mieści się
w limicie 1000 B jednej transakcji). Opłata: **0.004 ALGO** zamiast 0.001.

Licencja: MIT. Falcon (C): MIT, © Falcon Project / Algorand. Font Inter: OFL.

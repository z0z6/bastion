# Bastion – kwantoodporny portfel ALGO i USDC

Portfel Algorand **MainNet** (ALGO, USDC – ASA `31566704` – i inne tokeny) na **Androida** (APK) i **Linuksa**
(AppImage, .deb). Konta są chronione podpisem post-kwantowym **Falcon-1024** – natywnie w protokole
Algorand od v5.0.0 (sierpień 2026). Interfejs: motyw „Orange”.

**Funkcje (1.1):** natywne konta Falcon (fraza 25 słów zgodna z Pera), przejście starych kont na Falcon
bez zmiany adresu (rekey), swapy tokenów (Haystack Router: Tinyman, Pact, Folks…), połączenia z dAppami
przez WalletConnect v2, szybkie odblokowanie PIN-em i odciskiem palca (Android).

## Co tu jest kwantowo-odporne (i co nie)

| Warstwa | Mechanizm | Odporność kwantowa |
|---|---|---|
| Autoryzacja wydatków na łańcuchu | **Falcon-1024** natywny (schemat `f1`, go-algorand v5) | ✔ – sieć odrzuci transakcję bez podpisu Falcon |
| Adres konta Falcon | `SHA512/256("PQA"‖"f1"‖salt‖pk)`, salt dobrany tak, by adres **nie był punktem Ed25519** | ✔ – nie istnieje żaden klucz Ed25519 do tego adresu |
| Stare konta Ed25519 (Pera/Defly) | import 25 słów + **rekey na klucz Falcon z tej samej frazy** (adres się nie zmienia) | ✔ po rekey; ✘ przed rekey |
| Konta Falcon LogicSig z wersji 1.0 | rekey na natywny Falcon (nowa fraza 25 słów) | ✔ |
| Sejf z kluczami | Argon2id → HKDF-SHA3-512 → **AES-256-GCM-SIV + XChaCha20-Poly1305** (kaskada) + commitment HMAC-SHA3-256 | ✔ – klucze 256-bit (Grover ⇒ ≥128 bit) |
| Połączenia z węzłem | TLS 1.3, wymiana kluczy **X25519MLKEM768** (ML-KEM, FIPS 203) preferowana | ✔ przy serwerze z ML-KEM, inaczej klasyczne X25519 |
| Konsensus Algorand (VRF, podpisy uczestnictwa) | poza kontrolą portfela | wg [roadmapy Algorand](https://algorand.co/blog/algorand-targets-broad-quantum-resilience-by-2027) |

Szyfrowanie symetryczne z 256-bitowym kluczem jest już kwantowo-odporne – ML-KEM jest potrzebny tylko
tam, gdzie jest wymiana klucza (TLS), i tam go używamy.

## Zgodność i weryfikacja

* Natywne konta Falcon: wyprowadzenie klucza `SHA512/256("PQK"‖"f1"‖entropia)` z frazy 25 słów jak `algokey`
  i algosdk 3.9 (`pq25WordMnemonicToSeed`) – wektor z go-algorand (`ZEJ4BLG3…`) i podpisane transakcje
  porównywane **bajt w bajt** z algosdk (`tests/xcheck_js/pq.mjs`).
* WalletConnect: klucze sesji, koperty ChaCha20-Poly1305 i JWT relaya porównywane z `@walletconnect/utils`
  i `@walletconnect/relay-auth`; pełny przebieg (parowanie → sesja → `algo_signTxn` → odpowiedź) testowany
  z oficjalnym `@walletconnect/sign-client` przez lokalny relay (`tests/xcheck_js/dapp.mjs`).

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

### dAppy i swapy
* Transakcje od dAppów i routera swapów są **dekodowane i oceniane przez portfel**: wyświetlane są skutki
  policzone z samych transakcji (co wychodzi z konta), a nie opis od dAppa.
* Blokowane: zmiana klucza konta (`rekey`), zamknięcie konta (`close`), transakcje spoza MainNet,
  niekanoniczne kodowanie, niepełne/niespójne grupy (ARC-1/ARC-25), cudze konta.
* Przed podpisem grupa jest **symulowana na węźle** (`/v2/transactions/simulate`) – wykrywa błędy i zbyt
  niską opłatę za podpis Falcon (3 jednostki opłaty minimalnej).
* Każdy podpis wymaga hasła; PIN/odcisk tylko odblokowują widok.

### PIN i odcisk palca (Android)
* PIN 6 cyfr: Argon2id(PIN) + sekret z Android Keystore → nie da się go zgadywać poza telefonem;
  po 5 błędach slot PIN jest kasowany. Trywialne PIN-y (000000, 123456…) są odrzucane.
* Odcisk: klucz Keystore wymagający biometrii klasy STRONG, unieważniany po dodaniu nowego odcisku.
* Odblokowanie pokazuje tylko listę kont – do podpisu nadal potrzebne jest pełne hasło.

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

Natywny podpis Falcon kosztuje **3 jednostki** opłaty minimalnej: zwykły przelew **0.003 ALGO**.
Starsze konta LogicSig: 0.004 ALGO (grupa 4 transakcji).

## WalletConnect – konfiguracja

Relay WalletConnect wymaga bezpłatnego **Project ID**: załóż konto w Reown Cloud, utwórz projekt typu
„Wallet” i wpisz ID w Ustawieniach → WalletConnect. Połączenie: w dAppie wybierz WalletConnect, skopiuj
link `wc:…` i wklej go w zakładce dAppy.

Licencja: MIT. Falcon (C): MIT, © Falcon Project / Algorand. Font Inter: OFL.

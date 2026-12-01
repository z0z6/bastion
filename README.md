# Bastion – kwantoodporny portfel ALGO, XLM, XRP, HBAR i XDC

Portfel **MainNet** dla Algorand (ALGO, USDC, FOLKS, xALGO…), **Stellar** (XLM, USDC, VELO, SHX, AQUA…),
**XRP Ledger** (XRP, RLUSD, USDC), **Hedera** (HBAR, USDC, HBARX, SAUCE…) i **XDC Network**
(XDC, USDC, FXD, SRX, WXDC…) na **Androida** (APK)
i **Linuksa** (AppImage, .deb). Konta Algorand są chronione podpisem post-kwantowym **Falcon-1024** –
natywnie w protokole od v5.0.0 (sierpień 2026). Interfejs: motyw „Orange”, każda sieć ma własny kolor
akcentu (ALGO – pomarańcz, XLM – fiolet, XRP – błękit, HBAR – zieleń, XDC – róż).

**Nowe w 1.3:** XDC Network (EVM, chainId 50) – konta z frazą zgodną z XDCPay/Ledger (m/44'/550'), import
z MetaMask (m/44'/60', wykrywany automatycznie), adresy `xdc…`/`0x…`, transakcje EIP-1559, tokeny XRC-20,
WalletConnect `eip155:50` z symulacją transakcji i wykrywaniem nieograniczonych przyzwoleń.

**Nowe w 1.2:** sieci Stellar, XRP Ledger i Hedera (osobna fraza na konto, zgodna z popularnymi portfelami
danej sieci), oddzielanie klucza podpisu od adresu („gotowość do rotacji” na klucz postkwantowy), zaufane
tokeny we wszystkich sieciach (lista zweryfikowana + własne), WalletConnect dla wszystkich czterech sieci.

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

## Stellar, XRP Ledger i Hedera (od 1.2)

Żadna z tych sieci nie weryfikuje jeszcze podpisów postkwantowych, więc ochrona ma trzy warstwy:

| Warstwa | Stellar | XRP Ledger | Hedera |
|---|---|---|---|
| Fraza (osobna na konto) | 24 słowa BIP-39, SEP-0005 `m/44'/148'/0'` – Lobstr, Freighter, Solar, xBull | 24 słowa BIP-39, `m/44'/144'/0'/0/0` secp256k1 – Xaman, Ledger, Trust | 24 słowa BIP-39, Ed25519 `m/44'/3030'/0'/0'/0'` – HashPack, Blade, Kabila |
| Import | fraza 12/24 słów, klucz `S…` | fraza, ziarno `s…`/`sEd…`, liczby tajne Xaman | fraza (Ed25519 lub ECDSA), klucz prywatny hex/DER |
| Klucz w sejfie | Argon2id + AES-256-GCM-SIV + XChaCha20-Poly1305 (jak konta Falcon) | ← | ← |
| Oddzielenie klucza podpisu (adres bez zmian) | sygnatariusz Ed25519 + waga klucza adresu 0 | Regular Key Ed25519 + wyłączony klucz główny | zmiana klucza konta (CryptoUpdate) |
| Transakcje dAppów | dekodowanie XDR (także Soroban), blokada `setOptions`/`accountMerge` | kodek binarny, blokada `SetRegularKey`/`SignerListSet`/`AccountDelete`/wyłączenia klucza | dekodowanie protobuf, blokada zmiany klucza, usunięcia konta, EVM, batch |

Klucz podpisu po rozdzieleniu pochodzi z **tej samej frazy** (osobna ścieżka), więc jedna kopia zapasowa
odtwarza konto w Bastion. Gdy sieć doda podpisy postkwantowe, klucz da się wymienić bez zmiany adresu.

**WalletConnect:** `stellar:pubnet` (`stellar_signXDR`, `stellar_signAndSubmitXDR`, `stellar_signMessage`),
`xrpl:0` (`xrpl_signTransaction`), `hedera:mainnet` (`hedera_signTransaction`,
`hedera_signAndExecuteTransaction`, `hedera_executeTransaction`, `hedera_signMessage`,
`hedera_getNodeAddresses`). Prośby o sieci testowe i EVM są odrzucane. Transakcje Hedera trafiają
bezpośrednio do węzłów konsensusu przez gRPC-web (te same bramki co w `@hiero-ledger/sdk`).

**Zaufane tokeny:** lista zweryfikowana (identyfikatory ze stron emitentów) + własne tokeny po sprawdzeniu,
że istnieją w sieci; własne są zawsze oznaczone. Dla Algorand i Hedera aplikacja porównuje symbol
z danymi na łańcuchu.

### XDC Network (od 1.3)

| | |
|---|---|
| Fraza | 24 słowa BIP-39, `m/44'/550'/0'/0/0` (XDCPay, XDC Web Wallet, Ledger – aplikacja XDC); import także ze ścieżki MetaMask `m/44'/60'/0'/0/0` lub klucza prywatnego |
| Transakcje | EIP-1559 (typ 2), gdy blok ma `baseFeePerGas`, inaczej EIP-155; chainId 50 sprawdzany w każdym podpisie |
| Rotacja klucza | **niemożliwa** – w EVM adres to skrót klucza publicznego; po pojawieniu się podpisów PQ środki trzeba przenieść na nowy adres |
| dAppy (`eip155:50`) | `eth_sendTransaction`, `eth_signTransaction`, `personal_sign`, `eth_signTypedData_v4`, `wallet_switchEthereumChain` (tylko 0x32); symulacja `eth_call` przed podpisem, dekodowanie `transfer`/`approve`/`setApprovalForAll`, ostrzeżenie o nieograniczonych przyzwoleniach, blokada wdrożeń kontraktów, EIP-7702 i podpisów EIP-712 dla innych sieci |
| Tokeny | USDC (Circle), WXDC, FXD (Fathom), SRX (StorX) + własne XRC-20; symbol i liczba miejsc porównywane z kontraktem |
| Historia | wymaga darmowego klucza API Etherscan (XDCScan, `chainid=50`) – Ustawienia |

**Kolejne etapy:** IOTA i Cardano. Uwaga: dAppy IOTA (Rebased) i Cardano (CIP-30) łączą
się głównie przez rozszerzenia przeglądarki, a nie WalletConnect – tam połączenia z dAppami będą ograniczone.

## Zgodność i weryfikacja

* **XDC** (`chains.mjs`): adresy z obu ścieżek, transakcje EIP-155 i EIP-1559 **bajt w bajt** z `ethers` 6,
  `personal_sign` i EIP-712 (zagnieżdżone struktury, tablice, `int64`, `bytes4`) weryfikowane przez `ethers`.
* **Stellar / XRPL / Hedera** (`tests/xcheck_js/chains.mjs`, łącznie z XDC 43 sprawdzenia): wyprowadzenie kluczy
  i adresów zgodne ze `stellar-hd-wallet`, `xrpl.Wallet.fromMnemonic`, `ripple-keypairs`,
  `@xrplf/secret-numbers` i `@hiero-ledger/sdk`; koperty XDR **bajt w bajt** z `@stellar/stellar-sdk`;
  kodek XRPL bajt w bajt z `ripple-binary-codec` (płatności IOU, ścieżki, AMM, oferty); transakcje Hedera
  odczytywane przez SDK (hash SHA-384, ID, podpisy). Przegląd transakcji od dAppów testowany na
  kopertach i listach zbudowanych przez oficjalne SDK (`tests/data/`), a sesja wielosieciowa
  WalletConnect – z oficjalnym `@walletconnect/sign-client` (`tests/xcheck_js/dapp_multi.mjs`).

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

## Opłaty i rezerwy

Natywny podpis Falcon kosztuje **3 jednostki** opłaty minimalnej: zwykły przelew **0.003 ALGO**.
Starsze konta LogicSig: 0.004 ALGO (grupa 4 transakcji).

* Stellar: opłata ~0.00001 XLM; rezerwa 1 XLM + 0,5 XLM za każdą linię zaufania/sygnatariusza.
* XRP Ledger: opłata ~0.000012 XRP; rezerwa 1 XRP + 0,2 XRP za linię zaufania.
* Hedera: przelew ~0,0001 USD w HBAR; powiązanie tokenu ~0,05 USD. Nowe konto Ed25519 powstaje
  automatycznie przy pierwszym przelewie HBAR na alias klucza (giełdy zwykle wymagają już istniejącego 0.0.x).

## WalletConnect – konfiguracja

Relay WalletConnect wymaga bezpłatnego **Project ID**: załóż konto w Reown Cloud, utwórz projekt typu
„Wallet” i wpisz ID w Ustawieniach → WalletConnect. Połączenie: w dAppie wybierz WalletConnect, skopiuj
link `wc:…` i wklej go w zakładce dAppy.

Licencja: MIT. Falcon (C): MIT, © Falcon Project / Algorand. Font Inter: OFL.

# Bezpieczeństwo Bastionu

## Zgłaszanie podatności

Nie zgłaszaj podatności w publicznych issue: to portfel z prawdziwymi środkami. Użyj prywatnego
zgłoszenia na GitHubie: zakładka **Security** → **Report a vulnerability** w repozytorium
`z0z6/bastion`.

Napisz, czego dotyczy błąd (wersja, system, sieć), jak go odtworzyć i co pozwala zrobić atakującemu.
Potwierdzenie przyjęcia: w ciągu 7 dni. Błąd, który pozwala wydać cudze środki albo odczytać klucz,
jest poprawiany przed wszystkim innym. Zgłaszający jest wymieniany w notatce do wydania, jeśli chce.

Wspierana jest tylko najnowsza wersja z zakładki Releases.

## Model zagrożeń w skrócie

Bastion chroni:

- **klucze w spoczynku**: sejf Argon2id + AES-256-GCM-SIV + XChaCha20-Poly1305, na Androidzie
  związany z Android Keystore;
- **klucze w pamięci**: odszyfrowywane tylko na czas podpisu, w buforach `mlock`, zerowane;
  interfejs (WebView) nigdy ich nie widzi;
- **konta Algorand przed komputerem kwantowym**: natywny Falcon-1024 (po założeniu konta Falcon
  albo rekey);
- **przed złośliwymi dAppami**: transakcje są dekodowane, symulowane, a zmiany klucza i zamknięcia
  kont blokowane;
- **przed podsłuchem i podmianą węzła**: TLS 1.3 z ML-KEM, wbudowane korzenie CA, kontrola genesis.

Bastion nie chroni:

- przed systemem z rootem albo keyloggerem z uprawnieniami jądra – do dużych kwot używaj urządzenia
  przeznaczonego tylko do portfela;
- kont w sieciach bez podpisów postkwantowych (XLM, XRP, HBAR, XDC, IOTA, ADA) przed przyszłym
  komputerem kwantowym;
- konsensusu Algorand (VRF, podpisy uczestnictwa) – to zależy od sieci.

Kod nie przeszedł niezależnego audytu.

## Sprawdzanie pobranych plików

Każde wydanie ma:

- `SHA256SUMS-linux.txt` i `SHA256SUMS-android.txt`: `sha256sum -c SHA256SUMS-linux.txt`;
- atestację pochodzenia SLSA – dowód, że plik zbudował workflow CI z konkretnego commita:
  `gh attestation verify Bastion-<wersja>-android.apk --repo z0z6/bastion`;
- APK podpisany stałym kluczem: `apksigner verify --print-certs` musi pokazywać ten sam odcisk
  przy każdej aktualizacji (odcisk jest w logu kroku „Podpisz APK” w CI).

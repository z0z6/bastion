# Fuzzing Bastionu

Cele fuzzera dla kodu, który dostaje bajty od obcych. Każdy cel woła funkcję
z `bastion_lib::fuzzing` (`src-tauri/src/lib.rs`, tylko z funkcją `fuzzing`).

| Cel | Co sprawdza |
|---|---|
| `algo_msgpack` | dekoder msgpack Algorand i `extgroup::decode_txn`; kodowanie kanoniczne musi być stabilne |
| `ada_tx` | transakcje Cardano (CBOR) od dAppów |
| `hbar_tx` | transakcje Hedera (protobuf) i ich przegląd |
| `xlm_envelope` | koperty Stellar (XDR) i autoryzacje Soroban |
| `json_requests` | żądania JSON: transakcje EVM/XDC, EIP-712, transakcje XRPL |
| `qr` | dekoder kodów QR z kamery |

Parser może odmówić, ale nie może spanikować, zawiesić się ani zużyć pamięci bez granic.

```bash
rustup toolchain install nightly
cargo install cargo-fuzz
cd src-tauri
cargo +nightly fuzz run algo_msgpack -- -max_total_time=300
# odtworzenie znalezionego błędu:
cargo +nightly fuzz run algo_msgpack fuzz/artifacts/algo_msgpack/crash-…
```

Na Linuksie potrzebne są te same biblioteki co do zwykłego builda
(`libwebkit2gtk-4.1-dev` i pozostałe z README). Workflow `.github/workflows/fuzz.yml`
uruchamia wszystkie cele raz w tygodniu i na żądanie.

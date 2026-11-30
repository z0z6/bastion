Generator wektorów referencyjnych `tests/data/go_sdk_xcheck.json`.

Uruchom w katalogu repozytorium https://github.com/algorandfoundation/falcon-signatures:

    mkdir -p cmd/xcheck && cp main.go helpers.go cmd/xcheck/ && go run ./cmd/xcheck
    cp /tmp/go_vectors.json <bastion>/src-tauri/tests/data/go_sdk_xcheck.json

Testy `go_sdk_xcheck::*` porównują bajt w bajt podpisane grupy transakcji z Bastiona
z wynikiem oficjalnego go-algorand-sdk + falcon-signatures.

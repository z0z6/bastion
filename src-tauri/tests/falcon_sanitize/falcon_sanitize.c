/*
 * Test kodu C Falcona-1024 (det1024) pod AddressSanitizer i UBSan.
 *
 * Bastion podpisuje tą samą biblioteką C, której używa go-algorand
 * (github.com/algorand/falcon). Testy w Ruście sprawdzają zgodność bajt
 * w bajt z oficjalnymi SDK; ten program sprawdza coś innego: że kod C
 * nie czyta ani nie pisze poza buforami i nie ma niezdefiniowanych
 * zachowań, także przy złośliwych danych wejściowych.
 *
 * CI (.github/workflows/falcon-sanitize.yml) buduje go dwa razy:
 *
 *  1. -DFALCON_UNALIGNED=0 z pełnym UBSan: ścieżka bajt po bajcie, której
 *     używają telefony (aarch64, armv7);
 *  2. ustawienia domyślne z -fno-sanitize=alignment: ścieżka x86 (Linux),
 *     na której upstream celowo czyta uint64_t spod niewyrównanego adresu
 *     (inner.h, prng_get_u64). x86 to obsługuje sprzętowo, więc to nie
 *     jest błąd bezpieczeństwa, tylko formalne UB w C – stąd wyjątek.
 *
 *   gcc -O1 -g -fno-strict-aliasing -DFALCON_UNALIGNED=0 \
 *     -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer \
 *     -I src-tauri/falcon-c \
 *     src-tauri/falcon-c/{codec,common,deterministic1024,falcon,fft,fpr,keygen,rng,shake,sign,vrfy}.c \
 *     src-tauri/tests/falcon_sanitize/falcon_sanitize.c -o falcon_sanitize && ./falcon_sanitize
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "falcon.h"
#include "deterministic.h"

#define KEYS 6
#define MESSAGES 24
#define MAX_MESSAGE 4096

static int failures = 0;

#define CHECK(cond, what)                                                   \
	do {                                                                    \
		if (!(cond)) {                                                      \
			fprintf(stderr, "BŁĄD: %s (%s:%d)\n", what, __FILE__, __LINE__); \
			failures++;                                                     \
		}                                                                   \
	} while (0)

/* Prosty, deterministyczny generator danych testowych (nie do kryptografii). */
static uint64_t state = 0x9E3779B97F4A7C15ULL;
static uint8_t next_byte(void)
{
	state ^= state << 13;
	state ^= state >> 7;
	state ^= state << 17;
	return (uint8_t)(state >> 24);
}

static void fill(uint8_t *buf, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		buf[i] = next_byte();
	}
}

/* Bufory na stercie o dokładnym rozmiarze: ASan wykryje każdy bajt poza nimi. */
static uint8_t *exact(size_t len)
{
	uint8_t *p = malloc(len ? len : 1);
	if (p == NULL) {
		fprintf(stderr, "brak pamięci\n");
		exit(2);
	}
	return p;
}

static void test_key(unsigned k)
{
	uint8_t seed[48];
	fill(seed, sizeof seed);

	shake256_context rng;
	shake256_init_prng_from_seed(&rng, seed, sizeof seed);
	uint8_t *priv = exact(FALCON_DET1024_PRIVKEY_SIZE);
	uint8_t *pub = exact(FALCON_DET1024_PUBKEY_SIZE);
	CHECK(falcon_det1024_keygen(&rng, priv, pub) == 0, "generowanie klucza");

	/* Ten sam seed = ten sam klucz (Bastion odtwarza klucz z frazy). */
	shake256_context rng2;
	shake256_init_prng_from_seed(&rng2, seed, sizeof seed);
	uint8_t *priv2 = exact(FALCON_DET1024_PRIVKEY_SIZE);
	uint8_t *pub2 = exact(FALCON_DET1024_PUBKEY_SIZE);
	CHECK(falcon_det1024_keygen(&rng2, priv2, pub2) == 0, "ponowne generowanie klucza");
	CHECK(memcmp(pub, pub2, FALCON_DET1024_PUBKEY_SIZE) == 0, "klucz publiczny z tego samego seeda");
	CHECK(memcmp(priv, priv2, FALCON_DET1024_PRIVKEY_SIZE) == 0, "klucz prywatny z tego samego seeda");

	for (unsigned m = 0; m < MESSAGES; m++) {
		/* Długości: puste, krótkie, typowa transakcja, długie. */
		size_t len = m == 0 ? 0 : (m == 1 ? 1 : (size_t)(next_byte() | (next_byte() << 8)) % MAX_MESSAGE);
		uint8_t *msg = exact(len);
		fill(msg, len);

		uint8_t *sig = exact(FALCON_DET1024_SIG_COMPRESSED_MAXSIZE);
		size_t sig_len = 0;
		CHECK(falcon_det1024_sign_compressed(sig, &sig_len, priv, len ? msg : NULL, len) == 0, "podpis");
		CHECK(sig_len > 0 && sig_len <= FALCON_DET1024_SIG_COMPRESSED_MAXSIZE, "długość podpisu");

		/* Podpis dokładnie w buforze swojej długości. */
		uint8_t *tight = exact(sig_len);
		memcpy(tight, sig, sig_len);
		CHECK(falcon_det1024_verify_compressed(tight, sig_len, pub, len ? msg : NULL, len) == 0, "weryfikacja poprawnego podpisu");

		/* Deterministyczność: drugi podpis jest identyczny. */
		uint8_t *again = exact(FALCON_DET1024_SIG_COMPRESSED_MAXSIZE);
		size_t again_len = 0;
		CHECK(falcon_det1024_sign_compressed(again, &again_len, priv, len ? msg : NULL, len) == 0, "drugi podpis");
		CHECK(again_len == sig_len && memcmp(again, sig, sig_len) == 0, "podpis deterministyczny");

		/* Zmieniona wiadomość: podpis musi zostać odrzucony. */
		if (len > 0) {
			msg[next_byte() % len] ^= (uint8_t)(1u << (next_byte() % 8));
			CHECK(falcon_det1024_verify_compressed(tight, sig_len, pub, msg, len) != 0, "odrzucenie zmienionej wiadomości");
		}

		/* Zmieniony bajt podpisu (nagłówek i treść). */
		uint8_t *bad = exact(sig_len);
		for (size_t i = 0; i < 4 && i < sig_len; i++) {
			memcpy(bad, sig, sig_len);
			size_t at = i == 0 ? 0 : next_byte() % sig_len;
			bad[at] ^= 0x01;
			int r = falcon_det1024_verify_compressed(bad, sig_len, pub, len ? msg : NULL, len);
			(void)r; /* wynik bywa dowolny po zmianie wiadomości wyżej; liczy się brak błędów pamięci */
		}

		/* Ucięty podpis o każdej długości: tylko odmowa, bez czytania poza buforem. */
		for (size_t cut = 0; cut < sig_len; cut += 1 + (sig_len / 64)) {
			uint8_t *short_sig = exact(cut);
			memcpy(short_sig, sig, cut);
			CHECK(falcon_det1024_verify_compressed(short_sig, cut, pub, len ? msg : NULL, len) != 0, "odrzucenie uciętego podpisu");
			free(short_sig);
		}

		/* Losowe bajty jako podpis. */
		uint8_t *noise = exact(sig_len);
		fill(noise, sig_len);
		CHECK(falcon_det1024_verify_compressed(noise, sig_len, pub, len ? msg : NULL, len) != 0, "odrzucenie losowego podpisu");

		free(noise);
		free(bad);
		free(again);
		free(tight);
		free(sig);
		free(msg);
	}

	/* Losowe bajty jako klucz publiczny: tylko odmowa. */
	uint8_t *junk_pub = exact(FALCON_DET1024_PUBKEY_SIZE);
	fill(junk_pub, FALCON_DET1024_PUBKEY_SIZE);
	uint8_t msg[32];
	fill(msg, sizeof msg);
	uint8_t *sig = exact(FALCON_DET1024_SIG_COMPRESSED_MAXSIZE);
	size_t sig_len = 0;
	CHECK(falcon_det1024_sign_compressed(sig, &sig_len, priv, msg, sizeof msg) == 0, "podpis do testu złego klucza");
	CHECK(falcon_det1024_verify_compressed(sig, sig_len, junk_pub, msg, sizeof msg) != 0, "odrzucenie złego klucza publicznego");

	free(sig);
	free(junk_pub);
	free(pub2);
	free(priv2);
	free(pub);
	free(priv);
	printf("klucz %u: OK\n", k);
}

int main(void)
{
	for (unsigned k = 0; k < KEYS; k++) {
		test_key(k);
	}
	if (failures) {
		fprintf(stderr, "%d błędów\n", failures);
		return 1;
	}
	printf("Falcon-1024 det: wszystkie testy przeszły pod sanitizerami\n");
	return 0;
}

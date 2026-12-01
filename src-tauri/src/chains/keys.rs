//! Wspólne wyprowadzanie kluczy dla sieci Stellar / XRPL / Hedera.
//!
//! * BIP-39 (12–24 słowa) -> ziarno 64 B (PBKDF2-HMAC-SHA512, 2048 iteracji)
//! * SLIP-0010 Ed25519 (wyłącznie ścieżki utwardzone) – Stellar SEP-0005, Hedera m/44'/3030'/…
//! * BIP-32 secp256k1 – XRPL m/44'/144'/0'/0/0, Hedera ECDSA m/44'/60'/0'/0/0
//!
//! Wszystkie sekrety pośrednie żyją w `SecretBuf` (mlock + zerowanie).

use crate::algo::mnemonic::{index_of, words};
use crate::secure::SecretBuf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha512};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroize;

pub const H: u32 = 0x8000_0000;

type HmacSha512 = Hmac<Sha512>;

/// Entropia -> słowa BIP-39 (16/20/24/28/32 B).
pub fn entropy_to_words(entropy: &[u8]) -> Vec<&'static str> {
    let cs_bits = entropy.len() * 8 / 32;
    let cs = Sha256::digest(entropy)[0];
    let mut bits: Vec<bool> = Vec::with_capacity(entropy.len() * 8 + cs_bits);
    for b in entropy {
        for i in (0..8).rev() {
            bits.push((b >> i) & 1 == 1);
        }
    }
    for i in 0..cs_bits {
        bits.push((cs >> (7 - i)) & 1 == 1);
    }
    let out = bits.chunks(11).map(|c| words()[c.iter().fold(0usize, |a, b| (a << 1) | *b as usize)]).collect();
    bits.zeroize();
    out
}

/// Słowa BIP-39 (12, 15, 18, 21 lub 24) -> entropia, z weryfikacją sumy kontrolnej.
pub fn words_to_entropy(ws: &[String]) -> Result<SecretBuf, String> {
    if ![12usize, 15, 18, 21, 24].contains(&ws.len()) {
        return Err(format!("Fraza BIP-39 ma 12, 15, 18, 21 lub 24 słowa (podano {})", ws.len()));
    }
    let total = ws.len() * 11;
    let cs_bits = total / 33;
    let ent_bits = total - cs_bits;
    let mut bits: Vec<bool> = Vec::with_capacity(total);
    for w in ws {
        let i = index_of(w).ok_or_else(|| format!("Słowo „{w}” nie należy do listy BIP-39"))?;
        for k in (0..11).rev() {
            bits.push((i >> k) & 1 == 1);
        }
    }
    let mut ent = SecretBuf::zeroed(ent_bits / 8);
    for (i, byte) in ent.as_mut_slice().iter_mut().enumerate() {
        *byte = bits[i * 8..i * 8 + 8].iter().fold(0u8, |a, b| (a << 1) | *b as u8);
    }
    let cs = bits[ent_bits..].iter().fold(0u8, |a, b| (a << 1) | *b as u8);
    bits.zeroize();
    if Sha256::digest(ent.as_slice())[0] >> (8 - cs_bits) != cs {
        return Err("Błędna suma kontrolna frazy – sprawdź kolejność i pisownię słów".into());
    }
    Ok(ent)
}

/// Ziarno BIP-39 (64 B).
pub fn bip39_seed(entropy: &[u8], passphrase: &str) -> SecretBuf {
    let ws = entropy_to_words(entropy);
    let mut sentence: String = ws.join(" ").nfkd().collect();
    let mut salt: String = format!("mnemonic{}", passphrase.nfkd().collect::<String>());
    let mut seed = SecretBuf::zeroed(64);
    pbkdf2::pbkdf2_hmac::<Sha512>(sentence.as_bytes(), salt.as_bytes(), 2048, seed.as_mut_slice());
    sentence.zeroize();
    salt.zeroize();
    seed
}

fn hmac512(key: &[u8], parts: &[&[u8]]) -> SecretBuf {
    let mut m = HmacSha512::new_from_slice(key).expect("hmac");
    for p in parts {
        m.update(p);
    }
    let mut r = m.finalize().into_bytes();
    let out = SecretBuf::from_slice(&r);
    r.zeroize();
    out
}

/// SLIP-0010 Ed25519. Zwraca 32-bajtowe ziarno klucza prywatnego.
pub fn slip10_ed25519(seed: &[u8], path: &[u32]) -> SecretBuf {
    let mut i = hmac512(b"ed25519 seed", &[seed]);
    for &idx in path {
        let idx = idx | H; // Ed25519 obsługuje tylko utwardzone indeksy
        let (k, c) = i.as_slice().split_at(32);
        let n = hmac512(c, &[&[0u8], k, &idx.to_be_bytes()]);
        i = n;
    }
    SecretBuf::from_slice(&i.as_slice()[..32])
}

/// BIP-32 secp256k1. Zwraca 32-bajtowy klucz prywatny.
pub fn bip32_secp256k1(seed: &[u8], path: &[u32]) -> Result<SecretBuf, String> {
    use k256::elliptic_curve::sec1::ToSec1Point;
    use k256::elliptic_curve::PrimeField;
    use k256::{Scalar, SecretKey};
    let mut i = hmac512(b"Bitcoin seed", &[seed]);
    let mut key = SecretBuf::from_slice(&i.as_slice()[..32]);
    let mut chain = SecretBuf::from_slice(&i.as_slice()[32..]);
    SecretKey::from_slice(key.as_slice()).map_err(|_| "bip32: zły klucz główny")?;
    for &idx in path {
        i = if idx & H != 0 {
            hmac512(chain.as_slice(), &[&[0u8], key.as_slice(), &idx.to_be_bytes()])
        } else {
            let sk = SecretKey::from_slice(key.as_slice()).map_err(|_| "bip32")?;
            let pk = sk.public_key().to_sec1_point(true);
            hmac512(chain.as_slice(), &[pk.as_bytes(), &idx.to_be_bytes()])
        };
        let mut il = [0u8; 32];
        il.copy_from_slice(&i.as_slice()[..32]);
        let a = Option::<Scalar>::from(Scalar::from_repr(il.into())).ok_or("bip32: IL ≥ n")?;
        il.zeroize();
        let mut kb = [0u8; 32];
        kb.copy_from_slice(key.as_slice());
        let b = Option::<Scalar>::from(Scalar::from_repr(kb.into())).ok_or("bip32")?;
        kb.zeroize();
        let sum = a + b;
        if bool::from(sum.is_zero()) {
            return Err("bip32: klucz zerowy".into());
        }
        let mut repr = sum.to_repr();
        key = SecretBuf::from_slice(&repr);
        repr.as_mut_slice().zeroize();
        chain = SecretBuf::from_slice(&i.as_slice()[32..]);
    }
    Ok(key)
}

// ---------------- podpisy ----------------

pub fn ed25519_public(seed: &[u8]) -> [u8; 32] {
    let mut s = [0u8; 32];
    s.copy_from_slice(&seed[..32]);
    let sk = ed25519_dalek::SigningKey::from_bytes(&s);
    s.zeroize();
    sk.verifying_key().to_bytes()
}

pub fn ed25519_sign(seed: &[u8], msg: &[u8]) -> [u8; 64] {
    use ed25519_dalek::Signer;
    let mut s = [0u8; 32];
    s.copy_from_slice(&seed[..32]);
    let sk = ed25519_dalek::SigningKey::from_bytes(&s);
    s.zeroize();
    sk.sign(msg).to_bytes()
}

pub fn secp_public(sk: &[u8]) -> Result<[u8; 33], String> {
    use k256::elliptic_curve::sec1::ToSec1Point;
    let k = k256::SecretKey::from_slice(sk).map_err(|_| "secp256k1: zły klucz")?;
    let p = k.public_key().to_sec1_point(true);
    let mut out = [0u8; 33];
    out.copy_from_slice(p.as_bytes());
    Ok(out)
}

/// ECDSA secp256k1 nad gotowym skrótem 32 B (RFC 6979, niskie S).
pub fn secp_sign_prehash(sk: &[u8], hash: &[u8; 32]) -> Result<k256::ecdsa::Signature, String> {
    use k256::ecdsa::signature::hazmat::PrehashSigner;
    let k = k256::ecdsa::SigningKey::from_slice(sk).map_err(|_| "secp256k1: zły klucz")?;
    let sig: k256::ecdsa::Signature = k.sign_prehash(hash).map_err(|_| "secp256k1: podpis")?;
    // ecdsa 0.17: normalize_s zawsze zwraca podpis z niskim S
    Ok(sig.normalize_s())
}

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

pub fn sha512_half(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    let r = h.finalize();
    let mut o = [0u8; 32];
    o.copy_from_slice(&r[..32]);
    o
}

pub fn hex(b: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(b)
}

pub fn unhex(s: &str) -> Result<Vec<u8>, String> {
    data_encoding::HEXLOWER_PERMISSIVE.decode(s.trim().as_bytes()).map_err(|_| "Błędny zapis szesnastkowy".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Wektor SLIP-0010 (test vector 1, ed25519)
    #[test]
    fn slip10_vector() {
        let seed = unhex("000102030405060708090a0b0c0d0e0f").unwrap();
        let k = slip10_ed25519(&seed, &[0 | H, 1 | H, 2 | H, 2 | H, 1000000000 | H]);
        assert_eq!(hex(k.as_slice()), "8f94d394a8e8fd6b1bc2f3f49f5c47e385281d5c17e65324b0f62483e37e8793");
        assert_eq!(hex(&ed25519_public(k.as_slice())), "3c24da049451555d51a7014a37337aa4e12d41e485abccfa46b47dfb2af54b7a");
    }

    // Wektor BIP-32 (test vector 1)
    #[test]
    fn bip32_vector() {
        let seed = unhex("000102030405060708090a0b0c0d0e0f").unwrap();
        let k = bip32_secp256k1(&seed, &[0 | H, 1, 2 | H, 2, 1000000000]).unwrap();
        assert_eq!(hex(k.as_slice()), "471b76e389e528d6de6d816857e012c5455051cad6660850e58372a6c3e6e7c8");
    }

    #[test]
    fn bip39_roundtrip_12() {
        let ent = [0x7fu8; 16];
        let w: Vec<String> = entropy_to_words(&ent).iter().map(|s| s.to_string()).collect();
        assert_eq!(w.len(), 12);
        assert_eq!(words_to_entropy(&w).unwrap().as_slice(), &ent);
        // wektor Trezor
        let s = bip39_seed(&[0u8; 16], "TREZOR");
        assert_eq!(&hex(s.as_slice())[..32], "c55257c360c07c72029aebc1b53c05ed");
    }
}

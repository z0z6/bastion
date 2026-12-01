//! Frazy odzyskiwania:
//! * Falcon: 24 słowa BIP-39 (256 bit) -> PBKDF2-HMAC-SHA512 -> HKDF-SHA512 -> 48 B ziarna
//!   (identycznie jak algorandfoundation/falcon-signatures – frazę można odtworzyć
//!   oficjalnym CLI `falcon create --from-mnemonic`).
//! * Ed25519: klasyczne 25 słów Algorand (import istniejących kont).

use super::sha512_256;
use crate::secure::SecretBuf;
use std::sync::OnceLock;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroize;

static WORDS_TXT: &str = include_str!("../bip39_english.txt");
pub(crate) fn words() -> &'static Vec<&'static str> {
    static W: OnceLock<Vec<&'static str>> = OnceLock::new();
    W.get_or_init(|| WORDS_TXT.lines().filter(|l| !l.is_empty()).collect())
}
pub(crate) fn index_of(w: &str) -> Option<usize> {
    words().binary_search(&w).ok()
}

pub fn normalize_words(phrase: &str) -> Vec<String> {
    phrase
        .split_whitespace()
        .map(|w| w.trim().to_lowercase())
        .filter(|w| !w.is_empty())
        .collect()
}

// ---------------- BIP-39 (Falcon) ----------------

pub fn entropy_to_bip39(entropy: &[u8; 32]) -> Vec<&'static str> {
    use sha2::{Digest, Sha256};
    let cs = Sha256::digest(entropy)[0];
    let mut bits: Vec<bool> = Vec::with_capacity(264);
    for b in entropy.iter().chain(std::iter::once(&cs)) {
        for i in (0..8).rev() {
            bits.push((b >> i) & 1 == 1);
        }
    }
    bits.chunks(11)
        .map(|c| words()[c.iter().fold(0usize, |a, b| (a << 1) | *b as usize)])
        .collect()
}

pub fn bip39_to_entropy(ws: &[String]) -> Result<SecretBuf, String> {
    use sha2::{Digest, Sha256};
    if ws.len() != 24 {
        return Err(format!("Fraza Falcon ma 24 słowa (podano {})", ws.len()));
    }
    let mut bits: Vec<bool> = Vec::with_capacity(264);
    for w in ws {
        let i = index_of(w).ok_or_else(|| format!("Słowo „{w}” nie należy do listy BIP-39"))?;
        for k in (0..11).rev() {
            bits.push((i >> k) & 1 == 1);
        }
    }
    let mut ent = SecretBuf::zeroed(32);
    for (i, byte) in ent.as_mut_slice().iter_mut().enumerate() {
        *byte = bits[i * 8..i * 8 + 8].iter().fold(0u8, |a, b| (a << 1) | *b as u8);
    }
    let cs = bits[256..264].iter().fold(0u8, |a, b| (a << 1) | *b as u8);
    bits.zeroize();
    if Sha256::digest(ent.as_slice())[0] != cs {
        return Err("Błędna suma kontrolna frazy – sprawdź kolejność i pisownię słów".into());
    }
    Ok(ent)
}

/// 48-bajtowe ziarno Falcon z frazy (zgodne z falcon-signatures/mnemonic).
pub fn falcon_seed(entropy: &[u8], passphrase: &str) -> Result<SecretBuf, String> {
    let mut e = [0u8; 32];
    e.copy_from_slice(entropy);
    let ws = entropy_to_bip39(&e);
    e.zeroize();
    let mut sentence: String = ws.join(" ").nfkd().collect();
    let mut salt: String = format!("mnemonic{}", passphrase.nfkd().collect::<String>());
    let mut bip39_seed = SecretBuf::zeroed(64);
    pbkdf2::pbkdf2_hmac::<sha2::Sha512>(sentence.as_bytes(), salt.as_bytes(), 2048, bip39_seed.as_mut_slice());
    sentence.zeroize();
    salt.zeroize();
    let hk = hkdf::Hkdf::<sha2::Sha512>::new(Some(b"bip39-falcon-seed-salt-v1"), bip39_seed.as_slice());
    let mut out = SecretBuf::zeroed(48);
    hk.expand(b"Falcon1024 seed v1", out.as_mut_slice()).map_err(|_| "hkdf")?;
    Ok(out)
}

// ---------------- Algorand 25 słów (Ed25519) ----------------

fn to_u11(bytes: &[u8]) -> Vec<u32> {
    let mut buf: u32 = 0;
    let mut n = 0;
    let mut out = Vec::new();
    for b in bytes {
        buf |= (*b as u32) << n;
        n += 8;
        if n >= 11 {
            out.push(buf & 0x7ff);
            buf >>= 11;
            n -= 11;
        }
    }
    if n != 0 {
        out.push(buf & 0x7ff);
    }
    out
}

fn from_u11(arr: &[u32]) -> Vec<u8> {
    let mut buf: u32 = 0;
    let mut n = 0;
    let mut out = Vec::new();
    for v in arr {
        buf |= v << n;
        n += 11;
        while n >= 8 {
            out.push((buf & 0xff) as u8);
            buf >>= 8;
            n -= 8;
        }
    }
    if n != 0 {
        out.push((buf & 0xff) as u8);
    }
    out
}

pub fn algorand25_from_seed(seed: &[u8; 32]) -> Vec<&'static str> {
    let mut idx = to_u11(seed);
    let h = sha512_256(&[seed]);
    idx.push(to_u11(&h[..2])[0]);
    let r = idx.iter().map(|i| words()[*i as usize]).collect();
    idx.zeroize();
    r
}

pub fn algorand25_to_seed(ws: &[String]) -> Result<SecretBuf, String> {
    if ws.len() != 25 {
        return Err(format!("Fraza Algorand ma 25 słów (podano {})", ws.len()));
    }
    let mut idx = Vec::with_capacity(24);
    for w in &ws[..24] {
        idx.push(index_of(w).ok_or_else(|| format!("Słowo „{w}” nie należy do listy"))? as u32);
    }
    let mut bytes = from_u11(&idx);
    idx.zeroize();
    if bytes.len() != 33 || bytes[32] != 0 {
        bytes.zeroize();
        return Err("Nieprawidłowa fraza".into());
    }
    let seed = SecretBuf::from_slice(&bytes[..32]);
    bytes.zeroize();
    let h = sha512_256(&[seed.as_slice()]);
    let want = words()[to_u11(&h[..2])[0] as usize];
    if ws[24] != want {
        return Err("Błędna suma kontrolna frazy (25. słowo)".into());
    }
    Ok(seed)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bip39_roundtrip() {
        let e = [7u8; 32];
        let ws: Vec<String> = entropy_to_bip39(&e).iter().map(|s| s.to_string()).collect();
        assert_eq!(ws.len(), 24);
        assert_eq!(bip39_to_entropy(&ws).unwrap().as_slice(), &e);
    }
    #[test]
    fn bip39_vector() {
        // oficjalny wektor BIP-39 (entropia 0x00..)
        let e = [0u8; 32];
        let ws = entropy_to_bip39(&e);
        assert_eq!(ws[23], "art");
        assert!(ws[..23].iter().all(|w| *w == "abandon"));
    }
    #[test]
    fn algo25_roundtrip() {
        let s = [42u8; 32];
        let ws: Vec<String> = algorand25_from_seed(&s).iter().map(|s| s.to_string()).collect();
        assert_eq!(algorand25_to_seed(&ws).unwrap().as_slice(), &s);
    }
}

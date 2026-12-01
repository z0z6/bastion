//! Sejf na klucze.
//!
//! Łańcuch kluczy:
//!   hasło --Argon2id(m,t,p, sól 32 B)--> 64 B
//!   [+ 32 B sekretu urządzenia, odpakowanego z Android Keystore / StrongBox]
//!   --HKDF-SHA3-512--> k_siv | k_xchacha | k_commit
//! Szyfrowanie kaskadowe (dwa niezależne szyfry i klucze – złamanie jednego
//! nie ujawnia danych):
//!   inner = AES-256-GCM-SIV(k_siv, n1)          (odporny na powtórzenie nonce)
//!   ct    = XChaCha20-Poly1305(k_xchacha, n2)   (192-bit nonce)
//! Commitment HMAC-SHA3-256(k_commit, nagłówek) wiąże klucz z plikiem
//! (ochrona przed atakami „invisible salamanders”/multi-key) i pozwala szybko
//! odrzucić złe hasło. Nagłówek jest AAD obu szyfrów.
//! Wszystkie prymitywy mają ≥ 256-bitowe klucze => ≥ 128 bit bezpieczeństwa
//! wobec algorytmu Grovera (komputer kwantowy).

use crate::secure::{random_bytes, SecretBuf};
use aes_gcm_siv::Aes256GcmSiv;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::XChaCha20Poly1305;
use data_encoding::BASE64;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha3::{Sha3_256, Sha3_512};
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;

#[derive(Serialize, Deserialize, Clone)]
pub struct KdfParams {
    pub alg: String,
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
    pub salt: String,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct DeviceBinding {
    pub kind: String,
    pub wrapped: String,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct VaultFile {
    pub format: String,
    pub v: u32,
    pub kdf: KdfParams,
    pub device: Option<DeviceBinding>,
    pub n1: String,
    pub n2: String,
    pub commit: String,
    pub ct: String,
}

/// Dostawca sekretu sprzętowego (Android Keystore). Na Linuksie brak.
pub trait DeviceKey: Send + Sync {
    fn kind(&self) -> &'static str;
    fn wrap(&self, secret: &[u8]) -> Result<Vec<u8>, String>;
    fn unwrap(&self, blob: &[u8]) -> Result<SecretBuf, String>;
}

pub fn default_kdf() -> (u32, u32, u32) {
    if cfg!(target_os = "android") {
        (131_072, 3, 4) // 128 MiB
    } else {
        (262_144, 3, 4) // 256 MiB
    }
}

fn aad(f: &VaultFile) -> Vec<u8> {
    let dev = f
        .device
        .as_ref()
        .map(|d| format!("{}:{}", d.kind, d.wrapped))
        .unwrap_or_default();
    format!(
        "bastion-vault|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        f.v, f.kdf.alg, f.kdf.m_kib, f.kdf.t, f.kdf.p, f.kdf.salt, dev, f.n1, f.n2
    )
    .into_bytes()
}

struct Keys {
    siv: SecretBuf,
    xc: SecretBuf,
    commit: SecretBuf,
}

fn derive_keys(password: &str, kdf: &KdfParams, device_secret: Option<&[u8]>) -> Result<Keys, String> {
    if kdf.alg != "argon2id" {
        return Err("Nieobsługiwany KDF".into());
    }
    if kdf.m_kib < 65_536 || kdf.t < 2 {
        return Err("Parametry KDF poniżej minimum bezpieczeństwa".into());
    }
    let salt = BASE64.decode(kdf.salt.as_bytes()).map_err(|_| "sól")?;
    let params = argon2::Params::new(kdf.m_kib, kdf.t, kdf.p, Some(64)).map_err(|e| e.to_string())?;
    let a2 = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut ikm = SecretBuf::zeroed(96);
    a2.hash_password_into(password.as_bytes(), &salt, &mut ikm.as_mut_slice()[..64])
        .map_err(|e| e.to_string())?;
    let ikm_len = match device_secret {
        Some(d) => {
            if d.len() != 32 {
                return Err("sekret urządzenia".into());
            }
            ikm.as_mut_slice()[64..96].copy_from_slice(d);
            96
        }
        None => 64,
    };
    let hk = hkdf::Hkdf::<Sha3_512>::new(Some(b"bastion/v1/kdf"), &ikm.as_slice()[..ikm_len]);
    let mut k = Keys { siv: SecretBuf::zeroed(32), xc: SecretBuf::zeroed(32), commit: SecretBuf::zeroed(32) };
    hk.expand(b"bastion/v1/aes-256-gcm-siv", k.siv.as_mut_slice()).map_err(|_| "hkdf")?;
    hk.expand(b"bastion/v1/xchacha20-poly1305", k.xc.as_mut_slice()).map_err(|_| "hkdf")?;
    hk.expand(b"bastion/v1/commit", k.commit.as_mut_slice()).map_err(|_| "hkdf")?;
    Ok(k)
}

fn commitment(k: &Keys, aad: &[u8]) -> [u8; 32] {
    let mut m = <Hmac<Sha3_256> as Mac>::new_from_slice(k.commit.as_slice()).expect("hmac");
    m.update(aad);
    m.finalize().into_bytes().into()
}

/// Szyfruje `plaintext`, zachowując parametry KDF i powiązanie z urządzeniem.
pub fn seal(
    password: &str,
    plaintext: &[u8],
    kdf: Option<KdfParams>,
    device: Option<(&dyn DeviceKey, Option<DeviceBinding>)>,
) -> Result<VaultFile, String> {
    let kdf = kdf.unwrap_or_else(|| {
        let (m, t, p) = default_kdf();
        let mut salt = [0u8; 32];
        random_bytes(&mut salt);
        KdfParams { alg: "argon2id".into(), m_kib: m, t, p, salt: BASE64.encode(&salt) }
    });
    // sekret urządzenia: istniejący (odpakuj) albo nowy (wygeneruj i zapakuj)
    let (binding, dev_secret) = match device {
        Some((dk, Some(b))) => {
            let s = dk.unwrap(&BASE64.decode(b.wrapped.as_bytes()).map_err(|_| "b64")?)?;
            (Some(b), Some(s))
        }
        Some((dk, None)) => {
            let mut s = SecretBuf::zeroed(32);
            random_bytes(s.as_mut_slice());
            let w = dk.wrap(s.as_slice())?;
            (Some(DeviceBinding { kind: dk.kind().into(), wrapped: BASE64.encode(&w) }), Some(s))
        }
        None => (None, None),
    };
    let keys = derive_keys(password, &kdf, dev_secret.as_ref().map(|s| s.as_slice()))?;
    let mut n1 = [0u8; 12];
    let mut n2 = [0u8; 24];
    random_bytes(&mut n1);
    random_bytes(&mut n2);
    let mut f = VaultFile {
        format: "bastion-vault".into(),
        v: 1,
        kdf,
        device: binding,
        n1: BASE64.encode(&n1),
        n2: BASE64.encode(&n2),
        commit: String::new(),
        ct: String::new(),
    };
    let a = aad(&f);
    let siv = Aes256GcmSiv::new_from_slice(keys.siv.as_slice()).map_err(|_| "key")?;
    let inner = siv
        .encrypt((&n1).into(), Payload { msg: plaintext, aad: &a })
        .map_err(|_| "Szyfrowanie nie powiodło się")?;
    let xc = XChaCha20Poly1305::new_from_slice(keys.xc.as_slice()).map_err(|_| "key")?;
    let outer = xc
        .encrypt((&n2).into(), Payload { msg: &inner, aad: &a })
        .map_err(|_| "Szyfrowanie nie powiodło się")?;
    f.commit = BASE64.encode(&commitment(&keys, &a));
    f.ct = BASE64.encode(&outer);
    Ok(f)
}

pub fn open(password: &str, f: &VaultFile, device: Option<&dyn DeviceKey>) -> Result<SecretBuf, String> {
    if f.format != "bastion-vault" || f.v != 1 {
        return Err("Nieznany format sejfu".into());
    }
    let dev_secret = match (&f.device, device) {
        (Some(b), Some(dk)) => Some(dk.unwrap(&BASE64.decode(b.wrapped.as_bytes()).map_err(|_| "b64")?)?),
        (Some(_), None) => return Err("Sejf jest powiązany ze sprzętowym kluczem innego urządzenia".into()),
        (None, _) => None,
    };
    let keys = derive_keys(password, &f.kdf, dev_secret.as_ref().map(|s| s.as_slice()))?;
    let a = aad(f);
    let want = BASE64.decode(f.commit.as_bytes()).map_err(|_| "b64")?;
    if want.len() != 32 || !bool::from(commitment(&keys, &a).ct_eq(&want)) {
        return Err("Błędne hasło".into());
    }
    let n1 = BASE64.decode(f.n1.as_bytes()).map_err(|_| "b64")?;
    let n2 = BASE64.decode(f.n2.as_bytes()).map_err(|_| "b64")?;
    if n1.len() != 12 || n2.len() != 24 {
        return Err("Uszkodzony sejf".into());
    }
    let ct = BASE64.decode(f.ct.as_bytes()).map_err(|_| "b64")?;
    let xc = XChaCha20Poly1305::new_from_slice(keys.xc.as_slice()).map_err(|_| "key")?;
    let mut inner = xc
        .decrypt(n2.as_slice().into(), Payload { msg: &ct, aad: &a })
        .map_err(|_| "Sejf uszkodzony lub zmodyfikowany")?;
    let siv = Aes256GcmSiv::new_from_slice(keys.siv.as_slice()).map_err(|_| "key")?;
    let mut pt = siv
        .decrypt(n1.as_slice().into(), Payload { msg: &inner, aad: &a })
        .map_err(|_| "Sejf uszkodzony lub zmodyfikowany")?;
    zeroize::Zeroize::zeroize(&mut inner);
    let out = SecretBuf::from_slice(&pt);
    zeroize::Zeroize::zeroize(&mut pt);
    Ok(out)
}

// ---------------- zapis atomowy ----------------

pub fn vault_path(dir: &Path) -> PathBuf {
    dir.join("vault.bastion")
}

pub fn load(dir: &Path) -> Result<Option<VaultFile>, String> {
    let p = vault_path(dir);
    if !p.exists() {
        return Ok(None);
    }
    let data = std::fs::read(&p).map_err(|e| e.to_string())?;
    serde_json::from_slice(&data).map(Some).map_err(|_| "Uszkodzony plik sejfu".into())
}

pub fn store(dir: &Path, f: &VaultFile) -> Result<(), String> {
    use std::io::Write;
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let p = vault_path(dir);
    let tmp = dir.join("vault.bastion.tmp");
    let data = serde_json::to_vec_pretty(f).map_err(|e| e.to_string())?;
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut fh = opts.open(&tmp).map_err(|e| e.to_string())?;
        fh.write_all(&data).map_err(|e| e.to_string())?;
        fh.sync_all().map_err(|e| e.to_string())?;
    }
    std::fs::rename(&tmp, &p).map_err(|e| e.to_string())?;
    // Kopia .bak NIE jest tworzona (nikt jej nie czytał – zapis jest atomowy przez
    // rename). Przetrzymywała poprzednią wersję sejfu: po zmianie hasła stare hasło
    // nadal ją otwierało, a po „usunięciu konta z urządzenia” jego klucz zostawał
    // na dysku. Usuń kopie z wcześniejszych wersji.
    let _ = std::fs::remove_file(dir.join("vault.bastion.bak"));
    #[cfg(unix)]
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fast() -> KdfParams {
        KdfParams { alg: "argon2id".into(), m_kib: 65_536, t: 2, p: 1, salt: BASE64.encode(&[1u8; 32]) }
    }
    #[test]
    fn seal_open() {
        let f = seal("correct horse", b"secret payload", Some(fast()), None).unwrap();
        assert_eq!(open("correct horse", &f, None).unwrap().as_slice(), b"secret payload");
        assert_eq!(open("wrong", &f, None).err().unwrap(), "Błędne hasło");
        let mut g = f.clone();
        g.kdf.t = 3; // zmiana nagłówka => inne AAD => odrzucone
        assert!(open("correct horse", &g, None).is_err());
        let mut h = f.clone();
        let mut ct = BASE64.decode(h.ct.as_bytes()).unwrap();
        ct[5] ^= 1;
        h.ct = BASE64.encode(&ct);
        assert!(open("correct horse", &h, None).is_err());
    }
}

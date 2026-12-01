//! Szybkie odblokowanie (Android): PIN 6 cyfr i odcisk palca.
//!
//! Odblokowanie pokazuje tylko dane publiczne (lista kont) – każdy podpis nadal
//! wymaga pełnego hasła. Profil jest zaszyfrowany losowym kluczem K_p
//! (XChaCha20-Poly1305), a K_p jest dostępny:
//!  * przez PIN: Argon2id(PIN) + sekret z Android Keystore (sprzętowo związany
//!    z telefonem, więc 10^6 kombinacji nie da się sprawdzić poza urządzeniem);
//!    po 5 błędach slot PIN jest kasowany,
//!  * przez odcisk: klucz Keystore wymagający uwierzytelnienia biometrycznego
//!    klasy STRONG (unieważniany po dodaniu nowego odcisku),
//!  * w sejfie (po odblokowaniu hasłem) – żeby można było odświeżyć profil.

use crate::secure::{random_bytes, SecretBuf};
use crate::vault::DeviceKey;
use crate::wallet::AccountView;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::XChaCha20Poly1305;
use data_encoding::BASE64;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const MAX_FAILS: u32 = 5;

#[derive(Serialize, Deserialize, Default, Clone)]
pub struct Blob {
    pub n: String,
    pub ct: String,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct PinSlot {
    pub salt: String,
    pub m_kib: u32,
    pub t: u32,
    pub dev: String,
    pub key: Blob,
    pub fails: u32,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct BioSlot {
    pub blob: String,
}

#[derive(Serialize, Deserialize, Default, Clone)]
pub struct QuickFile {
    pub profile: Option<Blob>,
    pub pin: Option<PinSlot>,
    pub bio: Option<BioSlot>,
}

fn path(dir: &Path) -> PathBuf {
    dir.join("quick.json")
}

pub fn load(dir: &Path) -> QuickFile {
    std::fs::read(path(dir)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

pub fn store(dir: &Path, q: &QuickFile) -> Result<(), String> {
    if q.pin.is_none() && q.bio.is_none() {
        let _ = std::fs::remove_file(path(dir));
        return Ok(());
    }
    let mut f = std::fs::OpenOptions::new();
    f.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        f.mode(0o600);
    }
    use std::io::Write;
    let tmp = path(dir).with_extension("tmp");
    let mut h = f.open(&tmp).map_err(|e| e.to_string())?;
    h.write_all(&serde_json::to_vec(q).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    h.sync_all().map_err(|e| e.to_string())?;
    std::fs::rename(tmp, path(dir)).map_err(|e| e.to_string())
}

fn seal(key: &[u8], pt: &[u8]) -> Result<Blob, String> {
    let mut n = [0u8; 24];
    random_bytes(&mut n);
    let c = XChaCha20Poly1305::new_from_slice(key).map_err(|_| "key")?;
    let ct = c.encrypt((&n).into(), pt).map_err(|_| "seal")?;
    Ok(Blob { n: BASE64.encode(&n), ct: BASE64.encode(&ct) })
}

fn open(key: &[u8], b: &Blob) -> Result<SecretBuf, String> {
    let n = BASE64.decode(b.n.as_bytes()).map_err(|_| "b64")?;
    let ct = BASE64.decode(b.ct.as_bytes()).map_err(|_| "b64")?;
    if n.len() != 24 {
        return Err("nonce".into());
    }
    let c = XChaCha20Poly1305::new_from_slice(key).map_err(|_| "key")?;
    let mut pt = c.decrypt(n.as_slice().into(), ct.as_slice()).map_err(|_| "open".to_string())?;
    let out = SecretBuf::from_slice(&pt);
    zeroize::Zeroize::zeroize(&mut pt);
    Ok(out)
}

pub fn write_profile(dir: &Path, kp: &[u8], views: &[AccountView]) -> Result<(), String> {
    let mut q = load(dir);
    if q.pin.is_none() && q.bio.is_none() {
        return Ok(());
    }
    q.profile = Some(seal(kp, &serde_json::to_vec(views).map_err(|e| e.to_string())?)?);
    store(dir, &q)
}

pub fn read_profile(dir: &Path, kp: &[u8]) -> Result<Vec<AccountView>, String> {
    let q = load(dir);
    let p = q.profile.ok_or("Brak profilu szybkiego odblokowania")?;
    let pt = open(kp, &p)?;
    serde_json::from_slice(pt.as_slice()).map_err(|_| "Uszkodzony profil".into())
}

pub fn check_pin(pin: &str) -> Result<(), String> {
    if pin.len() != 6 || !pin.chars().all(|c| c.is_ascii_digit()) {
        return Err("PIN musi mieć dokładnie 6 cyfr".into());
    }
    let d: Vec<i32> = pin.bytes().map(|b| (b - b'0') as i32).collect();
    let same = d.iter().all(|x| *x == d[0]);
    let asc = d.windows(2).all(|w| w[1] - w[0] == 1);
    let desc = d.windows(2).all(|w| w[0] - w[1] == 1);
    if same || asc || desc || ["121212", "112233", "123123", "696969", "102030"].contains(&pin) {
        return Err("Ten PIN jest zbyt oczywisty".into());
    }
    Ok(())
}

fn pin_key(pin: &str, slot_salt: &[u8], m: u32, t: u32, dev: &[u8]) -> Result<SecretBuf, String> {
    let params = argon2::Params::new(m, t, 1, Some(32)).map_err(|e| e.to_string())?;
    let a2 = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut k = SecretBuf::zeroed(64);
    a2.hash_password_into(pin.as_bytes(), slot_salt, &mut k.as_mut_slice()[..32]).map_err(|e| e.to_string())?;
    k.as_mut_slice()[32..].copy_from_slice(dev);
    let hk = hkdf::Hkdf::<sha3::Sha3_512>::new(Some(b"bastion/v1/pin"), k.as_slice());
    let mut out = SecretBuf::zeroed(32);
    hk.expand(b"bastion/v1/pin-slot", out.as_mut_slice()).map_err(|_| "hkdf")?;
    Ok(out)
}

pub fn enable_pin(dir: &Path, kp: &[u8], pin: &str, dk: &dyn DeviceKey, views: &[AccountView]) -> Result<(), String> {
    check_pin(pin)?;
    let mut salt = [0u8; 32];
    random_bytes(&mut salt);
    let mut dev = SecretBuf::zeroed(32);
    random_bytes(dev.as_mut_slice());
    let wrapped = dk.wrap(dev.as_slice())?;
    let (m, t) = (65_536, 3);
    let k = pin_key(pin, &salt, m, t, dev.as_slice())?;
    let mut q = load(dir);
    q.pin = Some(PinSlot { salt: BASE64.encode(&salt), m_kib: m, t, dev: BASE64.encode(&wrapped), key: seal(k.as_slice(), kp)?, fails: 0 });
    store(dir, &q)?;
    write_profile(dir, kp, views)
}

/// Próby PIN są szeregowane (równoległe wywołania czytały ten sam licznik i każde
/// zapisywało `fails + 1`, więc limit 5 prób dało się obejść), a próba jest liczona
/// PRZED sprawdzeniem – przerwanie procesu w trakcie Argon2 nie zeruje licznika.
static PIN_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub fn unlock_pin(dir: &Path, pin: &str, dk: &dyn DeviceKey) -> Result<Vec<AccountView>, String> {
    let _g = PIN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut q = load(dir);
    let slot = q.pin.clone().ok_or("PIN nie jest ustawiony")?;
    if slot.fails >= MAX_FAILS {
        q.pin = None;
        store(dir, &q)?;
        return Err("Zbyt wiele błędnych PIN-ów – użyj hasła".into());
    }
    let fails = slot.fails + 1;
    if let Some(s) = q.pin.as_mut() {
        s.fails = fails;
    }
    store(dir, &q)?;
    let dev = dk.unwrap(&BASE64.decode(slot.dev.as_bytes()).map_err(|_| "b64")?)?;
    let salt = BASE64.decode(slot.salt.as_bytes()).map_err(|_| "b64")?;
    let k = pin_key(pin, &salt, slot.m_kib.max(65_536), slot.t.max(2), dev.as_slice())?;
    match open(k.as_slice(), &slot.key) {
        Ok(kp) => {
            if let Some(s) = q.pin.as_mut() {
                s.fails = 0;
            }
            store(dir, &q)?;
            read_profile(dir, kp.as_slice())
        }
        Err(_) => {
            let left = MAX_FAILS.saturating_sub(fails);
            if left == 0 {
                q.pin = None;
                store(dir, &q)?;
            }
            Err(if left == 0 {
                "Błędny PIN. Limit prób wyczerpany – PIN został usunięty, użyj hasła".into()
            } else {
                format!("Błędny PIN. Pozostało prób: {left}")
            })
        }
    }
}

pub fn status(dir: &Path) -> (bool, bool, u32) {
    let q = load(dir);
    (q.pin.is_some(), q.bio.is_some(), q.pin.map(|p| MAX_FAILS.saturating_sub(p.fails)).unwrap_or(0))
}

pub fn set_bio(dir: &Path, blob: Option<String>, kp: Option<&[u8]>, views: &[AccountView]) -> Result<(), String> {
    let mut q = load(dir);
    q.bio = blob.map(|b| BioSlot { blob: b });
    store(dir, &q)?;
    if let Some(k) = kp {
        write_profile(dir, k, views)?;
    }
    Ok(())
}

pub fn remove_pin(dir: &Path) -> Result<(), String> {
    let mut q = load(dir);
    q.pin = None;
    store(dir, &q)
}

pub fn bio_blob(dir: &Path) -> Option<String> {
    load(dir).bio.map(|b| b.blob)
}

#[cfg(test)]
mod tests {
    use super::*;
    struct FakeDk;
    impl DeviceKey for FakeDk {
        fn kind(&self) -> &'static str {
            "fake"
        }
        fn wrap(&self, s: &[u8]) -> Result<Vec<u8>, String> {
            Ok(s.iter().map(|b| b ^ 0x5a).collect())
        }
        fn unwrap(&self, b: &[u8]) -> Result<SecretBuf, String> {
            Ok(SecretBuf::from_slice(&b.iter().map(|x| x ^ 0x5a).collect::<Vec<_>>()))
        }
    }
    #[test]
    fn pin_flow() {
        let dir = std::env::temp_dir().join(format!("bastion-quick-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let views = vec![AccountView { id: "1".into(), label: "A".into(), address: "X".into(), kind: "pq".into(), falcon_address: None, pq_address: None, pq_pk: None, chain: "algo".into(), pub_main: None, pub_rot: None, alg: None }];
        assert!(check_pin("123456").is_err());
        assert!(check_pin("000000").is_err());
        enable_pin(&dir, &[7u8; 32], "480913", &FakeDk, &views).unwrap();
        assert_eq!(unlock_pin(&dir, "480913", &FakeDk).unwrap()[0].label, "A");
        for i in 0..4 {
            let e = unlock_pin(&dir, "111112", &FakeDk).unwrap_err();
            assert!(e.contains(&format!("{}", 4 - i)), "{e}");
        }
        assert!(unlock_pin(&dir, "111112", &FakeDk).unwrap_err().contains("usunięty"));
        assert!(unlock_pin(&dir, "480913", &FakeDk).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}

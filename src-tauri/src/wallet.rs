//! Model kont w sejfie i podpisywanie.

use crate::algo::{address, falcon_account, mnemonic, tx};
use crate::falcon;
use crate::secure::{random_bytes, SecretBuf};
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

// ---------- sekret serializowany jako hex bez kopii pośrednich ----------

pub struct Hex(pub SecretBuf);

struct HexFmt<'a>(&'a [u8]);
impl fmt::Display for HexFmt<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const T: &[u8; 16] = b"0123456789abcdef";
        for b in self.0 {
            use fmt::Write;
            f.write_char(T[(b >> 4) as usize] as char)?;
            f.write_char(T[(b & 15) as usize] as char)?;
        }
        Ok(())
    }
}
impl Serialize for Hex {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&HexFmt(self.0.as_slice()))
    }
}
impl<'de> Deserialize<'de> for Hex {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = Hex;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("hex")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Hex, E> {
                let b = v.as_bytes();
                if b.len() % 2 != 0 {
                    return Err(E::custom("hex"));
                }
                let mut out = SecretBuf::zeroed(b.len() / 2);
                let val = |c: u8| -> Result<u8, E> {
                    match c {
                        b'0'..=b'9' => Ok(c - b'0'),
                        b'a'..=b'f' => Ok(c - b'a' + 10),
                        _ => Err(E::custom("hex")),
                    }
                };
                for i in 0..b.len() / 2 {
                    out.as_mut_slice()[i] = (val(b[2 * i])? << 4) | val(b[2 * i + 1])?;
                }
                Ok(Hex(out))
            }
        }
        d.deserialize_str(V)
    }
}

// ---------- zawartość sejfu ----------

#[derive(Serialize, Deserialize)]
pub struct Payload {
    pub v: u32,
    pub accounts: Vec<AccountRec>,
}

#[derive(Serialize, Deserialize)]
pub struct AccountRec {
    pub id: String,
    pub label: String,
    /// adres konta na łańcuchu
    pub address: String,
    /// "falcon" (konto LogicSig Falcon-1024) | "ed25519" (zaimportowane klasyczne)
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ed_seed: Option<Hex>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub falcon_entropy: Option<Hex>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub falcon_pass: Option<Hex>,
    /// adres LogicSig klucza Falcon (dla konta ed25519 = docelowy adres autoryzacji)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub falcon_address: Option<String>,
    #[serde(default)]
    pub created: u64,
}

#[derive(Serialize, Clone)]
pub struct AccountView {
    pub id: String,
    pub label: String,
    pub address: String,
    pub kind: String,
    pub falcon_address: Option<String>,
}

impl AccountRec {
    pub fn view(&self) -> AccountView {
        AccountView {
            id: self.id.clone(),
            label: self.label.clone(),
            address: self.address.clone(),
            kind: self.kind.clone(),
            falcon_address: self.falcon_address.clone(),
        }
    }
}

pub fn parse_payload(pt: &SecretBuf) -> Result<Payload, String> {
    serde_json::from_slice(pt.as_slice()).map_err(|_| "Uszkodzona zawartość sejfu".into())
}

pub fn serialize_payload(p: &Payload) -> Result<SecretBuf, String> {
    let mut out = SecretBuf::with_capacity(512 * 1024);
    serde_json::to_writer(&mut out, p).map_err(|_| "Za dużo kont w sejfie".to_string())?;
    Ok(out)
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn new_id() -> String {
    let mut b = [0u8; 8];
    random_bytes(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ---------- klucze Falcon ----------

pub struct FalconSigner {
    pub kp: falcon::FalconKeyPair,
    pub lsig: falcon_account::PqLogicSig,
}

pub fn falcon_from_entropy(entropy: &[u8], pass: &str) -> Result<FalconSigner, String> {
    let seed = mnemonic::falcon_seed(entropy, pass)?;
    let kp = falcon::keygen_from_seed(seed.as_slice())?;
    let lsig = falcon_account::derive(&kp.public)?;
    Ok(FalconSigner { kp, lsig })
}

pub fn new_falcon_account(label: &str) -> Result<(AccountRec, Vec<&'static str>), String> {
    let mut ent = SecretBuf::zeroed(32);
    random_bytes(ent.as_mut_slice());
    let s = falcon_from_entropy(ent.as_slice(), "")?;
    let addr = address::encode(&s.lsig.address);
    let mut e32 = [0u8; 32];
    e32.copy_from_slice(ent.as_slice());
    let words = mnemonic::entropy_to_bip39(&e32);
    zeroize::Zeroize::zeroize(&mut e32);
    Ok((
        AccountRec {
            id: new_id(),
            label: label.to_string(),
            address: addr.clone(),
            kind: "falcon".into(),
            ed_seed: None,
            falcon_entropy: Some(Hex(ent)),
            falcon_pass: None,
            falcon_address: Some(addr),
            created: now(),
        },
        words,
    ))
}

pub fn falcon_signer_of(rec: &AccountRec) -> Result<FalconSigner, String> {
    let ent = rec.falcon_entropy.as_ref().ok_or("Konto nie ma klucza Falcon")?;
    let pass = match &rec.falcon_pass {
        Some(p) => String::from_utf8(p.0.as_slice().to_vec()).unwrap_or_default(),
        None => String::new(),
    };
    let s = falcon_from_entropy(ent.0.as_slice(), &pass)?;
    // kontrola integralności: wyprowadzony adres musi zgadzać się z zapisanym
    let derived = address::encode(&s.lsig.address);
    if Some(&derived) != rec.falcon_address.as_ref() {
        return Err("Klucz Falcon nie zgadza się z zapisanym adresem – sejf mógł zostać uszkodzony".into());
    }
    Ok(s)
}

// ---------- podpisywanie ----------

#[derive(Clone, Copy, PartialEq, Debug, Serialize)]
pub enum SignerKind {
    /// klasyczny Ed25519 (NIE odporny kwantowo)
    Ed25519,
    /// konto LogicSig Falcon (adres = adres programu)
    FalconSelf,
    /// konto Ed25519 przekluczone (rekey) na adres LogicSig Falcon
    FalconRekeyed,
}

/// Podpisuje grupę: `txns[0]` to transakcja użytkownika, reszta to „dummy”
/// (tylko dla Falcon). Zwraca bajty do wysłania.
pub fn sign_group(rec: &AccountRec, kind: SignerKind, txns: &[tx::Txn]) -> Result<Vec<u8>, String> {
    match kind {
        SignerKind::Ed25519 => {
            use ed25519_dalek::{Signer, SigningKey};
            let seed = rec.ed_seed.as_ref().ok_or("Brak klucza Ed25519")?;
            let mut s32 = [0u8; 32];
            s32.copy_from_slice(seed.0.as_slice());
            let sk = SigningKey::from_bytes(&s32);
            zeroize::Zeroize::zeroize(&mut s32);
            let pk = sk.verifying_key().to_bytes();
            if address::encode(&pk) != rec.address {
                return Err("Klucz Ed25519 nie zgadza się z adresem".into());
            }
            let mut out = Vec::new();
            for t in txns {
                let mut msg = b"TX".to_vec();
                msg.extend_from_slice(&t.encode());
                let sig = sk.sign(&msg).to_bytes();
                out.extend(tx::signed_ed25519(t, &sig, None));
            }
            Ok(out)
        }
        SignerKind::FalconSelf | SignerKind::FalconRekeyed => {
            let s = falcon_signer_of(rec)?;
            let main = &txns[0];
            let txid = main.id();
            let sig = falcon::sign(s.kp.private.as_slice(), &txid)?;
            // weryfikacja przed wysłaniem (wykrywa błędy sprzętu/pamięci)
            if !falcon::verify(&s.kp.public, &sig, &txid) {
                return Err("Autotest podpisu Falcon nie powiódł się".into());
            }
            let sgnr = if kind == SignerKind::FalconRekeyed { Some(s.lsig.address) } else { None };
            if kind == SignerKind::FalconSelf && main.snd != s.lsig.address {
                return Err("Nadawca nie jest kontem Falcon".into());
            }
            let mut out = tx::signed_lsig(main, &s.lsig.program, vec![sig], sgnr);
            for d in &txns[1..] {
                out.extend(tx::signed_lsig(d, &falcon_account::DUMMY_PROGRAM, vec![], None));
            }
            Ok(out)
        }
    }
}

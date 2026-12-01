//! Model kont w sejfie i podpisywanie.

use crate::algo::msgpack::D;
use crate::algo::{address, address::Addr, falcon_account, mnemonic, pq, sha512_256, tx};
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
    /// klucz profilu szybkiego odblokowania (PIN/odcisk) – tylko gdy włączone
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quick_key: Option<Hex>,
}

#[derive(Serialize, Deserialize, Default)]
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
    /// entropia natywnego klucza Falcon (v5, schemat "f1"); fraza = 25 słów Algorand
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_entropy: Option<Hex>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_address: Option<String>,
    /// publiczny klucz natywny (hex) – potrzebny do symulacji opłat bez odszyfrowania sejfu
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_pk: Option<String>,
    #[serde(default)]
    pub created: u64,
    // ---- konta innych sieci (Stellar / XRPL / Hedera) ----
    /// "xlm" | "xrp" | "hbar"; brak = Algorand
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain: Option<String>,
    /// "bip39" | "xlm-seed" | "xrp-family" | "hbar-key"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_kind: Option<String>,
    /// entropia BIP-39 albo surowy klucz/ziarno
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<Hex>,
    /// hasło BIP-39 (25. słowo), jeśli użyte
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pass: Option<Hex>,
    /// algorytm klucza głównego: "ed" | "secp"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    /// klucz publiczny adresu (hex)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pub_main: Option<String>,
    /// klucz publiczny osobnego klucza podpisu (rotacja; hex)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pub_rot: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AccountView {
    pub id: String,
    pub label: String,
    pub address: String,
    pub kind: String,
    pub falcon_address: Option<String>,
    #[serde(default)]
    pub pq_address: Option<String>,
    #[serde(default)]
    pub pq_pk: Option<String>,
    #[serde(default = "algo_chain")]
    pub chain: String,
    #[serde(default)]
    pub pub_main: Option<String>,
    #[serde(default)]
    pub pub_rot: Option<String>,
    #[serde(default)]
    pub alg: Option<String>,
}

fn algo_chain() -> String {
    "algo".into()
}

impl AccountRec {
    pub fn view(&self) -> AccountView {
        AccountView {
            id: self.id.clone(),
            label: self.label.clone(),
            address: self.address.clone(),
            kind: self.kind.clone(),
            falcon_address: self.falcon_address.clone(),
            pq_address: self.pq_address.clone(),
            pq_pk: self.pq_pk.clone(),
            chain: self.chain.clone().unwrap_or_else(algo_chain),
            pub_main: self.pub_main.clone(),
            pub_rot: self.pub_rot.clone(),
            alg: self.alg.clone(),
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

pub fn hexs(b: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(b)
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

/// Nowe konto: natywny Falcon-1024 (v5). Fraza 25 słów zgodna z Pera / algokey.
pub fn new_pq_account(label: &str) -> Result<(AccountRec, Vec<&'static str>), String> {
    let mut ent = SecretBuf::zeroed(32);
    random_bytes(ent.as_mut_slice());
    let k = pq::derive(ent.as_slice())?;
    let addr = address::encode(&k.address);
    let mut e32 = [0u8; 32];
    e32.copy_from_slice(ent.as_slice());
    let words = mnemonic::algorand25_from_seed(&e32);
    zeroize::Zeroize::zeroize(&mut e32);
    Ok((
        AccountRec {
            id: new_id(),
            label: label.to_string(),
            address: addr.clone(),
            kind: "pq".into(),
            ed_seed: None,
            falcon_entropy: None,
            falcon_pass: None,
            falcon_address: None,
            pq_entropy: Some(Hex(ent)),
            pq_address: Some(addr),
            pq_pk: Some(hexs(&k.kp.public)),
            created: now(),
            ..Default::default()
        },
        words,
    ))
}

/// Nowy klucz natywny dla istniejącego konta (cel rekey). Zwraca słowa do zapisania.
pub fn add_pq_key(rec: &mut AccountRec) -> Result<Vec<&'static str>, String> {
    let mut ent = SecretBuf::zeroed(32);
    random_bytes(ent.as_mut_slice());
    let k = pq::derive(ent.as_slice())?;
    let mut e32 = [0u8; 32];
    e32.copy_from_slice(ent.as_slice());
    let words = mnemonic::algorand25_from_seed(&e32);
    zeroize::Zeroize::zeroize(&mut e32);
    rec.pq_address = Some(address::encode(&k.address));
    rec.pq_pk = Some(hexs(&k.kp.public));
    rec.pq_entropy = Some(Hex(ent));
    Ok(words)
}

pub fn pq_key_of(rec: &AccountRec) -> Result<pq::PqKey, String> {
    let e = rec.pq_entropy.as_ref().ok_or("Konto nie ma natywnego klucza Falcon")?;
    let k = pq::derive(e.0.as_slice())?;
    if Some(address::encode(&k.address)) != rec.pq_address {
        return Err("Klucz Falcon nie zgadza się z zapisanym adresem – sejf mógł zostać uszkodzony".into());
    }
    Ok(k)
}

/// Konto LogicSig Falcon (24 słowa) – tylko do testów zgodności i starych sejfów.
#[cfg(test)]
pub fn new_falcon_account(label: &str) -> Result<(AccountRec, Vec<&'static str>), String> {
    let mut ent = SecretBuf::zeroed(32);
    random_bytes(ent.as_mut_slice());
    let s = falcon_from_entropy(ent.as_slice(), "")?;
    let addr = address::encode(&s.lsig.address);
    let mut e32 = [0u8; 32];
    e32.copy_from_slice(ent.as_slice());
    let words = mnemonic::entropy_to_bip39(&e32);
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
            pq_entropy: None,
            pq_address: None,
            pq_pk: None,
            created: now(),
            ..Default::default()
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
    /// konto LogicSig Falcon (adres = adres programu) – starszy typ
    FalconSelf,
    /// konto przekluczone (rekey) na adres LogicSig Falcon – starszy typ
    FalconRekeyed,
    /// natywne konto Falcon-1024 (v5)
    PqSelf,
    /// konto przekluczone na natywny klucz Falcon-1024
    PqRekeyed,
}

impl SignerKind {
    pub fn is_lsig(self) -> bool {
        matches!(self, SignerKind::FalconSelf | SignerKind::FalconRekeyed)
    }
    pub fn is_pq(self) -> bool {
        matches!(self, SignerKind::PqSelf | SignerKind::PqRekeyed)
    }
}

/// Klucze potrzebne do podpisu – istnieją tylko na czas operacji.
pub struct Signer {
    pub kind: SignerKind,
    ed: Option<ed25519_dalek::SigningKey>,
    lsig: Option<FalconSigner>,
    pq: Option<pq::PqKey>,
}

impl Signer {
    pub fn new(rec: &AccountRec, kind: SignerKind) -> Result<Signer, String> {
        let mut s = Signer { kind, ed: None, lsig: None, pq: None };
        match kind {
            SignerKind::Ed25519 => {
                let seed = rec.ed_seed.as_ref().ok_or("Brak klucza Ed25519")?;
                let mut s32 = [0u8; 32];
                s32.copy_from_slice(seed.0.as_slice());
                let sk = ed25519_dalek::SigningKey::from_bytes(&s32);
                zeroize::Zeroize::zeroize(&mut s32);
                if address::encode(&sk.verifying_key().to_bytes()) != rec.address {
                    return Err("Klucz Ed25519 nie zgadza się z adresem".into());
                }
                s.ed = Some(sk);
            }
            SignerKind::FalconSelf | SignerKind::FalconRekeyed => s.lsig = Some(falcon_signer_of(rec)?),
            SignerKind::PqSelf | SignerKind::PqRekeyed => s.pq = Some(pq_key_of(rec)?),
        }
        Ok(s)
    }

    /// Adres, który faktycznie autoryzuje (sgnr dla kont przekluczonych).
    fn sgnr(&self) -> Option<Addr> {
        match self.kind {
            SignerKind::FalconRekeyed => self.lsig.as_ref().map(|l| l.lsig.address),
            SignerKind::PqRekeyed => self.pq.as_ref().map(|k| k.address),
            _ => None,
        }
    }

    /// Podpisuje jedną transakcję (mapa D) i zwraca SignedTxn (mapa D).
    pub fn sign(&self, txn: &D) -> Result<D, String> {
        let bytes = txn.encode();
        let mut fields: Vec<(String, D)> = vec![("txn".into(), txn.clone())];
        match self.kind {
            SignerKind::Ed25519 => {
                use ed25519_dalek::Signer as _;
                let mut msg = b"TX".to_vec();
                msg.extend_from_slice(&bytes);
                let sig = self.ed.as_ref().unwrap().sign(&msg).to_bytes();
                fields.push(("sig".into(), D::Bin(sig.to_vec())));
            }
            SignerKind::FalconSelf | SignerKind::FalconRekeyed => {
                let s = self.lsig.as_ref().unwrap();
                let txid = sha512_256(&[b"TX", &bytes]);
                if self.kind == SignerKind::FalconSelf && txn.addr("snd") != Some(s.lsig.address) {
                    return Err("Nadawca nie jest kontem Falcon".into());
                }
                let sig = falcon::sign(s.kp.private.as_slice(), &txid)?;
                if !falcon::verify(&s.kp.public, &sig, &txid) {
                    return Err("Autotest podpisu Falcon nie powiódł się".into());
                }
                fields.push((
                    "lsig".into(),
                    D::Map(vec![("l".into(), D::Bin(s.lsig.program.clone())), ("arg".into(), D::Arr(vec![D::Bin(sig)]))]),
                ));
            }
            SignerKind::PqSelf | SignerKind::PqRekeyed => {
                let k = self.pq.as_ref().unwrap();
                if self.kind == SignerKind::PqSelf && txn.addr("snd") != Some(k.address) {
                    return Err("Nadawca nie jest kontem Falcon".into());
                }
                fields.push(("pqsig".into(), k.sign_txn(&bytes)?));
            }
        }
        if let Some(a) = self.sgnr() {
            fields.push(("sgnr".into(), D::Bin(a.to_vec())));
        }
        Ok(D::Map(fields))
    }
}

pub fn txn_d(t: &tx::Txn) -> D {
    crate::algo::msgpack::decode(&t.encode()).expect("own txn")
}

/// Podpisuje grupę zbudowaną przez portfel: `txns[0]` to transakcja użytkownika,
/// reszta to „dummy” (tylko dla starszych kont LogicSig). Zwraca bajty do wysłania.
pub fn sign_group(rec: &AccountRec, kind: SignerKind, txns: &[tx::Txn]) -> Result<Vec<u8>, String> {
    let signer = Signer::new(rec, kind)?;
    let mut out = Vec::new();
    for (i, t) in txns.iter().enumerate() {
        let d = txn_d(t);
        if i > 0 && kind.is_lsig() {
            let s = D::Map(vec![
                ("lsig".into(), D::Map(vec![("l".into(), D::Bin(falcon_account::DUMMY_PROGRAM.to_vec()))])),
                ("txn".into(), d),
            ]);
            out.extend(s.encode());
        } else {
            out.extend(signer.sign(&d)?.encode());
        }
    }
    Ok(out)
}

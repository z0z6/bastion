//! Sieci dodatkowe: Stellar (XLM), XRP Ledger (XRP), Hedera (HBAR), XDC, IOTA, Cardano (ADA).
//!
//! Model bezpieczeństwa (żadna z tych sieci nie ma jeszcze podpisów postkwantowych):
//! * osobna fraza BIP-39 na każde konto/sieć, przechowywana wyłącznie w sejfie Bastion
//!   (Argon2id + AES-256-GCM-SIV + XChaCha20-Poly1305, klucz sprzętowy na Androidzie);
//! * „gotowość do rotacji”: tam, gdzie sieć na to pozwala, klucz podpisu można oddzielić
//!   od adresu (Stellar – sygnatariusz + waga klucza głównego 0, XRPL – Regular Key +
//!   wyłączony klucz główny, Hedera – zmiana klucza konta). Adres zostaje ten sam,
//!   więc w przyszłości klucz da się wymienić na postkwantowy bez przenoszenia środków;
//! * każda transakcja od dAppa jest dekodowana i przeglądana; operacje przejmujące
//!   kontrolę nad kontem są blokowane.

pub mod ada;
pub mod evm;
pub mod hbar;
pub mod iota;
pub mod keys;
pub mod proto;
pub mod soroban;
pub mod xlm;
pub mod xrp;
pub mod xrp_codec;
#[cfg(test)]
mod xcheck;

use crate::secure::SecretBuf;
use crate::wallet::{AccountRec, Hex};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

// ---------------- przegląd transakcji ----------------

#[derive(Serialize, Clone, Debug, Default)]
pub struct Line {
    pub title: String,
    pub detail: String,
    pub sign: bool,
    pub flags: Vec<String>,
    /// wiersz informacyjny (klucz–wartość), nie operacja
    pub info: bool,
}

impl Line {
    pub fn op(n: u32, text: &str) -> Line {
        Line { title: text.to_string(), detail: format!("operacja {n}"), sign: true, flags: vec![], info: false }
    }
    pub fn kv(k: &str, v: &str) -> Line {
        Line { title: v.to_string(), detail: k.to_string(), sign: false, flags: vec![], info: true }
    }
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct Review {
    pub lines: Vec<Line>,
    pub out: Vec<(String, String)>,
    pub fees: String,
    pub warnings: Vec<String>,
    pub blockers: Vec<String>,
    #[serde(skip)]
    acc: Vec<(String, u128, u32)>,
}

impl Review {
    pub fn add_out(&mut self, name: &str, units: u128, dec: u32) {
        // kwoty pochodzą od dAppa – przepełnienie przy overflow-checks + panic=abort
        // zamykałoby cały portfel, więc sumujemy z nasyceniem
        if let Some(x) = self.acc.iter_mut().find(|x| x.0 == name) {
            x.1 = x.1.saturating_add(units);
        } else {
            self.acc.push((name.to_string(), units, dec));
        }
    }
    pub fn finalize(&mut self) {
        let mut v: Vec<(String, String)> = self.acc.drain(..).map(|(n, u, d)| (n, fmt_units(u, d))).collect();
        v.append(&mut self.out);
        self.out = v;
    }
}

pub fn fmt_units(v: u128, dec: u32) -> String {
    if dec == 0 {
        return v.to_string();
    }
    let p = 10u128.pow(dec);
    let i = v / p;
    let f = v % p;
    if f == 0 {
        return i.to_string();
    }
    let fs = format!("{:0width$}", f, width = dec as usize);
    format!("{i}.{}", fs.trim_end_matches('0'))
}

pub fn parse_units(s: &str, dec: u32) -> Result<u128, String> {
    let s = s.trim().replace(',', ".").replace(' ', "");
    if s.is_empty() {
        return Err("Podaj kwotę".into());
    }
    let (i, f) = s.split_once('.').unwrap_or((&s, ""));
    if !i.chars().all(|c| c.is_ascii_digit()) || !f.chars().all(|c| c.is_ascii_digit()) || (i.is_empty() && f.is_empty()) {
        return Err("Niepoprawna kwota".into());
    }
    if f.len() > dec as usize {
        return Err(format!("Za dużo miejsc po przecinku (maks. {dec})"));
    }
    let ip: u128 = if i.is_empty() { 0 } else { i.parse().map_err(|_| "Kwota za duża")? };
    let fp: u128 = if f.is_empty() { 0 } else { format!("{f:0<width$}", width = dec as usize).parse().map_err(|_| "Niepoprawna kwota")? };
    ip.checked_mul(10u128.pow(dec)).and_then(|x| x.checked_add(fp)).ok_or_else(|| "Kwota za duża".into())
}

// ---------------- sieci ----------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Chain {
    Xlm,
    Xrp,
    Hbar,
    Xdc,
    Iota,
    Ada,
}

impl Chain {
    pub fn parse(s: &str) -> Result<Chain, String> {
        match s {
            "xlm" => Ok(Chain::Xlm),
            "xrp" => Ok(Chain::Xrp),
            "hbar" => Ok(Chain::Hbar),
            "xdc" => Ok(Chain::Xdc),
            "iota" => Ok(Chain::Iota),
            "ada" => Ok(Chain::Ada),
            _ => Err(format!("Nieobsługiwana sieć: {s}")),
        }
    }
    pub fn id(&self) -> &'static str {
        match self {
            Chain::Xlm => "xlm",
            Chain::Xrp => "xrp",
            Chain::Hbar => "hbar",
            Chain::Xdc => "xdc",
            Chain::Iota => "iota",
            Chain::Ada => "ada",
        }
    }
    pub fn name(&self) -> &'static str {
        match self {
            Chain::Xlm => "Stellar",
            Chain::Xrp => "XRP Ledger",
            Chain::Hbar => "Hedera",
            Chain::Xdc => "XDC Network",
            Chain::Iota => "IOTA",
            Chain::Ada => "Cardano",
        }
    }
    pub fn ticker(&self) -> &'static str {
        match self {
            Chain::Xlm => "XLM",
            Chain::Xrp => "XRP",
            Chain::Hbar => "HBAR",
            Chain::Xdc => "XDC",
            Chain::Iota => "IOTA",
            Chain::Ada => "ADA",
        }
    }
    pub fn caip2(&self) -> &'static str {
        match self {
            Chain::Xlm => xlm::CAIP2,
            Chain::Xrp => xrp::CAIP2,
            Chain::Hbar => hbar::CAIP2,
            Chain::Xdc => evm::CAIP2,
            Chain::Iota => "iota:mainnet",
            Chain::Ada => ada::CAIP2,
        }
    }
    pub fn from_caip2(c: &str) -> Option<Chain> {
        [Chain::Xlm, Chain::Xrp, Chain::Hbar, Chain::Xdc, Chain::Ada].into_iter().find(|x| x.caip2() == c)
    }
}

// ---------------- zaufane tokeny ----------------

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Token {
    pub chain: String,
    /// identyfikator: ASA (algo), KOD-EMITENT (xlm), WALUTA.EMITENT (xrp), 0.0.N (hbar), 0x… (xdc),
    /// 0x…::moduł::NAZWA (iota), POLITYKA.NAZWA_HEX (ada)
    pub key: String,
    pub code: String,
    pub name: String,
    pub decimals: u32,
    #[serde(default)]
    pub verified: bool,
}

fn t(chain: &str, key: &str, code: &str, name: &str, decimals: u32) -> Token {
    Token { chain: chain.into(), key: key.into(), code: code.into(), name: name.into(), decimals, verified: true }
}

/// Lista zweryfikowana (identyfikatory sprawdzone w źródłach emitentów, XI 2026).
/// Dla Algorand i Hedera aplikacja dodatkowo porównuje symbol z danymi na łańcuchu.
pub fn curated() -> Vec<Token> {
    vec![
        t("algo", "31566704", "USDC", "USD Coin (Circle)", 6),
        t("algo", "3203964481", "FOLKS", "Folks Finance", 6),
        t("algo", "1134696561", "xALGO", "Folks Finance Staked ALGO", 6),
        t("algo", "312769", "USDt", "Tether USD", 6),
        t("xlm", "USDC-GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN", "USDC", "USD Coin (Circle)", 7),
        // USDT0 (Tether, LayerZero OFT) – emitent z docs.usdt0.to; SAC CBSJZEIO… zgodny z wyliczonym z aktywa
        t("xlm", "USDT0-GATISXX6BZ6NC7IKQBY37CJD4SOZL3CYZJWXEDG6JVIY4WBS6KXJHN6Q", "USDT0", "USDT0 (Tether, LayerZero)", 7),
        t("xlm", "VELO-GDM4RQUQQUVSKQA7S6EM7XBZP3FCGH4Q7CL6TABQ7B2BEJ5ERARM2M5M", "VELO", "Velo", 7),
        t("xlm", "SHX-GDSTRSHXHGJ7ZIVRBXEYE5Q74XUVCUSEKEBR7UCHEUUEK72N7I7KJ6JH", "SHX", "Stronghold", 7),
        t("xlm", "AQUA-GBNZILSTVQZ4R7IKQDGHYGY2QXL5QOFJYQMXPKWRRM5PAV7Y4M67AQUA", "AQUA", "Aquarius", 7),
        t("xrp", "524C555344000000000000000000000000000000.rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De", "RLUSD", "Ripple USD", 15),
        t("xrp", "USD.rGm7WCVp9gb4jZHWTEtGUr4dd74z2XuWhE", "USDC", "USD Coin (Circle)", 15),
        t("hbar", "0.0.456858", "USDC", "USD Coin (Circle)", 6),
        // USDT0 (Tether, LayerZero OFT) – token HTS 0x…9Ce723 z docs.usdt0.to
        t("hbar", "0.0.10282787", "USDT0", "USDT0 (Tether, LayerZero)", 6),
        t("hbar", "0.0.834116", "HBARX", "Stader HBARX", 8),
        t("hbar", "0.0.731861", "SAUCE", "SaucerSwap", 6),
        t("xdc", "0xfA2958CB79b0491CC627c1557F441eF849Ca8eb1", "USDC", "USD Coin (Circle)", 6),
        t("xdc", "0x951857744785E80e2De051c32EE7b25f9c458C42", "WXDC", "Wrapped XDC", 18),
        t("xdc", "0x49d3f7543335cf38Fa10889CCFF10207e22110B5", "FXD", "Fathom Dollar", 18),
        t("xdc", "0x5D5f074837f5d4618B3916ba74De1Bf9662a3fEd", "SRX", "StorX", 18),
        t("iota", "0x25afeacdd3b0e757ae40aa4b9852261003e1dffeeb37d2c4f2904bb809807ac9::usdt0::USDT0", "USDT0", "USDT0 (Tether, LayerZero)", 6),
        t("ada", "279c909f348e533da5808898f87f9a14bb2c3dfbbacccd631d927a3f.534e454b", "SNEK", "Snek", 0),
        t("ada", "8db269c3ec630e06ae29f74bc39edd1f87c819f1056206e879a1cd61.446a65644d6963726f555344", "DJED", "Djed (COTI)", 6),
        t("ada", "f66d78b4a3cb3d37afa0ec36461e51ecbde00f26c8f0a68f94b69880.69555344", "iUSD", "Indigo USD", 6),
        t("ada", "c48cbb3d5e57ed56e276bc45f99ab39abe94e6cd7ac39fb402da47ad.0014df105553444d", "USDM", "USDM (Moneta)", 6),
    ]
}

/// Kanoniczny klucz tokenu + walidacja formatu.
pub fn normalize_token_key(chain: &str, key: &str) -> Result<String, String> {
    let k = key.trim();
    match chain {
        "algo" => {
            let n: u64 = k.parse().map_err(|_| "Token Algorand: podaj numer ASA".to_string())?;
            if n == 0 {
                return Err("ALGO nie jest tokenem ASA".into());
            }
            Ok(n.to_string())
        }
        "xlm" => {
            let (code, iss) = k.split_once(['-', ':']).ok_or("Token Stellar: KOD-EMITENT (np. USDC-GA5Z…)")?;
            xlm::Asset::parse(code, iss)?;
            Ok(format!("{code}-{iss}"))
        }
        "xrp" => {
            let (cur, iss) = k.split_once(['.', ':', '-']).ok_or("Token XRPL: WALUTA.EMITENT (np. USD.rGm7…)")?;
            xrp_codec::currency_bytes(cur)?;
            if cur == "XRP" {
                return Err("XRP nie jest tokenem".into());
            }
            xrp_codec::decode_account(iss)?;
            let cur = if cur.len() == 40 { cur.to_uppercase() } else { cur.to_string() };
            Ok(format!("{cur}.{iss}"))
        }
        "hbar" => Ok(hbar::Id::parse(k)?.to_string()),
        "xdc" => Ok(evm::to_0x(&evm::parse_address(k)?)),
        "iota" => {
            let n = iota::normalize_coin_type(k)?;
            if n == iota::IOTA_TYPE {
                return Err("IOTA nie jest tokenem".into());
            }
            Ok(n)
        }
        "ada" => ada::normalize_token(k),
        _ => Err("Nieznana sieć".into()),
    }
}

// ---------------- klucze kont z sejfu ----------------

/// Klucze konta (prywatne – istnieją tylko na czas podpisu).
pub enum Keys {
    Xlm { main: SecretBuf, rot: Option<SecretBuf> },
    Xrp { main: xrp::XKey, rot: xrp::XKey },
    Hbar { main: hbar::HKey, rot: hbar::HKey },
    Xdc { main: evm::EKey },
    Iota { main: iota::IKey },
    Ada { acct: ada::Acct },
}

fn pass_of(rec: &AccountRec) -> String {
    rec.pass.as_ref().map(|p| String::from_utf8_lossy(p.0.as_slice()).to_string()).unwrap_or_default()
}

pub fn keys_of(rec: &AccountRec) -> Result<Keys, String> {
    let chain = Chain::parse(rec.chain.as_deref().unwrap_or(""))?;
    let secret = rec.secret.as_ref().ok_or("Brak klucza w sejfie")?.0.as_slice();
    let kind = rec.secret_kind.as_deref().unwrap_or("bip39");
    let pass = pass_of(rec);
    match (chain, kind) {
        (Chain::Xlm, "bip39") => {
            let seed = keys::bip39_seed(secret, &pass);
            Ok(Keys::Xlm { main: keys::slip10_ed25519(seed.as_slice(), xlm::PATH_MAIN), rot: Some(keys::slip10_ed25519(seed.as_slice(), xlm::PATH_ROT)) })
        }
        (Chain::Xlm, "xlm-seed") => {
            let h = keys::sha512_half(&[b"Bastion Stellar signer v1", secret]);
            Ok(Keys::Xlm { main: SecretBuf::from_slice(secret), rot: Some(SecretBuf::from_slice(&h)) })
        }
        (Chain::Xrp, "bip39") => Ok(Keys::Xrp { main: xrp::main_from_bip39(secret, &pass)?, rot: xrp::rot_from_bip39(secret, &pass) }),
        (Chain::Xrp, "xrp-family") => {
            let alg = if rec.alg.as_deref() == Some("ed") { xrp::Alg::Ed } else { xrp::Alg::Secp };
            Ok(Keys::Xrp { main: xrp::from_family(secret, alg)?, rot: xrp::rot_from_family(secret) })
        }
        (Chain::Hbar, "bip39") => {
            let alg = if rec.alg.as_deref() == Some("secp") { hbar::Alg::Ecdsa } else { hbar::Alg::Ed };
            Ok(Keys::Hbar { main: hbar::main_from_bip39(secret, &pass, alg)?, rot: hbar::rot_from_bip39(secret, &pass) })
        }
        (Chain::Hbar, "hbar-key") => {
            let main = if rec.alg.as_deref() == Some("secp") { hbar::HKey::ecdsa(SecretBuf::from_slice(secret))? } else { hbar::HKey::ed(SecretBuf::from_slice(secret)) };
            Ok(Keys::Hbar { main, rot: hbar::rot_from_raw(secret) })
        }
        (Chain::Xdc, "bip39") => Ok(Keys::Xdc { main: evm::from_bip39(secret, &pass, rec.alg.as_deref() == Some("eth"))? }),
        (Chain::Xdc, "evm-key") => Ok(Keys::Xdc { main: evm::EKey::new(SecretBuf::from_slice(secret))? }),
        (Chain::Iota, "bip39") => Ok(Keys::Iota { main: iota::from_bip39(secret, &pass) }),
        (Chain::Iota, "iota-key") => Ok(Keys::Iota { main: iota::IKey::new(SecretBuf::from_slice(secret)) }),
        (Chain::Ada, "bip39") => Ok(Keys::Ada { acct: ada::Acct { xprv: ada::account_from_bip39(secret, &pass) } }),
        _ => Err("Nieznany rodzaj klucza".into()),
    }
}

/// Nowy rekord konta (z frazy/klucza). Zwraca też adres i klucze publiczne.
pub fn make_record(chain: Chain, label: &str, kind: &str, secret: SecretBuf, pass: &str, alg: Option<&str>) -> Result<AccountRec, String> {
    let mut rec = AccountRec {
        id: crate::wallet::new_id(),
        label: label.to_string(),
        kind: chain.id().to_string(),
        chain: Some(chain.id().to_string()),
        secret_kind: Some(kind.to_string()),
        secret: Some(Hex(secret)),
        pass: if pass.is_empty() { None } else { Some(Hex(SecretBuf::from_slice(pass.as_bytes()))) },
        alg: alg.map(|s| s.to_string()),
        created: crate::wallet::now(),
        ..Default::default()
    };
    match keys_of(&rec)? {
        Keys::Xlm { main, rot } => {
            let pk = keys::ed25519_public(main.as_slice());
            rec.address = xlm::account_id(&pk);
            rec.pub_main = Some(keys::hex(&pk));
            rec.pub_rot = rot.map(|r| keys::hex(&keys::ed25519_public(r.as_slice())));
            rec.alg = Some("ed".into());
        }
        Keys::Xrp { main, rot } => {
            rec.address = main.address();
            rec.pub_main = Some(main.public_hex());
            rec.pub_rot = Some(rot.public_hex());
            rec.alg = Some(if main.alg == xrp::Alg::Ed { "ed" } else { "secp" }.into());
        }
        Keys::Hbar { main, rot } => {
            rec.address = main.alias_string();
            rec.pub_main = Some(main.public_hex());
            rec.pub_rot = Some(rot.public_hex());
            rec.alg = Some(if main.alg == hbar::Alg::Ed { "ed" } else { "secp" }.into());
        }
        Keys::Xdc { main } => {
            rec.address = evm::to_xdc(&main.address);
            rec.pub_main = Some(keys::hex(&main.public));
            rec.pub_rot = None; // konto EOA: klucza nie da się oddzielić od adresu
            if rec.alg.is_none() {
                rec.alg = Some("xdc".into());
            }
        }
        Keys::Iota { main } => {
            rec.address = iota::to_str(&main.address);
            rec.pub_main = Some(keys::hex(&main.public));
            rec.pub_rot = None; // adres = skrót klucza: rotacja niemożliwa
            rec.alg = Some("ed".into());
        }
        Keys::Ada { acct } => {
            let x = acct.xprv.xpub();
            let w = ada::Wallet::from_xpub(&x)?;
            rec.address = ada::addr_text(&w.base0);
            rec.pub_main = Some(x.hex()); // klucz publiczny konta (xpub) – adresy bez sejfu
            rec.pub_rot = None;
            rec.alg = Some("ed".into());
        }
    }
    Ok(rec)
}

/// Import: fraza BIP-39 albo klucz/ziarno właściwe dla sieci.
pub fn import_record(chain: Chain, label: &str, input: &str, pass: &str, alg: Option<&str>) -> Result<AccountRec, String> {
    let s = input.trim();
    let words = crate::algo::mnemonic::normalize_words(s);
    if words.len() >= 12 && words.iter().all(|w| w.chars().all(|c| c.is_ascii_lowercase())) {
        let ent = keys::words_to_entropy(&words)?;
        return make_record(chain, label, "bip39", ent, pass, alg);
    }
    match chain {
        Chain::Xlm => {
            if s.starts_with('S') {
                return make_record(chain, label, "xlm-seed", xlm::parse_seed(s)?, "", None);
            }
            Err("Podaj frazę BIP-39 (12/24 słowa) albo klucz tajny S…".into())
        }
        Chain::Xrp => {
            if s.starts_with('s') {
                let (e, a) = xrp::parse_family_seed(s)?;
                return make_record(chain, label, "xrp-family", e, "", Some(if a == xrp::Alg::Ed { "ed" } else { "secp" }));
            }
            if s.chars().filter(|c| c.is_ascii_digit()).count() == 48 {
                let e = xrp::parse_secret_numbers(s)?;
                return make_record(chain, label, "xrp-family", e, "", Some("secp"));
            }
            Err("Podaj frazę BIP-39, ziarno rodzinne s… albo liczby tajne Xaman (8×6 cyfr)".into())
        }
        Chain::Xdc => {
            let h = s.trim_start_matches("0x");
            if h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()) {
                let mut b = keys::unhex(h)?;
                let sb = SecretBuf::from_slice(&b);
                zeroize::Zeroize::zeroize(&mut b);
                return make_record(chain, label, "evm-key", sb, "", Some("key"));
            }
            Err("Podaj frazę BIP-39 (12/24 słowa) albo klucz prywatny (64 znaki hex)".into())
        }
        Chain::Iota => {
            if s.starts_with("iotaprivkey1") {
                let (hrp, mut b) = ada::bech32_decode(s)?;
                if hrp != "iotaprivkey" || b.len() != 33 || b[0] != 0 {
                    b.zeroize();
                    return Err("Obsługiwany jest klucz Ed25519 (iotaprivkey1…)".into());
                }
                let sb = SecretBuf::from_slice(&b[1..]);
                b.zeroize();
                return make_record(chain, label, "iota-key", sb, "", None);
            }
            let h = s.trim_start_matches("0x");
            if h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()) {
                let mut b = keys::unhex(h)?;
                let sb = SecretBuf::from_slice(&b);
                b.zeroize();
                return make_record(chain, label, "iota-key", sb, "", None);
            }
            Err("Podaj frazę BIP-39 (12/24 słowa) albo klucz prywatny iotaprivkey1…".into())
        }
        Chain::Ada => Err("Podaj frazę odzyskiwania (12, 15 lub 24 słowa) z Yoroi, Eternl, Lace lub Daedalus".into()),
        Chain::Hbar => {
            let (k, a) = hbar::parse_private(s)?;
            make_record(chain, label, "hbar-key", k, "", Some(if a == hbar::Alg::Ed { "ed" } else { "secp" }))
        }
    }
}

/// Sekret do pokazania użytkownikowi (kopia zapasowa).
pub fn backup_of(rec: &AccountRec) -> Result<serde_json::Value, String> {
    let secret = rec.secret.as_ref().ok_or("Brak klucza")?.0.as_slice();
    Ok(match rec.secret_kind.as_deref().unwrap_or("bip39") {
        "bip39" => serde_json::json!({"kind": "bip39", "words": keys::entropy_to_words(secret), "passphrase": !pass_of(rec).is_empty()}),
        "xlm-seed" => serde_json::json!({"kind": "secret", "text": xlm::seed_strkey(secret)}),
        "xrp-family" => {
            let alg = if rec.alg.as_deref() == Some("ed") { xrp::Alg::Ed } else { xrp::Alg::Secp };
            let mut v = serde_json::json!({"kind": "secret", "text": xrp::family_seed_string(secret, alg)});
            if alg == xrp::Alg::Secp {
                v["numbers"] = serde_json::json!(xrp::secret_numbers(secret));
            }
            v
        }
        "hbar-key" => serde_json::json!({"kind": "secret", "text": keys::hex(secret)}),
        "evm-key" => serde_json::json!({"kind": "secret", "text": format!("0x{}", keys::hex(secret))}),
        "iota-key" => {
            let mut b = vec![0u8];
            b.extend_from_slice(secret);
            let t = ada::bech32("iotaprivkey", &b);
            b.zeroize();
            serde_json::json!({"kind": "secret", "text": t})
        }
        _ => return Err("Nieznany rodzaj klucza".into()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn units() {
        assert_eq!(fmt_units(12_345_000, 7), "1.2345");
        assert_eq!(parse_units("1,2345", 7).unwrap(), 12_345_000);
        assert!(parse_units("1.00000001", 7).is_err());
    }

    #[test]
    fn curated_keys_valid() {
        for t in curated() {
            assert_eq!(normalize_token_key(&t.chain, &t.key).unwrap(), t.key, "{}", t.key);
        }
    }
}

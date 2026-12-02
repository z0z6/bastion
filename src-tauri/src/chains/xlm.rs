//! Stellar (XLM): StrKey, XDR, budowa i podpis transakcji, przegląd XDR od dAppów, Horizon.

use super::keys::{ed25519_public, ed25519_sign, sha256};
use super::{Line, Review};
use crate::net::Net;
use data_encoding::BASE64;
use serde_json::Value;

pub const PASSPHRASE: &str = "Public Global Stellar Network ; September 2015";
pub const CAIP2: &str = "stellar:pubnet";
pub const HORIZON: &[&str] = &["https://horizon.stellar.org", "https://horizon.stellar.lobstr.co"];
pub const DECIMALS: u32 = 7;
/// SEP-0005: m/44'/148'/0'
pub const PATH_MAIN: &[u32] = &[44, 148, 0];
/// osobny klucz podpisu (rotacja): m/44'/148'/0'/1'/0' – zawsze utwardzone (SLIP-10 Ed25519)
pub const PATH_ROT: &[u32] = &[44, 148, 0, 1, 0];

pub fn network_id() -> [u8; 32] {
    sha256(&[PASSPHRASE.as_bytes()])
}

// ---------------- StrKey ----------------

const VER_ACCOUNT: u8 = 6 << 3;
const VER_SEED: u8 = 18 << 3;
const VER_MUXED: u8 = 12 << 3;
const VER_CONTRACT: u8 = 2 << 3;

fn crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for b in data {
        crc ^= (*b as u16) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 { (crc << 1) ^ 0x1021 } else { crc << 1 };
        }
    }
    crc
}

fn strkey_encode(ver: u8, payload: &[u8]) -> String {
    let mut v = Vec::with_capacity(payload.len() + 3);
    v.push(ver);
    v.extend_from_slice(payload);
    let c = crc16(&v);
    v.extend_from_slice(&c.to_le_bytes());
    data_encoding::BASE32_NOPAD.encode(&v)
}

fn strkey_decode(ver: u8, s: &str, len: usize) -> Result<Vec<u8>, String> {
    let s = s.trim();
    let raw = data_encoding::BASE32_NOPAD.decode(s.as_bytes()).map_err(|_| "Niepoprawny adres Stellar")?;
    if raw.len() != len + 3 || raw[0] != ver {
        return Err("Niepoprawny adres Stellar".into());
    }
    let c = crc16(&raw[..len + 1]);
    if raw[len + 1..] != c.to_le_bytes() {
        return Err("Błędna suma kontrolna adresu Stellar".into());
    }
    // kanoniczność (ostatni znak base32 nie może mieć ustawionych bitów dopełnienia)
    if data_encoding::BASE32_NOPAD.encode(&raw) != s {
        return Err("Niepoprawny adres Stellar".into());
    }
    Ok(raw[1..len + 1].to_vec())
}

/// Identyfikator kontraktu Soroban (C…) -> 32 bajty.
pub fn parse_contract(s: &str) -> Result<[u8; 32], String> {
    let v = strkey_decode(VER_CONTRACT, s, 32).map_err(|_| "Niepoprawny identyfikator kontraktu Stellar (C…)".to_string())?;
    Ok(v.try_into().unwrap())
}

pub fn account_id(pk: &[u8; 32]) -> String {
    strkey_encode(VER_ACCOUNT, pk)
}

pub fn parse_account(s: &str) -> Result<[u8; 32], String> {
    let v = strkey_decode(VER_ACCOUNT, s, 32)?;
    Ok(v.try_into().unwrap())
}

pub fn parse_seed(s: &str) -> Result<crate::secure::SecretBuf, String> {
    let mut v = strkey_decode(VER_SEED, s, 32).map_err(|_| "Niepoprawny klucz tajny Stellar (S…)".to_string())?;
    let out = crate::secure::SecretBuf::from_slice(&v);
    zeroize::Zeroize::zeroize(&mut v);
    Ok(out)
}

pub fn seed_strkey(seed: &[u8]) -> String {
    strkey_encode(VER_SEED, seed)
}

fn muxed_str(pk: &[u8; 32], id: Option<u64>) -> String {
    match id {
        None => account_id(pk),
        Some(id) => {
            let mut p = pk.to_vec();
            p.extend_from_slice(&id.to_be_bytes());
            strkey_encode(VER_MUXED, &p)
        }
    }
}

/// Adres odbiorcy: G… albo M… (konto z identyfikatorem).
pub fn parse_destination(s: &str) -> Result<([u8; 32], Option<u64>), String> {
    let s = s.trim();
    if s.starts_with('M') {
        let v = strkey_decode(VER_MUXED, s, 40)?;
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&v[..32]);
        let id = u64::from_be_bytes(v[32..40].try_into().unwrap());
        Ok((pk, Some(id)))
    } else {
        Ok((parse_account(s)?, None))
    }
}

// ---------------- XDR ----------------

#[derive(Default)]
pub struct W(pub Vec<u8>);
impl W {
    pub(crate) fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    pub(crate) fn i32(&mut self, v: i32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    pub(crate) fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    pub(crate) fn i64(&mut self, v: i64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    pub(crate) fn fixed(&mut self, b: &[u8]) {
        self.0.extend_from_slice(b);
        let pad = (4 - b.len() % 4) % 4;
        self.0.extend(std::iter::repeat_n(0u8, pad));
    }
    pub(crate) fn var(&mut self, b: &[u8]) {
        self.u32(b.len() as u32);
        self.fixed(b);
    }
    pub(crate) fn account(&mut self, pk: &[u8; 32]) {
        self.i32(0); // PUBLIC_KEY_TYPE_ED25519
        self.fixed(pk);
    }
    pub(crate) fn muxed(&mut self, pk: &[u8; 32], id: Option<u64>) {
        match id {
            None => {
                self.i32(0); // KEY_TYPE_ED25519
                self.fixed(pk);
            }
            Some(id) => {
                self.i32(0x100); // KEY_TYPE_MUXED_ED25519
                self.u64(id);
                self.fixed(pk);
            }
        }
    }
    pub(crate) fn asset(&mut self, a: &Asset) {
        match a {
            Asset::Native => self.i32(0),
            Asset::Credit { code, issuer } => {
                let c = code.as_bytes();
                if c.len() <= 4 {
                    self.i32(1);
                    let mut b = [0u8; 4];
                    b[..c.len()].copy_from_slice(c);
                    self.fixed(&b);
                } else {
                    self.i32(2);
                    let mut b = [0u8; 12];
                    b[..c.len()].copy_from_slice(c);
                    self.fixed(&b);
                }
                self.account(issuer);
            }
        }
    }
}

pub struct Rd<'a> {
    b: &'a [u8],
    pub p: usize,
}
type RR<T> = Result<T, String>;
impl<'a> Rd<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Rd { b, p: 0 }
    }
    fn take(&mut self, n: usize) -> RR<&'a [u8]> {
        if self.p + n > self.b.len() {
            return Err("XDR: dane urwane".into());
        }
        let s = &self.b[self.p..self.p + n];
        self.p += n;
        Ok(s)
    }
    fn u32(&mut self) -> RR<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn i32(&mut self) -> RR<i32> {
        Ok(self.u32()? as i32)
    }
    fn u64(&mut self) -> RR<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn i64(&mut self) -> RR<i64> {
        Ok(self.u64()? as i64)
    }
    fn bool(&mut self) -> RR<bool> {
        match self.u32()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err("XDR: zła wartość logiczna".into()),
        }
    }
    fn fixed(&mut self, n: usize) -> RR<&'a [u8]> {
        let s = self.take(n)?;
        let pad = (4 - n % 4) % 4;
        let pd = self.take(pad)?;
        if pd.iter().any(|x| *x != 0) {
            return Err("XDR: niezerowe dopełnienie".into());
        }
        Ok(s)
    }
    fn var(&mut self, max: usize) -> RR<&'a [u8]> {
        let n = self.u32()? as usize;
        if n > max {
            return Err("XDR: zbyt długie pole".into());
        }
        self.fixed(n)
    }
    fn k32(&mut self) -> RR<[u8; 32]> {
        Ok(self.fixed(32)?.try_into().unwrap())
    }
    fn account(&mut self) -> RR<[u8; 32]> {
        if self.i32()? != 0 {
            return Err("XDR: nieznany typ klucza".into());
        }
        self.k32()
    }
    fn muxed(&mut self) -> RR<([u8; 32], Option<u64>)> {
        match self.i32()? {
            0 => Ok((self.k32()?, None)),
            0x100 => {
                let id = self.u64()?;
                Ok((self.k32()?, Some(id)))
            }
            _ => Err("XDR: nieznany typ konta".into()),
        }
    }
    fn asset(&mut self) -> RR<Asset> {
        match self.i32()? {
            0 => Ok(Asset::Native),
            t @ (1 | 2) => {
                let n = if t == 1 { 4 } else { 12 };
                let raw = self.fixed(n)?;
                let code = String::from_utf8_lossy(raw).trim_end_matches('\0').to_string();
                Ok(Asset::Credit { code, issuer: self.account()? })
            }
            _ => Err("XDR: nieznany typ aktywa".into()),
        }
    }
    fn opt<T>(&mut self, f: impl FnOnce(&mut Self) -> RR<T>) -> RR<Option<T>> {
        if self.bool()? {
            Ok(Some(f(self)?))
        } else {
            Ok(None)
        }
    }
    fn signer_key(&mut self) -> RR<(u32, [u8; 32])> {
        let t = self.i32()? as u32;
        let k = self.k32()?;
        if t == 3 {
            self.var(64)?;
        } else if t > 3 {
            return Err("XDR: nieznany typ sygnatariusza".into());
        }
        Ok((t, k))
    }
    fn price(&mut self) -> RR<(i32, i32)> {
        Ok((self.i32()?, self.i32()?))
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Asset {
    Native,
    Credit { code: String, issuer: [u8; 32] },
}
impl Asset {
    pub fn label(&self) -> String {
        match self {
            Asset::Native => "XLM".into(),
            Asset::Credit { code, .. } => code.clone(),
        }
    }
    pub fn disp(&self) -> String {
        match self {
            Asset::Native => "XLM".into(),
            Asset::Credit { code, issuer } => format!("{code} ({})", short(issuer)),
        }
    }
    pub fn parse(code: &str, issuer: &str) -> Result<Asset, String> {
        if code.is_empty() || code.eq_ignore_ascii_case("native") {
            return Ok(Asset::Native);
        }
        if code.len() > 12 || !code.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err("Kod tokenu Stellar: 1–12 znaków A–Z/0–9".into());
        }
        Ok(Asset::Credit { code: code.to_string(), issuer: parse_account(issuer)? })
    }
}

// ---------------- budowa transakcji ----------------

pub enum Memo {
    None,
    Text(String),
    Id(u64),
}

pub enum Op {
    CreateAccount { dest: [u8; 32], amount: i64 },
    Payment { dest: [u8; 32], mux: Option<u64>, asset: Asset, amount: i64 },
    ChangeTrust { asset: Asset, limit: i64 },
    /// rotacja: dodanie sygnatariusza i wyłączenie klucza głównego
    Rotate { signer: [u8; 32], master_weight: u32 },
}

pub struct TxSpec {
    pub source: [u8; 32],
    pub fee: u32,
    pub seq: i64,
    pub max_time: u64,
    pub memo: Memo,
    pub ops: Vec<Op>,
}

pub fn encode_tx(t: &TxSpec) -> Vec<u8> {
    let mut w = W::default();
    w.muxed(&t.source, None);
    w.u32(t.fee);
    w.i64(t.seq);
    w.i32(1); // PRECOND_TIME
    w.u64(0);
    w.u64(t.max_time);
    match &t.memo {
        Memo::None => w.i32(0),
        Memo::Text(s) => {
            w.i32(1);
            w.var(s.as_bytes());
        }
        Memo::Id(i) => {
            w.i32(2);
            w.u64(*i);
        }
    }
    w.u32(t.ops.len() as u32);
    for op in &t.ops {
        w.u32(0); // brak źródła operacji
        match op {
            Op::CreateAccount { dest, amount } => {
                w.i32(0);
                w.account(dest);
                w.i64(*amount);
            }
            Op::Payment { dest, mux, asset, amount } => {
                w.i32(1);
                w.muxed(dest, *mux);
                w.asset(asset);
                w.i64(*amount);
            }
            Op::ChangeTrust { asset, limit } => {
                w.i32(6);
                w.asset(asset); // ChangeTrustAsset dla aktywów klasycznych ma ten sam zapis
                w.i64(*limit);
            }
            Op::Rotate { signer, master_weight } => {
                w.i32(5);
                w.u32(0); // inflationDest
                w.u32(0); // clearFlags
                w.u32(0); // setFlags
                w.u32(1);
                w.u32(*master_weight);
                for th in [1u32, 1, 1] {
                    w.u32(1);
                    w.u32(th);
                }
                w.u32(0); // homeDomain
                w.u32(1);
                w.i32(0); // SIGNER_KEY_TYPE_ED25519
                w.fixed(signer);
                w.u32(1); // waga
            }
        }
    }
    w.i32(0); // ext
    w.0
}

/// Skrót do podpisu: sha256(networkId ‖ ENVELOPE_TYPE_TX ‖ tx).
pub fn signature_base(tx_xdr: &[u8]) -> [u8; 32] {
    sha256(&[&network_id(), &2u32.to_be_bytes(), tx_xdr])
}

#[allow(dead_code)]
pub fn tx_hash_hex(tx_xdr: &[u8]) -> String {
    super::keys::hex(&signature_base(tx_xdr))
}

/// Koperta z podpisami (istniejące podpisy z koperty dAppa są zachowane).
pub fn envelope(tx_xdr: &[u8], existing: &[Vec<u8>], seed: &[u8]) -> Vec<u8> {
    let pk = ed25519_public(seed);
    let sig = ed25519_sign(seed, &signature_base(tx_xdr));
    let mut w = W::default();
    w.i32(2);
    w.0.extend_from_slice(tx_xdr);
    w.u32(existing.len() as u32 + 1);
    for e in existing {
        w.0.extend_from_slice(e);
    }
    w.fixed(&pk[28..32]);
    w.var(&sig);
    w.0
}

// ---------------- przegląd koperty od dAppa ----------------

#[allow(dead_code)]
pub struct Parsed {
    pub tx: Vec<u8>,
    pub sigs: Vec<Vec<u8>>,
    pub source: [u8; 32],
    pub fee: u32,
    pub review: Review,
}

fn amt(v: i64) -> String {
    super::fmt_units(v.max(0) as u128, DECIMALS)
}

fn short(pk: &[u8; 32]) -> String {
    let s = account_id(pk);
    format!("{}…{}", &s[..6], &s[s.len() - 4..])
}

fn decode_claim_predicate(r: &mut Rd, depth: u32) -> RR<()> {
    if depth > 4 {
        return Err("XDR: zbyt głęboki warunek".into());
    }
    match r.i32()? {
        0 => Ok(()),
        1 | 2 => {
            let n = r.u32()?;
            if n > 2 {
                return Err("XDR".into());
            }
            for _ in 0..n {
                decode_claim_predicate(r, depth + 1)?;
            }
            Ok(())
        }
        3 => {
            if r.bool()? {
                decode_claim_predicate(r, depth + 1)?;
            }
            Ok(())
        }
        4 | 5 => {
            r.i64()?;
            Ok(())
        }
        _ => Err("XDR: nieznany warunek".into()),
    }
}

/// Odczyt podpisów z końca koperty (tylko podpisy 64 B) – potrzebne, gdy w
/// transakcji jest operacja Soroban, której ciała nie dekodujemy w całości.
fn split_trailing_sigs(env: &[u8], start: usize) -> RR<(usize, Vec<Vec<u8>>)> {
    for k in 0..=20usize {
        let tail = 4 + 72 * k;
        if env.len() < start + tail {
            break;
        }
        let at = env.len() - tail;
        let n = u32::from_be_bytes(env[at..at + 4].try_into().unwrap()) as usize;
        if n != k {
            continue;
        }
        let mut sigs = vec![];
        let mut ok = true;
        for i in 0..k {
            let s = at + 4 + 72 * i;
            if u32::from_be_bytes(env[s + 4..s + 8].try_into().unwrap()) != 64 {
                ok = false;
                break;
            }
            sigs.push(env[s..s + 72].to_vec());
        }
        if ok {
            return Ok((at, sigs));
        }
    }
    Err("Nie udało się odczytać podpisów koperty XDR".into())
}

/// Dekoduje kopertę `TransactionEnvelope` (base64) i przygotowuje przegląd.
/// `me` – nasze konto; operacje groźne dla konta są blokowane.
pub fn parse_envelope(b64: &str, me: &[u8; 32]) -> RR<Parsed> {
    let env = BASE64.decode(b64.trim().as_bytes()).map_err(|_| "XDR nie jest poprawnym base64")?;
    if env.len() > 64 * 1024 {
        return Err("Transakcja zbyt duża".into());
    }
    let mut r = Rd::new(&env);
    match r.i32()? {
        2 => {}
        5 => return Err("Transakcje typu fee-bump nie są obsługiwane".into()),
        _ => return Err("Nieobsługiwany typ koperty Stellar".into()),
    }
    let tx_start = r.p;
    let mut rv = Review::default();
    let (src, src_mux) = r.muxed()?;
    let fee = r.u32()?;
    let seq = r.i64()?;
    let _ = seq;
    match r.i32()? {
        0 => {}
        1 => {
            let _min = r.u64()?;
            let max = r.u64()?;
            if max == 0 {
                rv.warnings.push("Transakcja nie ma terminu ważności – może zostać wysłana w dowolnym momencie".into());
            }
        }
        2 => {
            if r.bool()? {
                r.u64()?;
                r.u64()?;
            }
            if r.bool()? {
                r.u32()?;
                r.u32()?;
            }
            if r.bool()? {
                r.i64()?;
            }
            r.u64()?;
            r.u32()?;
            let n = r.u32()?;
            if n > 2 {
                return Err("XDR".into());
            }
            for _ in 0..n {
                r.signer_key()?;
            }
        }
        _ => return Err("XDR: nieznane warunki".into()),
    }
    let memo = match r.i32()? {
        0 => None,
        1 => Some(String::from_utf8_lossy(r.var(28)?).to_string()),
        2 => Some(format!("ID {}", r.u64()?)),
        3 | 4 => Some(format!("hash {}", super::keys::hex(r.fixed(32)?))),
        _ => return Err("XDR: nieznane memo".into()),
    };
    if src != *me {
        rv.warnings.push(format!("Opłatę płaci inne konto ({})", short(&src)));
    }
    let _ = src_mux;
    rv.lines.push(Line::kv("Sieć", "Stellar MainNet"));
    if let Some(m) = memo {
        rv.lines.push(Line::kv("Memo", &m));
    }
    let nops = r.u32()?;
    if nops == 0 || nops > 100 {
        return Err("XDR: zła liczba operacji".into());
    }
    let mut opaque_tail = false;
    for i in 0..nops {
        let op_src = r.opt(|r| r.muxed())?;
        let acct = op_src.map(|x| x.0).unwrap_or(src);
        let mine = acct == *me;
        let from = if mine { String::new() } else { format!(" (konto {})", short(&acct)) };
        let ty = r.i32()?;
        let n = i + 1;
        match ty {
            0 => {
                let d = r.account()?;
                let a = r.i64()?;
                rv.lines.push(Line::op(n, &format!("Utworzenie konta {} z {} XLM{from}", short(&d), amt(a))));
                if mine {
                    rv.add_out("XLM", a as u128, DECIMALS);
                }
            }
            1 => {
                let (d, id) = r.muxed()?;
                let a = r.asset()?;
                let v = r.i64()?;
                rv.lines.push(Line::op(n, &format!("Przelew {} {} → {}{from}", amt(v), a.label(), muxed_str(&d, id))));
                if mine && d != *me {
                    rv.add_out(&a.disp(), v as u128, DECIMALS);
                }
            }
            2 | 13 => {
                let sa = r.asset()?;
                let s_amt = r.i64()?;
                let (d, id) = r.muxed()?;
                let da = r.asset()?;
                let d_amt = r.i64()?;
                let np = r.u32()?;
                if np > 5 {
                    return Err("XDR".into());
                }
                for _ in 0..np {
                    r.asset()?;
                }
                let to = if d == *me { "na Twoje konto".to_string() } else { format!("→ {}", muxed_str(&d, id)) };
                let txt = if ty == 2 {
                    format!("Wymiana: maks. {} {} za {} {} {to}{from}", amt(s_amt), sa.label(), amt(d_amt), da.label())
                } else {
                    format!("Wymiana: {} {} za min. {} {} {to}{from}", amt(s_amt), sa.label(), amt(d_amt), da.label())
                };
                rv.lines.push(Line::op(n, &txt));
                if mine {
                    rv.add_out(&sa.disp(), s_amt as u128, DECIMALS);
                }
            }
            3 | 4 | 12 => {
                let sell = r.asset()?;
                let buy = r.asset()?;
                let a = r.i64()?;
                let (pn, pd) = r.price()?;
                if ty != 4 {
                    r.i64()?;
                }
                let price = if pd != 0 { pn as f64 / pd as f64 } else { 0.0 };
                let txt = if ty == 12 {
                    format!("Zlecenie kupna {} {} za {} (cena {price:.7}){from}", amt(a), buy.label(), sell.label())
                } else {
                    format!("Zlecenie sprzedaży {} {} za {} (cena {price:.7}){from}", amt(a), sell.label(), buy.label())
                };
                rv.lines.push(Line::op(n, &txt));
                if mine && ty != 12 {
                    rv.add_out(&sell.disp(), a as u128, DECIMALS);
                }
            }
            5 => {
                let infl = r.opt(|r| r.account())?;
                let clear = r.opt(|r| r.u32())?;
                let set = r.opt(|r| r.u32())?;
                let mw = r.opt(|r| r.u32())?;
                let lo = r.opt(|r| r.u32())?;
                let me_ = r.opt(|r| r.u32())?;
                let hi = r.opt(|r| r.u32())?;
                let hd = r.opt(|r| r.var(32).map(|b| String::from_utf8_lossy(b).to_string()))?;
                let sg = r.opt(|r| {
                    let k = r.signer_key()?;
                    let w = r.u32()?;
                    Ok((k, w))
                })?;
                let dangerous = mw.is_some() || lo.is_some() || me_.is_some() || hi.is_some() || sg.is_some() || set.is_some() || clear.is_some();
                rv.lines.push(Line::op(n, &format!("Zmiana ustawień konta{from}")));
                if dangerous && mine {
                    rv.blockers.push("dApp próbuje zmienić klucze, progi lub flagi Twojego konta – zablokowano".into());
                } else if let Some(d) = hd {
                    rv.lines.push(Line::kv("Domena", &d));
                }
                let _ = infl;
            }
            6 => {
                let t = r.i32()?;
                let label = match t {
                    0 => return Err("XDR: zaufanie do XLM jest niemożliwe".into()),
                    1 | 2 => {
                        let raw = r.fixed(if t == 1 { 4 } else { 12 })?;
                        let code = String::from_utf8_lossy(raw).trim_end_matches('\0').to_string();
                        let iss = r.account()?;
                        format!("{code} ({})", short(&iss))
                    }
                    3 => {
                        if r.i32()? != 0 {
                            return Err("XDR".into());
                        }
                        let a = r.asset()?;
                        let b = r.asset()?;
                        r.i32()?;
                        format!("udziały puli {}/{}", a.label(), b.label())
                    }
                    _ => return Err("XDR".into()),
                };
                let lim = r.i64()?;
                if lim == 0 {
                    rv.lines.push(Line::op(n, &format!("Usunięcie linii zaufania: {label}{from}")));
                } else {
                    rv.lines.push(Line::op(n, &format!("Linia zaufania: {label}{from}")));
                }
            }
            8 => {
                let (d, id) = r.muxed()?;
                rv.lines.push(Line::op(n, &format!("Scalenie konta z {}{from}", muxed_str(&d, id))));
                if mine {
                    rv.blockers.push("dApp próbuje zamknąć Twoje konto i przenieść całe saldo – zablokowano".into());
                }
            }
            10 => {
                let name = String::from_utf8_lossy(r.var(64)?).to_string();
                r.opt(|r| r.var(64).map(|_| ()))?;
                rv.lines.push(Line::op(n, &format!("Wpis danych „{name}”{from}")));
            }
            11 => {
                r.i64()?;
                rv.lines.push(Line::op(n, &format!("Przesunięcie numeru sekwencji{from}")));
                if mine {
                    rv.warnings.push("Przesunięcie sekwencji unieważnia wcześniej podpisane transakcje".into());
                }
            }
            14 => {
                let a = r.asset()?;
                let v = r.i64()?;
                let nc = r.u32()?;
                if nc > 10 {
                    return Err("XDR".into());
                }
                for _ in 0..nc {
                    if r.i32()? != 0 {
                        return Err("XDR".into());
                    }
                    r.account()?;
                    decode_claim_predicate(&mut r, 0)?;
                }
                rv.lines.push(Line::op(n, &format!("Saldo do odebrania: {} {}{from}", amt(v), a.label())));
                if mine {
                    rv.add_out(&a.disp(), v as u128, DECIMALS);
                }
            }
            15 => {
                if r.i32()? != 0 {
                    return Err("XDR".into());
                }
                r.fixed(32)?;
                rv.lines.push(Line::op(n, &format!("Odebranie salda{from}")));
            }
            16 => {
                let a = r.account()?;
                rv.lines.push(Line::op(n, &format!("Sponsorowanie rezerw dla {}{from}", short(&a))));
            }
            17 => rv.lines.push(Line::op(n, &format!("Koniec sponsorowania{from}"))),
            22 => {
                r.fixed(32)?;
                let a = r.i64()?;
                let b = r.i64()?;
                r.price()?;
                r.price()?;
                rv.lines.push(Line::op(n, &format!("Wpłata do puli płynności (maks. {} / {}){from}", amt(a), amt(b))));
            }
            23 => {
                r.fixed(32)?;
                let a = r.i64()?;
                r.i64()?;
                r.i64()?;
                rv.lines.push(Line::op(n, &format!("Wypłata z puli płynności ({} udziałów){from}", amt(a))));
            }
            24 => {
                // HostFunction: INVOKE_CONTRACT -> InvokeContractArgs{SCAddress, SCSymbol, SCVal args<>}
                let hf = r.i32()?;
                if hf == 0 {
                    let at = r.i32()?;
                    let addr = match at {
                        0 => account_id(&r.account()?),
                        1 => strkey_encode(VER_CONTRACT, &r.k32()?),
                        _ => "?".into(),
                    };
                    let func = if at <= 1 { String::from_utf8_lossy(r.var(32)?).to_string() } else { "?".into() };
                    rv.lines.push(Line::op(n, &format!("Wywołanie kontraktu Soroban {}…{} – funkcja „{func}”", &addr[..6], &addr[addr.len() - 4..])));
                    rv.lines.push(Line::kv("Kontrakt", &addr));
                } else {
                    rv.lines.push(Line::op(n, "Wdrożenie / utworzenie kontraktu Soroban"));
                }
                rv.warnings.push("Kontrakt Soroban może przenosić Twoje tokeny w ramach autoryzacji tej transakcji – podpisuj tylko na stronach, którym ufasz".into());
                opaque_tail = true;
                break;
            }
            25 | 26 => {
                rv.lines.push(Line::op(n, if ty == 25 { "Przedłużenie życia danych kontraktu" } else { "Przywrócenie danych kontraktu" }));
                opaque_tail = true;
                break;
            }
            7 | 9 | 18 | 19 | 20 | 21 => {
                rv.blockers.push(format!("Operacja typu {ty} (administracyjna/emitenta) nie jest obsługiwana – zablokowano"));
                opaque_tail = true;
                break;
            }
            _ => return Err(format!("Nieznana operacja Stellar ({ty})")),
        }
    }
    let (tx_end, sigs) = if opaque_tail {
        split_trailing_sigs(&env, r.p)?
    } else {
        // ext transakcji (0 – brak danych Soroban)
        match r.i32()? {
            0 => {}
            _ => return Err("XDR: nieoczekiwane rozszerzenie".into()),
        }
        let end = r.p;
        let n = r.u32()? as usize;
        if n > 20 {
            return Err("XDR".into());
        }
        let mut sigs = vec![];
        for _ in 0..n {
            let s = r.p;
            r.fixed(4)?;
            r.var(64)?;
            sigs.push(env[s..r.p].to_vec());
        }
        if r.p != env.len() {
            return Err("XDR: nadmiarowe dane".into());
        }
        (end, sigs)
    };
    let tx = env[tx_start..tx_end].to_vec();
    rv.fees = format!("{} XLM (maks.)", amt(fee as i64));
    rv.finalize();
    if fee as u64 > 10_000_000 * 10 {
        rv.blockers.push("Maksymalna opłata przekracza 10 XLM – zablokowano".into());
    } else if fee > 10_000_000 {
        rv.warnings.push("Wysoka maksymalna opłata (ponad 1 XLM)".into());
    }
    Ok(Parsed { tx, sigs, source: src, fee, review: rv })
}

/// SEP-53: podpis wiadomości = Ed25519(sha256("Stellar Signed Message:\n" ‖ msg)).
pub fn sign_message(seed: &[u8], msg: &[u8]) -> [u8; 64] {
    let h = sha256(&[b"Stellar Signed Message:\n", msg]);
    ed25519_sign(seed, &h)
}

// ---------------- Horizon ----------------

fn bases(net: &Net) -> Vec<String> {
    if !net.settings.horizon_url.is_empty() {
        vec![net.settings.horizon_url.trim_end_matches('/').to_string()]
    } else {
        HORIZON.iter().map(|s| s.to_string()).collect()
    }
}

pub async fn get(net: &Net, path: &str) -> RR<Option<Value>> {
    let mut last = "Brak połączenia z siecią Stellar".to_string();
    for b in bases(net) {
        match net.http("GET", &format!("{b}{path}"), &[("Accept", "application/json")], None).await {
            Ok((404, _)) => return Ok(None),
            Ok((st, body)) if (200..300).contains(&st) => {
                return serde_json::from_slice(&body).map(Some).map_err(|_| "Horizon: zła odpowiedź".into());
            }
            Ok((st, _)) => last = format!("Horizon zwrócił {st}"),
            Err(e) => last = e,
        }
    }
    Err(last)
}

pub async fn account(net: &Net, addr: &str) -> RR<Option<Value>> {
    get(net, &format!("/accounts/{addr}")).await
}

pub async fn base_fee(net: &Net) -> u32 {
    match get(net, "/fee_stats").await {
        Ok(Some(v)) => {
            let base: u32 = v["last_ledger_base_fee"].as_str().and_then(|s| s.parse().ok()).unwrap_or(100);
            let p70: u32 = v["fee_charged"]["p70"].as_str().and_then(|s| s.parse().ok()).unwrap_or(base);
            p70.clamp(base.max(100), 20_000)
        }
        _ => 1000,
    }
}

pub async fn base_reserve(net: &Net) -> u64 {
    match get(net, "/ledgers?order=desc&limit=1").await {
        Ok(Some(v)) => v["_embedded"]["records"][0]["base_reserve_in_stroops"].as_u64().unwrap_or(5_000_000),
        _ => 5_000_000,
    }
}

/// Wysyła kopertę; zwraca hash transakcji.
pub async fn submit(net: &Net, env: &[u8]) -> RR<String> {
    let body = format!("tx={}", urlencode(&BASE64.encode(env)));
    let mut last = "Brak połączenia z siecią Stellar".to_string();
    for b in bases(net) {
        match net
            .http("POST", &format!("{b}/transactions"), &[("Content-Type", "application/x-www-form-urlencoded"), ("Accept", "application/json")], Some(body.clone().into_bytes()))
            .await
        {
            Ok((st, resp)) => {
                let v: Value = serde_json::from_slice(&resp).unwrap_or(Value::Null);
                if (200..300).contains(&st) && v["successful"].as_bool().unwrap_or(true) {
                    return Ok(v["hash"].as_str().unwrap_or("").to_string());
                }
                if st == 504 {
                    // Horizon nie doczekał się zamknięcia ledgera – transakcja mogła przejść
                    return Err("Sieć Stellar nie potwierdziła transakcji w czasie – sprawdź historię za chwilę".into());
                }
                let codes = &v["extras"]["result_codes"];
                let msg = if codes.is_null() { v["title"].as_str().unwrap_or("błąd").to_string() } else { describe_codes(codes) };
                return Err(format!("Sieć Stellar odrzuciła transakcję: {msg}"));
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

fn describe_codes(c: &Value) -> String {
    let tx = c["transaction"].as_str().unwrap_or("");
    let ops: Vec<&str> = c["operations"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_default();
    let known = |s: &str| -> Option<&'static str> {
        Some(match s {
            "tx_bad_seq" => "nieaktualny numer sekwencji – spróbuj ponownie",
            "tx_insufficient_fee" => "za niska opłata",
            "tx_insufficient_balance" => "za mało XLM ponad rezerwę",
            "tx_bad_auth" => "brak wymaganych podpisów",
            "tx_too_late" => "transakcja wygasła",
            "op_underfunded" => "za mało środków",
            "op_no_trust" => "odbiorca nie ma linii zaufania do tego tokenu",
            "op_no_destination" => "konto odbiorcy nie istnieje",
            "op_low_reserve" => "za mało XLM na rezerwę",
            "op_line_full" => "przekroczony limit linii zaufania odbiorcy",
            "op_not_authorized" => "emitent nie autoryzował tej linii zaufania",
            "op_invalid_limit" => "nie można usunąć linii z niezerowym saldem",
            _ => return None,
        })
    };
    for o in &ops {
        if let Some(k) = known(o) {
            return k.into();
        }
    }
    known(tx).map(|s| s.to_string()).unwrap_or_else(|| format!("{tx} {}", ops.join(",")))
}

fn urlencode(s: &str) -> String {
    let mut o = String::with_capacity(s.len() * 3 / 2);
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => o.push(b as char),
            _ => o.push_str(&format!("%{b:02X}")),
        }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strkey_roundtrip() {
        let pk = [7u8; 32];
        let s = account_id(&pk);
        assert!(s.starts_with('G') && s.len() == 56);
        assert_eq!(parse_account(&s).unwrap(), pk);
        let mut bad = s.clone().into_bytes();
        bad[10] = if bad[10] == b'A' { b'B' } else { b'A' };
        assert!(parse_account(std::str::from_utf8(&bad).unwrap()).is_err());
    }

    /// Koperty zbudowane przez @stellar/stellar-sdk 17 (tests/data/xlm_dapp_envelopes.json).
    #[test]
    fn dapp_envelopes_from_sdk() {
        let v: serde_json::Value = serde_json::from_str(include_str!("../../tests/data/xlm_dapp_envelopes.json")).unwrap();
        let me = parse_account(v["account"].as_str().unwrap()).unwrap();
        // Soroban: granica transakcji z podpisów na końcu, kontrakt i funkcja odczytane
        let p = parse_envelope(v["soroban_unsigned"].as_str().unwrap(), &me).unwrap();
        assert_eq!(super::super::keys::hex(&signature_base(&p.tx)), v["soroban_hash"].as_str().unwrap());
        assert!(p.sigs.is_empty());
        assert!(p.review.blockers.is_empty(), "{:?}", p.review.blockers);
        assert!(p.review.lines.iter().any(|l| l.title.contains("swap")));
        assert!(p.review.lines.iter().any(|l| l.title == v["contract"].as_str().unwrap()));
        assert!(!p.review.warnings.is_empty());
        // nasz podpis = podpis SDK (Ed25519 deterministyczny)
        let env = envelope(&p.tx, &p.sigs, &[7u8; 32]);
        assert_eq!(BASE64.encode(&env), v["soroban_signed"].as_str().unwrap());
        let ps = parse_envelope(v["soroban_signed"].as_str().unwrap(), &me).unwrap();
        assert_eq!(ps.sigs.len(), 1);
        assert_eq!(ps.tx, p.tx);
        // klasyczne operacje dAppów
        let c = parse_envelope(v["classic"].as_str().unwrap(), &me).unwrap();
        assert!(c.review.blockers.is_empty(), "{:?}", c.review.blockers);
        assert_eq!(super::super::keys::hex(&signature_base(&c.tx)), v["classic_hash"].as_str().unwrap());
        assert_eq!(c.review.lines.iter().filter(|l| !l.info).count(), 5);
        assert!(c.review.out.iter().any(|(n, a)| n == "XLM" && a == "15"));
        // blokady
        assert!(!parse_envelope(v["merge"].as_str().unwrap(), &me).unwrap().review.blockers.is_empty());
        assert!(!parse_envelope(v["setopt"].as_str().unwrap(), &me).unwrap().review.blockers.is_empty());
    }
}

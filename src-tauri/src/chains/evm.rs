//! XDC Network (EVM, chainId 50): klucze BIP-44, adresy xdc…/0x… (EIP-55), RLP, transakcje
//! EIP-155 i EIP-1559, podpis wiadomości (EIP-191), dane typowane (EIP-712), ABI XRC-20,
//! przegląd transakcji od dAppów, klient JSON-RPC.

use super::keys::{self, bip32_secp256k1, bip39_seed, H};
use super::{Line, Review};
use crate::net::Net;
use crate::secure::SecretBuf;
use serde_json::{json, Value};

pub const CHAIN_ID: u64 = 50;
pub const CAIP2: &str = "eip155:50";
pub const RPC: &[&str] = &["https://rpc.xdc.org", "https://erpc.xinfin.network", "https://rpc.xinfin.network"];
pub const DECIMALS: u32 = 18;
/// SLIP-44 XDC (XDCPay, XDC Web Wallet, Ledger – aplikacja XDC): m/44'/550'/0'/0/0
pub const PATH_XDC: &[u32] = &[44 | H, 550 | H, H, 0, 0];
/// ścieżka Ethereum (MetaMask, Trust, OKX): m/44'/60'/0'/0/0
pub const PATH_ETH: &[u32] = &[44 | H, 60 | H, H, 0, 0];

pub fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    use sha3::Digest;
    let mut h = sha3::Keccak256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

// ---------------- adresy ----------------

pub fn address_of_public(compressed: &[u8]) -> Result<[u8; 20], String> {
    use k256::elliptic_curve::sec1::ToSec1Point;
    let pk = k256::PublicKey::from_sec1_bytes(compressed).map_err(|_| "secp256k1: zły klucz publiczny")?;
    let un = pk.to_sec1_point(false);
    let h = keccak(&[&un.as_bytes()[1..]]);
    Ok(h[12..].try_into().unwrap())
}

/// Zapis EIP-55 (bez prefiksu).
fn checksum_hex(a: &[u8; 20]) -> String {
    let lower = keys::hex(a);
    let h = keccak(&[lower.as_bytes()]);
    lower
        .chars()
        .enumerate()
        .map(|(i, c)| {
            let nib = (h[i / 2] >> (if i % 2 == 0 { 4 } else { 0 })) & 0xf;
            if c.is_ascii_alphabetic() && nib >= 8 { c.to_ascii_uppercase() } else { c }
        })
        .collect()
}

pub fn to_0x(a: &[u8; 20]) -> String {
    format!("0x{}", checksum_hex(a))
}

/// Zapis natywny XDC (prefiks „xdc”).
pub fn to_xdc(a: &[u8; 20]) -> String {
    format!("xdc{}", checksum_hex(a))
}

/// Adres xdc… albo 0x…; przy mieszanej wielkości liter sprawdzana jest suma EIP-55.
pub fn parse_address(s: &str) -> Result<[u8; 20], String> {
    let s = s.trim();
    let hexpart = if s.len() == 42 && (s.starts_with("0x") || s.starts_with("0X")) {
        &s[2..]
    } else if s.len() == 43 && s[..3].eq_ignore_ascii_case("xdc") {
        &s[3..]
    } else {
        return Err("Adres XDC ma postać xdc… albo 0x… (40 znaków szesnastkowych)".into());
    };
    if !hexpart.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("Niepoprawny adres XDC".into());
    }
    let b: [u8; 20] = keys::unhex(hexpart)?.try_into().map_err(|_| "Niepoprawny adres XDC")?;
    let mixed = hexpart.chars().any(|c| c.is_ascii_lowercase()) && hexpart.chars().any(|c| c.is_ascii_uppercase());
    if mixed && checksum_hex(&b) != hexpart {
        return Err("Błędna suma kontrolna adresu (EIP-55) – sprawdź, czy nie ma literówki".into());
    }
    Ok(b)
}

// ---------------- klucze ----------------

pub struct EKey {
    secret: SecretBuf,
    pub public: [u8; 33],
    pub address: [u8; 20],
}

impl EKey {
    pub fn new(secret: SecretBuf) -> Result<EKey, String> {
        let public = keys::secp_public(secret.as_slice())?;
        let address = address_of_public(&public)?;
        Ok(EKey { secret, public, address })
    }
    /// Podpis skrótu 32 B: (r, s, recid) z niskim S.
    pub fn sign_hash(&self, h: &[u8; 32]) -> Result<([u8; 32], [u8; 32], u8), String> {
        use k256::ecdsa::SigningKey;
        let k = SigningKey::from_slice(self.secret.as_slice()).map_err(|_| "secp256k1: zły klucz")?;
        // ecdsa 0.17 dla secp256k1 (NORMALIZE_S = true) sam normalizuje S do niskiej
        // połówki i odwraca bit parzystości Y w RecoveryId – ręczna korekta byłaby podwójna
        let (sig, rid) = k.sign_prehash_recoverable(h);
        let b = sig.to_bytes();
        Ok((b[..32].try_into().unwrap(), b[32..].try_into().unwrap(), rid.to_byte()))
    }
    /// EIP-191 (personal_sign): 65 B r‖s‖v (v = 27/28).
    #[allow(dead_code)]
    pub fn personal_sign(&self, msg: &[u8]) -> Result<Vec<u8>, String> {
        let h = keccak(&[format!("\x19Ethereum Signed Message:\n{}", msg.len()).as_bytes(), msg]);
        self.sig65(&h)
    }
    pub fn sig65(&self, h: &[u8; 32]) -> Result<Vec<u8>, String> {
        let (r, s, v) = self.sign_hash(h)?;
        let mut o = r.to_vec();
        o.extend_from_slice(&s);
        o.push(27 + v);
        Ok(o)
    }
}

pub fn from_bip39(entropy: &[u8], pass: &str, eth_path: bool) -> Result<EKey, String> {
    let seed = bip39_seed(entropy, pass);
    EKey::new(bip32_secp256k1(seed.as_slice(), if eth_path { PATH_ETH } else { PATH_XDC })?)
}

// ---------------- RLP ----------------

pub enum Rlp {
    B(Vec<u8>),
    L(Vec<Rlp>),
}

fn rlp_len(prefix_short: u8, len: usize, out: &mut Vec<u8>) {
    if len <= 55 {
        out.push(prefix_short + len as u8);
    } else {
        let lb: Vec<u8> = (len as u64).to_be_bytes().iter().skip_while(|x| **x == 0).cloned().collect();
        out.push(prefix_short + 55 + lb.len() as u8);
        out.extend(lb);
    }
}

impl Rlp {
    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Rlp::B(b) => {
                if b.len() == 1 && b[0] < 0x80 {
                    out.push(b[0]);
                } else {
                    rlp_len(0x80, b.len(), out);
                    out.extend_from_slice(b);
                }
            }
            Rlp::L(items) => {
                let mut body = vec![];
                for i in items {
                    i.encode(&mut body);
                }
                rlp_len(0xc0, body.len(), out);
                out.extend(body);
            }
        }
    }
    pub fn bytes(&self) -> Vec<u8> {
        let mut o = vec![];
        self.encode(&mut o);
        o
    }
}

fn uint(v: u128) -> Rlp {
    Rlp::B(v.to_be_bytes().iter().skip_while(|x| **x == 0).cloned().collect())
}

// ---------------- transakcje ----------------

#[derive(Clone, Debug)]
pub enum Fee {
    Legacy { gas_price: u128 },
    Eip1559 { max_fee: u128, max_priority: u128 },
}

impl Fee {
    pub fn max_price(&self) -> u128 {
        match self {
            Fee::Legacy { gas_price } => *gas_price,
            Fee::Eip1559 { max_fee, .. } => *max_fee,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Tx {
    pub nonce: u64,
    pub gas: u64,
    pub to: Option<[u8; 20]>,
    pub value: u128,
    pub data: Vec<u8>,
    pub fee: Fee,
}

impl Tx {
    fn to_rlp(&self) -> Rlp {
        Rlp::B(self.to.map(|a| a.to_vec()).unwrap_or_default())
    }
    fn fields(&self, sig: Option<(u128, &[u8; 32], &[u8; 32])>) -> Vec<u8> {
        match &self.fee {
            Fee::Legacy { gas_price } => {
                let (v, r, s) = match sig {
                    Some((v, r, s)) => (uint(v), strip(r), strip(s)),
                    None => (uint(CHAIN_ID as u128), Rlp::B(vec![]), Rlp::B(vec![])),
                };
                Rlp::L(vec![uint(self.nonce as u128), uint(*gas_price), uint(self.gas as u128), self.to_rlp(), uint(self.value), Rlp::B(self.data.clone()), v, r, s]).bytes()
            }
            Fee::Eip1559 { max_fee, max_priority } => {
                let mut items = vec![
                    uint(CHAIN_ID as u128),
                    uint(self.nonce as u128),
                    uint(*max_priority),
                    uint(*max_fee),
                    uint(self.gas as u128),
                    self.to_rlp(),
                    uint(self.value),
                    Rlp::B(self.data.clone()),
                    Rlp::L(vec![]),
                ];
                if let Some((v, r, s)) = sig {
                    items.push(uint(v));
                    items.push(strip(r));
                    items.push(strip(s));
                }
                let mut o = vec![0x02];
                o.extend(Rlp::L(items).bytes());
                o
            }
        }
    }
    pub fn signing_hash(&self) -> [u8; 32] {
        keccak(&[&self.fields(None)])
    }
    /// Podpisana transakcja (surowe bajty) i jej hash.
    pub fn sign(&self, k: &EKey) -> Result<(Vec<u8>, [u8; 32]), String> {
        let (r, s, rid) = k.sign_hash(&self.signing_hash())?;
        let v = match self.fee {
            Fee::Legacy { .. } => rid as u128 + 35 + 2 * CHAIN_ID as u128,
            Fee::Eip1559 { .. } => rid as u128,
        };
        let raw = self.fields(Some((v, &r, &s)));
        let h = keccak(&[&raw]);
        Ok((raw, h))
    }
}

fn strip(b: &[u8; 32]) -> Rlp {
    Rlp::B(b.iter().skip_while(|x| **x == 0).cloned().collect())
}

// ---------------- liczby 256-bit ----------------

pub fn u256_dec(b: &[u8; 32]) -> String {
    let mut n = *b;
    if n.iter().all(|x| *x == 0) {
        return "0".into();
    }
    let mut digits = vec![];
    while n.iter().any(|x| *x != 0) {
        let mut rem: u32 = 0;
        for x in n.iter_mut() {
            let cur = (rem << 8) | *x as u32;
            *x = (cur / 10) as u8;
            rem = cur % 10;
        }
        digits.push(b'0' + rem as u8);
    }
    digits.reverse();
    String::from_utf8(digits).unwrap()
}

pub fn u256_fmt(b: &[u8; 32], dec: u32) -> String {
    let s = u256_dec(b);
    if dec == 0 {
        return s;
    }
    let d = dec as usize;
    let s = if s.len() <= d { format!("{}{s}", "0".repeat(d + 1 - s.len())) } else { s };
    let (i, f) = s.split_at(s.len() - d);
    let f = f.trim_end_matches('0');
    if f.is_empty() { i.to_string() } else { format!("{i}.{f}") }
}

pub fn u256_from_u128(v: u128) -> [u8; 32] {
    let mut o = [0u8; 32];
    o[16..].copy_from_slice(&v.to_be_bytes());
    o
}

pub fn u256_to_u128(b: &[u8; 32]) -> Option<u128> {
    if b[..16].iter().any(|x| *x != 0) {
        None
    } else {
        Some(u128::from_be_bytes(b[16..].try_into().unwrap()))
    }
}

/// Liczba dziesiętna albo 0x… -> 256 bit.
pub fn parse_u256(s: &str) -> Result<[u8; 32], String> {
    let s = s.trim();
    let mut o = [0u8; 32];
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        if h.len() > 64 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("Zła liczba szesnastkowa".into());
        }
        let padded = format!("{h:0>64}");
        o.copy_from_slice(&keys::unhex(&padded)?);
        return Ok(o);
    }
    if s.is_empty() || !s.chars().all(|c| c.is_ascii_digit()) {
        return Err("Zła liczba".into());
    }
    for ch in s.bytes() {
        let mut carry = (ch - b'0') as u32;
        for x in o.iter_mut().rev() {
            let cur = *x as u32 * 10 + carry;
            *x = cur as u8;
            carry = cur >> 8;
        }
        if carry != 0 {
            return Err("Liczba przekracza 256 bitów".into());
        }
    }
    Ok(o)
}

pub fn hex_u128(v: &Value) -> Result<u128, String> {
    match v {
        Value::String(s) => {
            let b = parse_u256(s)?;
            u256_to_u128(&b).ok_or_else(|| "Wartość zbyt duża".into())
        }
        Value::Number(n) => n.as_u64().map(|x| x as u128).ok_or_else(|| "Zła liczba".into()),
        Value::Null => Ok(0),
        _ => Err("Zła liczba".into()),
    }
}

pub fn qty(v: u128) -> String {
    format!("0x{v:x}")
}

// ---------------- ABI (XRC-20 / ERC-20) ----------------

pub const SEL_TRANSFER: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];
pub const SEL_APPROVE: [u8; 4] = [0x09, 0x5e, 0xa7, 0xb3];
pub const SEL_TRANSFER_FROM: [u8; 4] = [0x23, 0xb8, 0x72, 0xdd];
pub const SEL_SET_APPROVAL_ALL: [u8; 4] = [0xa2, 0x2c, 0xb4, 0x65];
pub const SEL_INCREASE_ALLOWANCE: [u8; 4] = [0x39, 0x50, 0x93, 0x51];

pub fn call_transfer(to: &[u8; 20], amount: &[u8; 32]) -> Vec<u8> {
    let mut d = SEL_TRANSFER.to_vec();
    d.extend_from_slice(&[0u8; 12]);
    d.extend_from_slice(to);
    d.extend_from_slice(amount);
    d
}

// ---------------- ABI (krotki z polami dynamicznymi) ----------------

/// Wartość ABI: słowo statyczne, `bytes` (dynamiczne) albo krotka.
#[derive(Clone, Debug)]
pub enum Abi {
    W([u8; 32]),
    B(Vec<u8>),
    T(Vec<Abi>),
}

pub fn abi_u(v: u128) -> Abi {
    Abi::W(u256_from_u128(v))
}
pub fn abi_addr(a: &[u8; 20]) -> Abi {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a);
    Abi::W(w)
}

fn abi_dyn(a: &Abi) -> bool {
    match a {
        Abi::W(_) => false,
        Abi::B(_) => true,
        Abi::T(xs) => xs.iter().any(abi_dyn),
    }
}

fn abi_head_len(a: &Abi) -> usize {
    match a {
        _ if abi_dyn(a) => 32,
        Abi::T(xs) => xs.iter().map(abi_head_len).sum(),
        _ => 32,
    }
}

fn abi_static(a: &Abi, out: &mut Vec<u8>) {
    match a {
        Abi::W(w) => out.extend_from_slice(w),
        Abi::T(xs) => xs.iter().for_each(|x| abi_static(x, out)),
        Abi::B(_) => unreachable!(),
    }
}

/// Kodowanie listy argumentów (krotki) wg specyfikacji ABI Solidity.
pub fn abi_encode(items: &[Abi]) -> Vec<u8> {
    let head_len: usize = items.iter().map(abi_head_len).sum();
    let mut head = Vec::with_capacity(head_len);
    let mut tail = Vec::new();
    for a in items {
        if abi_dyn(a) {
            head.extend_from_slice(&u256_from_u128((head_len + tail.len()) as u128));
            match a {
                Abi::B(b) => {
                    tail.extend_from_slice(&u256_from_u128(b.len() as u128));
                    tail.extend_from_slice(b);
                    tail.extend(std::iter::repeat(0u8).take((32 - b.len() % 32) % 32));
                }
                Abi::T(xs) => tail.extend(abi_encode(xs)),
                Abi::W(_) => unreachable!(),
            }
        } else {
            abi_static(a, &mut head);
        }
    }
    head.extend(tail);
    head
}

pub fn selector(sig: &str) -> [u8; 4] {
    keccak(&[sig.as_bytes()])[..4].try_into().unwrap()
}

pub fn abi_call(sig: &str, items: &[Abi]) -> Vec<u8> {
    let mut v = selector(sig).to_vec();
    v.extend(abi_encode(items));
    v
}

/// i-te słowo wyniku jako u128 (None, gdy nie mieści się w u128).
pub fn ret_u128(data: &[u8], i: usize) -> Option<u128> {
    word(data, i).and_then(|w| u256_to_u128(&w))
}

pub fn ret_word(data: &[u8], i: usize) -> Option<[u8; 32]> {
    word(data, i)
}

fn word(data: &[u8], i: usize) -> Option<[u8; 32]> {
    data.get(4 + 32 * i..4 + 32 * (i + 1)).map(|w| w.try_into().unwrap())
}

fn word_addr(w: &[u8; 32]) -> Option<[u8; 20]> {
    if w[..12].iter().all(|x| *x == 0) {
        Some(w[12..].try_into().unwrap())
    } else {
        None
    }
}

/// Wynik eth_call z `string` (ABI) albo `bytes32`.
pub fn abi_string(b: &[u8]) -> Option<String> {
    if b.len() >= 64 {
        let off = u256_to_u128(&b[..32].try_into().ok()?)? as usize;
        let len = u256_to_u128(&b.get(off..off + 32)?.try_into().ok()?)? as usize;
        let s = b.get(off + 32..off + 32 + len)?;
        return String::from_utf8(s.to_vec()).ok();
    }
    if b.len() == 32 {
        let t: Vec<u8> = b.iter().take_while(|x| **x != 0).cloned().collect();
        return String::from_utf8(t).ok();
    }
    None
}

// ---------------- przegląd transakcji od dAppa ----------------

pub struct DappTx {
    pub to: Option<[u8; 20]>,
    pub value: u128,
    pub data: Vec<u8>,
    pub gas: Option<u64>,
}

pub fn parse_dapp_tx(p: &Value, me: &[u8; 20]) -> Result<DappTx, String> {
    let from = p.get("from").and_then(|x| x.as_str()).ok_or("Brak pola from")?;
    if parse_address(from)? != *me {
        return Err("Pole from nie wskazuje udostępnionego konta".into());
    }
    if let Some(c) = p.get("chainId") {
        if hex_u128(c)? != CHAIN_ID as u128 {
            return Err("Transakcja dla innej sieci niż XDC (chainId 50)".into());
        }
    }
    if p.get("authorizationList").is_some() || p.get("type").and_then(|t| t.as_str()).map(|t| t == "0x4" || t == "0x04").unwrap_or(false) {
        return Err("Transakcje EIP-7702 (delegowanie kodu konta) są blokowane".into());
    }
    let to = match p.get("to").and_then(|x| x.as_str()) {
        Some(t) if !t.is_empty() => Some(parse_address(t)?),
        _ => None,
    };
    let data_s = p.get("data").or(p.get("input")).and_then(|x| x.as_str()).unwrap_or("0x");
    let data = keys::unhex(data_s.trim_start_matches("0x"))?;
    let gas = match p.get("gas").or(p.get("gasLimit")) {
        Some(g) => Some(u64::try_from(hex_u128(g)?).map_err(|_| "gas")?),
        None => None,
    };
    Ok(DappTx { to, value: hex_u128(p.get("value").unwrap_or(&Value::Null))?, data, gas })
}

/// `token_meta(adres) -> (symbol, miejsca)`
pub fn review_tx(t: &DappTx, me: &[u8; 20], token_meta: &dyn Fn(&[u8; 20]) -> Option<(String, u32)>) -> Review {
    let mut rv = Review::default();
    rv.lines.push(Line::kv("Sieć", "XDC Network (chainId 50)"));
    let Some(to) = t.to else {
        rv.lines.push(Line::op(1, "Wdrożenie nowego kontraktu"));
        rv.blockers.push("Wdrażanie kontraktów z dAppów jest zablokowane".into());
        rv.finalize();
        return rv;
    };
    if t.value > 0 {
        rv.lines.push(Line::op(1, &format!("Wysyłasz {} XDC do {}", super::fmt_units(t.value, DECIMALS), to_xdc(&to))));
        rv.add_out("XDC", t.value, DECIMALS);
    }
    if t.data.is_empty() {
        if t.value == 0 {
            rv.lines.push(Line::op(1, &format!("Pusta transakcja do {}", to_xdc(&to))));
        }
        rv.finalize();
        return rv;
    }
    if t.data.len() < 4 {
        rv.blockers.push("Niepoprawne dane wywołania".into());
        rv.finalize();
        return rv;
    }
    let sel: [u8; 4] = t.data[..4].try_into().unwrap();
    let tok = token_meta(&to);
    let tname = tok.as_ref().map(|(s, _)| s.clone()).unwrap_or_else(|| format!("kontrakt {}", short(&to_xdc(&to))));
    let dec = tok.as_ref().map(|x| x.1).unwrap_or(0);
    let amt = |w: &[u8; 32]| if tok.is_some() { u256_fmt(w, dec) } else { u256_dec(w) };
    let unlimited = |w: &[u8; 32]| w[0] >= 0x80 || w.iter().all(|x| *x == 0xff);
    match sel {
        SEL_TRANSFER => {
            if let (Some(a), Some(v)) = (word(&t.data, 0).and_then(|w| word_addr(&w)), word(&t.data, 1)) {
                rv.lines.push(Line::op(1, &format!("Przelew {} {tname} → {}", amt(&v), to_xdc(&a))));
                if let (Some((s, d)), Some(u)) = (&tok, u256_to_u128(&v)) {
                    rv.add_out(s, u, *d);
                } else {
                    rv.out.push((tname.clone(), amt(&v)));
                }
            }
        }
        SEL_APPROVE | SEL_INCREASE_ALLOWANCE => {
            if let (Some(a), Some(v)) = (word(&t.data, 0).and_then(|w| word_addr(&w)), word(&t.data, 1)) {
                let txt = if unlimited(&v) { "BEZ LIMITU".to_string() } else { amt(&v) };
                rv.lines.push(Line::op(1, &format!("Przyzwolenie {tname} dla {}: {txt}", to_xdc(&a))));
                if unlimited(&v) {
                    rv.warnings.push(format!("Nieograniczone przyzwolenie na {tname} – kontrakt {} może w każdej chwili wydać całe saldo", short(&to_xdc(&a))));
                } else {
                    rv.warnings.push("Przyzwolenie pozwala kontraktowi wydawać Twoje tokeny do podanej kwoty".into());
                }
            }
        }
        SEL_TRANSFER_FROM => {
            if let (Some(f), Some(a), Some(v)) = (word(&t.data, 0).and_then(|w| word_addr(&w)), word(&t.data, 1).and_then(|w| word_addr(&w)), word(&t.data, 2)) {
                rv.lines.push(Line::op(1, &format!("Przeniesienie {} {tname}: {} → {}", amt(&v), short(&to_xdc(&f)), short(&to_xdc(&a)))));
                if f == *me {
                    rv.out.push((tname.clone(), amt(&v)));
                }
            }
        }
        SEL_SET_APPROVAL_ALL => {
            let on = word(&t.data, 1).map(|w| w[31] != 0).unwrap_or(false);
            let op = word(&t.data, 0).and_then(|w| word_addr(&w)).map(|a| to_xdc(&a)).unwrap_or_default();
            rv.lines.push(Line::op(1, &format!("{} dostępu do WSZYSTKICH NFT kolekcji {} dla {op}", if on { "Nadanie" } else { "Cofnięcie" }, short(&to_xdc(&to)))));
            if on {
                rv.warnings.push("Operator dostanie dostęp do wszystkich Twoich NFT tej kolekcji – typowy mechanizm oszustw".into());
            }
        }
        _ => {
            rv.lines.push(Line::op(1, &format!("Wywołanie kontraktu {}, funkcja 0x{}", to_xdc(&to), keys::hex(&sel))));
            rv.lines.push(Line::kv("Dane", &format!("{} B", t.data.len())));
            rv.warnings.push("Wywołanie kontraktu – skutki zależą od kodu kontraktu; sprawdź wynik symulacji".into());
        }
    }
    rv.finalize();
    rv
}

fn short(s: &str) -> String {
    if s.len() > 14 { format!("{}…{}", &s[..7], &s[s.len() - 4..]) } else { s.to_string() }
}

// ---------------- EIP-712 ----------------

fn find_deps(t: &str, types: &serde_json::Map<String, Value>, out: &mut Vec<String>) {
    let base = t.split('[').next().unwrap_or(t);
    if out.iter().any(|x| x == base) || !types.contains_key(base) {
        return;
    }
    out.push(base.to_string());
    for f in types[base].as_array().into_iter().flatten() {
        if let Some(ft) = f["type"].as_str() {
            find_deps(ft, types, out);
        }
    }
}

fn encode_type(primary: &str, types: &serde_json::Map<String, Value>) -> Result<String, String> {
    let mut deps = vec![];
    find_deps(primary, types, &mut deps);
    deps.retain(|d| d != primary);
    deps.sort();
    let mut s = String::new();
    for t in std::iter::once(primary.to_string()).chain(deps) {
        let fields = types.get(&t).and_then(|x| x.as_array()).ok_or_else(|| format!("EIP-712: brak typu {t}"))?;
        let f: Vec<String> = fields.iter().map(|f| format!("{} {}", f["type"].as_str().unwrap_or(""), f["name"].as_str().unwrap_or(""))).collect();
        s.push_str(&format!("{t}({})", f.join(",")));
    }
    Ok(s)
}

fn encode_value(t: &str, v: &Value, types: &serde_json::Map<String, Value>, depth: u32) -> Result<[u8; 32], String> {
    if depth > 16 {
        return Err("EIP-712: zbyt głębokie zagnieżdżenie".into());
    }
    if let Some(inner) = t.strip_suffix(']') {
        let base = &inner[..inner.rfind('[').ok_or("EIP-712: zły typ tablicy")?];
        let arr = v.as_array().ok_or("EIP-712: oczekiwano tablicy")?;
        let mut buf = vec![];
        for x in arr {
            buf.extend_from_slice(&encode_value(base, x, types, depth + 1)?);
        }
        return Ok(keccak(&[&buf]));
    }
    if types.contains_key(t) {
        return hash_struct(t, v, types, depth + 1);
    }
    let mut o = [0u8; 32];
    match t {
        "string" => return Ok(keccak(&[v.as_str().ok_or("EIP-712: oczekiwano tekstu")?.as_bytes()])),
        "bytes" => return Ok(keccak(&[&keys::unhex(v.as_str().ok_or("EIP-712: bytes")?.trim_start_matches("0x"))?])),
        "bool" => {
            o[31] = match v {
                Value::Bool(b) => *b as u8,
                Value::String(s) => (s == "true" || s == "1") as u8,
                Value::Number(n) => (n.as_u64() != Some(0)) as u8,
                _ => return Err("EIP-712: bool".into()),
            }
        }
        "address" => o[12..].copy_from_slice(&parse_address(v.as_str().ok_or("EIP-712: address")?)?),
        _ if t.starts_with("uint") || t.starts_with("int") => {
            let (neg, s) = match v {
                Value::Number(n) => {
                    let i = n.as_i64().map(|x| x as i128).or(n.as_u64().map(|x| x as i128)).ok_or("EIP-712: liczba")?;
                    (i < 0, i.unsigned_abs().to_string())
                }
                Value::String(s) => match s.strip_prefix('-') {
                    Some(r) => (true, r.to_string()),
                    None => (false, s.clone()),
                },
                _ => return Err("EIP-712: liczba".into()),
            };
            o = parse_u256(&s)?;
            if neg {
                if t.starts_with("uint") {
                    return Err("EIP-712: ujemna liczba bez znaku".into());
                }
                // uzupełnienie do dwóch
                for x in o.iter_mut() {
                    *x = !*x;
                }
                for x in o.iter_mut().rev() {
                    let (r, c) = x.overflowing_add(1);
                    *x = r;
                    if !c {
                        break;
                    }
                }
            }
        }
        _ if t.starts_with("bytes") => {
            let n: usize = t[5..].parse().map_err(|_| format!("EIP-712: nieznany typ {t}"))?;
            let b = keys::unhex(v.as_str().ok_or("EIP-712: bytesN")?.trim_start_matches("0x"))?;
            if b.len() != n || n > 32 {
                return Err(format!("EIP-712: zła długość {t}"));
            }
            o[..n].copy_from_slice(&b);
        }
        _ => return Err(format!("EIP-712: nieznany typ {t}")),
    }
    Ok(o)
}

fn hash_struct(t: &str, v: &Value, types: &serde_json::Map<String, Value>, depth: u32) -> Result<[u8; 32], String> {
    let th = keccak(&[encode_type(t, types)?.as_bytes()]);
    let mut buf = th.to_vec();
    for f in types[t].as_array().ok_or("EIP-712")? {
        let name = f["name"].as_str().ok_or("EIP-712")?;
        let ft = f["type"].as_str().ok_or("EIP-712")?;
        let fv = v.get(name).unwrap_or(&Value::Null);
        if fv.is_null() {
            buf.extend_from_slice(&[0u8; 32]);
        } else {
            buf.extend_from_slice(&encode_value(ft, fv, types, depth)?);
        }
    }
    Ok(keccak(&[&buf]))
}

pub struct Typed {
    pub hash: [u8; 32],
    pub primary: String,
    pub domain: Value,
    pub message: Value,
    /// czy `chainId` faktycznie wchodzi do skrótu domeny (pole typu EIP712Domain)
    pub chain_id_hashed: bool,
}

pub fn typed_data(v: &Value) -> Result<Typed, String> {
    let v = match v {
        Value::String(s) => serde_json::from_str::<Value>(s).map_err(|_| "EIP-712: zły JSON")?,
        x => x.clone(),
    };
    let mut types = v["types"].as_object().cloned().ok_or("EIP-712: brak types")?;
    let domain = v["domain"].clone();
    if !types.contains_key("EIP712Domain") {
        let mut fs = vec![];
        for (n, t) in [("name", "string"), ("version", "string"), ("chainId", "uint256"), ("verifyingContract", "address"), ("salt", "bytes32")] {
            if domain.get(n).is_some() {
                fs.push(json!({"name": n, "type": t}));
            }
        }
        types.insert("EIP712Domain".into(), Value::Array(fs));
    }
    let primary = v["primaryType"].as_str().ok_or("EIP-712: brak primaryType")?.to_string();
    // obiekt `domain` może zawierać chainId, którego typ EIP712Domain nie deklaruje –
    // wtedy chainId NIE jest podpisywany, a przegląd nie może opierać się na `domain`
    let chain_id_hashed = types["EIP712Domain"]
        .as_array()
        .map(|fs| fs.iter().any(|f| f["name"].as_str() == Some("chainId") && f["type"].as_str() == Some("uint256")))
        .unwrap_or(false);
    let ds = hash_struct("EIP712Domain", &domain, &types, 0)?;
    let ms = hash_struct(&primary, &v["message"], &types, 0)?;
    Ok(Typed { hash: keccak(&[&[0x19, 0x01], &ds, &ms]), primary, domain, message: v["message"].clone(), chain_id_hashed })
}

pub fn review_typed(t: &Typed) -> Review {
    let mut rv = Review::default();
    rv.lines.push(Line::op(1, &format!("Podpis danych typowanych (EIP-712): {}", t.primary)));
    if let Some(n) = t.domain["name"].as_str() {
        rv.lines.push(Line::kv("Aplikacja", n));
    }
    if let Some(c) = t.domain["verifyingContract"].as_str() {
        rv.lines.push(Line::kv("Kontrakt", c));
    }
    match t.domain.get("chainId") {
        Some(_) if !t.chain_id_hashed => {
            rv.blockers.push("chainId w domenie nie jest częścią podpisywanego typu EIP712Domain – podpis nie byłby związany z XDC, zablokowano".into());
        }
        Some(c) => {
            if hex_u128(c).ok() != Some(CHAIN_ID as u128) {
                rv.blockers.push("Podpis dotyczy innej sieci niż XDC – zablokowano".into());
            }
        }
        None => rv.warnings.push("Podpis bez identyfikatora sieci – może zostać użyty w innej sieci".into()),
    }
    if let Some(m) = t.message.as_object() {
        for (k, v) in m.iter().take(12) {
            let s = match v {
                Value::String(s) => s.clone(),
                o => o.to_string(),
            };
            rv.lines.push(Line::kv(k, &s.chars().take(90).collect::<String>()));
        }
    }
    let p = t.primary.to_ascii_lowercase();
    if p.contains("permit") || p.contains("order") {
        rv.warnings.push("To podpis zezwolenia/zlecenia: pozwala wydać Twoje tokeny bez kolejnej transakcji – podpisuj tylko na zaufanych stronach".into());
    }
    rv.fees = "0 XDC (bez transakcji)".into();
    rv.finalize();
    rv
}

// ---------------- JSON-RPC ----------------

fn bases(net: &Net) -> Vec<String> {
    if !net.settings.xdc_rpc_url.is_empty() {
        vec![net.settings.xdc_rpc_url.trim_end_matches('/').to_string()]
    } else {
        RPC.iter().map(|s| s.to_string()).collect()
    }
}

pub async fn rpc(net: &Net, method: &str, params: Value) -> Result<Value, String> {
    let body = serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})).unwrap();
    let mut last = "Brak połączenia z siecią XDC".to_string();
    for b in bases(net) {
        match net.http("POST", &b, &[("Content-Type", "application/json")], Some(body.clone())).await {
            Ok((st, resp)) if (200..300).contains(&st) => {
                let v: Value = serde_json::from_slice(&resp).map_err(|_| "XDC: zła odpowiedź węzła")?;
                if let Some(e) = v.get("error") {
                    let msg = e["message"].as_str().unwrap_or("błąd").to_string();
                    // błąd wykonania (revert) – nie ponawiaj na innym węźle
                    return Err(format!("XDC: {msg}"));
                }
                return Ok(v["result"].clone());
            }
            Ok((st, _)) => last = format!("Węzeł XDC zwrócił {st}"),
            Err(e) => last = e,
        }
    }
    Err(last)
}

pub async fn chain_id_ok(net: &Net) -> Result<(), String> {
    let c = rpc(net, "eth_chainId", json!([])).await?;
    if hex_u128(&c)? != CHAIN_ID as u128 {
        return Err("Węzeł nie należy do XDC MainNet (chainId ≠ 50)".into());
    }
    Ok(())
}

pub async fn balance(net: &Net, a: &[u8; 20]) -> Result<u128, String> {
    hex_u128(&rpc(net, "eth_getBalance", json!([to_0x(a), "latest"])).await?)
}

pub async fn nonce(net: &Net, a: &[u8; 20]) -> Result<u64, String> {
    Ok(hex_u128(&rpc(net, "eth_getTransactionCount", json!([to_0x(a), "pending"])).await?)? as u64)
}

pub async fn eth_call(net: &Net, from: Option<&[u8; 20]>, to: &[u8; 20], value: u128, data: &[u8]) -> Result<Vec<u8>, String> {
    let mut o = json!({"to": to_0x(to), "data": format!("0x{}", keys::hex(data))});
    if let Some(f) = from {
        o["from"] = json!(to_0x(f));
    }
    if value > 0 {
        o["value"] = json!(qty(value));
    }
    let r = rpc(net, "eth_call", json!([o, "latest"])).await?;
    keys::unhex(r.as_str().unwrap_or("0x").trim_start_matches("0x"))
}

pub async fn estimate_gas(net: &Net, from: &[u8; 20], to: Option<&[u8; 20]>, value: u128, data: &[u8]) -> Result<u64, String> {
    let mut o = json!({"from": to_0x(from), "data": format!("0x{}", keys::hex(data)), "value": qty(value)});
    if let Some(t) = to {
        o["to"] = json!(to_0x(t));
    }
    // `as u64` obcinało wartość z węzła, a dalsze `gas + gas / 5` mogło się przepełnić
    let g = hex_u128(&rpc(net, "eth_estimateGas", json!([o])).await?)?;
    if g > 30_000_000 {
        return Err("XDC: węzeł oszacował nierealny limit gazu".into());
    }
    Ok(g as u64)
}

/// Górny limit ceny gazu (1000 gwei). Cenę podaje węzeł RPC (domyślny albo wpisany
/// przez użytkownika) – bez limitu złośliwy/zepsuty węzeł mógł zawyżyć opłatę
/// do całego salda, a skrajne wartości przepełniały u128 (panic => abort).
pub const MAX_GAS_PRICE: u128 = 1_000_000_000_000;

/// Opłata: EIP-1559, jeśli blok ma baseFeePerGas, inaczej klasyczna cena gazu.
pub async fn fee(net: &Net) -> Result<Fee, String> {
    let gp = hex_u128(&rpc(net, "eth_gasPrice", json!([])).await?)?;
    let blk = rpc(net, "eth_getBlockByNumber", json!(["latest", false])).await?;
    let f = match blk.get("baseFeePerGas").filter(|x| !x.is_null()) {
        Some(b) => {
            let base = hex_u128(b)?;
            let prio = rpc(net, "eth_maxPriorityFeePerGas", json!([])).await.ok().and_then(|v| hex_u128(&v).ok()).unwrap_or(0);
            let max_fee = base.saturating_mul(2).saturating_add(prio).max(gp);
            Fee::Eip1559 { max_fee, max_priority: prio.min(max_fee) }
        }
        None => Fee::Legacy { gas_price: gp.saturating_add(gp / 10) },
    };
    if f.max_price() > MAX_GAS_PRICE {
        return Err("XDC: węzeł podał podejrzanie wysoką cenę gazu – sprawdź węzeł RPC".into());
    }
    Ok(f)
}

pub async fn send_raw(net: &Net, raw: &[u8]) -> Result<String, String> {
    let r = rpc(net, "eth_sendRawTransaction", json!([format!("0x{}", keys::hex(raw))])).await.map_err(|e| {
        let l = e.to_lowercase();
        if l.contains("insufficient funds") {
            "Za mało XDC na kwotę i opłatę".to_string()
        } else if l.contains("nonce too low") || l.contains("already known") {
            "Transakcja o tym numerze (nonce) już została wysłana – odśwież i spróbuj ponownie".to_string()
        } else if l.contains("underpriced") || l.contains("fee too low") {
            "Za niska opłata – spróbuj ponownie".to_string()
        } else {
            e
        }
    })?;
    Ok(r.as_str().unwrap_or("").to_string())
}

/// Czeka na potwierdzenie (do ~20 s).
pub async fn wait(net: &Net, hash: &str) -> Result<String, String> {
    for _ in 0..10 {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        if let Ok(r) = rpc(net, "eth_getTransactionReceipt", json!([hash])).await {
            if let Some(s) = r.get("status").and_then(|x| x.as_str()) {
                return if s == "0x1" { Ok("ok".into()) } else { Err("Transakcja zapisana, ale wykonanie się nie powiodło (revert)".into()) };
            }
        }
    }
    Ok("pending".into())
}

/// symbol() i decimals() kontraktu XRC-20.
pub async fn token_meta(net: &Net, t: &[u8; 20]) -> Result<(String, u32), String> {
    let sym = eth_call(net, None, t, 0, &[0x95, 0xd8, 0x9b, 0x41]).await?;
    let dec = eth_call(net, None, t, 0, &[0x31, 0x3c, 0xe5, 0x67]).await?;
    let s = abi_string(&sym).ok_or("Kontrakt nie jest tokenem XRC-20 (symbol)")?;
    let d: [u8; 32] = dec.get(..32).ok_or("Kontrakt nie jest tokenem XRC-20 (decimals)")?.try_into().unwrap();
    let d = u256_to_u128(&d).filter(|x| *x <= 36).ok_or("Zła liczba miejsc po przecinku")? as u32;
    Ok((s.chars().take(16).collect(), d))
}

pub async fn token_balance(net: &Net, t: &[u8; 20], who: &[u8; 20]) -> Result<[u8; 32], String> {
    let mut d = vec![0x70, 0xa0, 0x82, 0x31];
    d.extend_from_slice(&[0u8; 12]);
    d.extend_from_slice(who);
    let r = eth_call(net, None, t, 0, &d).await?;
    r.get(..32).map(|x| x.try_into().unwrap()).ok_or_else(|| "balanceOf: zła odpowiedź".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eip55_vectors() {
        // wektory z EIP-55
        for s in ["0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359", "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB"] {
            let a = parse_address(s).unwrap();
            assert_eq!(to_0x(&a), s);
        }
        assert!(parse_address("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD").is_err());
        assert!(parse_address("xdc5aaeb6053f3e94c9b9a09f33669435e7ef1beaed").is_ok());
    }

    #[test]
    fn u256_roundtrip() {
        let b = parse_u256("115792089237316195423570985008687907853269984665640564039457584007913129639935").unwrap();
        assert!(b.iter().all(|x| *x == 0xff));
        assert_eq!(u256_fmt(&parse_u256("1500000").unwrap(), 6), "1.5");
        assert_eq!(u256_fmt(&parse_u256("5").unwrap(), 6), "0.000005");
    }
}

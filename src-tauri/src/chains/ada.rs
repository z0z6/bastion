//! Cardano (ADA): klucze Icarus BIP32-Ed25519 (CIP-3, jak Yoroi/Eternl/Lace), ścieżki CIP-1852,
//! adresy Shelley (bech32), transakcje CBOR (era Conway), API Koios, podpis danych CIP-8/CIP-30.

use super::iota::blake2b;
use super::keys;
use super::{Line, Review};
use crate::net::Net;
use crate::secure::SecretBuf;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::Sha512;
use std::collections::BTreeMap;
use zeroize::Zeroize;

type HmacSha512 = Hmac<Sha512>;
const H: u32 = 0x8000_0000;
pub const KOIOS: &str = "https://api.koios.rest/api/v1";
/// CAIP-2 Cardano MainNet wg CIP-34 (WalletConnect)
pub const CAIP2: &str = "cip34:1-764824073";
/// ile adresów (zewnętrznych i reszty) sprawdzamy – luka jak w portfelach HD
pub const GAP: u32 = 20;

fn hmac(key: &[u8], parts: &[&[u8]]) -> SecretBuf {
    let mut m = HmacSha512::new_from_slice(key).expect("hmac");
    for p in parts {
        m.update(p);
    }
    let mut r = m.finalize().into_bytes();
    let out = SecretBuf::from_slice(&r);
    r.zeroize();
    out
}

/// kL + 8·ZL[0..28] (wariant V2 – Icarus)
fn add_28_mul8(x: &[u8], z: &[u8], out: &mut [u8]) {
    let mut carry: u16 = 0;
    for j in 0..32 {
        let zl = if j < 28 { (z[j] as u16) << 3 } else { 0 };
        let r = x[j] as u16 + zl + carry;
        out[j] = r as u8;
        carry = r >> 8;
    }
}

fn add_256(x: &[u8], z: &[u8], out: &mut [u8]) {
    let mut carry: u16 = 0;
    for j in 0..32 {
        let r = x[j] as u16 + z[j] as u16 + carry;
        out[j] = r as u8;
        carry = r >> 8;
    }
}

fn scalar_of(b: &[u8]) -> Scalar {
    let mut a = [0u8; 32];
    a.copy_from_slice(&b[..32]);
    let s = Scalar::from_bytes_mod_order(a);
    a.zeroize();
    s
}

/// Rozszerzony klucz prywatny BIP32-Ed25519: kL ‖ kR ‖ kod łańcucha (96 B).
pub struct XPrv(SecretBuf);

impl XPrv {
    /// Klucz główny Icarus z entropii BIP-39 (PBKDF2-HMAC-SHA512, 4096 rund).
    pub fn from_entropy(entropy: &[u8], pass: &str) -> XPrv {
        let mut b = SecretBuf::zeroed(96);
        pbkdf2::pbkdf2_hmac::<Sha512>(pass.as_bytes(), entropy, 4096, b.as_mut_slice());
        let s = b.as_mut_slice();
        s[0] &= 0b1111_1000;
        s[31] &= 0b0001_1111;
        s[31] |= 0b0100_0000;
        XPrv(b)
    }
    fn kl(&self) -> &[u8] {
        &self.0.as_slice()[..32]
    }
    fn kr(&self) -> &[u8] {
        &self.0.as_slice()[32..64]
    }
    fn cc(&self) -> &[u8] {
        &self.0.as_slice()[64..96]
    }
    pub fn public(&self) -> [u8; 32] {
        EdwardsPoint::mul_base(&scalar_of(self.kl())).compress().to_bytes()
    }
    pub fn xpub(&self) -> XPub {
        XPub { key: self.public(), cc: self.cc().try_into().unwrap() }
    }
    pub fn derive(&self, idx: u32) -> XPrv {
        let i = idx.to_le_bytes();
        let (z, c) = if idx & H != 0 {
            (hmac(self.cc(), &[&[0x00], self.kl(), self.kr(), &i]), hmac(self.cc(), &[&[0x01], self.kl(), self.kr(), &i]))
        } else {
            let a = self.public();
            (hmac(self.cc(), &[&[0x02], &a, &i]), hmac(self.cc(), &[&[0x03], &a, &i]))
        };
        let mut out = SecretBuf::zeroed(96);
        {
            let o = out.as_mut_slice();
            add_28_mul8(self.kl(), &z.as_slice()[..32], &mut o[..32]);
            add_256(self.kr(), &z.as_slice()[32..], &mut o[32..64]);
            o[64..].copy_from_slice(&c.as_slice()[32..]);
        }
        XPrv(out)
    }
    pub fn derive_path(&self, path: &[u32]) -> XPrv {
        let mut k = self.derive(path[0]);
        for &p in &path[1..] {
            k = k.derive(p);
        }
        k
    }
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        let esk = ed25519_dalek::hazmat::ExpandedSecretKey { scalar: scalar_of(self.kl()), hash_prefix: self.kr().try_into().unwrap() };
        let vk = ed25519_dalek::VerifyingKey::from(&esk);
        ed25519_dalek::hazmat::raw_sign::<Sha512>(&esk, msg, &vk).to_bytes()
    }
}

/// Publiczny klucz rozszerzony (klucz konta: 32 B klucza + 32 B kodu łańcucha).
#[derive(Clone, Debug, PartialEq)]
pub struct XPub {
    pub key: [u8; 32],
    pub cc: [u8; 32],
}

impl XPub {
    pub fn from_hex(h: &str) -> Result<XPub, String> {
        let b = keys::unhex(h)?;
        if b.len() != 64 {
            return Err("Cardano: zły klucz konta".into());
        }
        Ok(XPub { key: b[..32].try_into().unwrap(), cc: b[32..].try_into().unwrap() })
    }
    pub fn hex(&self) -> String {
        format!("{}{}", keys::hex(&self.key), keys::hex(&self.cc))
    }
    /// Wyprowadzenie publiczne (tylko indeksy nieutwardzone).
    pub fn derive(&self, idx: u32) -> Result<XPub, String> {
        if idx & H != 0 {
            return Err("Cardano: klucz publiczny nie wyprowadza indeksów utwardzonych".into());
        }
        let i = idx.to_le_bytes();
        let z = hmac(&self.cc, &[&[0x02], &self.key, &i]);
        let c = hmac(&self.cc, &[&[0x03], &self.key, &i]);
        let mut zl8 = [0u8; 32];
        add_28_mul8(&[0u8; 32], &z.as_slice()[..32], &mut zl8);
        let a = CompressedEdwardsY(self.key).decompress().ok_or("Cardano: zły punkt")?;
        let p = a + EdwardsPoint::mul_base(&Scalar::from_bytes_mod_order(zl8));
        Ok(XPub { key: p.compress().to_bytes(), cc: c.as_slice()[32..].try_into().unwrap() })
    }
}

pub fn key_hash(pk: &[u8; 32]) -> [u8; 28] {
    blake2b(28, &[pk]).try_into().unwrap()
}

/// Klucz konta m/1852'/1815'/0' z frazy.
pub fn account_from_bip39(entropy: &[u8], pass: &str) -> XPrv {
    XPrv::from_entropy(entropy, pass).derive_path(&[1852 | H, 1815 | H, H])
}

/// Klucze adresów konta: rola 0 (zewnętrzne), 1 (reszta), 2 (stake).
pub struct Acct {
    pub xprv: XPrv,
}

impl Acct {
    pub fn key(&self, role: u32, idx: u32) -> XPrv {
        self.xprv.derive(role).derive(idx)
    }
    /// Klucz podpisu dla danego skrótu klucza (szuka w luce GAP).
    pub fn find(&self, kh: &[u8; 28]) -> Option<XPrv> {
        let st = self.key(2, 0);
        if key_hash(&st.public()) == *kh {
            return Some(st);
        }
        for role in [0, 1] {
            let r = self.xprv.derive(role);
            for i in 0..GAP {
                let k = r.derive(i);
                if key_hash(&k.public()) == *kh {
                    return Some(k);
                }
            }
        }
        None
    }
}

/// Skróty kluczy i adresy konta (z klucza publicznego – bez sejfu).
pub struct Wallet {
    pub stake: [u8; 28],
    pub pay: BTreeMap<[u8; 28], (u32, u32)>,
    pub base0: Vec<u8>,
}

impl Wallet {
    pub fn from_xpub(x: &XPub) -> Result<Wallet, String> {
        let stake = key_hash(&x.derive(2)?.derive(0)?.key);
        let mut pay = BTreeMap::new();
        let mut base0 = vec![];
        for role in [0u32, 1] {
            let r = x.derive(role)?;
            for i in 0..GAP {
                let kh = key_hash(&r.derive(i)?.key);
                if role == 0 && i == 0 {
                    base0 = base_address(&kh, &stake);
                }
                pay.insert(kh, (role, i));
            }
        }
        Ok(Wallet { stake, pay, base0 })
    }
    pub fn owns(&self, addr: &[u8]) -> bool {
        payment_key_hash(addr).map(|k| self.pay.contains_key(&k)).unwrap_or(false)
    }
    /// adres z naszym kluczem stake (np. adres skryptu dApp z naszą delegacją) – liczony jako „nasz”
    pub fn ours_or_staked(&self, addr: &[u8]) -> bool {
        self.owns(addr) || (addr.len() == 57 && (addr[0] >> 4) <= 1 && addr[29..57] == self.stake)
    }
    pub fn stake_addr(&self) -> Vec<u8> {
        stake_address(&self.stake)
    }
}

// ---------------- adresy ----------------

pub fn base_address(pay: &[u8; 28], stake: &[u8; 28]) -> Vec<u8> {
    let mut v = vec![0x01];
    v.extend_from_slice(pay);
    v.extend_from_slice(stake);
    v
}

pub fn stake_address(stake: &[u8; 28]) -> Vec<u8> {
    let mut v = vec![0xe1];
    v.extend_from_slice(stake);
    v
}

/// Skrót klucza płatności, jeśli adres jest kontrolowany kluczem (nie skryptem).
pub fn payment_key_hash(a: &[u8]) -> Option<[u8; 28]> {
    if a.len() < 29 {
        return None;
    }
    match a[0] >> 4 {
        0 | 2 | 4 | 6 => Some(a[1..29].try_into().unwrap()),
        _ => None,
    }
}

const CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn polymod(v: &[u8]) -> u32 {
    const G: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk: u32 = 1;
    for &x in v {
        let b = chk >> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ x as u32;
        for (i, g) in G.iter().enumerate() {
            if (b >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand(h: &str) -> Vec<u8> {
    let mut v: Vec<u8> = h.bytes().map(|c| c >> 5).collect();
    v.push(0);
    v.extend(h.bytes().map(|c| c & 31));
    v
}

fn convert_bits(data: &[u8], from: u32, to: u32, pad: bool) -> Result<Vec<u8>, String> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = vec![];
    let maxv = (1 << to) - 1;
    for &d in data {
        acc = (acc << from) | d as u32;
        bits += from;
        while bits >= to {
            bits -= to;
            out.push(((acc >> bits) & maxv) as u8);
        }
    }
    if pad {
        if bits > 0 {
            out.push(((acc << (to - bits)) & maxv) as u8);
        }
    } else if bits >= from || ((acc << (to - bits)) & maxv) != 0 {
        return Err("bech32: zły dopełnienie".into());
    }
    Ok(out)
}

pub fn bech32(hrp: &str, data: &[u8]) -> String {
    let d5 = convert_bits(data, 8, 5, true).unwrap();
    let mut v = hrp_expand(hrp);
    v.extend_from_slice(&d5);
    v.extend_from_slice(&[0; 6]);
    let pm = polymod(&v) ^ 1;
    let mut s = format!("{hrp}1");
    for x in d5 {
        s.push(CHARSET[x as usize] as char);
    }
    for i in 0..6 {
        s.push(CHARSET[((pm >> (5 * (5 - i))) & 31) as usize] as char);
    }
    s
}

pub fn bech32_decode(s: &str) -> Result<(String, Vec<u8>), String> {
    let s = s.trim();
    if s.chars().any(|c| c.is_ascii_uppercase()) && s.chars().any(|c| c.is_ascii_lowercase()) {
        return Err("bech32: mieszana wielkość liter".into());
    }
    let s = s.to_ascii_lowercase();
    let p = s.rfind('1').ok_or("bech32: brak separatora")?;
    let (hrp, rest) = (&s[..p], &s[p + 1..]);
    if hrp.is_empty() || rest.len() < 6 {
        return Err("bech32: za krótki".into());
    }
    let mut d = vec![];
    for c in rest.bytes() {
        d.push(CHARSET.iter().position(|&x| x == c).ok_or("bech32: niedozwolony znak")? as u8);
    }
    let mut v = hrp_expand(hrp);
    v.extend_from_slice(&d);
    if polymod(&v) != 1 {
        return Err("Błędna suma kontrolna adresu".into());
    }
    Ok((hrp.to_string(), convert_bits(&d[..d.len() - 6], 5, 8, false)?))
}

pub fn addr_text(a: &[u8]) -> String {
    match a.first().map(|h| h >> 4) {
        Some(0..=7) => bech32(if a[0] & 0x0f == 1 { "addr" } else { "addr_test" }, a),
        Some(14 | 15) => bech32(if a[0] & 0x0f == 1 { "stake" } else { "stake_test" }, a),
        Some(8) => bs58::encode(a).into_string(),
        _ => keys::hex(a),
    }
}

/// Adres odbiorcy (Shelley bech32 lub Byron base58) – tylko MainNet.
pub fn parse_address(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.starts_with("addr") || s.starts_with("stake") {
        let (hrp, a) = bech32_decode(s)?;
        if hrp != "addr" {
            return Err(if hrp.starts_with("stake") { "To adres stakingu – podaj adres płatności addr1…".into() } else { "To adres sieci testowej – Bastion obsługuje Cardano MainNet".into() });
        }
        check_address(&a)?;
        return Ok(a);
    }
    if let Ok(b) = bs58::decode(s).into_vec() {
        if b.len() > 30 && b[0] == 0x82 && (b[1] == 0xd8) {
            return Ok(b);
        }
    }
    Err("Adres Cardano zaczyna się od addr1… (Shelley) albo Ae2…/DdzFF… (Byron)".into())
}

pub fn check_address(a: &[u8]) -> Result<(), String> {
    let Some(&h) = a.first() else { return Err("Pusty adres".into()) };
    if h >> 4 > 7 {
        return Err("To nie jest adres płatności".into());
    }
    if h & 0x0f != 1 {
        return Err("To adres sieci testowej".into());
    }
    let ok = match h >> 4 {
        0..=3 => a.len() == 57,
        6 | 7 => a.len() == 29,
        _ => a.len() >= 30 && a.len() <= 60,
    };
    if !ok {
        return Err("Zła długość adresu Cardano".into());
    }
    Ok(())
}

// ---------------- CBOR ----------------

#[derive(Default)]
pub struct Cbor(pub Vec<u8>);
impl Cbor {
    pub fn head(&mut self, major: u8, v: u64) {
        let m = major << 5;
        if v < 24 {
            self.0.push(m | v as u8);
        } else if v <= 0xff {
            self.0.extend_from_slice(&[m | 24, v as u8]);
        } else if v <= 0xffff {
            self.0.push(m | 25);
            self.0.extend_from_slice(&(v as u16).to_be_bytes());
        } else if v <= 0xffff_ffff {
            self.0.push(m | 26);
            self.0.extend_from_slice(&(v as u32).to_be_bytes());
        } else {
            self.0.push(m | 27);
            self.0.extend_from_slice(&v.to_be_bytes());
        }
    }
    pub fn uint(&mut self, v: u64) {
        self.head(0, v);
    }
    pub fn nint(&mut self, v: i64) {
        if v >= 0 {
            self.head(0, v as u64)
        } else {
            self.head(1, (-1 - v) as u64)
        }
    }
    pub fn bytes(&mut self, b: &[u8]) {
        self.head(2, b.len() as u64);
        self.0.extend_from_slice(b);
    }
    pub fn text(&mut self, s: &str) {
        self.head(3, s.len() as u64);
        self.0.extend_from_slice(s.as_bytes());
    }
    pub fn arr(&mut self, n: usize) {
        self.head(4, n as u64);
    }
    pub fn map(&mut self, n: usize) {
        self.head(5, n as u64);
    }
    pub fn raw(&mut self, b: &[u8]) {
        self.0.extend_from_slice(b);
    }
}

/// Wartość: ADA (lovelace) + tokeny (polityka → nazwa → ilość).
#[derive(Clone, Default, Debug, PartialEq)]
pub struct Val {
    pub coin: u64,
    pub assets: BTreeMap<[u8; 28], BTreeMap<Vec<u8>, u64>>,
}

impl Val {
    pub fn ada(c: u64) -> Val {
        Val { coin: c, assets: BTreeMap::new() }
    }
    pub fn add(&mut self, o: &Val) {
        // wartości z transakcji dAppa – bez paniki przy przepełnieniu (panic=abort)
        self.coin = self.coin.saturating_add(o.coin);
        for (p, m) in &o.assets {
            let e = self.assets.entry(*p).or_default();
            for (n, q) in m {
                let x = e.entry(n.clone()).or_default();
                *x = x.saturating_add(*q);
            }
        }
    }
    /// self − o; None, gdy za mało
    pub fn sub(&self, o: &Val) -> Option<Val> {
        let mut r = self.clone();
        r.coin = r.coin.checked_sub(o.coin)?;
        for (p, m) in &o.assets {
            for (n, q) in m {
                let e = r.assets.get_mut(p)?;
                let x = e.get_mut(n)?;
                *x = x.checked_sub(*q)?;
                if *x == 0 {
                    e.remove(n);
                }
            }
            if r.assets.get(p).map(|e| e.is_empty()).unwrap_or(false) {
                r.assets.remove(p);
            }
        }
        Some(r)
    }
    pub fn qty(&self, p: &[u8; 28], n: &[u8]) -> u64 {
        self.assets.get(p).and_then(|m| m.get(n)).copied().unwrap_or(0)
    }
    pub fn write(&self, w: &mut Cbor) {
        if self.assets.is_empty() {
            w.uint(self.coin);
            return;
        }
        w.arr(2);
        w.uint(self.coin);
        w.map(self.assets.len());
        for (p, m) in &self.assets {
            w.bytes(p);
            w.map(m.len());
            for (n, q) in m {
                w.bytes(n);
                w.uint(*q);
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct Utxo {
    pub tx: [u8; 32],
    pub ix: u32,
    pub addr: Vec<u8>,
    pub val: Val,
}

pub fn output_bytes(addr: &[u8], v: &Val) -> Vec<u8> {
    let mut w = Cbor::default();
    w.arr(2);
    w.bytes(addr);
    v.write(&mut w);
    w.0
}

#[derive(Clone, Debug)]
pub struct Params {
    pub a: u64,
    pub b: u64,
    pub per_byte: u64,
    pub max_size: u64,
}

impl Params {
    /// Minimalna ilość ADA w wyjściu (Babbage/Conway): (160 + rozmiar wyjścia) × coinsPerUTxOByte.
    pub fn min_ada(&self, addr: &[u8], v: &Val) -> u64 {
        let mut t = v.clone();
        t.coin = 1 << 33; // zapas na najdłuższe kodowanie kwoty
        (160 + output_bytes(addr, &t).len() as u64) * self.per_byte
    }
}

pub fn body_bytes(inputs: &[Utxo], outputs: &[(Vec<u8>, Val)], fee: u64, ttl: u64) -> Vec<u8> {
    let mut w = Cbor::default();
    w.map(4);
    w.uint(0);
    let mut ins: Vec<&Utxo> = inputs.iter().collect();
    ins.sort_by(|a, b| (a.tx, a.ix).cmp(&(b.tx, b.ix)));
    w.head(6, 258);
    w.arr(ins.len());
    for i in ins {
        w.arr(2);
        w.bytes(&i.tx);
        w.uint(i.ix as u64);
    }
    w.uint(1);
    w.arr(outputs.len());
    for (a, v) in outputs {
        w.raw(&output_bytes(a, v));
    }
    w.uint(2);
    w.uint(fee);
    w.uint(3);
    w.uint(ttl);
    w.0
}

pub fn witness_set(wits: &[([u8; 32], [u8; 64])]) -> Vec<u8> {
    let mut w = Cbor::default();
    w.map(1);
    w.uint(0);
    w.head(6, 258);
    w.arr(wits.len());
    for (k, s) in wits {
        w.arr(2);
        w.bytes(k);
        w.bytes(s);
    }
    w.0
}

pub fn tx_bytes(body: &[u8], wits: &[([u8; 32], [u8; 64])]) -> Vec<u8> {
    let mut w = Cbor::default();
    w.arr(4);
    w.raw(body);
    w.raw(&witness_set(wits));
    w.0.push(0xf5);
    w.0.push(0xf6);
    w.0
}

pub fn tx_id(body: &[u8]) -> [u8; 32] {
    blake2b(32, &[body]).try_into().unwrap()
}

/// Gotowy plan transakcji.
#[derive(Debug, Clone)]
pub struct Plan {
    pub inputs: Vec<Utxo>,
    pub outputs: Vec<(Vec<u8>, Val)>,
    pub fee: u64,
    pub ttl: u64,
    pub signers: Vec<[u8; 28]>,
    /// ADA dołączone do wyjścia z tokenem (minimum sieci)
    pub ada_with_token: u64,
    /// drobna reszta (< minimum) dodana do opłaty
    pub dust: u64,
    pub sent: Val,
}

impl Plan {
    pub fn body(&self) -> Vec<u8> {
        body_bytes(&self.inputs, &self.outputs, self.fee, self.ttl)
    }
}

fn signers_of(sel: &[Utxo]) -> Vec<[u8; 28]> {
    let mut s: Vec<[u8; 28]> = sel.iter().filter_map(|u| payment_key_hash(&u.addr)).collect();
    s.sort();
    s.dedup();
    s
}

fn fee_for(sel: &[Utxo], outs: &[(Vec<u8>, Val)], fee: u64, ttl: u64, p: &Params) -> (u64, usize) {
    let n = signers_of(sel).len();
    let dummy = vec![([0u8; 32], [0u8; 64]); n];
    let size = tx_bytes(&body_bytes(sel, outs, fee, ttl), &dummy).len();
    (p.a * size as u64 + p.b, size)
}

enum Try {
    Ok(Plan),
    More(String),
}

fn try_plan(sel: &[Utxo], to: &[u8], send: &Val, all: bool, change: &[u8], p: &Params, ttl: u64) -> Result<Try, String> {
    let mut total = Val::default();
    for u in sel {
        total.add(&u.val);
    }
    let mut fee = 0u64;
    for _ in 0..8 {
        let mut dest = send.clone();
        let mut ada_with_token = 0;
        let mut dust = 0;
        let mut outs: Vec<(Vec<u8>, Val)> = vec![];
        if all {
            // wszystkie ADA; tokeny zostają w reszcie z minimalną ilością ADA
            let mut rest = total.clone();
            rest.coin = 0;
            let keep = if rest.assets.is_empty() { 0 } else { p.min_ada(change, &rest) };
            let Some(c) = total.coin.checked_sub(fee + keep) else { return Ok(Try::More("Za mało ADA na opłatę".into())) };
            dest.coin = c;
            if dest.coin < p.min_ada(to, &dest) {
                return Err(format!("Po opłacie zostaje za mało ADA (minimum wyjścia {} ADA)", super::fmt_units(p.min_ada(to, &dest) as u128, 6)));
            }
            outs.push((to.to_vec(), dest.clone()));
            if keep > 0 {
                rest.coin = keep;
                outs.push((change.to_vec(), rest));
            }
        } else {
            if !dest.assets.is_empty() {
                let m = p.min_ada(to, &dest);
                if dest.coin < m {
                    ada_with_token = m - dest.coin;
                    dest.coin = m;
                }
            } else if dest.coin < p.min_ada(to, &dest) {
                return Err(format!("Minimalna kwota wysyłki to {} ADA", super::fmt_units(p.min_ada(to, &dest) as u128, 6)));
            }
            let mut need = dest.clone();
            need.coin += fee;
            let Some(rest) = total.sub(&need) else { return Ok(Try::More("Za mało środków".into())) };
            outs.push((to.to_vec(), dest.clone()));
            if !rest.assets.is_empty() {
                if rest.coin < p.min_ada(change, &rest) {
                    return Ok(Try::More("Za mało ADA na resztę z tokenami".into()));
                }
                outs.push((change.to_vec(), rest));
            } else if rest.coin >= p.min_ada(change, &rest) {
                outs.push((change.to_vec(), rest));
            } else if rest.coin > 0 {
                // drobna reszta: spróbuj dobrać wejście, inaczej dolicz do opłaty
                dust = rest.coin;
            }
        }
        let (nf, size) = fee_for(sel, &outs, fee + dust, ttl, p);
        if size as u64 > p.max_size {
            return Err("Transakcja byłaby za duża – zbyt wiele małych wejść (UTxO)".into());
        }
        if nf <= fee {
            return Ok(Try::Ok(Plan { inputs: sel.to_vec(), outputs: outs, fee: fee + dust, ttl, signers: signers_of(sel), ada_with_token, dust, sent: dest }));
        }
        fee = nf;
    }
    Err("Nie udało się wyznaczyć opłaty".into())
}

/// Dobór wejść (najpierw te z wysyłanym tokenem, potem największe ADA) i budowa planu.
pub fn plan_send(utxos: &[Utxo], to: &[u8], send: &Val, all: bool, change: &[u8], p: &Params, ttl: u64) -> Result<Plan, String> {
    let mut pool: Vec<Utxo> = utxos.iter().filter(|u| payment_key_hash(&u.addr).is_some()).cloned().collect();
    if pool.is_empty() {
        return Err("Brak środków na koncie".into());
    }
    if all {
        return match try_plan(&pool, to, send, true, change, p, ttl)? {
            Try::Ok(pl) => Ok(pl),
            Try::More(m) => Err(m),
        };
    }
    let mut sel: Vec<Utxo> = vec![];
    for (pol, names) in &send.assets {
        for (n, q) in names {
            let mut have: u64 = 0;
            pool.sort_by_key(|u| std::cmp::Reverse(u.val.qty(pol, n)));
            while have < *q {
                let Some(i) = pool.iter().position(|u| u.val.qty(pol, n) > 0) else {
                    return Err("Za mało tokenu na koncie".into());
                };
                let u = pool.remove(i);
                have += u.val.qty(pol, n);
                sel.push(u);
            }
        }
    }
    // najpierw czyste ADA (mniej tokenów w reszcie), potem reszta, malejąco
    pool.sort_by_key(|u| (!u.val.assets.is_empty(), std::cmp::Reverse(u.val.coin)));
    let mut last = String::new();
    loop {
        if !sel.is_empty() {
            match try_plan(&sel, to, send, false, change, p, ttl)? {
                Try::Ok(pl) => {
                    // drobną resztę lepiej oddać jako wejście niż spalić w opłacie
                    if pl.dust > 0 && !pool.is_empty() {
                        sel.push(pool.remove(0));
                        if let Ok(Try::Ok(p2)) = try_plan(&sel, to, send, false, change, p, ttl) {
                            if p2.dust == 0 {
                                return Ok(p2);
                            }
                        }
                        sel.pop();
                    }
                    return Ok(pl);
                }
                Try::More(m) => last = m,
            }
        }
        if pool.is_empty() {
            return Err(if last.is_empty() { "Za mało środków".into() } else { last });
        }
        sel.push(pool.remove(0));
    }
}

// ---------------- CBOR – odczyt (transakcje od dAppów) ----------------

pub struct Rd<'a> {
    pub b: &'a [u8],
    pub p: usize,
    /// głębokość zagnieżdżenia w `skip` – dane pochodzą od dAppa (cardano_signTx,
    /// cardano_submitTx obsługiwane automatycznie), więc bez limitu głęboko
    /// zagnieżdżone tablice przepełniały stos i zamykały aplikację
    depth: u32,
}

const MAX_CBOR_DEPTH: u32 = 64;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Len {
    Def(u64),
    Indef,
}

impl<'a> Rd<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Rd { b, p: 0, depth: 0 }
    }
    fn byte(&mut self) -> Result<u8, String> {
        let x = *self.b.get(self.p).ok_or("CBOR: koniec danych")?;
        self.p += 1;
        Ok(x)
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        // długość pochodzi z nagłówka CBOR (do 2^64-1): bez checked_add przepełnienie
        // przy overflow-checks + panic=abort zamykało portfel
        let end = self.p.checked_add(n).filter(|e| *e <= self.b.len()).ok_or("CBOR: koniec danych")?;
        let s = &self.b[self.p..end];
        self.p = end;
        Ok(s)
    }
    fn take_len(&mut self, n: u64) -> Result<&'a [u8], String> {
        let n = usize::try_from(n).map_err(|_| "CBOR: koniec danych".to_string())?;
        self.take(n)
    }
    pub fn peek_major(&self) -> Result<u8, String> {
        Ok(self.b.get(self.p).ok_or("CBOR: koniec danych")? >> 5)
    }
    pub fn at_break(&self) -> bool {
        self.b.get(self.p) == Some(&0xff)
    }
    pub fn head(&mut self) -> Result<(u8, Len), String> {
        let ib = self.byte()?;
        let (m, ai) = (ib >> 5, ib & 31);
        let v = match ai {
            0..=23 => ai as u64,
            24 => self.byte()? as u64,
            25 => u16::from_be_bytes(self.take(2)?.try_into().unwrap()) as u64,
            26 => u32::from_be_bytes(self.take(4)?.try_into().unwrap()) as u64,
            27 => u64::from_be_bytes(self.take(8)?.try_into().unwrap()),
            31 if (2..=5).contains(&m) || m == 7 => return Ok((m, Len::Indef)),
            _ => return Err("CBOR: zły nagłówek".into()),
        };
        Ok((m, Len::Def(v)))
    }
    /// Pomija znaczniki (np. 258 dla zbiorów).
    fn untag(&mut self) -> Result<(u8, Len), String> {
        loop {
            let h = self.head()?;
            if h.0 != 6 {
                return Ok(h);
            }
        }
    }
    pub fn uint(&mut self) -> Result<u64, String> {
        match self.untag()? {
            (0, Len::Def(v)) => Ok(v),
            _ => Err("CBOR: oczekiwano liczby".into()),
        }
    }
    pub fn int(&mut self) -> Result<i128, String> {
        match self.untag()? {
            (0, Len::Def(v)) => Ok(v as i128),
            (1, Len::Def(v)) => Ok(-1 - v as i128),
            _ => Err("CBOR: oczekiwano liczby".into()),
        }
    }
    pub fn bytes(&mut self) -> Result<Vec<u8>, String> {
        match self.untag()? {
            (2, Len::Def(n)) => Ok(self.take_len(n)?.to_vec()),
            (2, Len::Indef) => {
                let mut v = vec![];
                while !self.at_break() {
                    // RFC 8949: fragmenty ciągu nieokreślonej długości muszą mieć długość określoną
                    match self.untag()? {
                        (2, Len::Def(n)) => v.extend_from_slice(self.take_len(n)?),
                        _ => return Err("CBOR: zły fragment bajtów".into()),
                    }
                }
                self.p += 1;
                Ok(v)
            }
            _ => Err("CBOR: oczekiwano bajtów".into()),
        }
    }
    /// Nagłówek tablicy/mapy (po znacznikach).
    pub fn container(&mut self, major: u8) -> Result<Len, String> {
        match self.untag()? {
            (m, l) if m == major => Ok(l),
            _ => Err(if major == 4 { "CBOR: oczekiwano tablicy".into() } else { "CBOR: oczekiwano mapy".into() }),
        }
    }
    /// Czy jest kolejny element w kontenerze o długości `l` (i-ty element).
    pub fn more(&mut self, l: Len, i: u64) -> bool {
        match l {
            Len::Def(n) => i < n,
            Len::Indef => {
                if self.at_break() {
                    self.p += 1;
                    false
                } else {
                    true
                }
            }
        }
    }
    pub fn skip(&mut self) -> Result<(), String> {
        if self.depth >= MAX_CBOR_DEPTH {
            return Err("CBOR: zbyt głębokie zagnieżdżenie".into());
        }
        self.depth += 1;
        let r = self.skip_inner();
        self.depth -= 1;
        r
    }
    fn skip_inner(&mut self) -> Result<(), String> {
        let (m, l) = self.head()?;
        match (m, l) {
            (0 | 1 | 7, Len::Def(_)) => {
                // w major 7 kodowanie 25/26/27 to liczby zmiennoprzecinkowe – długość już pobrana
            }
            (2 | 3, Len::Def(n)) => {
                self.take_len(n)?;
            }
            (2 | 3, Len::Indef) => {
                while !self.at_break() {
                    self.skip()?;
                }
                self.p += 1;
            }
            (4, l) => {
                let mut i = 0;
                while self.more(l, i) {
                    self.skip()?;
                    i += 1;
                }
            }
            (5, l) => {
                let mut i = 0;
                while self.more(l, i) {
                    self.skip()?;
                    self.skip()?;
                    i += 1;
                }
            }
            (6, _) => self.skip()?,
            _ => return Err("CBOR: nieobsługiwany element".into()),
        }
        Ok(())
    }
    pub fn span(&mut self) -> Result<&'a [u8], String> {
        let s = self.p;
        self.skip()?;
        Ok(&self.b[s..self.p])
    }
}

fn read_value(r: &mut Rd) -> Result<Val, String> {
    if r.peek_major()? == 0 {
        return Ok(Val::ada(r.uint()?));
    }
    let l = r.container(4)?;
    let mut v = Val::ada(r.uint()?);
    let ml = r.container(5)?;
    let mut i = 0;
    while r.more(ml, i) {
        let p: [u8; 28] = r.bytes()?.try_into().map_err(|_| "Zła polityka tokenu")?;
        let nl = r.container(5)?;
        let mut j = 0;
        while r.more(nl, j) {
            let n = r.bytes()?;
            let q = r.uint()?;
            v.assets.entry(p).or_default().insert(n, q);
            j += 1;
        }
        i += 1;
    }
    if l == Len::Indef {
        r.more(l, 2);
    }
    Ok(v)
}

#[derive(Debug, Clone)]
pub struct Out {
    pub addr: Vec<u8>,
    pub val: Val,
    pub datum: bool,
    pub script_ref: bool,
}

fn read_output(r: &mut Rd) -> Result<Out, String> {
    let mut o = Out { addr: vec![], val: Val::default(), datum: false, script_ref: false };
    if r.peek_major()? == 4 {
        let l = r.container(4)?;
        let mut i = 0;
        while r.more(l, i) {
            match i {
                0 => o.addr = r.bytes()?,
                1 => o.val = read_value(r)?,
                _ => {
                    o.datum = true;
                    r.skip()?
                }
            }
            i += 1;
        }
    } else {
        let l = r.container(5)?;
        let mut i = 0;
        while r.more(l, i) {
            match r.uint()? {
                0 => o.addr = r.bytes()?,
                1 => o.val = read_value(r)?,
                2 => {
                    o.datum = true;
                    r.skip()?
                }
                3 => {
                    o.script_ref = true;
                    r.skip()?
                }
                _ => r.skip()?,
            }
            i += 1;
        }
    }
    Ok(o)
}

fn read_inputs(r: &mut Rd) -> Result<Vec<([u8; 32], u32)>, String> {
    let l = r.container(4)?;
    let mut v = vec![];
    let mut i = 0;
    while r.more(l, i) {
        let il = r.container(4)?;
        let h: [u8; 32] = r.bytes()?.try_into().map_err(|_| "Zły identyfikator wejścia")?;
        let ix = r.uint()? as u32;
        if il == Len::Indef {
            r.more(il, 2);
        }
        v.push((h, ix));
        i += 1;
    }
    Ok(v)
}

fn read_cred(r: &mut Rd) -> Result<(u64, Vec<u8>), String> {
    let l = r.container(4)?;
    let k = r.uint()?;
    let h = r.bytes()?;
    if l == Len::Indef {
        r.more(l, 2);
    }
    Ok((k, h))
}

/// Certyfikat w skrócie: (rodzaj, poświadczenie stake (typ, skrót), opis)
#[derive(Debug, Clone)]
pub struct Cert {
    pub kind: u64,
    pub cred: Option<(u64, Vec<u8>)>,
    pub text: String,
    pub needs_witness: bool,
}

fn read_cert(r: &mut Rd) -> Result<Cert, String> {
    let l = r.container(4)?;
    let kind = r.uint()?;
    let mut c = Cert { kind, cred: None, text: String::new(), needs_witness: true };
    let mut n = 1;
    let rest = |r: &mut Rd, n: &mut u64| -> Result<Vec<Vec<u8>>, String> {
        let mut parts = vec![];
        while r.more(l, *n) {
            parts.push(r.span()?.to_vec());
            *n += 1;
        }
        Ok(parts)
    };
    match kind {
        0..=2 | 7..=13 => {
            c.cred = Some(read_cred(r)?);
            n += 1;
            let parts = rest(r, &mut n)?;
            let pool = |b: &[u8]| -> String { Rd::new(b).bytes().map(|h| bech32("pool", &h)).unwrap_or_default() };
            c.text = match kind {
                0 => {
                    c.needs_witness = false;
                    "Rejestracja klucza stakingu (kaucja 2 ADA)".into()
                }
                7 => "Rejestracja klucza stakingu (kaucja)".into(),
                1 | 8 => "Wyrejestrowanie klucza stakingu (zwrot kaucji)".into(),
                2 => format!("Delegowanie do puli {}", short(&pool(&parts.first().cloned().unwrap_or_default()))),
                9 => "Delegowanie głosu (DRep)".into(),
                10 => format!("Delegowanie do puli {} i głosu (DRep)", short(&pool(&parts.first().cloned().unwrap_or_default()))),
                11 => format!("Rejestracja i delegowanie do puli {}", short(&pool(&parts.first().cloned().unwrap_or_default()))),
                12 => "Rejestracja i delegowanie głosu (DRep)".into(),
                _ => "Rejestracja, delegowanie do puli i głosu".into(),
            };
        }
        _ => {
            rest(r, &mut n)?;
            c.text = format!("Certyfikat zarządzania (typ {kind})");
        }
    }
    Ok(c)
}

fn short(s: &str) -> String {
    if s.len() > 20 {
        format!("{}…{}", &s[..12], &s[s.len() - 6..])
    } else {
        s.to_string()
    }
}

/// Transakcja od dAppa po zdekodowaniu.
#[derive(Debug, Default)]
pub struct DappTx {
    pub body_hash: [u8; 32],
    pub inputs: Vec<([u8; 32], u32)>,
    pub collateral: Vec<([u8; 32], u32)>,
    pub ref_inputs: usize,
    pub outputs: Vec<Out>,
    pub collateral_return: Option<Out>,
    pub total_collateral: Option<u64>,
    pub fee: u64,
    pub ttl: Option<u64>,
    pub certs: Vec<Cert>,
    pub withdrawals: Vec<(Vec<u8>, u64)>,
    pub mint: Vec<([u8; 28], Vec<u8>, i128)>,
    pub required: Vec<Vec<u8>>,
    pub network: Option<u64>,
    pub votes: bool,
    pub proposals: bool,
    pub treasury: bool,
    pub donation: Option<u64>,
    pub scripts: bool,
    pub vkey_wits: Vec<Vec<u8>>,
}

pub fn parse_tx(tx: &[u8]) -> Result<DappTx, String> {
    let mut r = Rd::new(tx);
    let l = r.container(4)?;
    let body = r.span()?;
    let mut d = DappTx { body_hash: tx_id(body), ..Default::default() };
    // świadkowie (dla informacji: skrypty, istniejące podpisy)
    if r.more(l, 1) {
        let wl = r.container(5)?;
        let mut i = 0;
        while r.more(wl, i) {
            match r.uint()? {
                0 => {
                    let al = r.container(4)?;
                    let mut j = 0;
                    while r.more(al, j) {
                        let pl = r.container(4)?;
                        d.vkey_wits.push(r.bytes()?);
                        r.skip()?;
                        if pl == Len::Indef {
                            r.more(pl, 2);
                        }
                        j += 1;
                    }
                }
                1 | 3 | 6 | 7 => {
                    d.scripts = true;
                    r.skip()?
                }
                5 => {
                    d.scripts = true;
                    r.skip()?
                }
                _ => r.skip()?,
            }
            i += 1;
        }
    }
    let mut b = Rd::new(body);
    let bl = b.container(5)?;
    let mut i = 0;
    while b.more(bl, i) {
        let k = b.uint()?;
        match k {
            0 => d.inputs = read_inputs(&mut b)?,
            1 => {
                let ol = b.container(4)?;
                let mut j = 0;
                while b.more(ol, j) {
                    d.outputs.push(read_output(&mut b)?);
                    j += 1;
                }
            }
            2 => d.fee = b.uint()?,
            3 => d.ttl = Some(b.uint()?),
            4 => {
                let cl = b.container(4)?;
                let mut j = 0;
                while b.more(cl, j) {
                    d.certs.push(read_cert(&mut b)?);
                    j += 1;
                }
            }
            5 => {
                let wl = b.container(5)?;
                let mut j = 0;
                while b.more(wl, j) {
                    let a = b.bytes()?;
                    let c = b.uint()?;
                    d.withdrawals.push((a, c));
                    j += 1;
                }
            }
            9 => {
                let ml = b.container(5)?;
                let mut j = 0;
                while b.more(ml, j) {
                    let p: [u8; 28] = b.bytes()?.try_into().map_err(|_| "Zła polityka")?;
                    let nl = b.container(5)?;
                    let mut q = 0;
                    while b.more(nl, q) {
                        let n = b.bytes()?;
                        let amt = b.int()?;
                        d.mint.push((p, n, amt));
                        q += 1;
                    }
                    j += 1;
                }
            }
            13 => d.collateral = read_inputs(&mut b)?,
            14 => {
                let rl = b.container(4)?;
                let mut j = 0;
                while b.more(rl, j) {
                    d.required.push(b.bytes()?);
                    j += 1;
                }
            }
            15 => d.network = Some(b.uint()?),
            16 => d.collateral_return = Some(read_output(&mut b)?),
            17 => d.total_collateral = Some(b.uint()?),
            18 => d.ref_inputs = read_inputs(&mut b)?.len(),
            19 => {
                d.votes = true;
                b.skip()?
            }
            20 => {
                d.proposals = true;
                b.skip()?
            }
            21 => {
                d.treasury = true;
                b.skip()?
            }
            22 => d.donation = Some(b.uint()?),
            11 => {
                d.scripts = true;
                b.skip()?
            }
            _ => b.skip()?,
        }
        i += 1;
    }
    Ok(d)
}

pub fn asset_label(p: &[u8; 28], n: &[u8], names: &BTreeMap<String, (String, u32)>) -> (String, u32) {
    let key = format!("{}.{}", keys::hex(p), keys::hex(n));
    if let Some((s, d)) = names.get(&key) {
        return (s.clone(), *d);
    }
    // nazwy CIP-68 mają 4-bajtowy prefiks etykiety
    let raw = if n.len() > 4 && n[0] == 0 && n[3] == 0 && (n[1] == 0x0d || n[1] == 0x14 || n[1] == 0xde) { &n[4..] } else { n };
    let txt = std::str::from_utf8(raw).ok().filter(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_graphic())).map(|s| s.to_string());
    (txt.unwrap_or_else(|| format!("token {}", &keys::hex(p)[..8])), 0)
}

fn val_text(v: &Val, names: &BTreeMap<String, (String, u32)>) -> String {
    let mut parts = vec![format!("{} ADA", super::fmt_units(v.coin as u128, 6))];
    for (p, m) in &v.assets {
        for (n, q) in m {
            let (s, d) = asset_label(p, n, names);
            parts.push(format!("{} {s}", super::fmt_units(*q as u128, d)));
        }
    }
    parts.join(" + ")
}

/// Przegląd transakcji od dAppa. `owned` – wartości naszych wejść (pobrane z sieci).
/// Zwraca przegląd i listę skrótów kluczy do podpisu.
pub fn review(d: &DappTx, w: &Wallet, owned: &BTreeMap<([u8; 32], u32), (Vec<u8>, Val)>, names: &BTreeMap<String, (String, u32)>) -> (Review, Vec<[u8; 28]>) {
    let mut rv = Review::default();
    let mut signers: Vec<[u8; 28]> = vec![];
    let mut add = |k: [u8; 28]| {
        if !signers.contains(&k) {
            signers.push(k);
        }
    };
    if let Some(n) = d.network {
        if n != 1 {
            rv.blockers.push("Transakcja jest dla sieci testowej".into());
        }
    }
    // co wychodzi z portfela
    let mut ins = Val::default();
    let mut ours_in = 0;
    for i in &d.inputs {
        if let Some((a, v)) = owned.get(i) {
            if let Some(k) = payment_key_hash(a).filter(|k| w.pay.contains_key(k)) {
                add(k);
                ins.add(v);
                ours_in += 1;
            }
        }
    }
    let mut back = Val::default();
    for (n, o) in d.outputs.iter().enumerate() {
        if o.addr.first().map(|h| h & 0x0f != 1 && h >> 4 != 8).unwrap_or(true) {
            rv.blockers.push(format!("Wyjście {} ma adres sieci testowej lub niepoprawny", n + 1));
        }
        if w.ours_or_staked(&o.addr) {
            if w.owns(&o.addr) {
                back.add(&o.val);
            } else {
                rv.lines.push(Line { title: format!("Do kontraktu z Twoim stakingiem: {}", val_text(&o.val, names)), detail: short(&addr_text(&o.addr)), sign: false, flags: vec!["skrypt".into()], info: false });
            }
            continue;
        }
        let mut flags = vec![];
        if o.datum {
            flags.push("dane (datum)".into());
        }
        if o.script_ref {
            flags.push("skrypt w wyjściu".into());
        }
        if payment_key_hash(&o.addr).is_none() && o.addr.first().map(|h| h >> 4 != 8).unwrap_or(false) {
            flags.push("kontrakt".into());
        }
        rv.lines.push(Line { title: format!("Do {}: {}", short(&addr_text(&o.addr)), val_text(&o.val, names)), detail: format!("wyjście {}", n + 1), sign: true, flags, info: false });
    }
    // wypłaty nagród z naszego adresu stakingu zasilają portfel
    let my_stake = w.stake_addr();
    for (a, c) in &d.withdrawals {
        if *a == my_stake {
            add(w.stake);
            ins.coin += c;
            rv.lines.push(Line::kv("Wypłata nagród stakingu", &format!("{} ADA", super::fmt_units(*c as u128, 6))));
        } else {
            rv.lines.push(Line::kv("Wypłata z cudzego konta stakingu", &format!("{} ADA", super::fmt_units(*c as u128, 6))));
        }
    }
    // bilans: wejścia nasze − wyjścia do nas
    let mut net_out = Val::default();
    let mut net_in = Val::default();
    if ins.coin >= back.coin {
        net_out.coin = ins.coin - back.coin;
    } else {
        net_in.coin = back.coin - ins.coin;
    }
    let mut keys_all: Vec<([u8; 28], Vec<u8>)> = vec![];
    for (p, m) in ins.assets.iter().chain(back.assets.iter()) {
        for n in m.keys() {
            if !keys_all.iter().any(|(a, b)| a == p && b == n) {
                keys_all.push((*p, n.clone()));
            }
        }
    }
    for (p, n) in keys_all {
        let a = ins.qty(&p, &n);
        let b = back.qty(&p, &n);
        if a > b {
            net_out.assets.entry(p).or_default().insert(n, a - b);
        } else if b > a {
            net_in.assets.entry(p).or_default().insert(n, b - a);
        }
    }
    if ours_in == 0 && d.withdrawals.iter().all(|(a, _)| *a != my_stake) {
        rv.warnings.push("Żadne wejście nie należy do tego konta (sprawdzono adresy 0–19) – podpis może nie mieć znaczenia".into());
    }
    rv.add_out("ADA", net_out.coin as u128, 6);
    for (p, m) in &net_out.assets {
        for (n, q) in m {
            let (s, dd) = asset_label(p, n, names);
            rv.add_out(&s, *q as u128, dd);
        }
    }
    if !net_in.assets.is_empty() || net_in.coin > 0 {
        rv.lines.push(Line::kv("Otrzymasz", &val_text(&net_in, names)));
    }
    rv.fees = format!("{} ADA", super::fmt_units(d.fee as u128, 6));
    // zabezpieczenie skryptu (collateral)
    for c in &d.collateral {
        if let Some((a, v)) = owned.get(c) {
            if let Some(k) = payment_key_hash(a).filter(|k| w.pay.contains_key(k)) {
                add(k);
                let lost = d.total_collateral.unwrap_or(v.coin);
                rv.lines.push(Line::kv("Zabezpieczenie (collateral)", &format!("do {} ADA – tracone tylko, gdy skrypt zawiedzie", super::fmt_units(lost as u128, 6))));
            }
        }
    }
    for r in &d.required {
        if let Ok(k) = <[u8; 28]>::try_from(r.as_slice()) {
            if k == w.stake || w.pay.contains_key(&k) {
                add(k);
            }
        }
    }
    for c in &d.certs {
        let mine = c.cred.as_ref().map(|(t, h)| *t == 0 && h.as_slice() == w.stake).unwrap_or(false);
        if c.kind > 13 {
            rv.blockers.push(format!("{} – Bastion nie podpisuje certyfikatów zarządzania", c.text));
            continue;
        }
        if mine {
            if c.needs_witness {
                add(w.stake);
            }
            rv.lines.push(Line { title: c.text.clone(), detail: "Twój klucz stakingu".into(), sign: true, flags: vec!["staking".into()], info: false });
            if c.kind == 1 || c.kind == 8 {
                rv.warnings.push("Wyrejestrowanie stakingu kończy delegowanie i naliczanie nagród".into());
            }
        } else {
            rv.lines.push(Line { title: c.text.clone(), detail: "cudzy klucz".into(), sign: false, flags: vec![], info: false });
        }
    }
    for (p, n, q) in &d.mint {
        let (s, _) = asset_label(p, n, names);
        rv.lines.push(Line::kv(if *q >= 0 { "Wybicie tokenu" } else { "Spalenie tokenu" }, &format!("{} {s}", q.abs())));
    }
    if d.proposals || d.treasury {
        rv.blockers.push("Transakcja zawiera propozycję zarządzania lub wypłatę ze skarbca – Bastion jej nie podpisze".into());
    }
    if d.votes {
        rv.warnings.push("Transakcja zawiera głosy w zarządzaniu Cardano".into());
    }
    if let Some(dn) = d.donation {
        rv.warnings.push(format!("Darowizna do skarbca: {} ADA", super::fmt_units(dn as u128, 6)));
    }
    if d.fee > 5_000_000 {
        rv.warnings.push("Wyjątkowo wysoka opłata".into());
    }
    if d.scripts || d.ref_inputs > 0 {
        rv.lines.push(Line::kv("Kontrakty", "transakcja uruchamia skrypty Plutus"));
    }
    rv.finalize();
    (rv, signers)
}

/// CIP-8 / CIP-30 signData: COSE_Sign1 (EdDSA) z nagłówkiem „address”.
pub fn sign_data(k: &XPrv, addr: &[u8], payload: &[u8]) -> (String, String) {
    let mut ph = Cbor::default();
    ph.map(2);
    ph.uint(1);
    ph.nint(-8);
    ph.text("address");
    ph.bytes(addr);
    let mut ss = Cbor::default();
    ss.arr(4);
    ss.text("Signature1");
    ss.bytes(&ph.0);
    ss.bytes(&[]);
    ss.bytes(payload);
    let sig = k.sign(&ss.0);
    let mut s1 = Cbor::default();
    s1.arr(4);
    s1.bytes(&ph.0);
    s1.map(1);
    s1.text("hashed");
    s1.0.push(0xf4);
    s1.bytes(payload);
    s1.bytes(&sig);
    let mut ck = Cbor::default();
    ck.map(4);
    ck.uint(1);
    ck.uint(1);
    ck.uint(3);
    ck.nint(-8);
    ck.nint(-1);
    ck.uint(6);
    ck.nint(-2);
    ck.bytes(&k.public());
    (keys::hex(&s1.0), keys::hex(&ck.0))
}

// ---------------- Koios ----------------

fn base(net: &Net) -> String {
    if net.settings.koios_url.is_empty() {
        KOIOS.to_string()
    } else {
        net.settings.koios_url.trim_end_matches('/').to_string()
    }
}

pub async fn koios(net: &Net, method: &str, path: &str, body: Option<Value>) -> Result<Value, String> {
    let url = format!("{}{path}", base(net));
    let auth = if net.settings.koios_api_key.is_empty() { String::new() } else { format!("Bearer {}", net.settings.koios_api_key) };
    let mut h: Vec<(&str, &str)> = vec![("Accept", "application/json"), ("Content-Type", "application/json")];
    if !auth.is_empty() {
        h.push(("Authorization", &auth));
    }
    let b = body.map(|v| serde_json::to_vec(&v).unwrap());
    let (st, resp) = net.http(method, &url, &h, b).await?;
    if st == 429 {
        return Err("Koios: przekroczony limit zapytań – spróbuj za chwilę lub dodaj klucz API w ustawieniach".into());
    }
    if !(200..300).contains(&st) {
        let m = serde_json::from_slice::<Value>(&resp).ok().and_then(|v| v["message"].as_str().map(|s| s.to_string())).unwrap_or_default();
        return Err(format!("Koios {st}: {}", m.chars().take(160).collect::<String>()));
    }
    serde_json::from_slice(&resp).map_err(|_| "Koios: zła odpowiedź".into())
}

pub fn parse_utxo(u: &Value) -> Result<Utxo, String> {
    let tx: [u8; 32] = keys::unhex(u["tx_hash"].as_str().ok_or("Koios: brak tx_hash")?)?.try_into().map_err(|_| "Koios: zły tx_hash")?;
    let ix = u["tx_index"].as_u64().ok_or("Koios: brak tx_index")? as u32;
    let addr_s = u["address"].as_str().ok_or("Koios: brak adresu")?;
    let addr = if addr_s.starts_with("addr") { bech32_decode(addr_s)?.1 } else { bs58::decode(addr_s).into_vec().map_err(|_| "Koios: zły adres")? };
    let mut val = Val::ada(num(&u["value"]));
    for a in u["asset_list"].as_array().into_iter().flatten() {
        let p: [u8; 28] = keys::unhex(a["policy_id"].as_str().unwrap_or(""))?.try_into().map_err(|_| "Koios: zła polityka")?;
        let n = keys::unhex(a["asset_name"].as_str().unwrap_or(""))?;
        val.assets.entry(p).or_default().insert(n, num(&a["quantity"]));
    }
    Ok(Utxo { tx, ix, addr, val })
}

pub fn num(v: &Value) -> u64 {
    v.as_str().and_then(|s| s.parse().ok()).or(v.as_u64()).unwrap_or(0)
}

pub async fn utxos(net: &Net, stake_bech: &str) -> Result<Vec<Utxo>, String> {
    let r = koios(net, "POST", "/account_utxos", Some(json!({"_stake_addresses": [stake_bech], "_extended": true}))).await?;
    r.as_array().into_iter().flatten().map(parse_utxo).collect()
}

/// Wartości i adresy wskazanych wejść (do przeglądu transakcji dAppa).
pub async fn utxo_info(net: &Net, refs: &[([u8; 32], u32)]) -> Result<BTreeMap<([u8; 32], u32), (Vec<u8>, Val)>, String> {
    let mut out = BTreeMap::new();
    if refs.is_empty() {
        return Ok(out);
    }
    let list: Vec<String> = refs.iter().map(|(h, i)| format!("{}#{i}", keys::hex(h))).collect();
    let r = koios(net, "POST", "/utxo_info", Some(json!({"_utxo_refs": list, "_extended": true}))).await?;
    for u in r.as_array().into_iter().flatten() {
        if let Ok(x) = parse_utxo(u) {
            out.insert((x.tx, x.ix), (x.addr, x.val));
        }
    }
    Ok(out)
}

pub async fn params(net: &Net) -> Result<Params, String> {
    let r = koios(net, "GET", "/epoch_params?order=epoch_no.desc&limit=1", None).await?;
    let p = r.get(0).ok_or("Koios: brak parametrów sieci")?;
    let per_byte = num(&p["coins_per_utxo_size"]);
    Ok(Params { a: num(&p["min_fee_a"]), b: num(&p["min_fee_b"]), per_byte: if per_byte == 0 { 4310 } else { per_byte }, max_size: num(&p["max_tx_size"]).max(4096) })
}

pub async fn tip_slot(net: &Net) -> Result<u64, String> {
    let r = koios(net, "GET", "/tip", None).await?;
    r.get(0).map(|t| num(&t["abs_slot"])).filter(|s| *s > 0).ok_or_else(|| "Koios: brak bieżącego slotu".into())
}

pub async fn submit(net: &Net, tx: &[u8]) -> Result<String, String> {
    let url = format!("{}/submittx", base(net));
    let auth = if net.settings.koios_api_key.is_empty() { String::new() } else { format!("Bearer {}", net.settings.koios_api_key) };
    let mut h: Vec<(&str, &str)> = vec![("Content-Type", "application/cbor"), ("Accept", "application/json")];
    if !auth.is_empty() {
        h.push(("Authorization", &auth));
    }
    let (st, resp) = net.http("POST", &url, &h, Some(tx.to_vec())).await?;
    let text = String::from_utf8_lossy(&resp).to_string();
    if !(200..300).contains(&st) {
        let t = text.replace('\\', "");
        let why = if t.contains("BadInputsUTxO") || t.contains("ValueNotConserved") {
            "środki zostały już wydane – odśwież i spróbuj ponownie".to_string()
        } else if t.contains("OutsideValidityInterval") || t.contains("ExpiredUTxO") {
            "transakcja wygasła".to_string()
        } else if t.contains("FeeTooSmall") {
            "za niska opłata".to_string()
        } else {
            t.chars().take(200).collect()
        };
        return Err(format!("Sieć Cardano odrzuciła transakcję: {why}"));
    }
    Ok(text.trim().trim_matches('"').to_string())
}

pub async fn wait(net: &Net, txid: &str) -> Result<String, String> {
    for _ in 0..20 {
        tokio::time::sleep(std::time::Duration::from_secs(4)).await;
        if let Ok(r) = koios(net, "POST", "/tx_status", Some(json!({"_tx_hashes": [txid]}))).await {
            if r.get(0).map(|x| num(&x["num_confirmations"]) > 0).unwrap_or(false) {
                return Ok("ok".into());
            }
        }
    }
    Ok("pending".into())
}

/// Metadane tokenu: (symbol, miejsca dziesiętne, nazwa).
pub async fn asset_meta(net: &Net, policy: &str, name: &str) -> Result<(String, u32, String), String> {
    let r = koios(net, "POST", "/asset_info", Some(json!({"_asset_list": [[policy, name]]}))).await?;
    let a = r.get(0).ok_or("Token nie istnieje w sieci Cardano")?;
    let reg = &a["token_registry_metadata"];
    let ascii = a["asset_name_ascii"].as_str().unwrap_or("").to_string();
    let p: [u8; 28] = keys::unhex(policy)?.try_into().map_err(|_| "Zła polityka")?;
    let (fallback, _) = asset_label(&p, &keys::unhex(name)?, &BTreeMap::new());
    let sym = reg["ticker"].as_str().map(|s| s.to_string()).or_else(|| a["cip68_metadata"]["333"]["fields"][0]["map"].as_array().and_then(|m| m.iter().find(|x| x["k"]["bytes"] == "7469636b6572")).and_then(|x| x["v"]["bytes"].as_str()).and_then(|h| keys::unhex(h).ok()).and_then(|b| String::from_utf8(b).ok())).unwrap_or(if ascii.is_empty() { fallback } else { ascii.clone() });
    let dec = reg["decimals"].as_u64().map(|d| d as u32).or_else(|| a["cip68_metadata"]["333"]["fields"][0]["map"].as_array().and_then(|m| m.iter().find(|x| x["k"]["bytes"] == "646563696d616c73")).and_then(|x| x["v"]["int"].as_u64()).map(|d| d as u32)).unwrap_or(0).min(18);
    let nm = reg["name"].as_str().unwrap_or(&ascii).chars().take(40).collect();
    Ok((sym.chars().take(16).collect(), dec, nm))
}

/// Klucz tokenu Cardano: POLITYKA.NAZWA (hex) albo POLITYKA (nazwa pusta).
pub fn normalize_token(k: &str) -> Result<String, String> {
    let k = k.trim().to_ascii_lowercase();
    let (p, n) = match k.split_once(['.', ':']) {
        Some((a, b)) => (a.to_string(), b.to_string()),
        None if k.len() > 56 => (k[..56].to_string(), k[56..].to_string()),
        None => (k.clone(), String::new()),
    };
    if p.len() != 56 || !p.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("Token Cardano: POLITYKA (56 znaków hex).NAZWA (hex)".into());
    }
    if n.len() > 64 || n.len() % 2 != 0 || !n.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("Zła nazwa tokenu (hex, maks. 32 bajty)".into());
    }
    Ok(format!("{p}.{n}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bech32_roundtrip() {
        let a = base_address(&[7u8; 28], &[9u8; 28]);
        let s = bech32("addr", &a);
        assert!(s.starts_with("addr1"));
        assert_eq!(parse_address(&s).unwrap(), a);
        let mut bad = s.clone();
        bad.replace_range(10..11, if &s[10..11] == "q" { "p" } else { "q" });
        assert!(parse_address(&bad).is_err());
    }

    #[test]
    fn public_derivation_matches_private() {
        let acct = account_from_bip39(&[3u8; 32], "");
        let x = acct.xpub();
        for role in [0, 1, 2] {
            assert_eq!(acct.derive(role).derive(5).public(), x.derive(role).unwrap().derive(5).unwrap().key);
        }
    }

    #[test]
    fn signature_verifies() {
        use ed25519_dalek::Verifier;
        let k = account_from_bip39(&[1u8; 16], "").derive(0).derive(0);
        let s = k.sign(b"abc");
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&k.public()).unwrap();
        assert!(vk.verify(b"abc", &ed25519_dalek::Signature::from_bytes(&s)).is_ok());
    }

    #[test]
    fn plan_and_parse() {
        let acct = account_from_bip39(&[5u8; 32], "");
        let w = Wallet::from_xpub(&acct.xpub()).unwrap();
        let p = Params { a: 44, b: 155381, per_byte: 4310, max_size: 16384 };
        let pol = [0xabu8; 28];
        let mut tv = Val::ada(1_500_000);
        tv.assets.entry(pol).or_default().insert(b"SNEK".to_vec(), 1000);
        let u = vec![
            Utxo { tx: [1; 32], ix: 0, addr: w.base0.clone(), val: Val::ada(10_000_000) },
            Utxo { tx: [2; 32], ix: 1, addr: w.base0.clone(), val: tv },
        ];
        let to = base_address(&[8u8; 28], &[8u8; 28]);
        let pl = plan_send(&u, &to, &Val::ada(3_000_000), false, &w.base0, &p, 1000).unwrap();
        let body = pl.body();
        let tx = tx_bytes(&body, &[([0; 32], [0; 64])]);
        assert_eq!(pl.fee, p.a * tx.len() as u64 + p.b);
        let d = parse_tx(&tx).unwrap();
        assert_eq!(d.fee, pl.fee);
        assert_eq!(d.outputs[0].val.coin, 3_000_000);
        // token: wejście z tokenem wybrane, reszta zachowuje pozostałe tokeny
        let mut sv = Val::ada(0);
        sv.assets.entry(pol).or_default().insert(b"SNEK".to_vec(), 400);
        let pl = plan_send(&u, &to, &sv, false, &w.base0, &p, 1000).unwrap();
        assert!(pl.ada_with_token > 0);
        assert_eq!(pl.outputs[1].1.qty(&pol, b"SNEK"), 600);
        // wszystko
        let pl = plan_send(&u, &to, &Val::ada(0), true, &w.base0, &p, 1000).unwrap();
        assert_eq!(pl.outputs.len(), 2);
        let sum: u64 = pl.outputs.iter().map(|o| o.1.coin).sum::<u64>() + pl.fee;
        assert_eq!(sum, 11_500_000);
    }

    #[test]
    fn token_key() {
        assert_eq!(normalize_token("279C909F348E533DA5808898F87F9A14BB2C3DFBBACCCD631D927A3F.534E454B").unwrap(), "279c909f348e533da5808898f87f9a14bb2c3dfbbacccd631d927a3f.534e454b");
        assert!(normalize_token("abc.12").is_err());
    }
}

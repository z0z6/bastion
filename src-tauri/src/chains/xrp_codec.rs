//! Kodek binarny XRPL (serializacja JSON -> binarny), na podstawie definicji
//! z ripple-binary-codec 2.11 (osadzony plik `xrpl_definitions.json`).
//! Obsługiwane typy: UInt8/16/32/64, Int32, Hash128/160/192/256, Amount (XRP, IOU, MPT),
//! Blob, AccountID, STObject, STArray, PathSet, Vector256, Currency, Issue.
//! Nieznane pola JSON są pomijane (tak jak w ripple-binary-codec) – podpis obejmuje
//! wyłącznie to, co zostało zserializowane, a przegląd pokazuje te same pola.

use serde_json::{Map, Value};
use std::collections::HashMap;
use std::sync::OnceLock;

static DEFS_TXT: &str = include_str!("xrpl_definitions.json");

pub struct FieldDef {
    pub name: String,
    pub nth: i64,
    pub type_name: String,
    pub type_code: i64,
    pub vl: bool,
    pub serialized: bool,
    pub signing: bool,
}

pub struct Defs {
    pub fields: HashMap<String, FieldDef>,
    pub tx_types: HashMap<String, i64>,
    pub le_types: HashMap<String, i64>,
}

pub fn defs() -> &'static Defs {
    static D: OnceLock<Defs> = OnceLock::new();
    D.get_or_init(|| {
        let v: Value = serde_json::from_str(DEFS_TXT).expect("xrpl defs");
        let types = v["TYPES"].as_object().unwrap();
        let mut fields = HashMap::new();
        for f in v["FIELDS"].as_array().unwrap() {
            let name = f[0].as_str().unwrap().to_string();
            let m = &f[1];
            let tn = m["type"].as_str().unwrap().to_string();
            fields.insert(
                name.clone(),
                FieldDef {
                    name,
                    nth: m["nth"].as_i64().unwrap(),
                    type_code: types.get(&tn).and_then(|x| x.as_i64()).unwrap_or(-2),
                    type_name: tn,
                    vl: m["isVLEncoded"].as_bool().unwrap(),
                    serialized: m["isSerialized"].as_bool().unwrap(),
                    signing: m["isSigningField"].as_bool().unwrap(),
                },
            );
        }
        let map = |k: &str| -> HashMap<String, i64> { v[k].as_object().unwrap().iter().map(|(k, v)| (k.clone(), v.as_i64().unwrap())).collect() };
        Defs { fields, tx_types: map("TRANSACTION_TYPES"), le_types: map("LEDGER_ENTRY_TYPES") }
    })
}

type R<T> = Result<T, String>;

fn field_header(t: i64, n: i64, out: &mut Vec<u8>) {
    let (t, n) = (t as u8, n as u8);
    match (t < 16, n < 16) {
        (true, true) => out.push((t << 4) | n),
        (true, false) => {
            out.push(t << 4);
            out.push(n);
        }
        (false, true) => {
            out.push(n);
            out.push(t);
        }
        (false, false) => {
            out.push(0);
            out.push(t);
            out.push(n);
        }
    }
}

fn vl_prefix(len: usize, out: &mut Vec<u8>) -> R<()> {
    if len <= 192 {
        out.push(len as u8);
    } else if len <= 12480 {
        let l = len - 193;
        out.push(193 + (l >> 8) as u8);
        out.push((l & 0xff) as u8);
    } else if len <= 918744 {
        let l = len - 12481;
        out.push(241 + (l >> 16) as u8);
        out.push(((l >> 8) & 0xff) as u8);
        out.push((l & 0xff) as u8);
    } else {
        return Err("XRPL: zbyt długie pole".into());
    }
    Ok(())
}

// ---------------- adresy ----------------

pub fn b58check_decode(s: &str) -> R<Vec<u8>> {
    let raw = bs58::decode(s.trim()).with_alphabet(bs58::Alphabet::RIPPLE).into_vec().map_err(|_| "Niepoprawny adres XRPL")?;
    if raw.len() < 5 {
        return Err("Niepoprawny adres XRPL".into());
    }
    let (p, c) = raw.split_at(raw.len() - 4);
    let h = super::keys::sha256(&[&super::keys::sha256(&[p])]);
    if &h[..4] != c {
        return Err("Błędna suma kontrolna adresu XRPL".into());
    }
    Ok(p.to_vec())
}

pub fn b58check_encode(payload: &[u8]) -> String {
    let h = super::keys::sha256(&[&super::keys::sha256(&[payload])]);
    let mut v = payload.to_vec();
    v.extend_from_slice(&h[..4]);
    bs58::encode(v).with_alphabet(bs58::Alphabet::RIPPLE).into_string()
}

pub fn decode_account(s: &str) -> R<[u8; 20]> {
    let s = s.trim();
    if s.starts_with('X') {
        return Err("Adresy X… nie są obsługiwane – użyj adresu r… i tagu".into());
    }
    let p = b58check_decode(s)?;
    if p.len() != 21 || p[0] != 0 {
        return Err("Niepoprawny adres XRPL".into());
    }
    Ok(p[1..].try_into().unwrap())
}

pub fn encode_account(id: &[u8; 20]) -> String {
    let mut p = vec![0u8];
    p.extend_from_slice(id);
    b58check_encode(&p)
}

// ---------------- waluty i kwoty ----------------

pub fn currency_bytes(code: &str) -> R<[u8; 20]> {
    let mut out = [0u8; 20];
    if code == "XRP" {
        return Ok(out);
    }
    if code.len() == 40 {
        let b = super::keys::unhex(code)?;
        out.copy_from_slice(&b);
        return Ok(out);
    }
    if code.len() == 3 && code.chars().all(|c| c.is_ascii() && !c.is_ascii_control()) {
        out[12..15].copy_from_slice(code.as_bytes());
        return Ok(out);
    }
    Err(format!("Niepoprawny kod waluty XRPL: {code}"))
}

/// Czytelna nazwa waluty (ISO 3 znaki albo tekst ASCII zakodowany w hex).
pub fn currency_label(code: &str) -> String {
    if code.len() == 40 {
        if let Ok(b) = super::keys::unhex(code) {
            if b[0] != 0 {
                let t: String = b.iter().take_while(|c| **c != 0).map(|c| *c as char).collect();
                if !t.is_empty() && t.chars().all(|c| c.is_ascii_graphic()) {
                    return t;
                }
            }
            if b[..12].iter().all(|x| *x == 0) && b[15..].iter().all(|x| *x == 0) {
                return String::from_utf8_lossy(&b[12..15]).to_string();
            }
        }
        return format!("{}…", &code[..8]);
    }
    code.to_string()
}

/// Kwota IOU (tekst dziesiętny) -> 8 bajtów.
pub fn iou_value_bytes(v: &str) -> R<[u8; 8]> {
    let s = v.trim();
    let (neg, s) = match s.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    let (mant_s, exp_part) = match s.find(['e', 'E']) {
        Some(i) => (&s[..i], s[i + 1..].parse::<i32>().map_err(|_| "XRPL: zła kwota")?),
        None => (s, 0),
    };
    let (int_p, frac_p) = mant_s.split_once('.').unwrap_or((mant_s, ""));
    if int_p.is_empty() && frac_p.is_empty() || !int_p.chars().chain(frac_p.chars()).all(|c| c.is_ascii_digit()) {
        return Err("XRPL: zła kwota".into());
    }
    let mut digits: String = format!("{int_p}{frac_p}");
    let mut exp: i32 = exp_part - frac_p.len() as i32;
    // usuń zera wiodące
    let t = digits.trim_start_matches('0').to_string();
    digits = t;
    if digits.is_empty() {
        let mut out = [0u8; 8];
        out[0] = 0x80;
        return Ok(out);
    }
    // usuń zera końcowe (zwiększając wykładnik)
    while digits.ends_with('0') {
        digits.pop();
        exp += 1;
    }
    if digits.len() > 16 {
        return Err("XRPL: kwota ma więcej niż 16 cyfr znaczących".into());
    }
    // znormalizuj mantysę do 16 cyfr
    let pad = 16 - digits.len();
    exp -= pad as i32;
    let mant: u64 = format!("{digits}{}", "0".repeat(pad)).parse().map_err(|_| "XRPL: zła kwota")?;
    if !(-96..=80).contains(&exp) {
        return Err("XRPL: kwota poza zakresem".into());
    }
    let mut out = mant.to_be_bytes();
    out[0] |= 0x80;
    if !neg {
        out[0] |= 0x40;
    }
    let eb = (97 + exp) as u8;
    out[0] |= eb >> 2;
    out[1] |= (eb & 3) << 6;
    Ok(out)
}

fn amount(v: &Value, out: &mut Vec<u8>) -> R<()> {
    match v {
        Value::String(s) => {
            if s.is_empty() || !s.chars().all(|c| c.is_ascii_digit()) {
                return Err("XRPL: kwota XRP musi być liczbą całkowitą dropów".into());
            }
            let d: u64 = s.parse().map_err(|_| "XRPL: zła kwota")?;
            if d > 100_000_000_000_000_000 {
                return Err("XRPL: kwota poza zakresem".into());
            }
            out.extend_from_slice(&(d | 0x4000_0000_0000_0000).to_be_bytes());
        }
        Value::Object(o) if o.contains_key("mpt_issuance_id") => {
            let val: u64 = o["value"].as_str().ok_or("XRPL: kwota MPT")?.parse().map_err(|_| "XRPL: kwota MPT")?;
            if val > i64::MAX as u64 {
                return Err("XRPL: kwota MPT poza zakresem".into());
            }
            out.push(0x60);
            out.extend_from_slice(&val.to_be_bytes());
            let id = super::keys::unhex(o["mpt_issuance_id"].as_str().ok_or("XRPL: MPT")?)?;
            if id.len() != 24 {
                return Err("XRPL: zły identyfikator MPT".into());
            }
            out.extend_from_slice(&id);
        }
        Value::Object(o) => {
            let val = o.get("value").and_then(|x| x.as_str()).ok_or("XRPL: brak value")?;
            let cur = o.get("currency").and_then(|x| x.as_str()).ok_or("XRPL: brak currency")?;
            let iss = o.get("issuer").and_then(|x| x.as_str()).ok_or("XRPL: brak issuer")?;
            if cur == "XRP" {
                return Err("XRPL: XRP nie może mieć emitenta".into());
            }
            out.extend_from_slice(&iou_value_bytes(val)?);
            out.extend_from_slice(&currency_bytes(cur)?);
            out.extend_from_slice(&decode_account(iss)?);
        }
        _ => return Err("XRPL: zła kwota".into()),
    }
    Ok(())
}

fn issue(v: &Value, out: &mut Vec<u8>) -> R<()> {
    let o = v.as_object().ok_or("XRPL: zły Issue")?;
    if let Some(c) = o.get("currency").and_then(|x| x.as_str()) {
        out.extend_from_slice(&currency_bytes(c)?);
        if let Some(i) = o.get("issuer").and_then(|x| x.as_str()) {
            out.extend_from_slice(&decode_account(i)?);
        } else if c != "XRP" {
            return Err("XRPL: Issue bez emitenta".into());
        }
        return Ok(());
    }
    if let Some(m) = o.get("mpt_issuance_id").and_then(|x| x.as_str()) {
        let id = super::keys::unhex(m)?;
        if id.len() != 24 {
            return Err("XRPL: zły identyfikator MPT".into());
        }
        out.extend_from_slice(&id[4..]);
        let mut no = [0u8; 20];
        no[19] = 1;
        out.extend_from_slice(&no);
        let seq = u32::from_be_bytes(id[..4].try_into().unwrap());
        out.extend_from_slice(&seq.to_le_bytes());
        return Ok(());
    }
    Err("XRPL: zły Issue".into())
}

fn path_set(v: &Value, out: &mut Vec<u8>) -> R<()> {
    let paths = v.as_array().ok_or("XRPL: zły PathSet")?;
    for (i, p) in paths.iter().enumerate() {
        if i > 0 {
            out.push(0xFF);
        }
        for hop in p.as_array().ok_or("XRPL: zły PathSet")? {
            let mut t = 0u8;
            let mut body = vec![];
            if let Some(a) = hop.get("account").and_then(|x| x.as_str()) {
                t |= 0x01;
                body.extend_from_slice(&decode_account(a)?);
            }
            if let Some(c) = hop.get("currency").and_then(|x| x.as_str()) {
                t |= 0x10;
                body.extend_from_slice(&currency_bytes(c)?);
            }
            if let Some(a) = hop.get("issuer").and_then(|x| x.as_str()) {
                t |= 0x20;
                body.extend_from_slice(&decode_account(a)?);
            }
            out.push(t);
            out.extend(body);
        }
    }
    out.push(0x00);
    Ok(())
}

fn uint(v: &Value, max: u64) -> R<u64> {
    let n = match v {
        Value::Number(n) => n.as_u64().ok_or("XRPL: zła liczba")?,
        Value::String(s) => s.parse::<u64>().map_err(|_| "XRPL: zła liczba")?,
        _ => return Err("XRPL: zła liczba".into()),
    };
    if n > max {
        return Err("XRPL: liczba poza zakresem".into());
    }
    Ok(n)
}

fn value_bytes(f: &FieldDef, v: &Value, signing: bool) -> R<Vec<u8>> {
    let d = defs();
    let mut out = vec![];
    match f.type_name.as_str() {
        "UInt8" => out.push(uint(v, 0xff)? as u8),
        "UInt16" => {
            let n = if f.name == "TransactionType" {
                let s = v.as_str().ok_or("XRPL: TransactionType")?;
                *d.tx_types.get(s).ok_or_else(|| format!("XRPL: nieznany typ transakcji {s}"))? as u64
            } else if f.name == "LedgerEntryType" {
                *d.le_types.get(v.as_str().unwrap_or("")).ok_or("XRPL: LedgerEntryType")? as u64
            } else {
                uint(v, 0xffff)?
            };
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        "UInt32" => out.extend_from_slice(&(uint(v, 0xffff_ffff)? as u32).to_be_bytes()),
        "Int32" => {
            let n = v.as_i64().ok_or("XRPL: Int32")?;
            out.extend_from_slice(&(i32::try_from(n).map_err(|_| "XRPL: Int32")?).to_be_bytes());
        }
        "UInt64" => {
            let s = v.as_str().ok_or("XRPL: UInt64 musi być tekstem")?;
            let base10 = ["MaximumAmount", "OutstandingAmount", "MPTAmount", "LockedAmount", "ConfidentialOutstandingAmount"].contains(&f.name.as_str());
            let n = if base10 { s.parse::<u64>().map_err(|_| "XRPL: UInt64")? } else {
                if s.is_empty() || s.len() > 16 {
                    return Err("XRPL: UInt64".into());
                }
                u64::from_str_radix(s, 16).map_err(|_| "XRPL: UInt64")?
            };
            out.extend_from_slice(&n.to_be_bytes());
        }
        "Hash128" | "Hash160" | "Hash192" | "Hash256" => {
            let len = match f.type_name.as_str() {
                "Hash128" => 16,
                "Hash160" => 20,
                "Hash192" => 24,
                _ => 32,
            };
            let b = super::keys::unhex(v.as_str().ok_or("XRPL: hash")?)?;
            if b.len() != len {
                return Err(format!("XRPL: pole {} ma złą długość", f.name));
            }
            out.extend(b);
        }
        "Amount" => amount(v, &mut out)?,
        "Blob" => out.extend(super::keys::unhex(v.as_str().ok_or("XRPL: blob")?)?),
        "AccountID" => out.extend_from_slice(&decode_account(v.as_str().ok_or("XRPL: konto")?)?),
        "Currency" => out.extend_from_slice(&currency_bytes(v.as_str().ok_or("XRPL: waluta")?)?),
        "Issue" => issue(v, &mut out)?,
        "PathSet" => path_set(v, &mut out)?,
        "Vector256" => {
            for h in v.as_array().ok_or("XRPL: Vector256")? {
                let b = super::keys::unhex(h.as_str().ok_or("XRPL: Vector256")?)?;
                if b.len() != 32 {
                    return Err("XRPL: Vector256".into());
                }
                out.extend(b);
            }
        }
        "STObject" => {
            out.extend(serialize_object(v.as_object().ok_or("XRPL: obiekt")?, signing)?);
            out.push(0xE1);
        }
        "STArray" => {
            for el in v.as_array().ok_or("XRPL: tablica")? {
                let o = el.as_object().ok_or("XRPL: element tablicy")?;
                if o.len() != 1 {
                    return Err("XRPL: element tablicy musi mieć jedno pole".into());
                }
                let (name, inner) = o.iter().next().unwrap();
                let fd = d.fields.get(name).ok_or_else(|| format!("XRPL: nieznane pole {name}"))?;
                field_header(fd.type_code, fd.nth, &mut out);
                out.extend(serialize_object(inner.as_object().ok_or("XRPL: obiekt")?, signing)?);
                out.push(0xE1);
            }
            out.push(0xF1);
        }
        other => return Err(format!("XRPL: typ pola {other} ({}) nie jest obsługiwany", f.name)),
    }
    Ok(out)
}

/// Serializacja obiektu (bez znacznika końca). `signing` = pomiń pola spoza podpisu.
pub fn serialize_object(o: &Map<String, Value>, signing: bool) -> R<Vec<u8>> {
    let d = defs();
    let mut fs: Vec<&FieldDef> = o.keys().filter_map(|k| d.fields.get(k)).filter(|f| f.serialized && (!signing || f.signing)).collect();
    fs.sort_by_key(|f| (f.type_code, f.nth));
    let mut out = vec![];
    for f in fs {
        let v = &o[&f.name];
        let body = value_bytes(f, v, signing)?;
        field_header(f.type_code, f.nth, &mut out);
        if f.vl {
            vl_prefix(body.len(), &mut out)?;
        }
        out.extend(body);
    }
    Ok(out)
}

pub fn encode(tx: &Value) -> R<Vec<u8>> {
    serialize_object(tx.as_object().ok_or("XRPL: transakcja musi być obiektem")?, false)
}

pub fn encode_for_signing(tx: &Value) -> R<Vec<u8>> {
    let mut v = vec![0x53, 0x54, 0x58, 0x00];
    v.extend(serialize_object(tx.as_object().ok_or("XRPL: transakcja musi być obiektem")?, true)?);
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iou_values() {
        assert_eq!(super::super::keys::hex(&iou_value_bytes("0").unwrap()), "8000000000000000");
        assert_eq!(super::super::keys::hex(&iou_value_bytes("1").unwrap()), "d4838d7ea4c68000");
    }
}

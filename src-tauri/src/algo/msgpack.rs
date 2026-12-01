//! Kanoniczny MessagePack zgodny z go-algorand:
//! * `V` – budowanie własnych struktur (klucze sortowane, puste pola pomijane),
//! * `D` – dekodowanie dowolnych transakcji (dAppy, router swapów) i ponowne
//!   kanoniczne zakodowanie, tak by podpis obejmował dokładnie to, co liczy węzeł.

pub enum V {
    U(u64),
    B(Vec<u8>),
    /// tablica stałej długości (adres, hash) – pomijana gdy same zera
    F([u8; 32]),
    S(String),
    A(Vec<V>),
    M(Vec<(&'static str, V)>),
}

impl V {
    /// Mapa z automatycznym pominięciem pustych wartości (omitempty).
    pub fn map(mut fields: Vec<(&'static str, V)>) -> V {
        fields.retain(|(_, v)| !v.is_empty());
        fields.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        V::M(fields)
    }
    fn is_empty(&self) -> bool {
        match self {
            V::U(x) => *x == 0,
            V::B(b) => b.is_empty(),
            V::F(f) => f.iter().all(|x| *x == 0),
            V::S(s) => s.is_empty(),
            V::A(a) => a.is_empty(),
            V::M(m) => m.is_empty(),
        }
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(512);
        self.write(&mut out);
        out
    }
    fn write(&self, o: &mut Vec<u8>) {
        match self {
            V::U(x) => w_uint(o, *x),
            V::B(b) => w_bin(o, b),
            V::F(f) => w_bin(o, f),
            V::S(s) => w_str(o, s),
            V::A(a) => {
                w_arr_hdr(o, a.len());
                for v in a {
                    v.write(o);
                }
            }
            V::M(m) => {
                w_map_hdr(o, m.len());
                for (k, v) in m {
                    w_str(o, k);
                    v.write(o);
                }
            }
        }
    }
}

// ---------------- niskopoziomowy zapis ----------------

fn w_uint(o: &mut Vec<u8>, x: u64) {
    if x < 0x80 {
        o.push(x as u8);
    } else if x <= 0xff {
        o.push(0xcc);
        o.push(x as u8);
    } else if x <= 0xffff {
        o.push(0xcd);
        o.extend_from_slice(&(x as u16).to_be_bytes());
    } else if x <= 0xffff_ffff {
        o.push(0xce);
        o.extend_from_slice(&(x as u32).to_be_bytes());
    } else {
        o.push(0xcf);
        o.extend_from_slice(&x.to_be_bytes());
    }
}
fn w_int(o: &mut Vec<u8>, x: i64) {
    if x >= 0 {
        return w_uint(o, x as u64);
    }
    if x >= -32 {
        o.push(x as i8 as u8);
    } else if x >= i8::MIN as i64 {
        o.push(0xd0);
        o.push(x as i8 as u8);
    } else if x >= i16::MIN as i64 {
        o.push(0xd1);
        o.extend_from_slice(&(x as i16).to_be_bytes());
    } else if x >= i32::MIN as i64 {
        o.push(0xd2);
        o.extend_from_slice(&(x as i32).to_be_bytes());
    } else {
        o.push(0xd3);
        o.extend_from_slice(&x.to_be_bytes());
    }
}
fn w_bin(o: &mut Vec<u8>, b: &[u8]) {
    let n = b.len();
    if n <= 0xff {
        o.push(0xc4);
        o.push(n as u8);
    } else if n <= 0xffff {
        o.push(0xc5);
        o.extend_from_slice(&(n as u16).to_be_bytes());
    } else {
        o.push(0xc6);
        o.extend_from_slice(&(n as u32).to_be_bytes());
    }
    o.extend_from_slice(b);
}
fn w_str(o: &mut Vec<u8>, s: &str) {
    let n = s.len();
    if n < 32 {
        o.push(0xa0 | n as u8);
    } else if n <= 0xff {
        o.push(0xd9);
        o.push(n as u8);
    } else if n <= 0xffff {
        o.push(0xda);
        o.extend_from_slice(&(n as u16).to_be_bytes());
    } else {
        o.push(0xdb);
        o.extend_from_slice(&(n as u32).to_be_bytes());
    }
    o.extend_from_slice(s.as_bytes());
}
fn w_arr_hdr(o: &mut Vec<u8>, n: usize) {
    if n < 16 {
        o.push(0x90 | n as u8);
    } else if n <= 0xffff {
        o.push(0xdc);
        o.extend_from_slice(&(n as u16).to_be_bytes());
    } else {
        o.push(0xdd);
        o.extend_from_slice(&(n as u32).to_be_bytes());
    }
}
fn w_map_hdr(o: &mut Vec<u8>, n: usize) {
    if n < 16 {
        o.push(0x80 | n as u8);
    } else if n <= 0xffff {
        o.push(0xde);
        o.extend_from_slice(&(n as u16).to_be_bytes());
    } else {
        o.push(0xdf);
        o.extend_from_slice(&(n as u32).to_be_bytes());
    }
}

// ---------------- dekodowanie ----------------

#[derive(Clone, Debug, PartialEq)]
pub enum D {
    Nil,
    Bool(bool),
    U(u64),
    I(i64),
    Bin(Vec<u8>),
    Str(String),
    Arr(Vec<D>),
    Map(Vec<(String, D)>),
}

const MAX_DEPTH: usize = 16;
const MAX_LEN: usize = 1 << 20;

pub fn decode(b: &[u8]) -> Result<D, String> {
    let mut p = 0usize;
    let d = dec(b, &mut p, 0)?;
    if p != b.len() {
        return Err("msgpack: nadmiarowe bajty".into());
    }
    Ok(d)
}

fn take<'a>(b: &'a [u8], p: &mut usize, n: usize) -> Result<&'a [u8], String> {
    if n > MAX_LEN || *p + n > b.len() {
        return Err("msgpack: ucięte dane".into());
    }
    let s = &b[*p..*p + n];
    *p += n;
    Ok(s)
}
fn be(b: &[u8]) -> u64 {
    b.iter().fold(0u64, |a, x| (a << 8) | *x as u64)
}

fn dec(b: &[u8], p: &mut usize, depth: usize) -> Result<D, String> {
    if depth > MAX_DEPTH {
        return Err("msgpack: za głębokie zagnieżdżenie".into());
    }
    let t = take(b, p, 1)?[0];
    Ok(match t {
        0x00..=0x7f => D::U(t as u64),
        0x80..=0x8f => dec_map(b, p, (t & 0x0f) as usize, depth)?,
        0x90..=0x9f => dec_arr(b, p, (t & 0x0f) as usize, depth)?,
        0xa0..=0xbf => dec_str(b, p, (t & 0x1f) as usize)?,
        0xc0 => D::Nil,
        0xc2 => D::Bool(false),
        0xc3 => D::Bool(true),
        0xc4 => {
            let n = take(b, p, 1)?[0] as usize;
            D::Bin(take(b, p, n)?.to_vec())
        }
        0xc5 => {
            let n = be(take(b, p, 2)?) as usize;
            D::Bin(take(b, p, n)?.to_vec())
        }
        0xc6 => {
            let n = be(take(b, p, 4)?) as usize;
            D::Bin(take(b, p, n)?.to_vec())
        }
        0xcc => D::U(be(take(b, p, 1)?)),
        0xcd => D::U(be(take(b, p, 2)?)),
        0xce => D::U(be(take(b, p, 4)?)),
        0xcf => D::U(be(take(b, p, 8)?)),
        0xd0 => D::I(take(b, p, 1)?[0] as i8 as i64),
        0xd1 => D::I(i16::from_be_bytes(take(b, p, 2)?.try_into().unwrap()) as i64),
        0xd2 => D::I(i32::from_be_bytes(take(b, p, 4)?.try_into().unwrap()) as i64),
        0xd3 => D::I(i64::from_be_bytes(take(b, p, 8)?.try_into().unwrap())),
        0xd9 => {
            let n = take(b, p, 1)?[0] as usize;
            dec_str(b, p, n)?
        }
        0xda => {
            let n = be(take(b, p, 2)?) as usize;
            dec_str(b, p, n)?
        }
        0xdb => {
            let n = be(take(b, p, 4)?) as usize;
            dec_str(b, p, n)?
        }
        0xdc => {
            let n = be(take(b, p, 2)?) as usize;
            dec_arr(b, p, n, depth)?
        }
        0xdd => {
            let n = be(take(b, p, 4)?) as usize;
            dec_arr(b, p, n, depth)?
        }
        0xde => {
            let n = be(take(b, p, 2)?) as usize;
            dec_map(b, p, n, depth)?
        }
        0xdf => {
            let n = be(take(b, p, 4)?) as usize;
            dec_map(b, p, n, depth)?
        }
        0xe0..=0xff => D::I(t as i8 as i64),
        _ => return Err(format!("msgpack: nieobsługiwany typ 0x{t:02x}")),
    })
}
fn dec_str(b: &[u8], p: &mut usize, n: usize) -> Result<D, String> {
    let s = take(b, p, n)?;
    Ok(D::Str(String::from_utf8(s.to_vec()).map_err(|_| "msgpack: zły UTF-8")?))
}
fn dec_arr(b: &[u8], p: &mut usize, n: usize, depth: usize) -> Result<D, String> {
    if n > 4096 {
        return Err("msgpack: za długa tablica".into());
    }
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        v.push(dec(b, p, depth + 1)?);
    }
    Ok(D::Arr(v))
}
fn dec_map(b: &[u8], p: &mut usize, n: usize, depth: usize) -> Result<D, String> {
    if n > 4096 {
        return Err("msgpack: za duża mapa".into());
    }
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        let k = match dec(b, p, depth + 1)? {
            D::Str(s) => s,
            D::U(x) => x.to_string(),
            _ => return Err("msgpack: klucz mapy nie jest tekstem".into()),
        };
        // zduplikowane klucze: nasz przegląd czyta pierwszy, a kanoniczne
        // ponowne kodowanie ich nie usuwa – odrzucamy niejednoznaczne dane
        if v.iter().any(|(kk, _)| *kk == k) {
            return Err("msgpack: zduplikowany klucz mapy".into());
        }
        let val = dec(b, p, depth + 1)?;
        v.push((k, val));
    }
    Ok(D::Map(v))
}

impl D {
    pub fn get(&self, k: &str) -> Option<&D> {
        match self {
            D::Map(m) => m.iter().find(|(kk, _)| kk == k).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn u(&self, k: &str) -> u64 {
        match self.get(k) {
            Some(D::U(x)) => *x,
            _ => 0,
        }
    }
    pub fn bin(&self, k: &str) -> Option<&[u8]> {
        match self.get(k) {
            Some(D::Bin(b)) => Some(b),
            _ => None,
        }
    }
    pub fn addr(&self, k: &str) -> Option<[u8; 32]> {
        self.bin(k).filter(|b| b.len() == 32).map(|b| b.try_into().unwrap())
    }
    pub fn str(&self, k: &str) -> Option<&str> {
        match self.get(k) {
            Some(D::Str(s)) => Some(s),
            _ => None,
        }
    }
    pub fn set(&mut self, k: &str, v: D) {
        if let D::Map(m) = self {
            if let Some(e) = m.iter_mut().find(|(kk, _)| kk == k) {
                e.1 = v;
            } else {
                m.push((k.to_string(), v));
            }
        }
    }
    pub fn remove(&mut self, k: &str) {
        if let D::Map(m) = self {
            m.retain(|(kk, _)| kk != k);
        }
    }
    fn is_empty(&self) -> bool {
        match self {
            D::Nil => true,
            D::Bool(b) => !*b,
            D::U(x) => *x == 0,
            D::I(x) => *x == 0,
            D::Bin(b) => b.is_empty() || (b.len() == 32 && b.iter().all(|x| *x == 0)),
            D::Str(s) => s.is_empty(),
            D::Arr(a) => a.is_empty(),
            D::Map(m) => m.iter().all(|(_, v)| v.is_empty()),
        }
    }
    /// Kanoniczne kodowanie: klucze sortowane, puste wartości w mapach pominięte.
    pub fn encode(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(512);
        self.write(&mut o);
        o
    }
    fn write(&self, o: &mut Vec<u8>) {
        match self {
            D::Nil => o.push(0xc0),
            D::Bool(b) => o.push(if *b { 0xc3 } else { 0xc2 }),
            D::U(x) => w_uint(o, *x),
            D::I(x) => w_int(o, *x),
            D::Bin(b) => w_bin(o, b),
            D::Str(s) => w_str(o, s),
            D::Arr(a) => {
                w_arr_hdr(o, a.len());
                for v in a {
                    v.write(o);
                }
            }
            D::Map(m) => {
                let mut f: Vec<&(String, D)> = m.iter().filter(|(_, v)| !v.is_empty()).collect();
                f.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
                w_map_hdr(o, f.len());
                for (k, v) in f {
                    w_str(o, k);
                    v.write(o);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip_canonical() {
        let v = V::map(vec![
            ("snd", V::F([7; 32])),
            ("amt", V::U(70000)),
            ("note", V::B(vec![0])),
            ("type", V::S("pay".into())),
            ("apaa", V::A(vec![V::B(vec![]), V::B(vec![1, 2])])),
        ]);
        let b = v.encode();
        let d = decode(&b).unwrap();
        assert_eq!(d.encode(), b);
        assert_eq!(d.u("amt"), 70000);
        assert!(decode(&b[..b.len() - 1]).is_err());
    }
}

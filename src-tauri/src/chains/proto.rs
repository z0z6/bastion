//! Minimalny protobuf (proto3): zapis wybranych pól i ogólny odczyt do przeglądu.

#[derive(Default, Clone)]
pub struct PW(pub Vec<u8>);

impl PW {
    pub fn varint_raw(&mut self, mut v: u64) {
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                self.0.push(b);
                break;
            }
            self.0.push(b | 0x80);
        }
    }
    fn tag(&mut self, f: u32, wt: u8) {
        self.varint_raw(((f as u64) << 3) | wt as u64);
    }
    /// uint64/int64/uint32/bool/enum (pomija wartość domyślną 0)
    pub fn uint(&mut self, f: u32, v: u64) {
        if v != 0 {
            self.tag(f, 0);
            self.varint_raw(v);
        }
    }
    pub fn int(&mut self, f: u32, v: i64) {
        if v != 0 {
            self.tag(f, 0);
            self.varint_raw(v as u64);
        }
    }
    pub fn sint(&mut self, f: u32, v: i64) {
        if v != 0 {
            self.tag(f, 0);
            self.varint_raw(((v << 1) ^ (v >> 63)) as u64);
        }
    }
    pub fn bytes(&mut self, f: u32, b: &[u8]) {
        self.tag(f, 2);
        self.varint_raw(b.len() as u64);
        self.0.extend_from_slice(b);
    }
    pub fn msg(&mut self, f: u32, m: &PW) {
        self.bytes(f, &m.0);
    }
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub enum WV<'a> {
    V(u64),
    B(&'a [u8]),
    F64(u64),
    F32(u32),
}

pub type Fields<'a> = Vec<(u32, WV<'a>)>;

fn read_varint(b: &[u8], p: &mut usize) -> Result<u64, String> {
    let mut v: u64 = 0;
    for i in 0..10 {
        let x = *b.get(*p).ok_or("protobuf: dane urwane")?;
        *p += 1;
        v |= ((x & 0x7f) as u64) << (7 * i);
        if x & 0x80 == 0 {
            return Ok(v);
        }
    }
    Err("protobuf: zły varint".into())
}

/// Odczyt jednego poziomu wiadomości.
pub fn parse(b: &[u8]) -> Result<Fields<'_>, String> {
    let mut p = 0;
    let mut out = vec![];
    while p < b.len() {
        let k = read_varint(b, &mut p)?;
        let f = (k >> 3) as u32;
        if f == 0 {
            return Err("protobuf: pole 0".into());
        }
        let v = match k & 7 {
            0 => WV::V(read_varint(b, &mut p)?),
            1 => {
                let s = b.get(p..p + 8).ok_or("protobuf: dane urwane")?;
                p += 8;
                WV::F64(u64::from_le_bytes(s.try_into().unwrap()))
            }
            2 => {
                let n = read_varint(b, &mut p)? as usize;
                let s = b.get(p..p.checked_add(n).ok_or("protobuf")?).ok_or("protobuf: dane urwane")?;
                p += n;
                WV::B(s)
            }
            5 => {
                let s = b.get(p..p + 4).ok_or("protobuf: dane urwane")?;
                p += 4;
                WV::F32(u32::from_le_bytes(s.try_into().unwrap()))
            }
            _ => return Err("protobuf: nieobsługiwany typ pola".into()),
        };
        out.push((f, v));
    }
    Ok(out)
}

pub fn get_u<'a>(m: &Fields<'a>, f: u32) -> u64 {
    m.iter().rev().find_map(|(k, v)| if *k == f { if let WV::V(x) = v { Some(*x) } else { None } } else { None }).unwrap_or(0)
}
pub fn get_s(m: &Fields<'_>, f: u32) -> i64 {
    let u = get_u(m, f);
    ((u >> 1) as i64) ^ -((u & 1) as i64)
}
pub fn get_b<'a>(m: &Fields<'a>, f: u32) -> Option<&'a [u8]> {
    m.iter().rev().find_map(|(k, v)| if *k == f { if let WV::B(x) = v { Some(*x) } else { None } } else { None })
}
pub fn all_b<'a>(m: &Fields<'a>, f: u32) -> Vec<&'a [u8]> {
    m.iter().filter_map(|(k, v)| if *k == f { if let WV::B(x) = v { Some(*x) } else { None } } else { None }).collect()
}
pub fn has(m: &Fields<'_>, f: u32) -> bool {
    m.iter().any(|(k, _)| *k == f)
}

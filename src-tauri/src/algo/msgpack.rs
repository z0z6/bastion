//! Minimalny, kanoniczny koder MessagePack zgodny z go-algorand
//! (klucze map sortowane bajtowo, najkrótsze kodowanie liczb, pomijanie zer).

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
            V::U(x) => {
                let x = *x;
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
            V::B(b) => {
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
            V::F(f) => V::B(f.to_vec()).write(o),
            V::S(s) => {
                let n = s.len();
                if n < 32 {
                    o.push(0xa0 | n as u8);
                } else if n <= 0xff {
                    o.push(0xd9);
                    o.push(n as u8);
                } else {
                    o.push(0xda);
                    o.extend_from_slice(&(n as u16).to_be_bytes());
                }
                o.extend_from_slice(s.as_bytes());
            }
            V::A(a) => {
                let n = a.len();
                if n < 16 {
                    o.push(0x90 | n as u8);
                } else {
                    o.push(0xdc);
                    o.extend_from_slice(&(n as u16).to_be_bytes());
                }
                for v in a {
                    v.write(o);
                }
            }
            V::M(m) => {
                let n = m.len();
                if n < 16 {
                    o.push(0x80 | n as u8);
                } else {
                    o.push(0xde);
                    o.extend_from_slice(&(n as u16).to_be_bytes());
                }
                for (k, v) in m {
                    V::S((*k).to_string()).write(o);
                    v.write(o);
                }
            }
        }
    }
}

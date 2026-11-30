use super::address::Addr;
use super::msgpack::V;
use super::sha512_256;

#[derive(Clone, Debug)]
pub enum Kind {
    Pay { rcv: Addr, amt: u64 },
    Axfer { xaid: u64, arcv: Addr, aamt: u64 },
}

#[derive(Clone, Debug)]
pub struct Txn {
    pub kind: Kind,
    pub snd: Addr,
    pub fee: u64,
    pub fv: u64,
    pub lv: u64,
    pub gen: String,
    pub gh: [u8; 32],
    pub grp: [u8; 32],
    pub note: Vec<u8>,
    pub rekey: Addr,
}

impl Txn {
    pub fn to_value(&self) -> V {
        let mut f: Vec<(&'static str, V)> = vec![
            ("snd", V::F(self.snd)),
            ("fee", V::U(self.fee)),
            ("fv", V::U(self.fv)),
            ("lv", V::U(self.lv)),
            ("gen", V::S(self.gen.clone())),
            ("gh", V::F(self.gh)),
            ("grp", V::F(self.grp)),
            ("note", V::B(self.note.clone())),
            ("rekey", V::F(self.rekey)),
        ];
        match &self.kind {
            Kind::Pay { rcv, amt } => {
                f.push(("type", V::S("pay".into())));
                f.push(("rcv", V::F(*rcv)));
                f.push(("amt", V::U(*amt)));
            }
            Kind::Axfer { xaid, arcv, aamt } => {
                f.push(("type", V::S("axfer".into())));
                f.push(("xaid", V::U(*xaid)));
                f.push(("arcv", V::F(*arcv)));
                f.push(("aamt", V::U(*aamt)));
            }
        }
        V::map(f)
    }

    pub fn encode(&self) -> Vec<u8> {
        self.to_value().encode()
    }

    /// TxID = SHA512/256("TX" || msgpack(txn)) – to właśnie podpisuje Falcon
    /// (program LogicSig wykonuje `txn TxID`).
    pub fn id(&self) -> [u8; 32] {
        sha512_256(&[b"TX", &self.encode()])
    }
}

pub fn group_id(txns: &[Txn]) -> [u8; 32] {
    let list: Vec<V> = txns.iter().map(|t| V::F(t.id())).collect();
    let v = V::map(vec![("txlist", V::A(list))]);
    sha512_256(&[b"TG", &v.encode()])
}

pub fn signed_ed25519(txn: &Txn, sig: &[u8; 64], sgnr: Option<Addr>) -> Vec<u8> {
    let mut f = vec![("sig", V::B(sig.to_vec())), ("txn", txn.to_value())];
    if let Some(a) = sgnr {
        f.push(("sgnr", V::F(a)));
    }
    V::map(f).encode()
}

pub fn signed_lsig(txn: &Txn, program: &[u8], args: Vec<Vec<u8>>, sgnr: Option<Addr>) -> Vec<u8> {
    let lsig = V::map(vec![
        ("l", V::B(program.to_vec())),
        ("arg", V::A(args.into_iter().map(V::B).collect())),
    ]);
    let mut f = vec![("lsig", lsig), ("txn", txn.to_value())];
    if let Some(a) = sgnr {
        f.push(("sgnr", V::F(a)));
    }
    V::map(f).encode()
}

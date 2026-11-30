//! Natywne konta Falcon-1024 (Algorand v5.0.0, schemat "f1").
//!
//! Zgodnie z go-algorand (cmd/algokey, data/basics/pq_address.go) i algosdk 3.9:
//!   ziarno   = SHA512/256("PQK" || "f1" || entropia32)   (entropia = fraza 25 słów)
//!   klucz    = Falcon-1024 det. keygen(ziarno)
//!   adres    = SHA512/256("PQA" || "f1" || salt || pk), najniższy salt dający
//!              adres, który NIE jest punktem krzywej Ed25519
//!   podpis   = Falcon det1024 (compressed) nad "TX" || msgpack(txn)
//!   SignedTxn: {pqsig:{pk, sch:"f1", sig, slt}, sgnr?, txn}
//! Opłata: transakcja z podpisem Falcon kosztuje 3 jednostki opłaty minimalnej.

use super::address::Addr;
use super::falcon_account::is_on_curve;
use super::msgpack::D;
use super::sha512_256;
use crate::falcon::{self, FalconKeyPair};

pub const SCHEME: [u8; 2] = *b"f1";
/// mnożnik opłaty minimalnej dla podpisu Falcon-1024 (1 + 2)
pub const FEE_UNITS: u64 = 3;

pub struct PqKey {
    pub kp: FalconKeyPair,
    pub salt: u8,
    pub address: Addr,
}

pub fn seed_from_entropy(entropy: &[u8]) -> [u8; 32] {
    sha512_256(&[b"PQK", &SCHEME, entropy])
}

pub fn address_of(pk: &[u8]) -> Result<(u8, Addr), String> {
    for salt in 0..=255u8 {
        let a = sha512_256(&[b"PQA", &SCHEME, &[salt], pk]);
        if !is_on_curve(&a) {
            return Ok((salt, a));
        }
    }
    Err("Brak kanonicznego adresu dla klucza Falcon".into())
}

pub fn derive(entropy: &[u8]) -> Result<PqKey, String> {
    if entropy.len() != 32 {
        return Err("entropia PQ musi mieć 32 bajty".into());
    }
    let mut seed = seed_from_entropy(entropy);
    let kp = falcon::keygen_from_seed(&seed);
    zeroize::Zeroize::zeroize(&mut seed);
    let kp = kp?;
    let (salt, address) = address_of(&kp.public)?;
    Ok(PqKey { kp, salt, address })
}

impl PqKey {
    /// Podpisuje transakcję (kanoniczne bajty msgpack) i zwraca mapę `pqsig`.
    pub fn sign_txn(&self, txn_bytes: &[u8]) -> Result<D, String> {
        let mut msg = Vec::with_capacity(txn_bytes.len() + 2);
        msg.extend_from_slice(b"TX");
        msg.extend_from_slice(txn_bytes);
        let sig = falcon::sign(self.kp.private.as_slice(), &msg)?;
        if !falcon::verify(&self.kp.public, &sig, &msg) {
            return Err("Autotest podpisu Falcon nie powiódł się".into());
        }
        Ok(self.pqsig(sig))
    }
    fn pqsig(&self, sig: Vec<u8>) -> D {
        D::Map(vec![
            ("pk".into(), D::Bin(self.kp.public.clone())),
            ("sch".into(), D::Bin(SCHEME.to_vec())),
            ("sig".into(), D::Bin(sig)),
            ("slt".into(), D::U(self.salt as u64)),
        ])
    }
}

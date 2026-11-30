//! Konto Algorand kontrolowane kluczem Falcon-1024 (konto LogicSig).
//!
//! Program (TEAL v12), dokładnie jak w algorandfoundation/falcon-signatures:
//!   #pragma version 12
//!   bytecblock <COUNTER>
//!   txn TxID
//!   arg 0
//!   pushbytes <FALCON_PUBLIC_KEY>
//!   falcon_verify
//! COUNTER zwiększany, aż adres programu NIE jest punktem krzywej Edwards25519 –
//! wtedy nie istnieje żaden klucz Ed25519 (także „odzyskany” komputerem
//! kwantowym), który mógłby autoryzować to konto.

use super::address::{logicsig_address, Addr};
use crate::falcon;
use curve25519_dalek::edwards::CompressedEdwardsY;

pub const PREFIX: [u8; 11] = [0x0c, 0x26, 0x01, 0x01, 0x00, 0x31, 0x17, 0x2d, 0x80, 0x81, 0x0e];
pub const SUFFIX: u8 = 0x85;

/// Program „dummy” (TEAL v3: `txn RekeyTo; global ZeroAddress; ==`) – dodatkowe
/// transakcje w grupie zwiększają pulę rozmiaru LogicSig (1000 B na transakcję).
pub const DUMMY_PROGRAM: [u8; 6] = [0x03, 0x31, 0x20, 0x32, 0x03, 0x12];
pub const DUMMY_TXNS: usize = 3;

pub fn program(pubkey: &[u8], counter: u8) -> Vec<u8> {
    let mut p = Vec::with_capacity(PREFIX.len() + pubkey.len() + 1);
    p.extend_from_slice(&PREFIX);
    p[4] = counter;
    p.extend_from_slice(pubkey);
    p.push(SUFFIX);
    p
}

/// Szeroki predykat: czy 32 bajty dekodują się do JAKIEGOKOLWIEK punktu
/// krzywej (w tym kodowania niekanoniczne i punkty małego rzędu).
pub fn is_on_curve(a: &Addr) -> bool {
    CompressedEdwardsY(*a).decompress().is_some()
}

#[allow(dead_code)]
pub struct PqLogicSig {
    pub program: Vec<u8>,
    pub address: Addr,
    pub counter: u8,
}

pub fn derive(pubkey: &[u8]) -> Result<PqLogicSig, String> {
    if pubkey.len() != falcon::PUBKEY_SIZE {
        return Err("Nieprawidłowy klucz publiczny Falcon".into());
    }
    for c in 0..=255u8 {
        let p = program(pubkey, c);
        let a = logicsig_address(&p);
        if !is_on_curve(&a) {
            return Ok(PqLogicSig { program: p, address: a, counter: c });
        }
    }
    Err("Klucz Falcon nie nadaje się na adres Algorand".into())
}

pub fn dummy_address() -> Addr {
    logicsig_address(&DUMMY_PROGRAM)
}

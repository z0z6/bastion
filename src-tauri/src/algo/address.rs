use super::sha512_256;
use data_encoding::BASE32_NOPAD;

pub type Addr = [u8; 32];

pub fn encode(pk: &Addr) -> String {
    let h = sha512_256(&[pk]);
    let mut buf = Vec::with_capacity(36);
    buf.extend_from_slice(pk);
    buf.extend_from_slice(&h[28..32]);
    BASE32_NOPAD.encode(&buf)
}

pub fn decode(s: &str) -> Result<Addr, String> {
    let s = s.trim();
    if s.len() != 58 {
        return Err("Adres Algorand ma 58 znaków".into());
    }
    let raw = BASE32_NOPAD
        .decode(s.to_ascii_uppercase().as_bytes())
        .map_err(|_| "Nieprawidłowe znaki w adresie".to_string())?;
    if raw.len() != 36 {
        return Err("Nieprawidłowy adres".into());
    }
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&raw[..32]);
    let h = sha512_256(&[&pk]);
    if raw[32..36] != h[28..32] {
        return Err("Błędna suma kontrolna adresu – sprawdź, czy nie ma literówki".into());
    }
    Ok(pk)
}

pub fn is_zero(a: &Addr) -> bool {
    a.iter().all(|b| *b == 0)
}

/// Adres LogicSig = SHA512/256("Program" || program)
pub fn logicsig_address(program: &[u8]) -> Addr {
    sha512_256(&[b"Program", program])
}

pub fn txid_string(raw: &[u8; 32]) -> String {
    BASE32_NOPAD.encode(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip() {
        let a = "U4VQCVV4N47N6UUTYTODGC53XHTEITF32VE6M7W3PXP5U2RQ37YSTHGLZY";
        let pk = decode(a).unwrap();
        assert_eq!(encode(&pk), a);
        assert!(decode("U4VQCVV4N47N6UUTYTODGC53XHTEITF32VE6M7W3PXP5U2RQ37YSTHGLZZ").is_err());
    }
}

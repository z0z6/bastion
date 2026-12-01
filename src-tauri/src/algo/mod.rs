pub mod address;
pub mod falcon_account;
pub mod mnemonic;
pub mod pq;
pub mod msgpack;
pub mod tx;

/// Algorand MainNet – stałe weryfikowane przy każdym pobraniu parametrów,
/// żeby złośliwy/podmieniony węzeł nie mógł podsunąć innej sieci.
pub const MAINNET_GENESIS_ID: &str = "mainnet-v1.0";
pub const MAINNET_GENESIS_HASH_B64: &str = "wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8=";
/// USDC (Circle) na Algorand MainNet.
pub const USDC_ASSET_ID: u64 = 31566704;
#[allow(dead_code)]
pub const DECIMALS: u32 = 6;

pub fn sha512_256(parts: &[&[u8]]) -> [u8; 32] {
    use sha2::{Digest, Sha512_256};
    let mut h = Sha512_256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// "12.345" -> 12_345_000 (6 miejsc). Bez liczb zmiennoprzecinkowych.
#[allow(dead_code)]
pub fn parse_amount(s: &str) -> Result<u64, String> {
    let s = s.trim().replace(',', ".").replace(' ', "");
    if s.is_empty() {
        return Err("Podaj kwotę".into());
    }
    let (int, frac) = match s.split_once('.') {
        Some((a, b)) => (a.to_string(), b.to_string()),
        None => (s.clone(), String::new()),
    };
    if !int.chars().all(|c| c.is_ascii_digit()) || !frac.chars().all(|c| c.is_ascii_digit()) {
        return Err("Nieprawidłowa kwota".into());
    }
    if frac.len() > DECIMALS as usize {
        return Err("Maksymalnie 6 miejsc po przecinku".into());
    }
    let int_v: u64 = if int.is_empty() { 0 } else { int.parse().map_err(|_| "Kwota za duża")? };
    let mut frac_p = frac.clone();
    while frac_p.len() < DECIMALS as usize {
        frac_p.push('0');
    }
    let frac_v: u64 = frac_p.parse().unwrap_or(0);
    int_v
        .checked_mul(10u64.pow(DECIMALS))
        .and_then(|v| v.checked_add(frac_v))
        .ok_or_else(|| "Kwota za duża".to_string())
}

pub fn format_amount(micro: u64) -> String {
    let int = micro / 1_000_000;
    let frac = micro % 1_000_000;
    if frac == 0 {
        return group(int);
    }
    let mut f = format!("{frac:06}");
    while f.ends_with('0') {
        f.pop();
    }
    format!("{}.{}", group(int), f)
}

fn group(v: u64) -> String {
    let s = v.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push('\u{202F}');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn amounts() {
        assert_eq!(parse_amount("1").unwrap(), 1_000_000);
        assert_eq!(parse_amount("0,5").unwrap(), 500_000);
        assert_eq!(parse_amount(".000001").unwrap(), 1);
        assert!(parse_amount("1.0000001").is_err());
        assert!(parse_amount("-1").is_err());
        assert!(parse_amount("1e3").is_err());
        assert_eq!(format_amount(1_500_000), "1.5");
        assert_eq!(format_amount(1_234_000_000), "1\u{202F}234");
    }
}

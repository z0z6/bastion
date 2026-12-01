//! Grupy transakcji zbudowane poza portfelem (dAppy przez WalletConnect, router swapów).
//! Zasada: nie ufamy opisowi od strony trzeciej – skutki liczymy sami z transakcji,
//! blokujemy operacje przejmujące konto (rekey, zamknięcie konta), a przed
//! podpisem symulujemy grupę na węźle (błędy, brakujące opłaty za podpis Falcon).

use crate::algo::address::{self, Addr};
use crate::algo::msgpack::{self, D};
use crate::algo::{format_amount, sha512_256, MAINNET_GENESIS_HASH_B64, USDC_ASSET_ID};
use crate::net::Net;
use data_encoding::BASE64;
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Serialize, Clone, Debug)]
pub struct Line {
    pub index: usize,
    pub kind: String,
    pub title: String,
    pub detail: String,
    pub ours: bool,
    pub sign: bool,
    pub flags: Vec<String>,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct Effects {
    /// wypływy z naszych kont: asset id -> kwota w jednostkach bazowych (0 = ALGO, bez opłat)
    pub out: BTreeMap<u64, u64>,
    pub fees: u64,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct Review {
    pub lines: Vec<Line>,
    pub out: Vec<(String, String)>,
    pub fees: String,
    pub warnings: Vec<String>,
    pub blockers: Vec<String>,
}

pub fn txid(t: &D) -> [u8; 32] {
    sha512_256(&[b"TX", &t.encode()])
}

pub fn group_id(txns: &[D]) -> [u8; 32] {
    let list: Vec<D> = txns.iter().map(|t| D::Bin(txid(t).to_vec())).collect();
    let v = D::Map(vec![("txlist".into(), D::Arr(list))]);
    sha512_256(&[b"TG", &v.encode()])
}

fn short(a: &Addr) -> String {
    let s = address::encode(a);
    format!("{}…{}", &s[..6], &s[s.len() - 6..])
}

pub fn mainnet_gh() -> Vec<u8> {
    BASE64.decode(MAINNET_GENESIS_HASH_B64.as_bytes()).unwrap()
}

/// Dekoduje transakcję z bajtów (base64) i sprawdza, że kodowanie jest kanoniczne –
/// inaczej podpis nie zgadzałby się z tym, co liczy węzeł.
pub fn decode_txn(b64: &str) -> Result<D, String> {
    let raw = BASE64.decode(b64.trim().as_bytes()).map_err(|_| "Transakcja: zły base64")?;
    let d = msgpack::decode(&raw)?;
    if !matches!(d, D::Map(_)) || d.str("type").is_none() {
        return Err("To nie jest transakcja Algorand".into());
    }
    if d.encode() != raw {
        return Err("Transakcja nie jest zakodowana kanonicznie – odmawiam podpisu".into());
    }
    Ok(d)
}

/// Analiza grupy. `ours(addr)` mówi, czy nadawca należy do portfela,
/// `to_sign[i]` – czy portfel ma podpisać i-tą transakcję.
pub fn review(txns: &[D], to_sign: &[bool], ours: &dyn Fn(&Addr) -> bool, asset_name: &dyn Fn(u64) -> (String, u32)) -> Review {
    let mut r = Review::default();
    let mut eff = Effects::default();
    let gh = mainnet_gh();
    for (i, t) in txns.iter().enumerate() {
        let snd = t.addr("snd").unwrap_or([0; 32]);
        let mine = ours(&snd);
        let sign = to_sign.get(i).copied().unwrap_or(false);
        let mut flags = vec![];
        if t.bin("gh") != Some(&gh[..]) {
            r.blockers.push(format!("Transakcja {} nie jest z sieci Algorand MainNet", i + 1));
        }
        let ty = t.str("type").unwrap_or("?").to_string();
        if sign {
            if t.addr("rekey").is_some() {
                r.blockers.push(format!("Transakcja {} zmienia klucz konta (rekey) – Bastion tego nie podpisuje z zewnątrz", i + 1));
                flags.push("REKEY".into());
            }
            if t.addr("close").is_some() {
                r.blockers.push(format!("Transakcja {} zamyka konto i przelewa CAŁE saldo ALGO – zablokowano", i + 1));
                flags.push("CLOSE".into());
            }
            if t.addr("aclose").is_some() {
                r.warnings.push(format!("Transakcja {} zamyka pozycję tokena i przenosi całe jego saldo", i + 1));
                flags.push("ASSET CLOSE".into());
            }
            if ty == "keyreg" || ty == "acfg" || ty == "afrz" {
                r.warnings.push(format!("Transakcja {} to nietypowa operacja ({ty})", i + 1));
            }
            eff.fees = eff.fees.saturating_add(t.u("fee"));
        }
        let (title, detail) = match ty.as_str() {
            "pay" => {
                let rcv = t.addr("rcv").unwrap_or([0; 32]);
                let amt = t.u("amt");
                if sign && rcv != snd {
                    let e = eff.out.entry(0).or_default();
                    *e = e.saturating_add(amt);
                }
                (format!("Płatność {} ALGO", format_amount(amt)), format!("{} → {}", short(&snd), short(&rcv)))
            }
            "axfer" => {
                let id = t.u("xaid");
                let amt = t.u("aamt");
                let (name, dec) = asset_name(id);
                let rcv = t.addr("arcv").unwrap_or([0; 32]);
                if amt == 0 && rcv == snd {
                    (format!("Włączenie tokena {name}"), format!("ASA {id}"))
                } else {
                    if sign && rcv != snd {
                        let e = eff.out.entry(id).or_default();
                        *e = e.saturating_add(amt);
                    }
                    (format!("Przelew {} {name}", fmt_units(amt, dec)), format!("{} → {}", short(&snd), short(&rcv)))
                }
            }
            "appl" => {
                let app = t.u("apid");
                let oc = match t.u("apan") {
                    0 => "wywołanie",
                    1 => "dołączenie (opt-in)",
                    2 => "zamknięcie",
                    3 => "wyczyszczenie stanu",
                    4 => "aktualizacja aplikacji",
                    5 => "USUNIĘCIE aplikacji",
                    _ => "?",
                };
                if sign && t.u("apan") >= 4 {
                    r.warnings.push(format!("Transakcja {} modyfikuje/usuwa aplikację {app}", i + 1));
                }
                (format!("Aplikacja {app}: {oc}"), format!("od {}", short(&snd)))
            }
            other => (format!("Transakcja „{other}”"), format!("od {}", short(&snd))),
        };
        r.lines.push(Line { index: i, kind: ty, title, detail, ours: mine, sign, flags });
    }
    for (id, amt) in &eff.out {
        let (name, dec) = if *id == 0 { ("ALGO".to_string(), 6) } else { asset_name(*id) };
        r.out.push((name, fmt_units(*amt, dec)));
    }
    r.fees = format_amount(eff.fees);
    r
}

pub fn fmt_units(v: u64, dec: u32) -> String {
    if dec == 6 {
        return format_amount(v);
    }
    let p = 10u128.pow(dec);
    let int = v as u128 / p;
    let frac = v as u128 % p;
    if frac == 0 || dec == 0 {
        return int.to_string();
    }
    let mut f = format!("{:0width$}", frac, width = dec as usize);
    while f.ends_with('0') {
        f.pop();
    }
    format!("{int}.{f}")
}

pub fn known_asset(id: u64) -> Option<(String, u32)> {
    match id {
        0 => Some(("ALGO".into(), 6)),
        USDC_ASSET_ID => Some(("USDC".into(), 6)),
        _ => None,
    }
}

#[derive(Debug, Default, Serialize)]
pub struct Sim {
    pub failure: Option<String>,
    pub fee_short: u64,
}

/// Symulacja grupy (podpisy puste dla naszych transakcji).
pub async fn simulate(net: &Net, stxns: Vec<D>, min_fee: u64) -> Result<Sim, String> {
    let req = D::Map(vec![
        ("allow-empty-signatures".into(), D::Bool(true)),
        ("txn-groups".into(), D::Arr(vec![D::Map(vec![("txns".into(), D::Arr(stxns))])])),
    ]);
    let v = net.algod_post("/v2/transactions/simulate?format=json", req.encode(), "application/msgpack").await?;
    let g = &v["txn-groups"][0];
    let mut s = Sim::default();
    if let Some(m) = g["failure-message"].as_str().filter(|m| !m.is_empty()) {
        s.failure = Some(m.chars().take(300).collect());
    }
    let usage = g["group-usage"].as_u64().unwrap_or(0);
    let paid = g["group-fees-paid"].as_u64().unwrap_or(0);
    if usage > 0 {
        let need = (usage as u128 * min_fee as u128).div_ceil(1_000_000) as u64;
        s.fee_short = need.saturating_sub(paid);
    }
    Ok(s)
}

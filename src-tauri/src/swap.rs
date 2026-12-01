//! Swapy tokenów przez Haystack Router (dawniej Deflex, TxnLab) – agregator
//! Tinyman v2, Pact, Folks i in. Router obsługuje konta Falcon (signerType=falcon).
//! Router dostarcza transakcje; portfel sam liczy ich skutki i symuluje grupę
//! przed podpisem (extgroup).

use crate::algo::address::Addr;
use crate::algo::msgpack::{self, D};
use crate::net::Net;
use data_encoding::BASE64;
use serde_json::{json, Value};

pub const API: &str = "https://hayrouter.txnlab.dev/api";
/// Darmowy klucz publiczny z dokumentacji SDK (60 zapytań/min).
pub const FREE_KEY: &str = "hay_pk_4zhj33wahuxfplteyif5xpcgnm";
/// Dodatkowa opłata za podpis Falcon (2 jednostki opłaty minimalnej).
pub const FALCON_EXTRA_FEE: u64 = 2000;

pub enum Signer {
    User,
    Lsig(D),
    Secret(Vec<u8>),
}

pub struct Built {
    pub txns: Vec<D>,
    pub signers: Vec<Signer>,
}

fn key(k: &str) -> &str {
    if k.trim().is_empty() {
        FREE_KEY
    } else {
        k.trim()
    }
}

pub async fn quote(
    net: &Net,
    api_key: &str,
    algod_uri: &str,
    from: u64,
    to: u64,
    amount: u64,
    address: &str,
    opt_in: bool,
    falcon: bool,
    slippage: f64,
) -> Result<Value, String> {
    let mut url = format!(
        "{API}/fetchQuote?algodUri={}&algodToken=&algodPort=443&feeBps=10&fromASAID={from}&toASAID={to}&amount={amount}\
&type=fixed-input&disabledProtocols=&maxGroupSize=16&maxDepth=4&optIn={opt_in}&address={address}&slippage={slippage}",
        urlenc(algod_uri)
    );
    if falcon {
        url.push_str("&signerType=falcon");
    }
    net.api("GET", &url, &[("X-API-Key", key(api_key))], None).await
}

pub async fn fetch_txns(net: &Net, api_key: &str, address: &str, payload: &Value, slippage: f64) -> Result<Value, String> {
    let body = json!({ "address": address, "txnPayloadJSON": payload, "slippage": slippage });
    net.api(
        "POST",
        &format!("{API}/fetchExecuteSwapTxns"),
        &[("X-API-Key", key(api_key))],
        Some(body),
    )
    .await
}

fn urlenc(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Wartość z JS-owego Uint8Array zserializowanego do JSON ({"0":12,"1":34,…} lub [12,34]).
fn bytes_of(v: &Value) -> Result<Vec<u8>, String> {
    match v {
        Value::Array(a) => a.iter().map(|x| x.as_u64().filter(|n| *n < 256).map(|n| n as u8).ok_or("bajt")).collect::<Result<_, _>>().map_err(|e| e.to_string()),
        Value::Object(o) => {
            let mut out = vec![0u8; o.len()];
            for (k, x) in o {
                let i: usize = k.parse().map_err(|_| "indeks")?;
                if i >= out.len() {
                    return Err("indeks".into());
                }
                out[i] = x.as_u64().filter(|n| *n < 256).ok_or("bajt")? as u8;
            }
            Ok(out)
        }
        Value::String(s) => BASE64.decode(s.as_bytes()).map_err(|_| "base64".into()),
        _ => Err("nieznany format podpisu routera".into()),
    }
}

pub struct GroupParams {
    pub fv: u64,
    pub lv: u64,
    pub gh: Vec<u8>,
    pub gen: String,
    pub min_fee: u64,
}

/// Składa grupę: dołączenia do aplikacji (jeśli brakuje) + transakcje routera.
/// `falcon` – nasz podpis to Falcon (dopłata 2000 µALGO za każdą naszą transakcję,
/// której router jeszcze nie uwzględnił).
pub fn assemble(resp: &Value, me: &Addr, app_optins: &[u64], falcon: bool, p: &GroupParams) -> Result<Built, String> {
    let arr = resp["txns"].as_array().ok_or("Router nie zwrócił transakcji")?;
    if arr.is_empty() || arr.len() + app_optins.len() > 16 {
        return Err("Nieprawidłowy rozmiar grupy swapu".into());
    }
    let fees_included = resp["signerType"].as_str() == Some("falcon");
    let mut txns = vec![];
    let mut signers = vec![];
    for app in app_optins {
        txns.push(D::Map(vec![
            ("apan".into(), D::U(1)),
            ("apid".into(), D::U(*app)),
            ("fee".into(), D::U(p.min_fee + if falcon { FALCON_EXTRA_FEE } else { 0 })),
            ("fv".into(), D::U(p.fv)),
            ("gen".into(), D::Str(p.gen.clone())),
            ("gh".into(), D::Bin(p.gh.clone())),
            ("lv".into(), D::U(p.lv)),
            ("snd".into(), D::Bin(me.to_vec())),
            ("type".into(), D::Str("appl".into())),
        ]));
        signers.push(Signer::User);
    }
    let mut user_api_idx = vec![];
    for t in arr {
        let raw = BASE64.decode(t["data"].as_str().ok_or("brak danych transakcji")?.as_bytes()).map_err(|_| "base64")?;
        let mut d = msgpack::decode(&raw)?;
        d.remove("grp");
        let sig = &t["signature"];
        if sig.is_boolean() && !sig.as_bool().unwrap() {
            if d.addr("snd") != Some(*me) {
                return Err("Router przysłał transakcję cudzego konta do podpisu".into());
            }
            user_api_idx.push(txns.len());
            signers.push(Signer::User);
        } else {
            match sig["type"].as_str() {
                Some("logic_signature") => {
                    let st = msgpack::decode(&bytes_of(&sig["value"])?)?;
                    let lsig = st.get("lsig").cloned().ok_or("brak lsig w podpisie routera")?;
                    signers.push(Signer::Lsig(lsig));
                }
                Some("secret_key") => {
                    let sk = bytes_of(&sig["value"])?;
                    if sk.len() != 64 {
                        return Err("zły klucz routera".into());
                    }
                    signers.push(Signer::Secret(sk));
                }
                _ => return Err("Nieznany typ podpisu routera".into()),
            }
            if d.addr("snd") == Some(*me) {
                return Err("Router chce podpisać transakcję z Twojego konta – odrzucono".into());
            }
        }
        txns.push(d);
    }
    if falcon && !fees_included && !user_api_idx.is_empty() {
        // przewoźnik opłat: pierwsza nasza wpłata tokena, potem ALGO, potem cokolwiek naszego
        let carrier = user_api_idx
            .iter()
            .find(|i| txns[**i].str("type") == Some("axfer"))
            .or_else(|| user_api_idx.iter().find(|i| txns[**i].str("type") == Some("pay")))
            .or(user_api_idx.first())
            .copied()
            .unwrap();
        let extra = FALCON_EXTRA_FEE * user_api_idx.len() as u64;
        let fee = txns[carrier].u("fee") + extra;
        txns[carrier].set("fee", D::U(fee));
    }
    Ok(Built { txns, signers })
}

/// Maksymalne ALGO (poza opłatami sieci), które może wyjść z konta „przy okazji”
/// swapu – np. rezerwa za dołączenie do aplikacji. Wcześniej 2 ALGO i tylko gdy
/// sprzedawane było ALGO; przy sprzedaży tokena wypływ ALGO nie był liczony wcale.
pub const ALGO_SIDE_TOLERANCE: u64 = 500_000;
/// Górny limit łącznych opłat sieci za naszą część grupy swapu.
pub const MAX_SWAP_FEES: u64 = 1_000_000;

/// Polityka dla transakcji routera, które podpisuje użytkownik. Router to strona
/// trzecia (API przez internet) – jego przejęcie nie może pozwolić na wyprowadzenie
/// środków innych niż sprzedawany token w zadeklarowanej kwocie.
pub fn policy(txns: &[D], to_sign: &[bool], me: &Addr, from: u64, amount: u64) -> Vec<String> {
    let mut b = vec![];
    let mut out_from: u64 = 0;
    let mut out_algo_side: u64 = 0;
    let mut fees: u64 = 0;
    for (i, (t, s)) in txns.iter().zip(to_sign.iter()).enumerate() {
        if !*s {
            continue;
        }
        let n = i + 1;
        fees = fees.saturating_add(t.u("fee"));
        if t.addr("close").is_some() || t.addr("aclose").is_some() {
            b.push(format!("Transakcja {n} zamyka konto lub pozycję tokena – router nie może tego robić"));
        }
        if t.addr("rekey").is_some() {
            b.push(format!("Transakcja {n} zmienia klucz konta – odrzucono"));
        }
        match t.str("type") {
            Some("pay") => {
                if t.addr("rcv") != Some(*me) {
                    let a = t.u("amt");
                    if from == 0 {
                        out_from = out_from.saturating_add(a);
                    } else {
                        out_algo_side = out_algo_side.saturating_add(a);
                    }
                }
            }
            Some("axfer") => {
                if t.addr("asnd").is_some() {
                    b.push(format!("Transakcja {n} to operacja clawback – odrzucono"));
                }
                let a = t.u("aamt");
                if a > 0 && t.addr("arcv") != Some(*me) {
                    if from != 0 && t.u("xaid") == from {
                        out_from = out_from.saturating_add(a);
                    } else {
                        b.push(format!("Transakcja {n} wysyła token (ASA {}), którego nie sprzedajesz – odrzucono", t.u("xaid")));
                    }
                }
            }
            Some("appl") => {
                if t.u("apan") > 1 {
                    b.push(format!("Transakcja {n} zamyka, czyści, aktualizuje lub usuwa aplikację – odrzucono"));
                }
            }
            other => b.push(format!("Transakcja {n} ma nieoczekiwany typ ({}) – odrzucono", other.unwrap_or("?"))),
        }
    }
    let tol = if from == 0 { ALGO_SIDE_TOLERANCE } else { 0 };
    if out_from > amount.saturating_add(tol) {
        b.push("Router chce pobrać więcej tokena wejściowego niż kwota wymiany – odrzucono".into());
    }
    if out_algo_side > ALGO_SIDE_TOLERANCE {
        b.push("Router chce pobrać ALGO poza kwotą wymiany – odrzucono".into());
    }
    if fees > MAX_SWAP_FEES {
        b.push("Opłaty sieci za swap przekraczają 1 ALGO – odrzucono".into());
    }
    b
}

/// Nadaje identyfikator grupy.
pub fn set_group(txns: &mut [D]) {
    if txns.len() < 2 {
        return;
    }
    let gid = crate::extgroup::group_id(txns);
    for t in txns.iter_mut() {
        t.set("grp", D::Bin(gid.to_vec()));
    }
}

/// Podpis transakcji należących do routera.
pub fn router_sign(txn: &D, s: &Signer) -> Result<Option<D>, String> {
    match s {
        Signer::User => Ok(None),
        Signer::Lsig(l) => Ok(Some(D::Map(vec![("lsig".into(), l.clone()), ("txn".into(), txn.clone())]))),
        Signer::Secret(sk) => {
            use ed25519_dalek::Signer as _;
            let seed: [u8; 32] = sk[..32].try_into().unwrap();
            let k = ed25519_dalek::SigningKey::from_bytes(&seed);
            if k.verifying_key().to_bytes()[..] != sk[32..] || txn.addr("snd") != Some(k.verifying_key().to_bytes()) {
                return Err("Klucz routera nie pasuje do nadawcy".into());
            }
            let mut msg = b"TX".to_vec();
            msg.extend(txn.encode());
            let sig = k.sign(&msg).to_bytes();
            Ok(Some(D::Map(vec![("sig".into(), D::Bin(sig.to_vec())), ("txn".into(), txn.clone())])))
        }
    }
}

pub fn route_names(q: &Value) -> Vec<String> {
    let mut v: Vec<String> = q["flattenedRoute"]
        .as_object()
        .map(|o| o.iter().map(|(k, p)| format!("{k} {:.0}%", p.as_f64().unwrap_or(0.0) * if p.as_f64().unwrap_or(0.0) <= 1.0 { 100.0 } else { 1.0 })).collect())
        .unwrap_or_default();
    v.sort();
    v
}

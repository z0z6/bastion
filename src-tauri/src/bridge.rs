//! Mosty natywne (kanoniczne) między sieciami portfela – 1:1, bez poślizgu i bez
//! pul płynności strony trzeciej:
//!
//! * **USDC Stellar ↔ XDC** – Circle CCTP V2 (spalenie u emitenta i wybicie po
//!   drugiej stronie na podstawie atestacji Circle). Przelew standardowy.
//! * **USDT0 Stellar ↔ Hedera** – oficjalny OFT Tethera na LayerZero (spalenie /
//!   wybicie w jednej siatce tokenu, dostawa automatyczna).
//!
//! Zabezpieczenia:
//! * adresy kontraktów są stałe (zweryfikowane: SAC wyliczone z aktywów, sumy
//!   kontrolne strkey/EIP-55), a przed wysyłką USDT0 portfel sprawdza na łańcuchu,
//!   że oba OFT wskazują na siebie nawzajem (`peer`) i na właściwy token,
//! * transakcje Soroban przechodzą ścisłą weryfikację autoryzacji (`soroban::prepare`),
//! * wiadomość CCTP jest dekodowana i porównywana z przelewem PRZED odbiorem,
//! * opłaty mostu i sieci mają górne limity; każdy krok wymaga hasła.

use super::*;
use crate::chains::soroban::{self, V};
use crate::chains::{evm, hbar, keys, xlm, Keys};
use crate::multichain::{hbar_account, hbar_key, hbar_signer, rec_keys, xdc_key, xlm_seed, xlm_signer};

// ---------------- stałe ----------------

pub const IRIS: &str = "https://iris-api.circle.com";
const LZ_SCAN: &str = "https://scan.layerzero-api.com/v1/messages/tx";

const CCTP_STELLAR: u32 = 27;
const CCTP_XDC: u32 = 18;
/// Stellar (domena 27)
const ST_TMM: &str = "CAE2G5Z77UP7GYPYGFOWFGW7C7J6I4YP2AFGSADRKQY62SYUFLPNFTXL";
const ST_FWD: &str = "CBZL2IH7F6BIDAA3WBNXYKIXSATJGMSW7K5P5MJ6STX5RXN47TZJDF5T";
const ST_USDC_SAC: &str = "CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75";
const ST_USDC: (&str, &str) = ("USDC", "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN");
/// XDC (domena 18)
const XDC_TOKEN_MESSENGER: &str = "0x28b5a0e9C621a5BadaA536219b3a228C8168cf5d";
const XDC_MESSAGE_TRANSMITTER: &str = "0x81D40F21F12A8F0E3252Bccb954D722d4c464B64";
const XDC_USDC: &str = "0xfA2958CB79b0491CC627c1557F441eF849Ca8eb1";

const LZ_HEDERA: u32 = 30316;
const LZ_STELLAR: u32 = 30600;
const HB_OFT: &str = "0xe3119e23fC2371d1E6b01775ba312035425A53d6";
const HB_USDT0: &str = "0x00000000000000000000000000000000009Ce723";
const ST_OFT: &str = "CBOWOLFSDM5PZXNFIVDMP5NZ7U2GSIHED6H6R446QOHF266XINKUMMF6";
const ST_USDT0_SAC: &str = "CBSJZEIO5C7KC2SF3MKSNXXJSW5G3VTNBX4ATMKUI3B2MR4JKM4R26YF";
const ST_USDT0: (&str, &str) = ("USDT0", "GATISXX6BZ6NC7IKQBY37CJD4SOZL3CYZJWXEDG6JVIY4WBS6KXJHN6Q");
const ST_XLM_SAC: &str = "CAS3J7GYLGXMF6TDJBBYYSE3HQ6BBSMLNUQ34T6TZMYMW2EVH34XOWMA";

/// Najwyższa akceptowana opłata mostu (CCTP): 0,5% kwoty.
const MAX_FEE_BPS: f64 = 50.0;
/// Najwyższa akceptowana opłata wiadomości LayerZero.
const MAX_LZ_XLM: i128 = 500_000_000; // 50 XLM
const MAX_LZ_TINYBAR: u128 = 5_000_000_000; // 50 HBAR
const MIN_UNITS: u128 = 100_000; // 0,1 USD

#[derive(Clone, Copy, PartialEq, Debug, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Route {
    UsdcXlmXdc,
    UsdcXdcXlm,
    Usdt0XlmHbar,
    Usdt0HbarXlm,
}

impl Route {
    fn parse(s: &str) -> R<Route> {
        serde_json::from_value(json!(s)).map_err(|_| "Nieznana trasa mostu".into())
    }
    fn chains(self) -> (&'static str, &'static str) {
        match self {
            Route::UsdcXlmXdc => ("xlm", "xdc"),
            Route::UsdcXdcXlm => ("xdc", "xlm"),
            Route::Usdt0XlmHbar => ("xlm", "hbar"),
            Route::Usdt0HbarXlm => ("hbar", "xlm"),
        }
    }
    fn token(self) -> &'static str {
        match self {
            Route::UsdcXlmXdc | Route::UsdcXdcXlm => "USDC",
            _ => "USDT0",
        }
    }
    fn cctp(self) -> bool {
        matches!(self, Route::UsdcXlmXdc | Route::UsdcXdcXlm)
    }
}

fn net_name(c: &str) -> &'static str {
    match c {
        "xlm" => "Stellar",
        "xdc" => "XDC",
        "hbar" => "Hedera",
        _ => "?",
    }
}

#[tauri::command]
pub fn bridge_routes() -> Value {
    json!([
        {"id": "usdc_xlm_xdc", "from": "xlm", "to": "xdc", "token": "USDC", "protocol": "Circle CCTP", "eta": "kilka minut + odbiór na XDC", "steps": 3},
        {"id": "usdc_xdc_xlm", "from": "xdc", "to": "xlm", "token": "USDC", "protocol": "Circle CCTP", "eta": "kilka–kilkanaście minut + odbiór na Stellar", "steps": 3},
        {"id": "usdt0_xlm_hbar", "from": "xlm", "to": "hbar", "token": "USDT0", "protocol": "LayerZero OFT (Tether)", "eta": "zwykle 1–5 minut, dostawa automatyczna", "steps": 1},
        {"id": "usdt0_hbar_xlm", "from": "hbar", "to": "xlm", "token": "USDT0", "protocol": "LayerZero OFT (Tether)", "eta": "zwykle 1–5 minut, dostawa automatyczna", "steps": 1},
    ])
}

// ---------------- zapis przelewów ----------------

#[derive(Serialize, serde::Deserialize, Clone, Debug)]
pub struct Rec {
    pub id: String,
    pub route: Route,
    pub created: u64,
    pub src_account: String,
    pub dst_account: String,
    pub dst_address: String,
    /// kwota w jednostkach 6 miejsc (format CCTP / wspólne miejsca OFT)
    pub amount6: String,
    pub amount: String,
    /// "sent" (wysłane) | "ready" (atestacja gotowa – do odbioru) | "done" | "failed"
    pub status: String,
    pub src_tx: String,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub attestation: Option<String>,
    #[serde(default)]
    pub dst_tx: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
}

fn path(st: &AppState) -> PathBuf {
    st.dir.join("bridges.json")
}

static REC_LOCK: Mutex<()> = Mutex::new(());

fn load(st: &AppState) -> Vec<Rec> {
    std::fs::read(path(st)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn save(st: &AppState, list: &[Rec]) -> R<()> {
    let tmp = path(st).with_extension("tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(list).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    std::fs::rename(tmp, path(st)).map_err(|e| e.to_string())
}

fn upsert(st: &AppState, r: &Rec) -> R<()> {
    let _g = REC_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut l = load(st);
    match l.iter_mut().find(|x| x.id == r.id) {
        Some(x) => *x = r.clone(),
        None => l.insert(0, r.clone()),
    }
    l.truncate(200);
    save(st, &l)
}

fn get_rec(st: &AppState, id: &str) -> R<Rec> {
    load(st).into_iter().find(|r| r.id == id).ok_or_else(|| "Nie ma takiego przelewu".into())
}

// ---------------- pomocnicze ----------------

fn pad32(a: &[u8]) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[32 - a.len()..].copy_from_slice(a);
    w
}

fn units6(amount: &str) -> R<u128> {
    let u = chains::parse_units(amount, 6).map_err(|e| if e.contains("miejsc") { "Mosty przyjmują kwoty z dokładnością do 6 miejsc po przecinku".into() } else { e })?;
    if u < MIN_UNITS {
        return Err("Minimalna kwota mostu to 0,1".into());
    }
    if u > i64::MAX as u128 / 10 {
        return Err("Kwota za duża".into());
    }
    Ok(u)
}

fn xlm_line_balance(a: &Value, asset: (&str, &str)) -> Option<u128> {
    a["balances"].as_array()?.iter().find(|b| b["asset_code"].as_str() == Some(asset.0) && b["asset_issuer"].as_str() == Some(asset.1)).and_then(|b| b["balance"].as_str()).and_then(|s| chains::parse_units(s, 7).ok())
}

fn xlm_native(a: &Value) -> u128 {
    a["balances"].as_array().into_iter().flatten().find(|b| b["asset_type"] == "native").and_then(|b| b["balance"].as_str()).and_then(|s| chains::parse_units(s, 7).ok()).unwrap_or(0)
}

fn xlm_seq(a: &Value) -> R<i64> {
    a["sequence"].as_str().and_then(|s| s.parse().ok()).ok_or_else(|| "Horizon: brak numeru sekwencji".into())
}

fn view_of(st: &AppState, id: &str, chain: &str) -> R<AccountView> {
    let v = find_view(st, id)?;
    if v.chain != chain {
        return Err(format!("Wybierz konto w sieci {}", net_name(chain)));
    }
    Ok(v)
}

fn bps_fee(units: u128, bps: f64) -> u128 {
    ((units as f64) * bps / 10_000.0).ceil() as u128
}

/// Opłata CCTP (punkty bazowe) dla przelewu standardowego (próg finalności 2000).
async fn cctp_fee_bps(n: &net::Net, src: u32, dst: u32) -> R<f64> {
    let (st, body) = n.http("GET", &format!("{IRIS}/v2/burn/USDC/fees/{src}/{dst}"), &[("Accept", "application/json")], None).await?;
    if !(200..300).contains(&st) {
        return Err(format!("Circle: nie udało się pobrać opłaty mostu ({st})"));
    }
    let v: Value = serde_json::from_slice(&body).map_err(|_| "Circle: zła odpowiedź")?;
    let arr = v.as_array().cloned().or_else(|| v["data"].as_array().cloned()).unwrap_or_default();
    let e = arr.iter().find(|x| x["finalityThreshold"].as_u64() == Some(2000)).ok_or("Circle: brak opłaty dla przelewu standardowego")?;
    let bps = e["minimumFee"].as_f64().or_else(|| e["minimumFee"].as_str().and_then(|s| s.parse().ok())).ok_or("Circle: brak opłaty")?;
    if !(0.0..=MAX_FEE_BPS).contains(&bps) {
        return Err(format!("Opłata mostu Circle ({bps} pb) przekracza limit portfela – przerwano"));
    }
    Ok(bps)
}

/// Wiadomość CCTP V2 (nagłówek + treść BurnMessage).
#[derive(Debug, PartialEq)]
pub struct CctpMsg {
    pub src: u32,
    pub dst: u32,
    pub dest_caller: [u8; 32],
    pub burn_token: [u8; 32],
    pub mint_recipient: [u8; 32],
    pub amount: u128,
    pub fee_executed: u128,
    pub hook: Vec<u8>,
}

pub fn parse_cctp(m: &[u8]) -> R<CctpMsg> {
    if m.len() < 148 + 228 {
        return Err("Wiadomość CCTP jest za krótka".into());
    }
    let u32at = |o: usize| u32::from_be_bytes(m[o..o + 4].try_into().unwrap());
    let w = |o: usize| -> [u8; 32] { m[o..o + 32].try_into().unwrap() };
    let b = 148;
    let num = |o: usize| evm::u256_to_u128(&w(o)).ok_or("Wiadomość CCTP: kwota poza zakresem".to_string());
    Ok(CctpMsg {
        src: u32at(4),
        dst: u32at(8),
        dest_caller: w(108),
        burn_token: w(b + 4),
        mint_recipient: w(b + 36),
        amount: num(b + 68)?,
        fee_executed: num(b + 164)?,
        hook: m[b + 228..].to_vec(),
    })
}

/// Dane hook dla CctpForwarder: 24 B zer, wersja (u32 = 0), długość (u32), strkey odbiorcy.
pub fn forward_hook(strkey: &str) -> Vec<u8> {
    let mut h = vec![0u8; 32];
    h[28..32].copy_from_slice(&(strkey.len() as u32).to_be_bytes());
    h.extend_from_slice(strkey.as_bytes());
    h
}

fn hook_recipient(h: &[u8]) -> Option<String> {
    if h.len() < 32 || h[..28].iter().any(|b| *b != 0) {
        return None;
    }
    let n = u32::from_be_bytes(h[28..32].try_into().unwrap()) as usize;
    String::from_utf8(h.get(32..32 + n)?.to_vec()).ok()
}

fn xaddr(s: &str) -> [u8; 20] {
    evm::parse_address(s).expect("stały adres")
}

fn ccontract(s: &str) -> [u8; 32] {
    xlm::parse_contract(s).expect("stały kontrakt")
}

async fn xdc_wait_ok(n: &net::Net, hash: &str) -> R<()> {
    for _ in 0..45 {
        tokio::time::sleep(Duration::from_secs(2)).await;
        if let Ok(r) = evm::rpc(n, "eth_getTransactionReceipt", json!([hash])).await {
            if let Some(s) = r.get("status").and_then(|x| x.as_str()) {
                return if s == "0x1" { Ok(()) } else { Err("Transakcja XDC nie powiodła się (revert)".into()) };
            }
        }
    }
    Err(format!("Brak potwierdzenia transakcji XDC {hash} – sprawdź ją w eksploratorze"))
}

async fn hbar_send(n: &net::Net, tx: &[u8], node: u64, method: &str, mirror_id: &str) -> R<()> {
    let mut last = String::new();
    for attempt in 0..3u64 {
        match hbar::submit(n, node, method, tx).await {
            Ok(()) => {
                for _ in 0..30 {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    if let Ok(Some(v)) = hbar::mirror(n, &format!("/api/v1/transactions/{mirror_id}")).await {
                        if let Some(r) = v["transactions"][0]["result"].as_str() {
                            return if r == "SUCCESS" { Ok(()) } else { Err(format!("Transakcja Hedera zakończona błędem: {r}")) };
                        }
                    }
                }
                return Err(format!("Brak potwierdzenia transakcji Hedera {mirror_id}"));
            }
            Err(e) if e.contains("zajęty") || e.contains("Brak połączenia") || e.contains("nie odpowiada") => {
                last = e;
                tokio::time::sleep(Duration::from_millis(500 * (attempt + 1))).await;
            }
            Err(e) => return Err(e),
        }
    }
    Err(last)
}

/// Soroban: przygotuj, podpisz i wyślij wywołanie z konta Stellar.
async fn xlm_invoke(n: &net::Net, me: &[u8; 32], v: &AccountView, k: &Keys, contract: &str, func: &str, args: Vec<V>, subs_ok: &(dyn Fn(&[soroban::Invocation]) -> R<()> + Sync)) -> R<(String, V)> {
    let a = xlm::account(n, &v.address).await?.ok_or("Konto Stellar nie istnieje")?;
    let signer = xlm_signer(v, &a);
    let inclusion = xlm::base_fee(n).await.max(1000);
    let p = soroban::prepare(n, me, xlm_seq(&a)? + 1, inclusion, &ccontract(contract), func, &args, subs_ok).await?;
    let env = xlm::envelope(&p.tx, &[], xlm_seed(k, signer)?.as_slice());
    let hash = soroban::send(n, &env).await?;
    Ok((hash, p.ret))
}

fn no_subs(s: &[soroban::Invocation]) -> R<()> {
    if s.is_empty() {
        Ok(())
    } else {
        Err("Wywołanie wymaga dodatkowych autoryzacji, których portfel się nie spodziewa – odrzucono".into())
    }
}

// ---------------- wycena (bez hasła) ----------------

pub struct Draft {
    route: Route,
    src: String,
    dst: String,
    dst_address: String,
    units: u128,
    amount: String,
    /// CCTP: maks. opłata (6 miejsc); OFT: opłata LayerZero (stroopy / tinybary)
    fee: u128,
    /// OFT: minimalna kwota po drugiej stronie (jednostki lokalne źródła)
    min_ld: u128,
    created: Instant,
}

#[tauri::command]
pub async fn bridge_quote(st: State<'_, AppState>, route: String, from_id: String, to_id: String, amount: String) -> R<Value> {
    touch(&st)?;
    let route = Route::parse(&route)?;
    let (sc, dc) = route.chains();
    let vs = view_of(&st, &from_id, sc)?;
    let vd = view_of(&st, &to_id, dc)?;
    let u = units6(&amount)?;
    let tok = route.token();
    let amount_txt = chains::fmt_units(u, 6);
    let mut warnings: Vec<String> = vec![];
    let mut lines: Vec<(String, String)> = vec![];
    let n = st.net.read().await;
    let (dst_address, fee, min_ld, receive, fee_text, steps): (String, u128, u128, u128, String, Vec<&str>) = match route {
        Route::UsdcXlmXdc => {
            let me = xlm::parse_account(&vs.address)?;
            let a = xlm::account(&n, &vs.address).await?.ok_or("Konto Stellar nie jest aktywne")?;
            let bal = xlm_line_balance(&a, ST_USDC).ok_or("Konto Stellar nie ma linii zaufania do USDC")?;
            if bal < u * 10 {
                return Err(format!("Za mało USDC na Stellar (dostępne {})", chains::fmt_units(bal, 7)));
            }
            if xlm_native(&a) < 30_000_000 {
                warnings.push("Na opłaty Soroban zostaw co najmniej ~2–3 XLM ponad rezerwę konta".into());
            }
            soroban::check_network(&n).await?;
            let bps = cctp_fee_bps(&n, CCTP_STELLAR, CCTP_XDC).await?;
            let fee = bps_fee(u, bps);
            let evm_to = evm::parse_address(&vd.address)?;
            let gas = evm::fee(&n).await?.max_price().saturating_mul(250_000);
            if evm::balance(&n, &evm_to).await? < gas {
                warnings.push(format!("Odbiór na XDC wymaga opłaty (~{} XDC) – doładuj konto XDC przed odbiorem", chains::fmt_units(gas, 18)));
            }
            let _ = me;
            (evm::to_xdc(&evm_to), fee, 0, u - fee, format!("opłata Circle {} USDC (maks.) + opłaty sieci ~0,1–0,5 XLM i odbiór na XDC", chains::fmt_units(fee, 6)), vec!["Przyzwolenie USDC dla kontraktu Circle (Stellar)", "Spalenie USDC (Stellar)", "Atestacja Circle", "Odbiór USDC na XDC (osobny podpis)"])
        }
        Route::UsdcXdcXlm => {
            let me = evm::parse_address(&vs.address)?;
            let have = evm::u256_to_u128(&evm::token_balance(&n, &xaddr(XDC_USDC), &me).await?).unwrap_or(0);
            if have < u {
                return Err(format!("Za mało USDC na XDC (dostępne {})", chains::fmt_units(have, 6)));
            }
            let a = xlm::account(&n, &vd.address).await?.ok_or("Docelowe konto Stellar nie jest aktywne")?;
            if xlm_line_balance(&a, ST_USDC).is_none() {
                return Err("Docelowe konto Stellar nie ma linii zaufania do USDC – dodaj ją w „Tokeny” (Stellar)".into());
            }
            if xlm_native(&a) < 20_000_000 {
                warnings.push("Odbiór na Stellar wymaga opłaty Soroban – zostaw na koncie Stellar kilka XLM".into());
            }
            soroban::check_network(&n).await?;
            let bps = cctp_fee_bps(&n, CCTP_XDC, CCTP_STELLAR).await?;
            let fee = bps_fee(u, bps);
            let gas = evm::fee(&n).await?.max_price().saturating_mul(400_000);
            if evm::balance(&n, &me).await? < gas {
                return Err(format!("Za mało XDC na opłaty (potrzeba ~{} XDC)", chains::fmt_units(gas, 18)));
            }
            (vd.address.clone(), fee, 0, u - fee, format!("opłata Circle {} USDC (maks.) + opłaty sieci XDC i odbiór na Stellar", chains::fmt_units(fee, 6)), vec!["Przyzwolenie USDC dla kontraktu Circle (XDC)", "Spalenie USDC z odbiorcą na Stellar (XDC)", "Atestacja Circle", "Odbiór USDC na Stellar (osobny podpis)"])
        }
        Route::Usdt0XlmHbar => {
            let me = xlm::parse_account(&vs.address)?;
            let a = xlm::account(&n, &vs.address).await?.ok_or("Konto Stellar nie jest aktywne")?;
            let bal = xlm_line_balance(&a, ST_USDT0).ok_or("Konto Stellar nie ma linii zaufania do USDT0")?;
            if bal < u * 10 {
                return Err(format!("Za mało USDT0 na Stellar (dostępne {})", chains::fmt_units(bal, 7)));
            }
            let (hid, ha) = hbar_account(&st, &vd).await?.ok_or("Docelowe konto Hedera nie istnieje")?;
            hbar_usdt0_receivable(&n, &hid, &ha).await?;
            soroban::check_network(&n).await?;
            usdt0_check_stellar(&n, &me).await?;
            let sp = st_send_param(LZ_HEDERA, pad32(&hbar::long_zero(&hid)), (u * 10) as i128, 0);
            let received = st_quote_received(&n, &me, &sp).await?;
            if received * 1000 < u * 10 * 999 {
                return Err("OFT pobiera opłatę powyżej 0,1% – przerwano".into());
            }
            let sp = st_send_param(LZ_HEDERA, pad32(&hbar::long_zero(&hid)), (u * 10) as i128, received as i128);
            let q = soroban::view(&n, &me, &ccontract(ST_OFT), "quote_send", &[V::Account(me), sp, V::Bool(false)]).await?;
            let nf = q.field("native_fee").and_then(|x| x.i128()).ok_or("OFT: brak wyceny opłaty")?;
            if !(0..=MAX_LZ_XLM).contains(&nf) {
                return Err(format!("Opłata LayerZero ({} XLM) poza limitem portfela – przerwano", chains::fmt_units(nf.max(0) as u128, 7)));
            }
            if xlm_native(&a) < nf as u128 + 30_000_000 {
                return Err(format!("Za mało XLM: opłata LayerZero to {} XLM + opłata sieci i rezerwa", chains::fmt_units(nf as u128, 7)));
            }
            (hid.to_string(), nf as u128, received, received / 10, format!("opłata LayerZero {} XLM + opłata sieci ~0,1–0,3 XLM", chains::fmt_units(nf as u128, 7)), vec!["Wysłanie USDT0 przez LayerZero (Stellar)", "Dostawa automatyczna na Hedera"])
        }
        Route::Usdt0HbarXlm => {
            let (hid, ha) = hbar_account(&st, &vs).await?.ok_or("Konto Hedera nie istnieje")?;
            let from = hbar_evm(&hid, &ha);
            let tok = hbar::Id::parse("0.0.10282787")?;
            let rel = hbar::mirror(&n, &format!("/api/v1/accounts/{hid}/tokens?token.id={tok}")).await?.unwrap_or(Value::Null);
            let have = rel["tokens"][0]["balance"].as_u64().ok_or("Konto Hedera nie jest powiązane z USDT0")? as u128;
            if have < u {
                return Err(format!("Za mało USDT0 na Hedera (dostępne {})", chains::fmt_units(have, 6)));
            }
            let dst = xlm::parse_account(&vd.address)?;
            let a = xlm::account(&n, &vd.address).await?.ok_or("Docelowe konto Stellar nie jest aktywne")?;
            if xlm_line_balance(&a, ST_USDT0).is_none() {
                return Err("Docelowe konto Stellar nie ma linii zaufania do USDT0 – dodaj ją w „Tokeny” (Stellar)".into());
            }
            usdt0_check_hedera(&n, &from).await?;
            let sp = hb_send_param(LZ_STELLAR, dst, u, 0);
            let r = hbar::evm_call(&n, &from, &xaddr(HB_OFT), 0, &evm::abi_call(QUOTE_OFT, &[sp]), false).await?;
            let received = evm::ret_u128(&r, 4).ok_or("OFT: zła wycena")?;
            if received * 1000 < u * 999 {
                return Err("OFT pobiera opłatę powyżej 0,1% – przerwano".into());
            }
            let sp = hb_send_param(LZ_STELLAR, dst, u, received);
            let q = hbar::evm_call(&n, &from, &xaddr(HB_OFT), 0, &evm::abi_call(QUOTE_SEND, &[sp, evm::Abi::W([0; 32])]), false).await?;
            let nf = evm::ret_u128(&q, 0).ok_or("OFT: zła wycena opłaty")?;
            if nf > MAX_LZ_TINYBAR {
                return Err(format!("Opłata LayerZero ({} HBAR) poza limitem portfela – przerwano", chains::fmt_units(nf, 8)));
            }
            let bal = ha["balance"]["balance"].as_u64().unwrap_or(0) as u128;
            if bal < nf + 300_000_000 {
                return Err(format!("Za mało HBAR: opłata LayerZero to {} HBAR + ~1–3 HBAR na gaz", chains::fmt_units(nf, 8)));
            }
            (vd.address.clone(), nf, received, received, format!("opłata LayerZero {} HBAR + gaz Hedera ~0,5–2 HBAR", chains::fmt_units(nf, 8)), vec!["Przyzwolenie USDT0 dla kontraktu OFT (Hedera, jeśli potrzebne)", "Wysłanie USDT0 przez LayerZero (Hedera)", "Dostawa automatyczna na Stellar"])
        }
    };
    drop(n);
    lines.push(("Trasa".into(), format!("{} → {} · {}", net_name(sc), net_name(dc), if route.cctp() { "Circle CCTP (natywny USDC)" } else { "LayerZero OFT (oficjalny USDT0)" })));
    lines.push(("Z konta".into(), format!("{} · {}", vs.label, vs.address)));
    lines.push(("Na konto".into(), format!("{} · {}", vd.label, dst_address)));
    let id = wallet::new_id();
    {
        let mut m = st.bdrafts.lock().unwrap();
        m.retain(|_, d| d.created.elapsed() < DRAFT_TTL);
        m.insert(id.clone(), Draft { route, src: from_id, dst: to_id, dst_address: dst_address.clone(), units: u, amount: amount_txt.clone(), fee, min_ld, created: Instant::now() });
    }
    Ok(json!({
        "draft_id": id, "route": route, "token": tok,
        "send": format!("{amount_txt} {tok}"), "receive": format!("{} {tok}", chains::fmt_units(receive, 6)),
        "fees": fee_text, "steps": steps, "lines": lines, "warnings": warnings,
        "eta": if route.cctp() { "Atestacja Circle: zwykle kilka minut. Potem odbierasz środki w sieci docelowej (drugi podpis)." } else { "Dostawa przez LayerZero: zwykle 1–5 minut, bez dodatkowego podpisu." },
    }))
}

// ---------------- USDT0 / LayerZero ----------------

const QUOTE_OFT: &str = "quoteOFT((uint32,bytes32,uint256,uint256,bytes,bytes,bytes))";
const QUOTE_SEND: &str = "quoteSend((uint32,bytes32,uint256,uint256,bytes,bytes,bytes),bool)";
const OFT_SEND: &str = "send((uint32,bytes32,uint256,uint256,bytes,bytes,bytes),(uint256,uint256),address)";

pub fn hb_send_param(eid: u32, to: [u8; 32], amount: u128, min: u128) -> evm::Abi {
    evm::Abi::T(vec![evm::abi_u(eid as u128), evm::Abi::W(to), evm::abi_u(amount), evm::abi_u(min), evm::Abi::B(vec![]), evm::Abi::B(vec![]), evm::Abi::B(vec![])])
}

pub fn st_send_param(eid: u32, to: [u8; 32], amount: i128, min: i128) -> V {
    soroban::strukt(vec![
        ("dst_eid", V::U32(eid)),
        ("to", V::Bytes(to.to_vec())),
        ("amount_ld", V::I128(amount)),
        ("min_amount_ld", V::I128(min)),
        ("extra_options", V::Bytes(vec![])),
        ("compose_msg", V::Bytes(vec![])),
        ("oft_cmd", V::Bytes(vec![])),
    ])
}

fn hbar_evm(hid: &hbar::Id, a: &Value) -> [u8; 20] {
    a["evm_address"].as_str().and_then(|s| evm::parse_address(s).ok()).unwrap_or_else(|| hbar::long_zero(hid))
}

/// Konto Hedera może przyjąć USDT0 (powiązanie albo wolny slot automatyczny).
async fn hbar_usdt0_receivable(n: &net::Net, hid: &hbar::Id, a: &Value) -> R<()> {
    let rel = hbar::mirror(n, &format!("/api/v1/accounts/{hid}/tokens?token.id=0.0.10282787")).await?.unwrap_or(Value::Null);
    let assoc = rel["tokens"].as_array().map(|x| !x.is_empty()).unwrap_or(false);
    if !assoc && a["max_automatic_token_associations"].as_i64().unwrap_or(0) == 0 {
        return Err("Docelowe konto Hedera nie jest powiązane z USDT0 (0.0.10282787) – dodaj token w „Tokeny” (Hedera)".into());
    }
    Ok(())
}

/// OFT na Stellar: właściwy token i peer = OFT na Hedera.
async fn usdt0_check_stellar(n: &net::Net, me: &[u8; 32]) -> R<()> {
    let oft = ccontract(ST_OFT);
    if soroban::view(n, me, &oft, "token", &[]).await? != V::Contract(ccontract(ST_USDT0_SAC)) {
        return Err("Kontrakt OFT na Stellar nie wskazuje na token USDT0 – przerwano".into());
    }
    if soroban::view(n, me, &oft, "peer", &[V::U32(LZ_HEDERA)]).await? != V::Bytes(pad32(&xaddr(HB_OFT)).to_vec()) {
        return Err("OFT na Stellar nie jest połączony z OFT na Hedera – przerwano".into());
    }
    Ok(())
}

/// OFT na Hedera: właściwy token i peer = OFT na Stellar.
async fn usdt0_check_hedera(n: &net::Net, from: &[u8; 20]) -> R<()> {
    let oft = xaddr(HB_OFT);
    let t = hbar::evm_call(n, from, &oft, 0, &evm::abi_call("token()", &[]), false).await?;
    if evm::ret_word(&t, 0) != Some(pad32(&xaddr(HB_USDT0))) {
        return Err("Kontrakt OFT na Hedera nie wskazuje na token USDT0 – przerwano".into());
    }
    let p = hbar::evm_call(n, from, &oft, 0, &evm::abi_call("peers(uint32)", &[evm::abi_u(LZ_STELLAR as u128)]), false).await?;
    if evm::ret_word(&p, 0) != Some(ccontract(ST_OFT)) {
        return Err("OFT na Hedera nie jest połączony z OFT na Stellar – przerwano".into());
    }
    Ok(())
}

/// quote_oft na Stellar -> kwota po drugiej stronie (jednostki lokalne, 7 miejsc).
async fn st_quote_received(n: &net::Net, me: &[u8; 32], sp: &V) -> R<u128> {
    let q = soroban::view(n, me, &ccontract(ST_OFT), "quote_oft", &[V::Account(*me), sp.clone()]).await?;
    let receipt = match &q {
        V::Vec(items) if items.len() == 3 => items[2].clone(),
        _ => return Err("OFT: nieoczekiwany wynik wyceny".into()),
    };
    let r = receipt.field("amount_received_ld").and_then(|x| x.i128()).ok_or("OFT: brak kwoty w wycenie")?;
    u128::try_from(r).map_err(|_| "OFT: ujemna kwota".into())
}

/// Polityka autoryzacji `send` OFT na Stellar: wyłącznie spalenie USDT0 z mojego
/// konta (≤ kwota, ≥ minimum) i opłata XLM równa wycenie.
fn oft_subs_policy(me: [u8; 32], amount: i128, min: i128, fee: i128) -> impl Fn(&[soroban::Invocation]) -> R<()> {
    move |subs| {
        let (mut burn, mut pay) = (0, 0);
        for s in subs {
            if !s.subs.is_empty() {
                return Err("Autoryzacja OFT zawiera nieoczekiwane zagnieżdżone wywołania – odrzucono".into());
            }
            let from_me = s.args.first() == Some(&V::Account(me));
            if s.contract == ccontract(ST_USDT0_SAC) && s.func == "burn" && from_me && s.args.len() == 2 {
                let x = s.args[1].i128().unwrap_or(-1);
                if x < min || x > amount {
                    return Err("Autoryzacja OFT: niezgodna kwota spalenia USDT0 – odrzucono".into());
                }
                burn += 1;
            } else if s.contract == ccontract(ST_XLM_SAC) && s.func == "transfer" && from_me && s.args.len() == 3 && s.args[2] == V::I128(fee) {
                pay += 1;
            } else {
                return Err(format!("Autoryzacja OFT zawiera nieoczekiwane wywołanie „{}” – odrzucono", s.func));
            }
        }
        if burn > 1 || pay > 1 {
            return Err("Autoryzacja OFT: powtórzone wywołania – odrzucono".into());
        }
        Ok(())
    }
}

// ---------------- wykonanie (hasło) ----------------

#[tauri::command]
pub async fn bridge_start(app: tauri::AppHandle, st: State<'_, AppState>, draft_id: String, password: String) -> R<Rec> {
    touch(&st)?;
    let d = st.bdrafts.lock().unwrap().remove(&draft_id).ok_or("Wycena wygasła – przygotuj przelew ponownie")?;
    if d.created.elapsed() > DRAFT_TTL {
        return Err("Wycena wygasła – przygotuj przelew ponownie".into());
    }
    let (sc, _) = d.route.chains();
    let vs = view_of(&st, &d.src, sc)?;
    let (_, p) = open_vault(&app, &st, password).await?;
    let src = d.src.clone();
    let k = tauri::async_runtime::spawn_blocking(move || rec_keys(&p, &src)).await.map_err(|e| e.to_string())??;
    let n = st.net.read().await;
    let u = d.units;
    let mut rec = Rec {
        id: wallet::new_id(),
        route: d.route,
        created: wallet::now(),
        src_account: d.src.clone(),
        dst_account: d.dst.clone(),
        dst_address: d.dst_address.clone(),
        amount6: u.to_string(),
        amount: d.amount.clone(),
        status: "sent".into(),
        src_tx: String::new(),
        message: None,
        attestation: None,
        dst_tx: None,
        note: None,
    };
    match d.route {
        Route::UsdcXlmXdc => {
            let me = xlm::parse_account(&vs.address)?;
            let tmm = ccontract(ST_TMM);
            let sac = ccontract(ST_USDC_SAC);
            let amt7 = (u * 10) as i128;
            let allowance = soroban::view(&n, &me, &sac, "allowance", &[V::Account(me), V::Contract(tmm)]).await?.i128().unwrap_or(0);
            if allowance < amt7 {
                let exp = soroban::latest_ledger(&n).await? + 17_280; // ~1 doba
                xlm_invoke(&n, &me, &vs, &k, ST_USDC_SAC, "approve", vec![V::Account(me), V::Contract(tmm), V::I128(amt7), V::U32(exp)], &no_subs).await?;
            }
            let evm_to = evm::parse_address(&d.dst_address)?;
            let burn_ok = move |subs: &[soroban::Invocation]| -> R<()> {
                for s in subs {
                    let ok = s.contract == sac && s.subs.is_empty() && s.args.first() == Some(&V::Account(me)) && match s.func.as_str() {
                        "burn" => s.args.get(1) == Some(&V::I128(amt7)),
                        "transfer" => s.args.get(1) == Some(&V::Contract(tmm)) && s.args.get(2) == Some(&V::I128(amt7)),
                        _ => false,
                    };
                    if !ok {
                        return Err("Autoryzacja spalenia USDC zawiera nieoczekiwane wywołanie – odrzucono".into());
                    }
                }
                Ok(())
            };
            let args = vec![V::Account(me), V::I128(amt7), V::U32(CCTP_XDC), V::Bytes(pad32(&evm_to).to_vec()), V::Contract(sac), V::Bytes(vec![0; 32]), V::I128((d.fee * 10) as i128), V::U32(2000)];
            let (h, _) = xlm_invoke(&n, &me, &vs, &k, ST_TMM, "deposit_for_burn", args, &burn_ok).await?;
            rec.src_tx = h;
        }
        Route::UsdcXdcXlm => {
            let me = evm::parse_address(&vs.address)?;
            let key = xdc_key(&k)?;
            let (tm, usdc) = (xaddr(XDC_TOKEN_MESSENGER), xaddr(XDC_USDC));
            let al = evm::eth_call(&n, Some(&me), &usdc, 0, &evm::abi_call("allowance(address,address)", &[evm::abi_addr(&me), evm::abi_addr(&tm)])).await?;
            if evm::ret_u128(&al, 0).unwrap_or(0) < u {
                let data = evm::abi_call("approve(address,uint256)", &[evm::abi_addr(&tm), evm::abi_u(u)]);
                let gas = evm::estimate_gas(&n, &me, Some(&usdc), 0, &data).await? * 12 / 10;
                let tx = evm::Tx { nonce: evm::nonce(&n, &me).await?, gas, to: Some(usdc), value: 0, data, fee: evm::fee(&n).await? };
                let h = evm::send_raw(&n, &tx.sign(key)?.0).await?;
                xdc_wait_ok(&n, &h).await?;
            }
            let fwd = ccontract(ST_FWD);
            let data = evm::abi_call(
                "depositForBurnWithHook(uint256,uint32,bytes32,address,bytes32,uint256,uint32,bytes)",
                &[evm::abi_u(u), evm::abi_u(CCTP_STELLAR as u128), evm::Abi::W(fwd), evm::abi_addr(&usdc), evm::Abi::W(fwd), evm::abi_u(d.fee), evm::abi_u(2000), evm::Abi::B(forward_hook(&d.dst_address))],
            );
            let gas = evm::estimate_gas(&n, &me, Some(&tm), 0, &data).await? * 12 / 10;
            let tx = evm::Tx { nonce: evm::nonce(&n, &me).await?, gas, to: Some(tm), value: 0, data, fee: evm::fee(&n).await? };
            let h = evm::send_raw(&n, &tx.sign(key)?.0).await?;
            xdc_wait_ok(&n, &h).await?;
            rec.src_tx = h;
        }
        Route::Usdt0XlmHbar => {
            let me = xlm::parse_account(&vs.address)?;
            usdt0_check_stellar(&n, &me).await?;
            let hid = hbar::Id::parse(&d.dst_address)?;
            let to = pad32(&hbar::long_zero(&hid));
            let (amt, min, nf) = ((u * 10) as i128, d.min_ld as i128, d.fee as i128);
            let sp = st_send_param(LZ_HEDERA, to, amt, min);
            let fee = soroban::strukt(vec![("native_fee", V::I128(nf)), ("zro_fee", V::I128(0))]);
            let policy = oft_subs_policy(me, amt, min, nf);
            let (h, _) = xlm_invoke(&n, &me, &vs, &k, ST_OFT, "send", vec![V::Account(me), sp, fee, V::Account(me)], &policy).await?;
            rec.src_tx = h;
        }
        Route::Usdt0HbarXlm => {
            let (hid, ha) = hbar_account(&st, &vs).await?.ok_or("Konto Hedera nie istnieje")?;
            let signer = hbar_signer(&vs, &ha)?;
            let key = hbar_key(&k, signer)?;
            let from = hbar_evm(&hid, &ha);
            usdt0_check_hedera(&n, &from).await?;
            let (oft, token) = (xaddr(HB_OFT), xaddr(HB_USDT0));
            let call = |contract: [u8; 20], gas: u64, amount: i64, params: Vec<u8>| -> R<(Vec<u8>, u64, &'static str, String)> {
                let (_, node) = hbar::random_node();
                let start = hbar::valid_start_now();
                let body = hbar::encode_body(&hbar::Body { payer: hid, valid_start: start, node: hbar::Id { shard: 0, realm: 0, num: node }, fee: 2_000_000_000, memo: String::new(), data: hbar::Data::ContractCall { contract, gas, amount, params } });
                let pair = key.sig_pair(&body)?;
                Ok((hbar::signed_transaction(&body, &[pair]), node, hbar::grpc_method(&body)?, hbar::mirror_tx_id(&hid, start)))
            };
            let need_approve = hbar::evm_call(&n, &from, &oft, 0, &evm::abi_call("approvalRequired()", &[]), false).await.ok().and_then(|r| evm::ret_u128(&r, 0)).unwrap_or(1) != 0;
            if need_approve {
                let al = hbar::evm_call(&n, &from, &token, 0, &evm::abi_call("allowance(address,address)", &[evm::abi_addr(&from), evm::abi_addr(&oft)]), false).await?;
                if evm::ret_u128(&al, 0).unwrap_or(0) < u {
                    let data = evm::abi_call("approve(address,uint256)", &[evm::abi_addr(&oft), evm::abi_u(u)]);
                    let (tx, node, m, mid) = call(token, 1_000_000, 0, data)?;
                    hbar_send(&n, &tx, node, m, &mid).await?;
                }
            }
            let sp = hb_send_param(LZ_STELLAR, xlm::parse_account(&d.dst_address)?, u, d.min_ld);
            let data = evm::abi_call(OFT_SEND, &[sp, evm::Abi::T(vec![evm::abi_u(d.fee), evm::abi_u(0)]), evm::abi_addr(&from)]);
            let est = hbar::evm_call(&n, &from, &oft, d.fee as u64, &data, true).await.ok().and_then(|r| evm::ret_u128(&r, 0)).map(|g| g as u64).unwrap_or(1_500_000);
            let gas = (est * 12 / 10).clamp(300_000, 3_000_000);
            let (tx, node, m, mid) = call(oft, gas, d.fee as i64, data)?;
            hbar_send(&n, &tx, node, m, &mid).await?;
            let h = hbar::tx_hash(&tx)?;
            rec.src_tx = format!("0x{}", keys::hex(&h[..32]));
            rec.note = Some(mid);
        }
    }
    drop(k);
    drop(n);
    upsert(&st, &rec)?;
    Ok(rec)
}

// ---------------- śledzenie i odbiór ----------------

#[tauri::command]
pub fn bridge_list(st: State<AppState>) -> R<Vec<Rec>> {
    touch(&st)?;
    Ok(load(&st))
}

#[tauri::command]
pub async fn bridge_refresh(st: State<'_, AppState>, id: String) -> R<Rec> {
    touch(&st)?;
    let mut r = get_rec(&st, &id)?;
    if r.status != "sent" {
        return Ok(r);
    }
    let n = st.net.read().await;
    if r.route.cctp() {
        let src = if r.route == Route::UsdcXlmXdc { CCTP_STELLAR } else { CCTP_XDC };
        let hash = if src == CCTP_STELLAR { r.src_tx.trim_start_matches("0x").to_string() } else { r.src_tx.clone() };
        let (code, body) = n.http("GET", &format!("{IRIS}/v2/messages/{src}?transactionHash={hash}"), &[("Accept", "application/json")], None).await?;
        if code == 404 {
            return Ok(r);
        }
        let v: Value = serde_json::from_slice(&body).map_err(|_| "Circle: zła odpowiedź")?;
        let m = &v["messages"][0];
        if m["status"].as_str() == Some("complete") {
            let msg = keys::unhex(m["message"].as_str().unwrap_or("").trim_start_matches("0x"))?;
            let att = keys::unhex(m["attestation"].as_str().unwrap_or("").trim_start_matches("0x"))?;
            verify_cctp(&r, &msg)?;
            r.message = Some(keys::hex(&msg));
            r.attestation = Some(keys::hex(&att));
            r.status = "ready".into();
        }
    } else {
        let (code, body) = n.http("GET", &format!("{LZ_SCAN}/{}", r.src_tx), &[("Accept", "application/json")], None).await?;
        if (200..300).contains(&code) {
            let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            match v["data"][0]["status"]["name"].as_str() {
                Some("DELIVERED") => {
                    r.status = "done".into();
                    r.dst_tx = v["data"][0]["destination"]["tx"]["txHash"].as_str().map(|s| s.to_string());
                }
                Some(s @ ("FAILED" | "BLOCKED" | "PAYLOAD_STORED")) => r.note = Some(format!("LayerZero: {s} – sprawdź na layerzeroscan.com")),
                _ => {}
            }
        }
    }
    drop(n);
    upsert(&st, &r)?;
    Ok(r)
}

/// Wiadomość CCTP musi dokładnie odpowiadać przelewowi z zapisu.
fn verify_cctp(r: &Rec, msg: &[u8]) -> R<()> {
    let m = parse_cctp(msg)?;
    let u: u128 = r.amount6.parse().map_err(|_| "kwota")?;
    let bad = |what: &str| Err(format!("Wiadomość Circle nie zgadza się z przelewem ({what}) – odbiór wstrzymany"));
    match r.route {
        Route::UsdcXlmXdc => {
            if (m.src, m.dst) != (CCTP_STELLAR, CCTP_XDC) {
                return bad("sieci");
            }
            if m.mint_recipient != pad32(&evm::parse_address(&r.dst_address)?) {
                return bad("odbiorca");
            }
        }
        Route::UsdcXdcXlm => {
            if (m.src, m.dst) != (CCTP_XDC, CCTP_STELLAR) {
                return bad("sieci");
            }
            let fwd = ccontract(ST_FWD);
            if m.mint_recipient != fwd || m.dest_caller != fwd {
                return bad("kontrakt odbierający");
            }
            if hook_recipient(&m.hook).as_deref() != Some(r.dst_address.as_str()) {
                return bad("odbiorca w danych hook");
            }
        }
        _ => return bad("trasa"),
    }
    if m.amount != u {
        return bad("kwota");
    }
    Ok(())
}

#[tauri::command]
pub async fn bridge_claim(app: tauri::AppHandle, st: State<'_, AppState>, id: String, password: String) -> R<Rec> {
    touch(&st)?;
    let mut r = get_rec(&st, &id)?;
    if r.status != "ready" {
        return Err("Ten przelew nie czeka na odbiór".into());
    }
    let msg = keys::unhex(r.message.as_deref().ok_or("brak wiadomości")?)?;
    let att = keys::unhex(r.attestation.as_deref().ok_or("brak atestacji")?)?;
    verify_cctp(&r, &msg)?;
    let (_, dc) = r.route.chains();
    let vd = view_of(&st, &r.dst_account, dc)?;
    let (_, p) = open_vault(&app, &st, password).await?;
    let acc = r.dst_account.clone();
    let k = tauri::async_runtime::spawn_blocking(move || rec_keys(&p, &acc)).await.map_err(|e| e.to_string())??;
    let n = st.net.read().await;
    let h = match r.route {
        Route::UsdcXlmXdc => {
            let me = evm::parse_address(&vd.address)?;
            let mt = xaddr(XDC_MESSAGE_TRANSMITTER);
            let data = evm::abi_call("receiveMessage(bytes,bytes)", &[evm::Abi::B(msg), evm::Abi::B(att)]);
            let gas = match evm::estimate_gas(&n, &me, Some(&mt), 0, &data).await {
                Ok(g) => g * 12 / 10,
                Err(e) if e.to_lowercase().contains("nonce") => {
                    // ktoś już przekazał wiadomość (destinationCaller = dowolny) – środki są na koncie
                    r.status = "done".into();
                    r.note = Some("Wiadomość została już odebrana (przekaźnik) – sprawdź saldo USDC na XDC".into());
                    upsert(&st, &r)?;
                    return Ok(r);
                }
                Err(e) => return Err(e),
            };
            let tx = evm::Tx { nonce: evm::nonce(&n, &me).await?, gas, to: Some(mt), value: 0, data, fee: evm::fee(&n).await? };
            let h = evm::send_raw(&n, &tx.sign(xdc_key(&k)?)?.0).await?;
            xdc_wait_ok(&n, &h).await?;
            h
        }
        Route::UsdcXdcXlm => {
            let me = xlm::parse_account(&vd.address)?;
            let (h, _) = xlm_invoke(&n, &me, &vd, &k, ST_FWD, "mint_and_forward", vec![V::Bytes(msg), V::Bytes(att)], &no_subs).await?;
            h
        }
        _ => return Err("Ta trasa nie wymaga odbioru".into()),
    };
    drop(k);
    drop(n);
    r.dst_tx = Some(h);
    r.status = "done".into();
    upsert(&st, &r)?;
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_are_valid() {
        for c in [ST_TMM, ST_FWD, ST_USDC_SAC, ST_OFT, ST_USDT0_SAC, ST_XLM_SAC] {
            xlm::parse_contract(c).unwrap();
        }
        for a in [XDC_TOKEN_MESSENGER, XDC_MESSAGE_TRANSMITTER, XDC_USDC, HB_OFT, HB_USDT0] {
            evm::parse_address(a).unwrap();
        }
        assert_eq!(hbar::long_zero(&hbar::Id { shard: 0, realm: 0, num: 10282787 }), xaddr(HB_USDT0));
        for r in ["usdc_xlm_xdc", "usdc_xdc_xlm", "usdt0_xlm_hbar", "usdt0_hbar_xlm"] {
            Route::parse(r).unwrap();
        }
        assert!(Route::parse("xxx").is_err());
    }

    #[test]
    fn amounts() {
        assert_eq!(units6("1.5").unwrap(), 1_500_000);
        assert!(units6("1.1234567").is_err());
        assert!(units6("0.01").is_err());
        assert_eq!(bps_fee(1_000_000, 1.0), 100);
        assert_eq!(bps_fee(1_000_000, 0.0), 0);
    }

    fn msg(src: u32, dst: u32, caller: [u8; 32], recipient: [u8; 32], amount: u128, hook: &[u8]) -> Vec<u8> {
        let mut m = vec![0u8; 148];
        m[4..8].copy_from_slice(&src.to_be_bytes());
        m[8..12].copy_from_slice(&dst.to_be_bytes());
        m[108..140].copy_from_slice(&caller);
        let mut b = vec![0u8; 228];
        b[36..68].copy_from_slice(&recipient);
        b[68..100].copy_from_slice(&evm::u256_from_u128(amount));
        m.extend(b);
        m.extend_from_slice(hook);
        m
    }

    #[test]
    fn cctp_message_checks() {
        let g = "GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6";
        let hook = forward_hook(g);
        assert_eq!(hook_recipient(&hook).as_deref(), Some(g));
        assert_eq!(hook.len(), 32 + 56);
        let fwd = ccontract(ST_FWD);
        let r = Rec { id: "x".into(), route: Route::UsdcXdcXlm, created: 0, src_account: "a".into(), dst_account: "b".into(), dst_address: g.into(), amount6: "2500000".into(), amount: "2.5".into(), status: "sent".into(), src_tx: "0x1".into(), message: None, attestation: None, dst_tx: None, note: None };
        assert!(verify_cctp(&r, &msg(18, 27, fwd, fwd, 2_500_000, &hook)).is_ok());
        assert!(verify_cctp(&r, &msg(18, 27, fwd, fwd, 2_500_001, &hook)).is_err());
        assert!(verify_cctp(&r, &msg(18, 27, [0; 32], fwd, 2_500_000, &hook)).is_err());
        assert!(verify_cctp(&r, &msg(18, 27, fwd, fwd, 2_500_000, &forward_hook("GBAD"))).is_err());
        assert!(verify_cctp(&r, &msg(0, 27, fwd, fwd, 2_500_000, &hook)).is_err());
        let evm_to = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
        let r2 = Rec { route: Route::UsdcXlmXdc, dst_address: evm::to_xdc(&evm::parse_address(evm_to).unwrap()), ..r };
        assert!(verify_cctp(&r2, &msg(27, 18, [0; 32], pad32(&evm::parse_address(evm_to).unwrap()), 2_500_000, &[])).is_ok());
        assert!(verify_cctp(&r2, &msg(27, 18, [0; 32], [1; 32], 2_500_000, &[])).is_err());
    }

    #[test]
    fn oft_policy() {
        let me = [5u8; 32];
        let inv = |c: &str, f: &str, args: Vec<V>| soroban::Invocation { contract: ccontract(c), func: f.into(), args, raw: vec![], subs: vec![] };
        let p = oft_subs_policy(me, 10_000_000, 10_000_000, 1234);
        let ok = vec![inv(ST_USDT0_SAC, "burn", vec![V::Account(me), V::I128(10_000_000)]), inv(ST_XLM_SAC, "transfer", vec![V::Account(me), V::Contract([1; 32]), V::I128(1234)])];
        assert!(p(&ok).is_ok());
        // opłata inna niż wycena
        assert!(p(&[inv(ST_XLM_SAC, "transfer", vec![V::Account(me), V::Contract([1; 32]), V::I128(99999)])]).is_err());
        // przelew USDT0 zamiast spalenia
        assert!(p(&[inv(ST_USDT0_SAC, "transfer", vec![V::Account(me), V::Account([9; 32]), V::I128(10_000_000)])]).is_err());
        // inny token (USDC)
        assert!(p(&[inv(ST_USDC_SAC, "burn", vec![V::Account(me), V::I128(10_000_000)])]).is_err());
        // cudze konto
        assert!(p(&[inv(ST_USDT0_SAC, "burn", vec![V::Account([6; 32]), V::I128(10_000_000)])]).is_err());
    }

    /// Wektory do porównania z ethers i @stellar/stellar-sdk (tests/xcheck_js/bridges.mjs).
    #[test]
    fn export_bridge_vectors() {
        let me = xlm::parse_account("GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6").unwrap();
        let evm_to = evm::parse_address("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed").unwrap();
        let burn_args = vec![V::Account(me), V::I128(25_000_000), V::U32(CCTP_XDC), V::Bytes(pad32(&evm_to).to_vec()), V::Contract(ccontract(ST_USDC_SAC)), V::Bytes(vec![0; 32]), V::I128(1000), V::U32(2000)];
        let burn_tx = soroban::encode_invoke_tx(&me, 12345, 777, 1_800_000_000, &soroban::invoke_args(&ccontract(ST_TMM), "deposit_for_burn", &burn_args), &[], None);
        let sp = st_send_param(LZ_HEDERA, pad32(&hbar::long_zero(&hbar::Id { shard: 0, realm: 0, num: 4242424 })), 25_000_000, 24_000_000);
        let fee = soroban::strukt(vec![("native_fee", V::I128(5_000_000)), ("zro_fee", V::I128(0))]);
        let send_args = soroban::invoke_args(&ccontract(ST_OFT), "send", &[V::Account(me), sp.clone(), fee, V::Account(me)]);
        let hb_sp = hb_send_param(LZ_STELLAR, me, 2_500_000, 2_400_000);
        let v = json!({
            "me": "GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6",
            "burn_tx": BASE64.encode(&burn_tx),
            "oft_send_args": BASE64.encode(&send_args),
            "oft_send_param": BASE64.encode(&soroban::encode_val(&sp)),
            "dfb": format!("0x{}", keys::hex(&evm::abi_call("depositForBurnWithHook(uint256,uint32,bytes32,address,bytes32,uint256,uint32,bytes)", &[evm::abi_u(2_500_000), evm::abi_u(27), evm::Abi::W(ccontract(ST_FWD)), evm::abi_addr(&xaddr(XDC_USDC)), evm::Abi::W(ccontract(ST_FWD)), evm::abi_u(250), evm::abi_u(2000), evm::Abi::B(forward_hook("GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6"))]))),
            "recv": format!("0x{}", keys::hex(&evm::abi_call("receiveMessage(bytes,bytes)", &[evm::Abi::B(vec![1, 2, 3]), evm::Abi::B(vec![9; 65])]))),
            "quote_send": format!("0x{}", keys::hex(&evm::abi_call(QUOTE_SEND, &[hb_sp.clone(), evm::Abi::W([0; 32])]))),
            "oft_send": format!("0x{}", keys::hex(&evm::abi_call(OFT_SEND, &[hb_sp, evm::Abi::T(vec![evm::abi_u(123456789), evm::abi_u(0)]), evm::abi_addr(&evm_to)]))),
            "hb_call_body": BASE64.encode(&hbar::encode_body(&hbar::Body { payer: hbar::Id { shard: 0, realm: 0, num: 4242424 }, valid_start: (1_800_000_000, 5), node: hbar::Id { shard: 0, realm: 0, num: 3 }, fee: 2_000_000_000, memo: String::new(), data: hbar::Data::ContractCall { contract: xaddr(HB_OFT), gas: 900_000, amount: 123_456_789, params: vec![1, 2, 3, 4] } })),
            "hb_call_body_lz": BASE64.encode(&hbar::encode_body(&hbar::Body { payer: hbar::Id { shard: 0, realm: 0, num: 4242424 }, valid_start: (1_800_000_000, 5), node: hbar::Id { shard: 0, realm: 0, num: 3 }, fee: 100_000_000, memo: String::new(), data: hbar::Data::ContractCall { contract: xaddr(HB_USDT0), gas: 50_000, amount: 0, params: vec![9] } })),
        });
        std::fs::write(std::env::temp_dir().join("bastion_bridge_vectors.json"), v.to_string()).unwrap();
    }
}

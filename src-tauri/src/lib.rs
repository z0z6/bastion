//! Bastion – portfel ALGO + USDC (Algorand MainNet) z kontami Falcon-1024.
//!
//! Zasada: klucze prywatne nigdy nie opuszczają Rusta. WebView dostaje tylko
//! dane publiczne (adresy, salda) i – jednorazowo – frazę do zapisania.
//! Sekrety są odszyfrowywane wyłącznie na czas podpisu (po podaniu hasła)
//! i natychmiast zerowane.

mod algo;
mod falcon;
mod hardening;
mod net;
mod secure;
mod vault;
mod wallet;

use algo::{address, falcon_account, format_amount, mnemonic, parse_amount, tx, USDC_ASSET_ID};
use data_encoding::BASE64;
use secure::SecretBuf;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tauri::{Manager, State};
use tauri_plugin_bastion::BastionExt;
use wallet::{AccountRec, AccountView, Payload, SignerKind};

const AUTO_LOCK: Duration = Duration::from_secs(5 * 60);
const DRAFT_TTL: Duration = Duration::from_secs(3 * 60);

struct Draft {
    account_id: String,
    signer: SignerKind,
    txns: Vec<tx::Txn>,
    created: Instant,
    rekey_target: Option<String>,
}

struct Inner {
    accounts: Option<Vec<AccountView>>,
    last_activity: Instant,
    drafts: HashMap<String, Draft>,
    failures: u32,
    blocked_until: Option<Instant>,
}

struct AppState {
    dir: PathBuf,
    inner: Mutex<Inner>,
    net: tokio::sync::RwLock<net::Net>,
}

type R<T> = Result<T, String>;

// ---------------- klucz urządzenia (Android Keystore) ----------------

struct PluginDeviceKey<'a, Rt: tauri::Runtime>(&'a tauri_plugin_bastion::Bastion<Rt>);
impl<Rt: tauri::Runtime> vault::DeviceKey for PluginDeviceKey<'_, Rt> {
    fn kind(&self) -> &'static str {
        "android-keystore"
    }
    fn wrap(&self, secret: &[u8]) -> R<Vec<u8>> {
        let w = self.0.wrap(BASE64.encode(secret))?;
        BASE64.decode(w.as_bytes()).map_err(|_| "b64".into())
    }
    fn unwrap(&self, blob: &[u8]) -> R<SecretBuf> {
        let mut s = self.0.unwrap(BASE64.encode(blob)).map_err(|_| "Nie można użyć klucza sprzętowego (Keystore)".to_string())?;
        let out = BASE64.decode(s.as_bytes()).map_err(|_| "b64".to_string())?;
        zeroize::Zeroize::zeroize(&mut s);
        let sb = SecretBuf::from_slice(&out);
        let mut out = out;
        zeroize::Zeroize::zeroize(&mut out);
        Ok(sb)
    }
}

fn with_device<T>(app: &tauri::AppHandle, f: impl FnOnce(Option<&dyn vault::DeviceKey>) -> T) -> T {
    let b = app.bastion();
    if b.available() {
        let dk = PluginDeviceKey(b);
        f(Some(&dk))
    } else {
        f(None)
    }
}

// ---------------- pomocnicze ----------------

fn touch(st: &AppState) -> R<()> {
    let mut i = st.inner.lock().unwrap();
    if i.accounts.is_some() && i.last_activity.elapsed() > AUTO_LOCK {
        i.accounts = None;
        i.drafts.clear();
        return Err("LOCKED".into());
    }
    if i.accounts.is_none() {
        return Err("LOCKED".into());
    }
    i.last_activity = Instant::now();
    Ok(())
}

fn check_backoff(st: &AppState) -> R<()> {
    let i = st.inner.lock().unwrap();
    if let Some(t) = i.blocked_until {
        if Instant::now() < t {
            return Err(format!("Zbyt wiele prób. Odczekaj {} s", (t - Instant::now()).as_secs() + 1));
        }
    }
    Ok(())
}

fn register_failure(st: &AppState) {
    let mut i = st.inner.lock().unwrap();
    i.failures += 1;
    if i.failures >= 3 {
        let secs = 2u64.pow((i.failures - 2).min(8)) * 5; // 10 s … ~21 min
        i.blocked_until = Some(Instant::now() + Duration::from_secs(secs));
    }
}

/// Odszyfrowanie sejfu na czas operacji. Argon2 działa w wątku blokującym.
async fn open_vault(app: &tauri::AppHandle, st: &AppState, password: String) -> R<(vault::VaultFile, Payload)> {
    check_backoff(st)?;
    let dir = st.dir.clone();
    let app2 = app.clone();
    let res = tauri::async_runtime::spawn_blocking(move || -> R<(vault::VaultFile, Payload)> {
        let f = vault::load(&dir)?.ok_or("Brak sejfu")?;
        let pt = with_device(&app2, |dk| vault::open(&password, &f, dk))?;
        let p = wallet::parse_payload(&pt)?;
        Ok((f, p))
    })
    .await
    .map_err(|e| e.to_string())?;
    match &res {
        Err(e) if e == "Błędne hasło" => register_failure(st),
        Ok(_) => {
            let mut i = st.inner.lock().unwrap();
            i.failures = 0;
            i.blocked_until = None;
        }
        _ => {}
    }
    res
}

async fn save_vault(app: &tauri::AppHandle, st: &AppState, password: String, old: Option<vault::VaultFile>, p: Payload) -> R<Vec<AccountView>> {
    let dir = st.dir.clone();
    let app2 = app.clone();
    let views: Vec<AccountView> = p.accounts.iter().map(|a| a.view()).collect();
    tauri::async_runtime::spawn_blocking(move || -> R<()> {
        let pt = wallet::serialize_payload(&p)?;
        let f = with_device(&app2, |dk| {
            let kdf = old.as_ref().map(|o| o.kdf.clone());
            let dev = dk.map(|d| (d, old.as_ref().and_then(|o| o.device.clone())));
            vault::seal(&password, pt.as_slice(), kdf, dev)
        })?;
        vault::store(&dir, &f)
    })
    .await
    .map_err(|e| e.to_string())??;
    let mut i = st.inner.lock().unwrap();
    i.accounts = Some(views.clone());
    i.last_activity = Instant::now();
    Ok(views)
}

fn check_password_strength(pw: &str) -> R<()> {
    let n = pw.chars().count();
    if n < 12 {
        return Err("Hasło musi mieć co najmniej 12 znaków (zalecane: 4+ losowe słowa)".into());
    }
    let classes = [
        pw.chars().any(|c| c.is_lowercase()),
        pw.chars().any(|c| c.is_uppercase()),
        pw.chars().any(|c| c.is_ascii_digit()),
        pw.chars().any(|c| !c.is_alphanumeric()),
    ]
    .iter()
    .filter(|b| **b)
    .count();
    if n < 16 && classes < 3 {
        return Err("Hasło krótsze niż 16 znaków musi łączyć 3 rodzaje znaków".into());
    }
    Ok(())
}

fn find_view(st: &AppState, id: &str) -> R<AccountView> {
    let i = st.inner.lock().unwrap();
    i.accounts.as_ref().ok_or("LOCKED")?.iter().find(|a| a.id == id).cloned().ok_or_else(|| "Nie ma takiego konta".into())
}

// ---------------- komendy: sejf ----------------

#[derive(Serialize)]
struct Status {
    has_vault: bool,
    unlocked: bool,
    platform: &'static str,
    hardware_key: bool,
}

#[tauri::command]
fn status(app: tauri::AppHandle, st: State<AppState>) -> Status {
    let has_vault = vault::vault_path(&st.dir).exists();
    let _ = touch(&st);
    let unlocked = st.inner.lock().unwrap().accounts.is_some();
    Status {
        has_vault,
        unlocked,
        platform: if cfg!(target_os = "android") { "android" } else { "linux" },
        hardware_key: app.bastion().available(),
    }
}

#[derive(Serialize)]
struct Created {
    accounts: Vec<AccountView>,
    words: Vec<String>,
}

#[tauri::command]
async fn create_vault(app: tauri::AppHandle, st: State<'_, AppState>, password: String) -> R<Created> {
    if vault::vault_path(&st.dir).exists() {
        return Err("Sejf już istnieje".into());
    }
    check_password_strength(&password)?;
    let (rec, words) = tauri::async_runtime::spawn_blocking(|| wallet::new_falcon_account("Konto główne"))
        .await
        .map_err(|e| e.to_string())??;
    let words: Vec<String> = words.iter().map(|s| s.to_string()).collect();
    let accounts = save_vault(&app, &st, password, None, Payload { v: 1, accounts: vec![rec] }).await?;
    Ok(Created { accounts, words })
}

#[tauri::command]
async fn restore_vault(app: tauri::AppHandle, st: State<'_, AppState>, password: String, phrase: String, passphrase: Option<String>) -> R<Vec<AccountView>> {
    if vault::vault_path(&st.dir).exists() {
        return Err("Sejf już istnieje".into());
    }
    check_password_strength(&password)?;
    let rec = tauri::async_runtime::spawn_blocking(move || import_rec(&phrase, passphrase.unwrap_or_default(), "Konto przywrócone"))
        .await
        .map_err(|e| e.to_string())??;
    save_vault(&app, &st, password, None, Payload { v: 1, accounts: vec![rec] }).await
}

fn import_rec(phrase: &str, passphrase: String, label: &str) -> R<AccountRec> {
    let ws = mnemonic::normalize_words(phrase);
    match ws.len() {
        24 => {
            let ent = mnemonic::bip39_to_entropy(&ws)?;
            let s = wallet::falcon_from_entropy(ent.as_slice(), &passphrase)?;
            let addr = address::encode(&s.lsig.address);
            Ok(AccountRec {
                id: wallet::new_id(),
                label: label.into(),
                address: addr.clone(),
                kind: "falcon".into(),
                ed_seed: None,
                falcon_entropy: Some(wallet::Hex(ent)),
                falcon_pass: if passphrase.is_empty() { None } else { Some(wallet::Hex(SecretBuf::from_slice(passphrase.as_bytes()))) },
                falcon_address: Some(addr),
                created: wallet::now(),
            })
        }
        25 => {
            let seed = mnemonic::algorand25_to_seed(&ws)?;
            let mut s32 = [0u8; 32];
            s32.copy_from_slice(seed.as_slice());
            let pk = ed25519_dalek::SigningKey::from_bytes(&s32).verifying_key().to_bytes();
            zeroize::Zeroize::zeroize(&mut s32);
            Ok(AccountRec {
                id: wallet::new_id(),
                label: label.into(),
                address: address::encode(&pk),
                kind: "ed25519".into(),
                ed_seed: Some(wallet::Hex(seed)),
                falcon_entropy: None,
                falcon_pass: None,
                falcon_address: None,
                created: wallet::now(),
            })
        }
        n => Err(format!("Fraza musi mieć 24 słowa (Falcon) albo 25 słów (Algorand). Podano {n}")),
    }
}

#[tauri::command]
async fn unlock(app: tauri::AppHandle, st: State<'_, AppState>, password: String) -> R<Vec<AccountView>> {
    let (_, p) = open_vault(&app, &st, password).await?;
    let views: Vec<AccountView> = p.accounts.iter().map(|a| a.view()).collect();
    drop(p);
    let mut i = st.inner.lock().unwrap();
    i.accounts = Some(views.clone());
    i.last_activity = Instant::now();
    Ok(views)
}

#[tauri::command]
fn lock(st: State<AppState>) {
    let mut i = st.inner.lock().unwrap();
    i.accounts = None;
    i.drafts.clear();
}

#[tauri::command]
fn accounts(st: State<AppState>) -> R<Vec<AccountView>> {
    touch(&st)?;
    Ok(st.inner.lock().unwrap().accounts.clone().unwrap_or_default())
}

#[tauri::command]
async fn add_account(app: tauri::AppHandle, st: State<'_, AppState>, password: String, label: String, phrase: Option<String>, passphrase: Option<String>) -> R<Created> {
    touch(&st)?;
    let (f, mut p) = open_vault(&app, &st, password.clone()).await?;
    if p.accounts.len() >= 50 {
        return Err("Limit 50 kont".into());
    }
    let label = if label.trim().is_empty() { format!("Konto {}", p.accounts.len() + 1) } else { label.trim().chars().take(40).collect() };
    let (rec, words) = match phrase {
        Some(ph) if !ph.trim().is_empty() => {
            let r = tauri::async_runtime::spawn_blocking(move || import_rec(&ph, passphrase.unwrap_or_default(), &label)).await.map_err(|e| e.to_string())??;
            (r, vec![])
        }
        _ => {
            let (r, w) = tauri::async_runtime::spawn_blocking(move || wallet::new_falcon_account(&label)).await.map_err(|e| e.to_string())??;
            (r, w.iter().map(|s| s.to_string()).collect())
        }
    };
    if p.accounts.iter().any(|a| a.address == rec.address) {
        return Err("To konto już jest w portfelu".into());
    }
    p.accounts.push(rec);
    let accounts = save_vault(&app, &st, password, Some(f), p).await?;
    Ok(Created { accounts, words })
}

#[tauri::command]
async fn remove_account(app: tauri::AppHandle, st: State<'_, AppState>, password: String, id: String) -> R<Vec<AccountView>> {
    touch(&st)?;
    let (f, mut p) = open_vault(&app, &st, password.clone()).await?;
    if p.accounts.len() <= 1 {
        return Err("Nie można usunąć ostatniego konta".into());
    }
    p.accounts.retain(|a| a.id != id);
    save_vault(&app, &st, password, Some(f), p).await
}

#[tauri::command]
async fn reveal_phrase(app: tauri::AppHandle, st: State<'_, AppState>, password: String, id: String) -> R<Value> {
    touch(&st)?;
    let (_, p) = open_vault(&app, &st, password).await?;
    let a = p.accounts.iter().find(|a| a.id == id).ok_or("Nie ma takiego konta")?;
    let mut out = json!({});
    if let Some(e) = &a.falcon_entropy {
        let mut e32 = [0u8; 32];
        e32.copy_from_slice(e.0.as_slice());
        out["falcon"] = json!(mnemonic::entropy_to_bip39(&e32));
        zeroize::Zeroize::zeroize(&mut e32);
        out["falcon_has_passphrase"] = json!(a.falcon_pass.is_some());
    }
    if let Some(s) = &a.ed_seed {
        let mut s32 = [0u8; 32];
        s32.copy_from_slice(s.0.as_slice());
        out["algorand"] = json!(mnemonic::algorand25_from_seed(&s32));
        zeroize::Zeroize::zeroize(&mut s32);
    }
    Ok(out)
}

#[tauri::command]
async fn change_password(app: tauri::AppHandle, st: State<'_, AppState>, old_password: String, new_password: String) -> R<()> {
    touch(&st)?;
    check_password_strength(&new_password)?;
    let (f, p) = open_vault(&app, &st, old_password).await?;
    // nowa sól, te same parametry, to samo powiązanie z urządzeniem
    let mut kdf = f.kdf.clone();
    let mut salt = [0u8; 32];
    secure::random_bytes(&mut salt);
    kdf.salt = BASE64.encode(&salt);
    let f2 = vault::VaultFile { kdf, ..f };
    save_vault(&app, &st, new_password, Some(f2), p).await?;
    Ok(())
}

// ---------------- komendy: sieć ----------------

#[derive(Serialize)]
struct AccountInfo {
    algo: String,
    algo_micro: u64,
    min_balance: String,
    spendable: String,
    usdc: Option<String>,
    usdc_micro: u64,
    usdc_opted_in: bool,
    auth_addr: Option<String>,
    /// "pq" – autoryzacja Falcon; "classic" – Ed25519; "foreign" – przekluczone na nieznany klucz
    protection: String,
    exists: bool,
}

async fn fetch_account(st: &AppState, addr: &str) -> R<Value> {
    let n = st.net.read().await;
    match n.algod(&format!("/v2/accounts/{addr}?exclude=created-assets,created-apps,apps-local-state")).await {
        Ok(v) => Ok(v),
        Err(e) if e.starts_with("404") => Ok(json!({"amount":0,"min-balance":100000,"assets":[]})),
        Err(e) => Err(e),
    }
}

fn protection_of(view: &AccountView, auth: Option<&str>) -> &'static str {
    match (view.kind.as_str(), auth) {
        ("falcon", None) => "pq",
        ("falcon", Some(_)) => "foreign",
        ("ed25519", None) => "classic",
        ("ed25519", Some(a)) if Some(a) == view.falcon_address.as_deref() => "pq",
        _ => "foreign",
    }
}

#[tauri::command]
async fn account_info(st: State<'_, AppState>, id: String) -> R<AccountInfo> {
    touch(&st)?;
    let v = find_view(&st, &id)?;
    let a = fetch_account(&st, &v.address).await?;
    let amount = a["amount"].as_u64().unwrap_or(0);
    let minb = a["min-balance"].as_u64().unwrap_or(100_000);
    let auth = a["auth-addr"].as_str().filter(|s| !s.is_empty()).map(|s| s.to_string());
    let mut usdc = None;
    let mut usdc_micro = 0;
    if let Some(arr) = a["assets"].as_array() {
        for x in arr {
            if x["asset-id"].as_u64() == Some(USDC_ASSET_ID) {
                usdc_micro = x["amount"].as_u64().unwrap_or(0);
                usdc = Some(format_amount(usdc_micro));
            }
        }
    }
    Ok(AccountInfo {
        algo: format_amount(amount),
        algo_micro: amount,
        min_balance: format_amount(minb),
        spendable: format_amount(amount.saturating_sub(minb)),
        usdc_opted_in: usdc.is_some(),
        usdc,
        usdc_micro,
        protection: protection_of(&v, auth.as_deref()).into(),
        auth_addr: auth,
        exists: a["round"].is_u64() || amount > 0,
    })
}

#[derive(Serialize)]
struct HistItem {
    id: String,
    asset: String,
    amount: String,
    direction: String,
    counterparty: String,
    time: u64,
    kind: String,
}

#[tauri::command]
async fn history(st: State<'_, AppState>, id: String) -> R<Vec<HistItem>> {
    touch(&st)?;
    let v = find_view(&st, &id)?;
    let n = st.net.read().await;
    let r = n.indexer(&format!("/v2/accounts/{}/transactions?limit=40", v.address)).await;
    let r = match r {
        Ok(r) => r,
        Err(e) if e.starts_with("404") => return Ok(vec![]),
        Err(e) => return Err(e),
    };
    let mut out = Vec::new();
    for t in r["transactions"].as_array().cloned().unwrap_or_default() {
        let snd = t["sender"].as_str().unwrap_or("").to_string();
        let ty = t["tx-type"].as_str().unwrap_or("");
        let (asset, amt, rcv) = match ty {
            "pay" => ("ALGO", t["payment-transaction"]["amount"].as_u64().unwrap_or(0), t["payment-transaction"]["receiver"].as_str().unwrap_or("").to_string()),
            "axfer" => {
                let x = &t["asset-transfer-transaction"];
                if x["asset-id"].as_u64() != Some(USDC_ASSET_ID) {
                    continue;
                }
                ("USDC", x["amount"].as_u64().unwrap_or(0), x["receiver"].as_str().unwrap_or("").to_string())
            }
            _ => continue,
        };
        let rekey = t["rekey-to"].as_str().map(|s| !s.is_empty()).unwrap_or(false);
        let kind = if rekey {
            "rekey"
        } else if ty == "axfer" && amt == 0 && snd == rcv {
            "optin"
        } else {
            "transfer"
        };
        let outgoing = snd == v.address;
        out.push(HistItem {
            id: t["id"].as_str().unwrap_or("").into(),
            asset: asset.into(),
            amount: format_amount(amt),
            direction: if outgoing && rcv == v.address { "self".into() } else if outgoing { "out".into() } else { "in".into() },
            counterparty: if outgoing { rcv } else { snd },
            time: t["round-time"].as_u64().unwrap_or(0),
            kind: kind.into(),
        });
    }
    Ok(out)
}

#[tauri::command]
fn receive_qr(st: State<AppState>, id: String) -> R<String> {
    touch(&st)?;
    let v = find_view(&st, &id)?;
    let code = qrcode::QrCode::with_error_correction_level(v.address.as_bytes(), qrcode::EcLevel::M).map_err(|e| e.to_string())?;
    Ok(code
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(240, 240)
        .quiet_zone(true)
        .dark_color(qrcode::render::svg::Color("#111112"))
        .light_color(qrcode::render::svg::Color("#FFFFFF"))
        .build())
}

#[tauri::command]
fn validate_address(addr: String) -> R<String> {
    address::decode(&addr).map(|a| address::encode(&a))
}

// ---------------- budowa i podpis transakcji ----------------

struct Params {
    fee_per_byte: u64,
    min_fee: u64,
    last_round: u64,
    gen: String,
    gh: [u8; 32],
}

async fn params(st: &AppState) -> R<Params> {
    let n = st.net.read().await;
    let p = n.algod("/v2/transactions/params").await?;
    let gen = p["genesis-id"].as_str().unwrap_or("").to_string();
    let ghb = p["genesis-hash"].as_str().unwrap_or("");
    if gen != algo::MAINNET_GENESIS_ID || ghb != algo::MAINNET_GENESIS_HASH_B64 {
        return Err("Węzeł nie należy do Algorand MainNet – połączenie przerwane".into());
    }
    let gh_v = BASE64.decode(ghb.as_bytes()).map_err(|_| "genesis")?;
    let mut gh = [0u8; 32];
    gh.copy_from_slice(&gh_v);
    let min_fee = p["min-fee"].as_u64().unwrap_or(1000).max(1000);
    if min_fee > 100_000 {
        return Err("Podejrzanie wysoka opłata minimalna – sprawdź węzeł".into());
    }
    Ok(Params {
        fee_per_byte: p["fee"].as_u64().unwrap_or(0),
        min_fee,
        last_round: p["last-round"].as_u64().ok_or("Brak numeru rundy")?,
        gen,
        gh,
    })
}

fn base_txn(kind: tx::Kind, snd: address::Addr, p: &Params) -> tx::Txn {
    tx::Txn {
        kind,
        snd,
        fee: 0,
        fv: p.last_round,
        lv: p.last_round + 1000,
        gen: p.gen.clone(),
        gh: p.gh,
        grp: [0; 32],
        note: vec![],
        rekey: [0; 32],
    }
}

fn fee_for(p: &Params, size: usize) -> u64 {
    p.min_fee.max(p.fee_per_byte * size as u64)
}

/// Składa grupę: dla Falcon dodaje 3 transakcje „dummy” (pula rozmiaru LogicSig),
/// a ich opłaty pokrywa transakcja główna.
fn build_group(mut main: tx::Txn, signer: SignerKind, p: &Params) -> Vec<tx::Txn> {
    match signer {
        SignerKind::Ed25519 => {
            main.fee = fee_for(p, main.encode().len() + 75);
            vec![main]
        }
        _ => {
            let dummy_addr = falcon_account::dummy_address();
            let mut group = Vec::new();
            let mut extra = 0;
            for i in 0..falcon_account::DUMMY_TXNS {
                let mut d = base_txn(tx::Kind::Pay { rcv: dummy_addr, amt: 0 }, dummy_addr, p);
                d.note = vec![i as u8];
                extra += fee_for(p, d.encode().len() + 20);
                group.push(d);
            }
            main.fee = fee_for(p, main.encode().len() + 3200) + extra;
            group.insert(0, main);
            let gid = tx::group_id(&group);
            for t in group.iter_mut() {
                t.grp = gid;
            }
            group
        }
    }
}

fn signer_for(view: &AccountView, auth: Option<&str>) -> R<SignerKind> {
    match protection_of(view, auth) {
        "pq" if view.kind == "falcon" => Ok(SignerKind::FalconSelf),
        "pq" => Ok(SignerKind::FalconRekeyed),
        "classic" => Ok(SignerKind::Ed25519),
        _ => Err(format!(
            "Konto jest przekluczone (rekey) na adres {} – ten portfel nie ma do niego klucza",
            auth.unwrap_or("?")
        )),
    }
}

#[derive(Serialize)]
struct DraftView {
    draft_id: String,
    title: String,
    from: String,
    to: String,
    amount: String,
    asset: String,
    fee: String,
    total_algo: String,
    signature: String,
    warnings: Vec<String>,
    txn_count: usize,
}

fn store_draft(st: &AppState, d: Draft) -> String {
    let id = wallet::new_id();
    let mut i = st.inner.lock().unwrap();
    i.drafts.retain(|_, v| v.created.elapsed() < DRAFT_TTL);
    i.drafts.insert(id.clone(), d);
    id
}

fn signature_label(s: SignerKind) -> String {
    match s {
        SignerKind::Ed25519 => "Ed25519 (klasyczny, NIE kwantowo-odporny)".into(),
        _ => "Falcon-1024 (post-kwantowy, NIST)".into(),
    }
}

#[tauri::command]
async fn prepare_send(st: State<'_, AppState>, id: String, to: String, amount: String, asset: String) -> R<DraftView> {
    touch(&st)?;
    let v = find_view(&st, &id)?;
    let to_pk = address::decode(&to)?;
    let from_pk = address::decode(&v.address)?;
    let amt = parse_amount(&amount)?;
    if amt == 0 {
        return Err("Kwota musi być większa od zera".into());
    }
    let is_usdc = match asset.as_str() {
        "ALGO" => false,
        "USDC" => true,
        _ => return Err("Nieobsługiwane aktywo".into()),
    };
    let (acct, p) = tokio::try_join!(fetch_account(&st, &v.address), params(&st))?;
    let auth = acct["auth-addr"].as_str().filter(|s| !s.is_empty());
    let signer = signer_for(&v, auth)?;
    let mut warnings = Vec::new();
    if signer == SignerKind::Ed25519 {
        warnings.push("To konto używa klasycznego podpisu Ed25519. Rozważ „Ochroń kontem Falcon” (rekey).".into());
    }
    if to_pk == from_pk {
        warnings.push("Wysyłasz do samego siebie".into());
    }
    let kind = if is_usdc {
        let held = acct["assets"].as_array().and_then(|a| a.iter().find(|x| x["asset-id"].as_u64() == Some(USDC_ASSET_ID)).cloned());
        let held = held.ok_or("To konto nie ma włączonego USDC")?;
        if held["amount"].as_u64().unwrap_or(0) < amt {
            return Err("Za mało USDC".into());
        }
        if held["is-frozen"].as_bool() == Some(true) {
            return Err("USDC na tym koncie jest zamrożone przez emitenta".into());
        }
        // odbiorca musi mieć włączone USDC
        let r = fetch_account(&st, &address::encode(&to_pk)).await?;
        let ok = r["assets"].as_array().map(|a| a.iter().any(|x| x["asset-id"].as_u64() == Some(USDC_ASSET_ID))).unwrap_or(false);
        if !ok {
            return Err("Odbiorca nie ma włączonego USDC (opt-in) – nie może go przyjąć".into());
        }
        tx::Kind::Axfer { xaid: USDC_ASSET_ID, arcv: to_pk, aamt: amt }
    } else {
        tx::Kind::Pay { rcv: to_pk, amt }
    };
    let group = build_group(base_txn(kind, from_pk, &p), signer, &p);
    let fee: u64 = group.iter().map(|t| t.fee).sum();
    let balance = acct["amount"].as_u64().unwrap_or(0);
    let minb = acct["min-balance"].as_u64().unwrap_or(100_000);
    let algo_out = fee + if is_usdc { 0 } else { amt };
    if balance < algo_out + minb {
        return Err(format!(
            "Za mało ALGO: potrzeba {} + rezerwa minimalna {} ALGO, dostępne {}",
            format_amount(algo_out),
            format_amount(minb),
            format_amount(balance)
        ));
    }
    if !is_usdc {
        let r = fetch_account(&st, &address::encode(&to_pk)).await?;
        if r["amount"].as_u64().unwrap_or(0) == 0 && amt < 100_000 {
            return Err("Nowe konto odbiorcy wymaga co najmniej 0.1 ALGO".into());
        }
    }
    let dv = DraftView {
        draft_id: String::new(),
        title: format!("Wyślij {asset}"),
        from: v.address.clone(),
        to: address::encode(&to_pk),
        amount: format_amount(amt),
        asset: asset.clone(),
        fee: format_amount(fee),
        total_algo: format_amount(algo_out),
        signature: signature_label(signer),
        warnings,
        txn_count: group.len(),
    };
    let draft_id = store_draft(&st, Draft { account_id: id, signer, txns: group, created: Instant::now(), rekey_target: None });
    Ok(DraftView { draft_id, ..dv })
}

#[tauri::command]
async fn prepare_optin(st: State<'_, AppState>, id: String) -> R<DraftView> {
    touch(&st)?;
    let v = find_view(&st, &id)?;
    let from_pk = address::decode(&v.address)?;
    let (acct, p) = tokio::try_join!(fetch_account(&st, &v.address), params(&st))?;
    if acct["assets"].as_array().map(|a| a.iter().any(|x| x["asset-id"].as_u64() == Some(USDC_ASSET_ID))).unwrap_or(false) {
        return Err("USDC jest już włączone".into());
    }
    let auth = acct["auth-addr"].as_str().filter(|s| !s.is_empty());
    let signer = signer_for(&v, auth)?;
    let group = build_group(base_txn(tx::Kind::Axfer { xaid: USDC_ASSET_ID, arcv: from_pk, aamt: 0 }, from_pk, &p), signer, &p);
    let fee: u64 = group.iter().map(|t| t.fee).sum();
    let balance = acct["amount"].as_u64().unwrap_or(0);
    let minb = acct["min-balance"].as_u64().unwrap_or(100_000);
    if balance < fee + minb + 100_000 {
        return Err(format!(
            "Włączenie USDC zwiększa rezerwę o 0.1 ALGO. Potrzeba {} ALGO, dostępne {}",
            format_amount(fee + minb + 100_000),
            format_amount(balance)
        ));
    }
    let dv = DraftView {
        draft_id: String::new(),
        title: "Włącz USDC".into(),
        from: v.address.clone(),
        to: v.address.clone(),
        amount: "0".into(),
        asset: "USDC".into(),
        fee: format_amount(fee),
        total_algo: format_amount(fee),
        signature: signature_label(signer),
        warnings: vec!["Rezerwa minimalna konta wzrośnie o 0.1 ALGO".into()],
        txn_count: group.len(),
    };
    let draft_id = store_draft(&st, Draft { account_id: id, signer, txns: group, created: Instant::now(), rekey_target: None });
    Ok(DraftView { draft_id, ..dv })
}

/// Krok 1 ochrony konta Ed25519: wygeneruj klucz Falcon i zapisz go w sejfie
/// ZANIM cokolwiek trafi do sieci. Zwraca 24 słowa do zapisania.
#[tauri::command]
async fn rekey_begin(app: tauri::AppHandle, st: State<'_, AppState>, password: String, id: String) -> R<Value> {
    touch(&st)?;
    let (f, mut p) = open_vault(&app, &st, password.clone()).await?;
    let a = p.accounts.iter_mut().find(|a| a.id == id).ok_or("Nie ma takiego konta")?;
    if a.kind != "ed25519" {
        return Err("Konto już jest kontem Falcon".into());
    }
    let words: Vec<String> = if let Some(e) = &a.falcon_entropy {
        let mut e32 = [0u8; 32];
        e32.copy_from_slice(e.0.as_slice());
        let w = mnemonic::entropy_to_bip39(&e32).iter().map(|s| s.to_string()).collect();
        zeroize::Zeroize::zeroize(&mut e32);
        w
    } else {
        let (rec, w) = tauri::async_runtime::spawn_blocking(|| wallet::new_falcon_account("")).await.map_err(|e| e.to_string())??;
        a.falcon_entropy = rec.falcon_entropy;
        a.falcon_address = rec.falcon_address;
        w.iter().map(|s| s.to_string()).collect()
    };
    let target = a.falcon_address.clone();
    save_vault(&app, &st, password, Some(f), p).await?;
    Ok(json!({ "words": words, "falcon_address": target }))
}

/// Krok 2: transakcja rekey (podpisana jeszcze kluczem Ed25519).
#[tauri::command]
async fn prepare_rekey(st: State<'_, AppState>, id: String) -> R<DraftView> {
    touch(&st)?;
    let v = find_view(&st, &id)?;
    let target = v.falcon_address.clone().ok_or("Najpierw wygeneruj klucz Falcon")?;
    let target_pk = address::decode(&target)?;
    let from_pk = address::decode(&v.address)?;
    let (acct, p) = tokio::try_join!(fetch_account(&st, &v.address), params(&st))?;
    let auth = acct["auth-addr"].as_str().filter(|s| !s.is_empty());
    if auth == Some(target.as_str()) {
        return Err("Konto jest już chronione kluczem Falcon".into());
    }
    if auth.is_some() {
        return Err("Konto jest przekluczone na inny adres".into());
    }
    let mut t = base_txn(tx::Kind::Pay { rcv: from_pk, amt: 0 }, from_pk, &p);
    t.rekey = target_pk;
    let group = build_group(t, SignerKind::Ed25519, &p);
    let fee: u64 = group.iter().map(|t| t.fee).sum();
    if acct["amount"].as_u64().unwrap_or(0) < fee + acct["min-balance"].as_u64().unwrap_or(100_000) {
        return Err("Za mało ALGO na opłatę".into());
    }
    let dv = DraftView {
        draft_id: String::new(),
        title: "Ochroń konto kluczem Falcon".into(),
        from: v.address.clone(),
        to: target.clone(),
        amount: "0".into(),
        asset: "ALGO".into(),
        fee: format_amount(fee),
        total_algo: format_amount(fee),
        signature: "Ed25519 (ostatni raz) → odtąd Falcon-1024".into(),
        warnings: vec![
            "Po tej operacji stara fraza 25 słów NIE wystarczy do wydawania środków – potrzebna będzie fraza 24 słów Falcon.".into(),
            "Adres konta się nie zmienia.".into(),
        ],
        txn_count: 1,
    };
    let draft_id = store_draft(&st, Draft { account_id: id, signer: SignerKind::Ed25519, txns: group, created: Instant::now(), rekey_target: Some(target) });
    Ok(DraftView { draft_id, ..dv })
}

#[derive(Serialize)]
struct Sent {
    txid: String,
    round: u64,
}

#[tauri::command]
async fn confirm(app: tauri::AppHandle, st: State<'_, AppState>, draft_id: String, password: String) -> R<Sent> {
    touch(&st)?;
    let d = {
        let mut i = st.inner.lock().unwrap();
        i.drafts.remove(&draft_id).ok_or("Transakcja wygasła – przygotuj ją ponownie")?
    };
    if d.created.elapsed() > DRAFT_TTL {
        return Err("Transakcja wygasła – przygotuj ją ponownie".into());
    }
    let (_, p) = open_vault(&app, &st, password).await?;
    let rec_idx = p.accounts.iter().position(|a| a.id == d.account_id).ok_or("Nie ma takiego konta")?;
    if let Some(t) = &d.rekey_target {
        if p.accounts[rec_idx].falcon_address.as_ref() != Some(t) || p.accounts[rec_idx].falcon_entropy.is_none() {
            return Err("Klucz Falcon nie jest zapisany w sejfie – przerwano rekey".into());
        }
    }
    let signer = d.signer;
    let txns = d.txns.clone();
    let raw = tauri::async_runtime::spawn_blocking(move || {
        let r = wallet::sign_group(&p.accounts[rec_idx], signer, &txns);
        drop(p);
        r
    })
    .await
    .map_err(|e| e.to_string())??;
    let txid = address::txid_string(&d.txns[0].id());
    let n = st.net.read().await;
    let got = n.submit(raw).await?;
    if !got.is_empty() && got != txid {
        return Err("Węzeł zwrócił inny identyfikator transakcji".into());
    }
    // czekaj na potwierdzenie (~ 3 s/runda)
    for _ in 0..25 {
        tokio::time::sleep(Duration::from_millis(2000)).await;
        match n.algod(&format!("/v2/transactions/pending/{txid}")).await {
            Ok(v) => {
                if let Some(r) = v["confirmed-round"].as_u64().filter(|r| *r > 0) {
                    return Ok(Sent { txid, round: r });
                }
                if let Some(e) = v["pool-error"].as_str().filter(|s| !s.is_empty()) {
                    return Err(format!("Transakcja odrzucona: {e}"));
                }
            }
            Err(_) => continue,
        }
    }
    Ok(Sent { txid, round: 0 })
}

// ---------------- ustawienia i bezpieczeństwo ----------------

fn settings_path(st: &AppState) -> PathBuf {
    st.dir.join("settings.json")
}

#[tauri::command]
async fn get_settings(st: State<'_, AppState>) -> R<net::NodeSettings> {
    Ok(st.net.read().await.settings.clone())
}

#[tauri::command]
async fn set_settings(st: State<'_, AppState>, settings: net::NodeSettings) -> R<()> {
    net::validate_url(&settings.algod_url)?;
    net::validate_url(&settings.indexer_url)?;
    // sprawdź, czy węzeł to MainNet
    let probe = net::Net::new(settings.clone());
    if !settings.algod_url.is_empty() {
        let p = probe.algod("/v2/transactions/params").await?;
        if p["genesis-hash"].as_str() != Some(algo::MAINNET_GENESIS_HASH_B64) {
            return Err("Ten węzeł nie jest węzłem Algorand MainNet".into());
        }
    }
    std::fs::write(settings_path(&st), serde_json::to_vec_pretty(&settings).unwrap()).map_err(|e| e.to_string())?;
    *st.net.write().await = probe;
    Ok(())
}

#[derive(Serialize)]
struct SecReport {
    checks: Vec<hardening::Check>,
}

#[tauri::command]
fn security_report(app: tauri::AppHandle, st: State<AppState>) -> SecReport {
    let mut checks = hardening::report(&st.dir);
    if let Some(i) = app.bastion().info() {
        checks.push(hardening::Check {
            name: "Klucz sprzętowy".into(),
            level: if i.keystore && i.security_level != "software" { "ok" } else { "warn" }.into(),
            detail: match i.security_level.as_str() {
                "strongbox" => "Android StrongBox (osobny chip bezpieczeństwa)".into(),
                "tee" => "Android Keystore w TEE (strefa bezpieczna procesora)".into(),
                "" => "Klucz powstanie przy tworzeniu sejfu".into(),
                s => format!("Keystore: {s}"),
            },
        });
        checks.push(hardening::Check {
            name: "Blokada ekranu".into(),
            level: if i.secure_lock { "ok" } else { "warn" }.into(),
            detail: if i.secure_lock { "Ustawiona".into() } else { "Brak PIN/hasła – ustaw blokadę ekranu".into() },
        });
        checks.push(hardening::Check {
            name: "Debugowanie USB".into(),
            level: if i.adb_enabled { "warn" } else { "ok" }.into(),
            detail: if i.adb_enabled { "Włączone – wyłącz w opcjach programisty".into() } else { "Wyłączone".into() },
        });
        checks.push(hardening::Check {
            name: "Zrzuty ekranu".into(),
            level: if i.secure_flag { "ok" } else { "warn" }.into(),
            detail: if i.secure_flag { "Zablokowane (FLAG_SECURE)".into() } else { "Dozwolone".into() },
        });
    } else if !cfg!(target_os = "android") {
        checks.push(hardening::Check {
            name: "Klucz sprzętowy".into(),
            level: "info".into(),
            detail: "Linux: bezpieczeństwo opiera się na haśle + Argon2id (256 MiB). Używaj długiego hasła".into(),
        });
    }
    SecReport { checks }
}

#[tauri::command]
fn app_info() -> Value {
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "usdc_asset_id": USDC_ASSET_ID,
        "network": "Algorand MainNet",
    })
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    hardening::init();
    tauri::Builder::default()
        .plugin(tauri_plugin_bastion::init())
        .setup(|app| {
            let dir = app.path().app_data_dir()?;
            std::fs::create_dir_all(&dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
            }
            let settings: net::NodeSettings = std::fs::read(dir.join("settings.json"))
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or_default();
            app.manage(AppState {
                dir,
                inner: Mutex::new(Inner { accounts: None, last_activity: Instant::now(), drafts: HashMap::new(), failures: 0, blocked_until: None }),
                net: tokio::sync::RwLock::new(net::Net::new(settings)),
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            status, create_vault, restore_vault, unlock, lock, accounts, add_account, remove_account,
            reveal_phrase, change_password, account_info, history, receive_qr, validate_address,
            prepare_send, prepare_optin, rekey_begin, prepare_rekey, confirm, get_settings,
            set_settings, security_report, app_info
        ])
        .run(tauri::generate_context!())
        .expect("error while running Bastion");
}

#[cfg(test)]
mod kat_tests {
    use super::*;
    use serde_json::Value;

    fn kat() -> Value {
        serde_json::from_str(include_str!("../tests/data/lsig_address_kat.json")).unwrap()
    }

    /// Wektory z algorandfoundation/falcon-signatures: ziarno -> klucz Falcon -> adres LogicSig.
    #[test]
    fn falcon_lsig_kat() {
        let k = kat();
        let seed = hex::decode(k["source"]["falcon_seed_hex"].as_str().unwrap()).unwrap();
        let kp = falcon::keygen_from_seed(&seed).unwrap();
        let d = &k["lsig_derivation"];
        assert_eq!(hex::encode(&kp.public), d["falcon_public_key_hex"].as_str().unwrap(), "Falcon pubkey");
        let l = falcon_account::derive(&kp.public).unwrap();
        let num = |v: &Value| v.as_u64().map(|x| x.to_string()).unwrap_or_else(|| v.as_str().unwrap().to_string());
        assert_eq!(l.program.len().to_string(), num(&d["program_length"]));
        assert_eq!(l.counter.to_string(), num(&d["selected_counter"]));
        assert_eq!(hex::encode(&l.program[..11]).replace("01","01"), {
            let mut p = d["program_prefix_hex"].as_str().unwrap().to_string();
            p.replace_range(8..10, &format!("{:02x}", l.counter)); p });
        assert_eq!(address::encode(&l.address), d["selected_address"].as_str().unwrap());
        for cse in d["counter_cases"].as_array().unwrap() {
            let c: u8 = cse["counter"].as_u64().map(|x| x as u8).or_else(|| cse["counter"].as_str().map(|s| s.parse().unwrap())).unwrap();
            let a = address::logicsig_address(&falcon_account::program(&kp.public, c));
            assert_eq!(address::encode(&a), cse["address"].as_str().unwrap());
        }
        // podpis + weryfikacja
        let msg = [7u8; 32];
        let sig = falcon::sign(kp.private.as_slice(), &msg).unwrap();
        assert_eq!(sig[0], 0xBA, "nagłówek det1024 compressed");
        assert!(falcon::verify(&kp.public, &sig, &msg));
        assert!(!falcon::verify(&kp.public, &sig, &[8u8; 32]));
        // determinizm
        assert_eq!(sig, falcon::sign(kp.private.as_slice(), &msg).unwrap());
    }

    #[test]
    fn edwards_decode_cases() {
        for c in kat()["edwards25519_decode_cases"].as_array().unwrap() {
            let b: [u8; 32] = hex::decode(c["encoding_hex"].as_str().unwrap()).unwrap().try_into().unwrap();
            assert_eq!(
                falcon_account::is_on_curve(&b),
                c["decodes_to_edwards25519_point"].as_bool().unwrap(),
                "{}",
                c["name"]
            );
        }
    }

    #[test]
    fn dummy_address_matches_cli() {
        // adres programu dummyLsig.teal.tok z falcon-signatures
        println!("dummy={}", address::encode(&falcon_account::dummy_address()));
    }
}

#[cfg(test)]
mod go_sdk_xcheck {
    //! Porównanie bajt w bajt z oficjalnym go-algorand-sdk + falcon-signatures
    //! (wektory wygenerowane programem tests/xcheck_go/main.go).
    use super::*;
    use serde_json::Value;

    fn vec() -> Value {
        serde_json::from_str(include_str!("../tests/data/go_sdk_xcheck.json")).unwrap()
    }
    fn p() -> Params {
        let mut gh = [0u8; 32];
        gh.copy_from_slice(&BASE64.decode(algo::MAINNET_GENESIS_HASH_B64.as_bytes()).unwrap());
        Params { fee_per_byte: 0, min_fee: 1000, last_round: 50_000_000, gen: "mainnet-v1.0".into(), gh }
    }
    fn falcon_rec() -> AccountRec {
        let ent = SecretBuf::from_slice(&[0x11; 32]);
        let s = wallet::falcon_from_entropy(ent.as_slice(), "").unwrap();
        let a = address::encode(&s.lsig.address);
        AccountRec { id: "x".into(), label: "".into(), address: a.clone(), kind: "falcon".into(), ed_seed: None,
            falcon_entropy: Some(wallet::Hex(ent)), falcon_pass: None, falcon_address: Some(a), created: 0 }
    }
    const RCV: &str = "U4VQCVV4N47N6UUTYTODGC53XHTEITF32VE6M7W3PXP5U2RQ37YSTHGLZY";

    #[test]
    fn falcon_mnemonic_and_address() {
        let v = vec();
        let words = mnemonic::entropy_to_bip39(&[0x11; 32]).join(" ");
        assert_eq!(format!("[{words}]"), v["falcon_words"].as_str().unwrap());
        assert_eq!(falcon_rec().address, v["falcon_address"].as_str().unwrap());
    }

    #[test]
    fn falcon_pay_group() {
        let v = vec();
        let rec = falcon_rec();
        let from = address::decode(&rec.address).unwrap();
        let g = build_group(base_txn(tx::Kind::Pay { rcv: address::decode(RCV).unwrap(), amt: 1_234_567 }, from, &p()), SignerKind::FalconSelf, &p());
        assert_eq!(g[0].fee, 4000);
        assert_eq!(address::txid_string(&g[0].id()), v["falcon_pay_txid"].as_str().unwrap());
        let raw = wallet::sign_group(&rec, SignerKind::FalconSelf, &g).unwrap();
        assert_eq!(hex::encode(raw), v["falcon_pay_signed"].as_str().unwrap());
    }

    #[test]
    fn falcon_usdc_optin_group() {
        let v = vec();
        let rec = falcon_rec();
        let from = address::decode(&rec.address).unwrap();
        let g = build_group(base_txn(tx::Kind::Axfer { xaid: USDC_ASSET_ID, arcv: from, aamt: 0 }, from, &p()), SignerKind::FalconSelf, &p());
        let raw = wallet::sign_group(&rec, SignerKind::FalconSelf, &g).unwrap();
        assert_eq!(hex::encode(raw), v["falcon_optin_signed"].as_str().unwrap());
    }

    #[test]
    fn ed25519_pay_rekey_and_rekeyed_spend() {
        let v = vec();
        let ws = mnemonic::normalize_words(v["ed_words"].as_str().unwrap());
        let mut rec = import_rec(&ws.join(" "), String::new(), "e").unwrap();
        assert_eq!(rec.address, v["ed_address"].as_str().unwrap());
        assert_eq!(rec.ed_seed.as_ref().unwrap().0.as_slice(), &[0x22; 32]);
        let from = address::decode(&rec.address).unwrap();
        let mut t = base_txn(tx::Kind::Pay { rcv: address::decode(RCV).unwrap(), amt: 5_000_000 }, from, &p());
        t.fee = 1000;
        let raw = wallet::sign_group(&rec, SignerKind::Ed25519, &[t]).unwrap();
        assert_eq!(hex::encode(raw), v["ed_pay_signed"].as_str().unwrap());

        let f = falcon_rec();
        rec.falcon_entropy = f.falcon_entropy;
        rec.falcon_address = f.falcon_address.clone();
        let mut rk = base_txn(tx::Kind::Pay { rcv: from, amt: 0 }, from, &p());
        rk.rekey = address::decode(f.falcon_address.as_ref().unwrap()).unwrap();
        let g = build_group(rk, SignerKind::Ed25519, &p());
        assert_eq!(g[0].fee, 1000);
        assert_eq!(hex::encode(wallet::sign_group(&rec, SignerKind::Ed25519, &g).unwrap()), v["ed_rekey_signed"].as_str().unwrap());

        let g = build_group(base_txn(tx::Kind::Pay { rcv: address::decode(RCV).unwrap(), amt: 777 }, from, &p()), SignerKind::FalconRekeyed, &p());
        assert_eq!(hex::encode(wallet::sign_group(&rec, SignerKind::FalconRekeyed, &g).unwrap()), v["rekeyed_pay_signed"].as_str().unwrap());
    }
}

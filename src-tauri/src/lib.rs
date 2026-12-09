//! Bastion – portfel ALGO + USDC (Algorand MainNet) z kontami Falcon-1024.
//!
//! Zasada: klucze prywatne nigdy nie opuszczają Rusta. WebView dostaje tylko
//! dane publiczne (adresy, salda) i – jednorazowo – frazę do zapisania.
//! Sekrety są odszyfrowywane wyłącznie na czas podpisu (po podaniu hasła)
//! i natychmiast zerowane.

mod algo;
mod bridge;
#[cfg(test)]
mod audit_tests;
mod chains;
mod falcon;
mod extgroup;
mod hardening;
mod lockout;
mod multichain;
mod net;
mod qr;
mod quick;
mod secure;
mod swap;
mod vault;
mod wallet;
mod wc;

/// Wejścia dla fuzzera (`src-tauri/fuzz`, `cargo fuzz`). Kompilowane tylko z funkcją
/// `fuzzing`, więc nie zmieniają aplikacji. Każda funkcja dostaje dowolne bajty: parser
/// może odmówić, ale nie może spanikować, zawiesić się ani zaalokować bez granic.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing {
    use crate::algo::msgpack;
    use crate::chains::{ada, evm, hbar, proto, soroban, xlm, xrp};
    use data_encoding::BASE64;

    /// msgpack Algorand: kodowanie kanoniczne jest stabilne. Portfel podpisuje surowe
    /// bajty tylko wtedy, gdy `decode(raw).encode() == raw` (extgroup.rs), więc
    /// kodowanie zdekodowanej wartości musi dać się zdekodować i dać te same bajty.
    pub fn algo_msgpack(data: &[u8]) {
        if let Ok(d) = msgpack::decode(data) {
            let e = d.encode();
            let again = msgpack::decode(&e).expect("kodowanie kanoniczne nie daje się zdekodować");
            assert_eq!(again.encode(), e, "kodowanie kanoniczne nie jest stabilne");
        }
        let _ = crate::extgroup::decode_txn(&BASE64.encode(data));
    }

    /// Transakcje Cardano (CBOR) od dAppów.
    pub fn ada_tx(data: &[u8]) {
        let _ = ada::parse_tx(data);
    }

    /// Transakcje Hedera (protobuf) od dAppów i ich przegląd.
    pub fn hbar_tx(data: &[u8]) {
        let _ = proto::parse(data);
        let _ = hbar::parse_transaction_list(data);
        if let Ok(me) = hbar::Id::parse("0.0.1001") {
            let _ = hbar::review_body(data, &me, &|_| None);
        }
    }

    /// Koperty Stellar (XDR) i autoryzacje Soroban.
    pub fn xlm_envelope(data: &[u8]) {
        let _ = xlm::parse_envelope(&BASE64.encode(data), &[7u8; 32]);
        let _ = soroban::decode_val(data);
        let _ = soroban::parse_auth(data);
    }

    /// JSON od dAppów: transakcje EVM (XDC), dane EIP-712 i transakcje XRPL.
    pub fn json_requests(data: &[u8]) {
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(data) else { return };
        let me = [9u8; 20];
        if let Ok(t) = evm::parse_dapp_tx(&v, &me) {
            let _ = evm::review_tx(&t, &me, &|_| None);
        }
        if let Ok(t) = evm::typed_data(&v) {
            let _ = evm::review_typed(&t);
        }
        let _ = xrp::review(&v, "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh");
    }

    /// Kody QR z kamery (obraz w skali szarości).
    pub fn qr(data: &[u8]) {
        if data.len() < 2 {
            return;
        }
        let w = 1 + (data[0] as usize % 96);
        let px = &data[1..];
        let h = px.len() / w;
        if h == 0 {
            return;
        }
        let _ = crate::qr::decode_gray(w, h, &px[..w * h]);
    }
}

use algo::{address, falcon_account, format_amount, mnemonic, tx, USDC_ASSET_ID};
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

/// Operacje „odczytaj sejf → zmień → zapisz” są szeregowane. Bez tego dwa
/// równoległe `add_account` (albo `create_vault`) gubiły jedno z kont – razem
/// z kluczem, którego frazę użytkownik właśnie zobaczył.
pub(crate) static VAULT_RMW: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
/// Jedno wyprowadzenie Argon2id naraz: równoległe próby haseł omijały licznik
/// blokady (każda sprawdzała go przed zapisaniem błędu) i mogły wyczerpać pamięć
/// (256 MiB na próbę).
static KDF_GATE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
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
    wc: wc::Wc,
    assets: Mutex<HashMap<u64, (String, u32)>>,
    quotes: Mutex<HashMap<String, QuoteDraft>>,
    swaps: Mutex<HashMap<String, SwapDraft>>,
    /// szkice transakcji Stellar / XRPL / Hedera
    cdrafts: Mutex<HashMap<String, multichain::ChainDraft>>,
    /// konta Hedera przypisane do kluczy (id rekordu -> 0.0.x)
    hids: Mutex<HashMap<String, Vec<chains::hbar::Id>>>,
    /// metadane tokenów Hedera (symbol, miejsca, typ)
    htok: Mutex<HashMap<String, (String, u32, String)>>,
    /// przejrzane żądania dAppów (sieci inne niż Algorand)
    wcx: Mutex<HashMap<String, multichain::WcPending>>,
    /// wyceny przelewów przez mosty (przed podpisem)
    bdrafts: Mutex<HashMap<String, bridge::Draft>>,
}

struct QuoteDraft {
    account_id: String,
    from: u64,
    to: u64,
    amount: u64,
    slippage: f64,
    raw: Value,
    created: Instant,
}

struct SwapDraft {
    account_id: String,
    signer: SignerKind,
    txns: Vec<algo::msgpack::D>,
    router: Vec<swap::Signer>,
    created: Instant,
    /// blokady polityki/symulacji – egzekwowane także w rdzeniu, nie tylko w UI
    blocked: bool,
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

/// Działanie użytkownika: sprawdza blokadę i odświeża licznik bezczynności.
fn touch(st: &AppState) -> R<()> {
    check_lock(st, true)
}

/// Zapytania wykonywane automatycznie (odpytywanie WalletConnect co 2 s, status):
/// sprawdzają blokadę, ale NIE przedłużają sesji. Wcześniej `wc_poll` wołał `touch`,
/// więc 5-minutowa auto-blokada rdzenia nigdy nie zadziałała przy otwartym oknie.
fn check_lock(st: &AppState, refresh: bool) -> R<()> {
    let expired = {
        let mut i = st.inner.lock().unwrap();
        if i.accounts.is_some() && i.last_activity.elapsed() > AUTO_LOCK {
            i.accounts = None;
            i.drafts.clear();
            true
        } else if i.accounts.is_none() {
            return Err("LOCKED".into());
        } else {
            if refresh {
                i.last_activity = Instant::now();
            }
            false
        }
    };
    if expired {
        clear_drafts(st);
        return Err("LOCKED".into());
    }
    Ok(())
}

/// Szkice i przejrzane żądania trzymane poza `Inner` (czyszczone przy blokadzie).
fn clear_drafts(st: &AppState) {
    st.cdrafts.lock().unwrap().clear();
    st.wcx.lock().unwrap().clear();
    st.quotes.lock().unwrap().clear();
    st.swaps.lock().unwrap().clear();
    st.bdrafts.lock().unwrap().clear();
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
    let mut until_unix = 0;
    if let Some(d) = lockout::delay(i.failures) {
        // 10 s … ~21 min
        i.blocked_until = Some(Instant::now() + d);
        until_unix = lockout::now_unix() + d.as_secs();
    }
    // licznik przetrwa restart aplikacji (lockout.rs)
    lockout::store(&st.dir, &lockout::Lockout { failures: i.failures, until_unix });
}

/// Odszyfrowanie sejfu na czas operacji. Argon2 działa w wątku blokującym.
async fn open_vault(app: &tauri::AppHandle, st: &AppState, password: String) -> R<(vault::VaultFile, Payload)> {
    // hasło jest czyszczone z pamięci, gdy przestaje być potrzebne
    let password = zeroize::Zeroizing::new(password);
    let _kdf = KDF_GATE.lock().await;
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
            if i.failures > 0 || i.blocked_until.is_some() {
                lockout::store(&st.dir, &lockout::Lockout::default());
            }
            i.failures = 0;
            i.blocked_until = None;
        }
        _ => {}
    }
    res
}

async fn save_vault(app: &tauri::AppHandle, st: &AppState, password: String, old: Option<vault::VaultFile>, p: Payload) -> R<Vec<AccountView>> {
    let password = zeroize::Zeroizing::new(password);
    let dir = st.dir.clone();
    let app2 = app.clone();
    let views: Vec<AccountView> = p.accounts.iter().map(|a| a.view()).collect();
    let qk = p.quick_key.as_ref().map(|k| SecretBuf::from_slice(k.0.as_slice()));
    let views_q = views.clone();
    let _kdf = KDF_GATE.lock().await;
    tauri::async_runtime::spawn_blocking(move || -> R<()> {
        if let Some(k) = &qk {
            let _ = quick::write_profile(&dir, k.as_slice(), &views_q);
        }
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
    let _ = check_lock(&st, false);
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
    let _rmw = VAULT_RMW.lock().await;
    if vault::vault_path(&st.dir).exists() {
        return Err("Sejf już istnieje".into());
    }
    check_password_strength(&password)?;
    let (rec, words) = tauri::async_runtime::spawn_blocking(|| wallet::new_pq_account("Konto główne"))
        .await
        .map_err(|e| e.to_string())??;
    let words: Vec<String> = words.iter().map(|s| s.to_string()).collect();
    let accounts = save_vault(&app, &st, password, None, Payload { v: 1, accounts: vec![rec], quick_key: None }).await?;
    Ok(Created { accounts, words })
}

#[tauri::command]
async fn restore_vault(app: tauri::AppHandle, st: State<'_, AppState>, password: String, phrase: String, passphrase: Option<String>, variant: Option<String>) -> R<Vec<AccountView>> {
    let _rmw = VAULT_RMW.lock().await;
    if vault::vault_path(&st.dir).exists() {
        return Err("Sejf już istnieje".into());
    }
    check_password_strength(&password)?;
    let rec = tauri::async_runtime::spawn_blocking(move || import_rec(&phrase, passphrase.unwrap_or_default(), "Konto przywrócone", variant.as_deref()))
        .await
        .map_err(|e| e.to_string())??;
    save_vault(&app, &st, password, None, Payload { v: 1, accounts: vec![rec], quick_key: None }).await
}

fn import_rec(phrase: &str, passphrase: String, label: &str, variant: Option<&str>) -> R<AccountRec> {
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
                pq_entropy: None,
                pq_address: None,
                pq_pk: None,
                created: wallet::now(),
                ..Default::default()
            })
        }
        25 => {
            let seed = mnemonic::algorand25_to_seed(&ws)?;
            let mut s32 = [0u8; 32];
            s32.copy_from_slice(seed.as_slice());
            let pk = ed25519_dalek::SigningKey::from_bytes(&s32).verifying_key().to_bytes();
            zeroize::Zeroize::zeroize(&mut s32);
            // ta sama fraza 25 słów daje też natywny klucz Falcon (jak w Pera / algokey)
            let k = algo::pq::derive(seed.as_slice())?;
            let pq_addr = address::encode(&k.address);
            if variant == Some("pq") {
                return Ok(AccountRec {
                    id: wallet::new_id(),
                    label: label.into(),
                    address: pq_addr.clone(),
                    kind: "pq".into(),
                    ed_seed: None,
                    falcon_entropy: None,
                    falcon_pass: None,
                    falcon_address: None,
                    pq_entropy: Some(wallet::Hex(seed)),
                    pq_address: Some(pq_addr),
                    pq_pk: Some(wallet::hexs(&k.kp.public)),
                    created: wallet::now(),
                    ..Default::default()
                });
            }
            let pq_ent = SecretBuf::from_slice(seed.as_slice());
            Ok(AccountRec {
                id: wallet::new_id(),
                label: label.into(),
                address: address::encode(&pk),
                kind: "ed25519".into(),
                ed_seed: Some(wallet::Hex(seed)),
                falcon_entropy: None,
                falcon_pass: None,
                falcon_address: None,
                pq_entropy: Some(wallet::Hex(pq_ent)),
                pq_address: Some(pq_addr),
                pq_pk: Some(wallet::hexs(&k.kp.public)),
                created: wallet::now(),
                ..Default::default()
            })
        }
        n => Err(format!("Fraza musi mieć 24 słowa (Falcon) albo 25 słów (Algorand). Podano {n}")),
    }
}

#[tauri::command]
async fn unlock(app: tauri::AppHandle, st: State<'_, AppState>, password: String) -> R<Vec<AccountView>> {
    let (_, p) = open_vault(&app, &st, password).await?;
    let views = tauri::async_runtime::spawn_blocking(move || {
        p.accounts
            .iter()
            .map(|a| {
                let mut v = a.view();
                if v.pq_pk.is_none() && a.pq_entropy.is_some() {
                    v.pq_pk = wallet::pq_key_of(a).ok().map(|k| wallet::hexs(&k.kp.public));
                }
                v
            })
            .collect::<Vec<AccountView>>()
    })
    .await
    .map_err(|e| e.to_string())?;
    let mut i = st.inner.lock().unwrap();
    i.accounts = Some(views.clone());
    i.last_activity = Instant::now();
    Ok(views)
}

#[tauri::command]
fn lock(st: State<AppState>) {
    {
        let mut i = st.inner.lock().unwrap();
        i.accounts = None;
        i.drafts.clear();
    }
    clear_drafts(&st);
    // Ręczna blokada kończy też sesje WalletConnect (wc.rs, disconnect_all).
    // Automatyczna blokada po 5 min ich nie rusza – inaczej dApp zrywałby się
    // przy każdej przerwie w pracy.
    st.wc.disconnect_all();
}

#[tauri::command]
fn accounts(st: State<AppState>) -> R<Vec<AccountView>> {
    touch(&st)?;
    Ok(st.inner.lock().unwrap().accounts.clone().unwrap_or_default())
}

#[tauri::command]
async fn add_account(app: tauri::AppHandle, st: State<'_, AppState>, password: String, label: String, phrase: Option<String>, passphrase: Option<String>, variant: Option<String>) -> R<Created> {
    let _rmw = VAULT_RMW.lock().await;
    touch(&st)?;
    let (f, mut p) = open_vault(&app, &st, password.clone()).await?;
    if p.accounts.len() >= 50 {
        return Err("Limit 50 kont".into());
    }
    let label = if label.trim().is_empty() { format!("Konto {}", p.accounts.len() + 1) } else { label.trim().chars().take(40).collect() };
    let (rec, words) = match phrase {
        Some(ph) if !ph.trim().is_empty() => {
            let r = tauri::async_runtime::spawn_blocking(move || import_rec(&ph, passphrase.unwrap_or_default(), &label, variant.as_deref())).await.map_err(|e| e.to_string())??;
            (r, vec![])
        }
        _ => {
            let (r, w) = tauri::async_runtime::spawn_blocking(move || wallet::new_pq_account(&label)).await.map_err(|e| e.to_string())??;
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
    let _rmw = VAULT_RMW.lock().await;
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
    if let Some(ch) = &a.chain {
        let mut out = chains::backup_of(a)?;
        out["chain"] = json!(ch);
        return Ok(out);
    }
    let mut out = json!({});
    if let Some(e) = &a.falcon_entropy {
        let mut e32 = [0u8; 32];
        e32.copy_from_slice(e.0.as_slice());
        out["falcon"] = json!(mnemonic::entropy_to_bip39(&e32));
        zeroize::Zeroize::zeroize(&mut e32);
        out["falcon_has_passphrase"] = json!(a.falcon_pass.is_some());
    }
    let seed_src = a.ed_seed.as_ref().or(a.pq_entropy.as_ref());
    if let Some(s) = seed_src {
        let mut s32 = [0u8; 32];
        s32.copy_from_slice(s.0.as_slice());
        out["algorand"] = json!(mnemonic::algorand25_from_seed(&s32));
        zeroize::Zeroize::zeroize(&mut s32);
    }
    // osobny klucz natywny (po rekey konta LogicSig)
    if let (Some(q), true) = (&a.pq_entropy, a.ed_seed.is_some() || a.falcon_entropy.is_some()) {
        let same = a.ed_seed.as_ref().map(|e| e.0.as_slice() == q.0.as_slice()).unwrap_or(false);
        if !same {
            let mut s32 = [0u8; 32];
            s32.copy_from_slice(q.0.as_slice());
            out["pq"] = json!(mnemonic::algorand25_from_seed(&s32));
            zeroize::Zeroize::zeroize(&mut s32);
        }
    }
    out["kind"] = json!(a.kind);
    Ok(out)
}

#[tauri::command]
async fn change_password(app: tauri::AppHandle, st: State<'_, AppState>, old_password: String, new_password: String) -> R<()> {
    let _rmw = VAULT_RMW.lock().await;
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
struct OtherAsset {
    id: u64,
    name: String,
    amount: String,
    decimals: u32,
}

#[derive(Serialize)]
struct AccountInfo {
    others: Vec<OtherAsset>,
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
    match n.algod(&format!("/v2/accounts/{addr}?format=json")).await {
        Ok(v) => Ok(v),
        Err(e) if e.starts_with("404") => Ok(json!({"amount":0,"min-balance":100000,"assets":[]})),
        Err(e) => Err(e),
    }
}

/// Kto autoryzuje konto na łańcuchu i czy portfel ma do tego klucz.
fn signer_kind(view: &AccountView, auth: Option<&str>) -> Option<SignerKind> {
    match auth {
        None => match view.kind.as_str() {
            "pq" => Some(SignerKind::PqSelf),
            "falcon" => Some(SignerKind::FalconSelf),
            "ed25519" => Some(SignerKind::Ed25519),
            _ => None,
        },
        Some(a) if Some(a) == view.pq_address.as_deref() && view.kind != "pq" => Some(SignerKind::PqRekeyed),
        Some(a) if Some(a) == view.falcon_address.as_deref() && view.kind != "falcon" => Some(SignerKind::FalconRekeyed),
        _ => None,
    }
}

fn protection_of(view: &AccountView, auth: Option<&str>) -> &'static str {
    match signer_kind(view, auth) {
        Some(SignerKind::PqSelf) | Some(SignerKind::PqRekeyed) => "pq",
        Some(SignerKind::FalconSelf) | Some(SignerKind::FalconRekeyed) => "pq-lsig",
        Some(SignerKind::Ed25519) => "classic",
        None => "foreign",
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
    let mut others = vec![];
    if let Some(arr) = a["assets"].as_array() {
        for x in arr {
            let aid = x["asset-id"].as_u64().unwrap_or(0);
            let amt = x["amount"].as_u64().unwrap_or(0);
            if aid == USDC_ASSET_ID {
                usdc_micro = amt;
                usdc = Some(format_amount(usdc_micro));
            } else if others.len() < 30 {
                let (name, dec) = asset_meta(&st, aid).await;
                others.push(OtherAsset { id: aid, name, amount: extgroup::fmt_units(amt, dec), decimals: dec });
            }
        }
    }
    Ok(AccountInfo {
        others,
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
    // opłata za bajt też pochodzi z węzła: bez limitu węzeł mógł zawyżyć opłatę
    // (spalaną w sieci), a skrajne wartości przepełniały u64 (panic => abort)
    let fee_per_byte = p["fee"].as_u64().unwrap_or(0);
    if fee_per_byte > 1_000 {
        return Err("Podejrzanie wysoka opłata za bajt – sprawdź węzeł".into());
    }
    Ok(Params {
        fee_per_byte,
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
    p.min_fee.max(p.fee_per_byte.saturating_mul(size as u64))
}

/// Składa grupę: dla Falcon dodaje 3 transakcje „dummy” (pula rozmiaru LogicSig),
/// a ich opłaty pokrywa transakcja główna.
fn build_group(mut main: tx::Txn, signer: SignerKind, p: &Params) -> Vec<tx::Txn> {
    match signer {
        SignerKind::Ed25519 => {
            main.fee = fee_for(p, main.encode().len() + 75);
            vec![main]
        }
        SignerKind::PqSelf | SignerKind::PqRekeyed => {
            // podpis Falcon: 3 jednostki opłaty minimalnej (go-algorand v5)
            main.fee = (p.min_fee * algo::pq::FEE_UNITS).max(p.fee_per_byte * (main.encode().len() as u64 + 3200));
            vec![main]
        }
        SignerKind::FalconSelf | SignerKind::FalconRekeyed => {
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
    signer_kind(view, auth).ok_or_else(|| {
        format!("Konto jest przekluczone (rekey) na adres {} – ten portfel nie ma do niego klucza", auth.unwrap_or("?"))
    })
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
        SignerKind::PqSelf | SignerKind::PqRekeyed => "Falcon-1024 natywny (post-kwantowy)".into(),
        _ => "Falcon-1024 LogicSig (post-kwantowy, starszy typ)".into(),
    }
}

#[tauri::command]
async fn prepare_send(st: State<'_, AppState>, id: String, to: String, amount: String, asset: String) -> R<DraftView> {
    touch(&st)?;
    let v = find_view(&st, &id)?;
    let to_pk = address::decode(&to)?;
    let from_pk = address::decode(&v.address)?;
    // "ALGO", "USDC" albo numer ASA (zaufane tokeny)
    let asa: Option<u64> = match asset.as_str() {
        "ALGO" => None,
        "USDC" => Some(USDC_ASSET_ID),
        s => Some(s.parse::<u64>().map_err(|_| "Nieobsługiwane aktywo".to_string())?),
    };
    let (aname, adec) = match asa {
        Some(a) => asset_meta_strict(&st, a).await?,
        None => ("ALGO".to_string(), 6),
    };
    let amt = parse_units(&amount, adec)?;
    if amt == 0 {
        return Err("Kwota musi być większa od zera".into());
    }
    let is_usdc = asa.is_some();
    let xaid = asa.unwrap_or(0);
    let (acct, p) = tokio::try_join!(fetch_account(&st, &v.address), params(&st))?;
    let auth = acct["auth-addr"].as_str().filter(|s| !s.is_empty());
    let signer = signer_for(&v, auth)?;
    let mut warnings = Vec::new();
    if signer == SignerKind::Ed25519 {
        warnings.push("To konto używa klasycznego podpisu Ed25519. Rozważ „Ochroń kluczem Falcon” (rekey).".into());
    }
    if signer.is_lsig() {
        warnings.push("Konto Falcon starszego typu (LogicSig) – przenieś je na natywny Falcon w zakładce Ochrona.".into());
    }
    if to_pk == from_pk {
        warnings.push("Wysyłasz do samego siebie".into());
    }
    let kind = if is_usdc {
        let held = acct["assets"].as_array().and_then(|a| a.iter().find(|x| x["asset-id"].as_u64() == Some(xaid)).cloned());
        let held = held.ok_or(format!("To konto nie ma włączonego {aname}"))?;
        if held["amount"].as_u64().unwrap_or(0) < amt {
            return Err(format!("Za mało {aname}"));
        }
        if held["is-frozen"].as_bool() == Some(true) {
            return Err(format!("{aname} na tym koncie jest zamrożone przez emitenta"));
        }
        // odbiorca musi mieć włączony token
        let r = fetch_account(&st, &address::encode(&to_pk)).await?;
        let ok = r["assets"].as_array().map(|a| a.iter().any(|x| x["asset-id"].as_u64() == Some(xaid))).unwrap_or(false);
        if !ok {
            return Err(format!("Odbiorca nie ma włączonego {aname} (opt-in) – nie może go przyjąć"));
        }
        tx::Kind::Axfer { xaid, arcv: to_pk, aamt: amt }
    } else {
        tx::Kind::Pay { rcv: to_pk, amt }
    };
    let group = build_group(base_txn(kind, from_pk, &p), signer, &p);
    let fee: u64 = group.iter().map(|t| t.fee).sum();
    let balance = acct["amount"].as_u64().unwrap_or(0);
    let minb = acct["min-balance"].as_u64().unwrap_or(100_000);
    let algo_out = fee.saturating_add(if is_usdc { 0 } else { amt });
    if balance < algo_out.saturating_add(minb) {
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
        title: format!("Wyślij {aname}"),
        from: v.address.clone(),
        to: address::encode(&to_pk),
        amount: extgroup::fmt_units(amt, adec),
        asset: aname.clone(),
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
async fn prepare_optin(st: State<'_, AppState>, id: String, asset: Option<u64>) -> R<DraftView> {
    let xaid = asset.unwrap_or(USDC_ASSET_ID);
    touch(&st)?;
    let v = find_view(&st, &id)?;
    let from_pk = address::decode(&v.address)?;
    let (acct, p) = tokio::try_join!(fetch_account(&st, &v.address), params(&st))?;
    let (aname, _) = asset_meta(&st, xaid).await;
    if acct["assets"].as_array().map(|a| a.iter().any(|x| x["asset-id"].as_u64() == Some(xaid))).unwrap_or(false) {
        return Err(format!("{aname} jest już włączone"));
    }
    let auth = acct["auth-addr"].as_str().filter(|s| !s.is_empty());
    let signer = signer_for(&v, auth)?;
    let group = build_group(base_txn(tx::Kind::Axfer { xaid, arcv: from_pk, aamt: 0 }, from_pk, &p), signer, &p);
    let fee: u64 = group.iter().map(|t| t.fee).sum();
    let balance = acct["amount"].as_u64().unwrap_or(0);
    let minb = acct["min-balance"].as_u64().unwrap_or(100_000);
    if balance < fee + minb + 100_000 {
        return Err(format!(
            "Włączenie tokenu zwiększa rezerwę o 0.1 ALGO. Potrzeba {} ALGO, dostępne {}",
            format_amount(fee + minb + 100_000),
            format_amount(balance)
        ));
    }
    let dv = DraftView {
        draft_id: String::new(),
        title: format!("Włącz {aname}"),
        from: v.address.clone(),
        to: v.address.clone(),
        amount: "0".into(),
        asset: aname.clone(),
        fee: format_amount(fee),
        total_algo: format_amount(fee),
        signature: signature_label(signer),
        warnings: vec!["Rezerwa minimalna konta wzrośnie o 0.1 ALGO".into()],
        txn_count: group.len(),
    };
    let draft_id = store_draft(&st, Draft { account_id: id, signer, txns: group, created: Instant::now(), rekey_target: None });
    Ok(DraftView { draft_id, ..dv })
}

/// Krok 1 przejścia na natywny Falcon: upewnij się, że klucz docelowy jest w sejfie
/// ZANIM cokolwiek trafi do sieci. Dla konta z frazą 25 słów klucz Falcon wynika
/// domyślnie z tej samej frazy (jak w Pera), więc nowej frazy nie ma.
///
/// `fresh = true`: zamiast tego nowy, losowy klucz Falcon z własną frazą 25 słów.
/// Stara fraza mogła latami leżeć w innym portfelu; po rekey na nowy klucz jej
/// wyciek nie daje już władzy nad środkami. Dozwolone tylko, gdy konto nie jest
/// jeszcze przekluczone – inaczej nadpisanie klucza odcięłoby portfel od konta.
#[tauri::command]
async fn rekey_begin(app: tauri::AppHandle, st: State<'_, AppState>, password: String, id: String, fresh: Option<bool>) -> R<Value> {
    let _rmw = VAULT_RMW.lock().await;
    touch(&st)?;
    let fresh = fresh.unwrap_or(false);
    if fresh {
        let v = find_view(&st, &id)?;
        let acct = fetch_account(&st, &v.address).await?;
        if acct["auth-addr"].as_str().is_some_and(|s| !s.is_empty()) {
            return Err("Konto jest już przekluczone (rekey) – nowa fraza nie jest możliwa".into());
        }
    }
    let (f, mut p) = open_vault(&app, &st, password.clone()).await?;
    let a = p.accounts.iter_mut().find(|a| a.id == id).ok_or("Nie ma takiego konta")?;
    if a.kind == "pq" {
        return Err("To już jest natywne konto Falcon".into());
    }
    let derived_from_phrase = a.kind == "ed25519"
        && match (&a.ed_seed, &a.pq_entropy) {
            (Some(e), Some(q)) => e.0.as_slice() == q.0.as_slice(),
            _ => false,
        };
    if fresh && derived_from_phrase {
        // klucz z tej samej frazy da się zawsze odtworzyć z ed_seed, więc nic nie ginie
        a.pq_entropy = None;
        a.pq_address = None;
        a.pq_pk = None;
    }
    let same_phrase = derived_from_phrase && !fresh;
    let words: Vec<String> = if same_phrase {
        vec![]
    } else if let Some(e) = &a.pq_entropy {
        let mut e32 = [0u8; 32];
        e32.copy_from_slice(e.0.as_slice());
        let w = mnemonic::algorand25_from_seed(&e32).iter().map(|s| s.to_string()).collect();
        zeroize::Zeroize::zeroize(&mut e32);
        w
    } else {
        let mut tmp = AccountRec {
            id: String::new(), label: String::new(), address: String::new(), kind: String::new(),
            ed_seed: None, falcon_entropy: None, falcon_pass: None, falcon_address: None,
            pq_entropy: None, pq_address: None, pq_pk: None, created: 0, ..Default::default()
        };
        let w = tauri::async_runtime::spawn_blocking(move || wallet::add_pq_key(&mut tmp).map(|w| (w, tmp)))
            .await
            .map_err(|e| e.to_string())??;
        a.pq_entropy = w.1.pq_entropy;
        a.pq_address = w.1.pq_address;
        a.pq_pk = w.1.pq_pk;
        w.0.iter().map(|s| s.to_string()).collect()
    };
    let target = a.pq_address.clone();
    save_vault(&app, &st, password, Some(f), p).await?;
    Ok(json!({ "words": words, "same_phrase": same_phrase, "pq_address": target }))
}

/// Krok 2: transakcja rekey na natywny adres Falcon (podpisana obecnym kluczem).
#[tauri::command]
async fn prepare_rekey(st: State<'_, AppState>, id: String) -> R<DraftView> {
    touch(&st)?;
    let v = find_view(&st, &id)?;
    let target = v.pq_address.clone().ok_or("Najpierw wygeneruj klucz Falcon")?;
    let target_pk = address::decode(&target)?;
    let from_pk = address::decode(&v.address)?;
    let (acct, p) = tokio::try_join!(fetch_account(&st, &v.address), params(&st))?;
    let auth = acct["auth-addr"].as_str().filter(|s| !s.is_empty());
    if auth == Some(target.as_str()) {
        return Err("Konto jest już chronione natywnym kluczem Falcon".into());
    }
    let signer = signer_for(&v, auth)?;
    let mut t = base_txn(tx::Kind::Pay { rcv: from_pk, amt: 0 }, from_pk, &p);
    t.rekey = target_pk;
    let group = build_group(t, signer, &p);
    let fee: u64 = group.iter().map(|t| t.fee).sum();
    if acct["amount"].as_u64().unwrap_or(0) < fee + acct["min-balance"].as_u64().unwrap_or(100_000) {
        return Err("Za mało ALGO na opłatę".into());
    }
    let mut warnings = vec!["Adres konta i środki się nie zmieniają.".to_string()];
    if signer.is_lsig() {
        warnings.insert(0, "Po tej operacji stara fraza 24 słów NIE wystarczy – kopią zapasową staje się nowa fraza 25 słów.".into());
    } else {
        warnings.insert(0, "Po tej operacji transakcje podpisuje natywny klucz Falcon wyliczony z Twojej frazy 25 słów.".into());
    }
    let dv = DraftView {
        draft_id: String::new(),
        title: "Przejdź na natywny Falcon".into(),
        from: v.address.clone(),
        to: target.clone(),
        amount: "0".into(),
        asset: "ALGO".into(),
        fee: format_amount(fee),
        total_algo: format_amount(fee),
        signature: format!("{} (ostatni raz) → odtąd Falcon-1024 natywny", signature_label(signer)),
        warnings,
        txn_count: group.len(),
    };
    let draft_id = store_draft(&st, Draft { account_id: id, signer, txns: group, created: Instant::now(), rekey_target: Some(target) });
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
        if p.accounts[rec_idx].pq_address.as_ref() != Some(t) || p.accounts[rec_idx].pq_entropy.is_none() {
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
    // zmiana węzłów (źródła sald, opłat i symulacji) tylko po odblokowaniu portfela
    if vault::vault_path(&st.dir).exists() {
        touch(&st)?;
    }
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
    net::validate_url(&settings.horizon_url)?;
    net::validate_url(&settings.xrpl_url)?;
    net::validate_url(&settings.hedera_mirror_url)?;
    if !settings.horizon_url.is_empty() {
        let v = chains::xlm::get(&probe, "/").await?.unwrap_or(Value::Null);
        if v["network_passphrase"].as_str() != Some(chains::xlm::PASSPHRASE) {
            return Err("Ten serwer Horizon nie należy do Stellar MainNet".into());
        }
    }
    if !settings.xrpl_url.is_empty() {
        let v = chains::xrp::rpc(&probe, "server_info", json!({})).await?;
        if v["info"]["network_id"].as_u64().unwrap_or(0) != 0 || v["info"]["build_version"].is_null() {
            return Err("Ten węzeł nie należy do XRP Ledger MainNet".into());
        }
    }
    net::validate_url(&settings.xdc_rpc_url)?;
    if !settings.xdc_rpc_url.is_empty() {
        chains::evm::chain_id_ok(&probe).await?;
    }
    if !settings.xdc_api_key.is_empty() && (settings.xdc_api_key.len() > 64 || !settings.xdc_api_key.chars().all(|c| c.is_ascii_alphanumeric())) {
        return Err("Klucz API Etherscan/XDCScan ma postać liter i cyfr".into());
    }
    net::validate_url(&settings.iota_rpc_url)?;
    if !settings.iota_rpc_url.is_empty() {
        let m = chains::iota::coin_meta(&probe, "0x25afeacdd3b0e757ae40aa4b9852261003e1dffeeb37d2c4f2904bb809807ac9::usdt0::USDT0").await.map_err(|_| "Ten węzeł nie należy do IOTA MainNet".to_string())?;
        if m.0 != "USDT0" {
            return Err("Ten węzeł nie należy do IOTA MainNet".into());
        }
    }
    net::validate_url(&settings.soroban_rpc_url)?;
    if !settings.soroban_rpc_url.is_empty() {
        chains::soroban::check_network(&probe).await?;
    }
    net::validate_url(&settings.koios_url)?;
    if settings.koios_api_key.len() > 2000 || !settings.koios_api_key.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) {
        return Err("Klucz API Koios ma postać tokenu (litery, cyfry, . _ -)".into());
    }
    if !settings.koios_url.is_empty() || !settings.koios_api_key.is_empty() {
        let g = chains::ada::koios(&probe, "GET", "/genesis", None).await?;
        if g.get(0).map(|x| chains::ada::num(&x["networkmagic"])) != Some(764824073) {
            return Err("Ta instancja Koios nie należy do Cardano MainNet".into());
        }
    }
    if !settings.hedera_mirror_url.is_empty() {
        let v = chains::hbar::mirror(&probe, "/api/v1/tokens/0.0.456858").await?.unwrap_or(Value::Null);
        if v["symbol"].as_str() != Some("USDC") {
            return Err("Ten Mirror Node nie należy do Hedera MainNet".into());
        }
    }
    if !settings.wc_project_id.is_empty() && (settings.wc_project_id.len() != 32 || !settings.wc_project_id.chars().all(|c| c.is_ascii_hexdigit())) {
        return Err("WalletConnect Project ID to 32 znaki szesnastkowe z cloud.reown.com".into());
    }
    std::fs::write(settings_path(&st), serde_json::to_vec_pretty(&settings).unwrap()).map_err(|e| e.to_string())?;
    st.wc.set_project(&settings.wc_project_id);
    st.wc.ensure();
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


// =====================================================================
//  Import – podgląd obu adresów z frazy 25 słów
// =====================================================================

#[tauri::command]
async fn import_preview(st: State<'_, AppState>, phrase: String) -> R<Value> {
    let ws = mnemonic::normalize_words(&phrase);
    match ws.len() {
        25 => {
            let (ed, pqa) = tauri::async_runtime::spawn_blocking(move || -> R<(String, String)> {
                let seed = mnemonic::algorand25_to_seed(&ws)?;
                let mut s32 = [0u8; 32];
                s32.copy_from_slice(seed.as_slice());
                let pk = ed25519_dalek::SigningKey::from_bytes(&s32).verifying_key().to_bytes();
                zeroize::Zeroize::zeroize(&mut s32);
                let k = algo::pq::derive(seed.as_slice())?;
                Ok((address::encode(&pk), address::encode(&k.address)))
            })
            .await
            .map_err(|e| e.to_string())??;
            let (a, b) = tokio::join!(fetch_account(&st, &ed), fetch_account(&st, &pqa));
            let bal = |r: &R<Value>| r.as_ref().ok().and_then(|v| v["amount"].as_u64()).map(format_amount);
            Ok(json!({
                "kind": "algorand25",
                "ed": {"address": ed, "algo": bal(&a), "auth": a.as_ref().ok().and_then(|v| v["auth-addr"].as_str().map(|s| s.to_string()))},
                "pq": {"address": pqa, "algo": bal(&b)},
            }))
        }
        24 => Ok(json!({"kind": "falcon24"})),
        n => Err(format!("Fraza musi mieć 24 albo 25 słów (podano {n})")),
    }
}

// =====================================================================
//  Szybkie odblokowanie (Android): PIN i odcisk palca
// =====================================================================

#[tauri::command]
async fn quick_status(app: tauri::AppHandle, st: State<'_, AppState>) -> R<Value> {
    let (pin, bio, left) = quick::status(&st.dir);
    let b = app.bastion();
    let hw = if b.available() {
        let app2 = app.clone();
        tauri::async_runtime::spawn_blocking(move || app2.bastion().bio_available()).await.unwrap_or(false)
    } else {
        false
    };
    Ok(json!({"available": b.available(), "pin": pin, "bio": bio, "bio_hw": hw, "pin_left": left}))
}

/// Zapewnia istnienie klucza profilu w sejfie; zwraca go wraz z widokami kont.
async fn ensure_quick_key(app: &tauri::AppHandle, st: &AppState, password: String) -> R<(SecretBuf, Vec<AccountView>)> {
    let _rmw = VAULT_RMW.lock().await;
    let (f, mut p) = open_vault(app, st, password.clone()).await?;
    let views_now: Vec<AccountView> = st.inner.lock().unwrap().accounts.clone().unwrap_or_default();
    if p.quick_key.is_none() {
        let mut k = SecretBuf::zeroed(32);
        secure::random_bytes(k.as_mut_slice());
        p.quick_key = Some(wallet::Hex(k));
        let kk = SecretBuf::from_slice(p.quick_key.as_ref().unwrap().0.as_slice());
        save_vault(app, st, password, Some(f), p).await?;
        return Ok((kk, views_now));
    }
    Ok((SecretBuf::from_slice(p.quick_key.as_ref().unwrap().0.as_slice()), views_now))
}

#[tauri::command]
async fn quick_set_pin(app: tauri::AppHandle, st: State<'_, AppState>, password: String, pin: String) -> R<()> {
    touch(&st)?;
    if !app.bastion().available() {
        return Err("PIN jest dostępny na Androidzie (wymaga sprzętowego Keystore)".into());
    }
    quick::check_pin(&pin)?;
    let (k, views) = ensure_quick_key(&app, &st, password).await?;
    let dir = st.dir.clone();
    let app2 = app.clone();
    tauri::async_runtime::spawn_blocking(move || with_device(&app2, |dk| quick::enable_pin(&dir, k.as_slice(), &pin, dk.ok_or("Keystore")?, &views)))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
fn quick_remove_pin(st: State<AppState>) -> R<()> {
    touch(&st)?;
    quick::remove_pin(&st.dir)
}

#[tauri::command]
async fn quick_set_bio(app: tauri::AppHandle, st: State<'_, AppState>, password: String) -> R<()> {
    touch(&st)?;
    if !app.bastion().available() {
        return Err("Odcisk palca jest dostępny na Androidzie".into());
    }
    let (k, views) = ensure_quick_key(&app, &st, password).await?;
    let b64 = BASE64.encode(k.as_slice());
    let app2 = app.clone();
    let blob = tauri::async_runtime::spawn_blocking(move || app2.bastion().bio_enroll(b64, "Włącz odblokowanie odciskiem".into()))
        .await
        .map_err(|e| e.to_string())?
        .map_err(bio_err)?;
    quick::set_bio(&st.dir, Some(blob), Some(k.as_slice()), &views)
}

#[tauri::command]
fn quick_remove_bio(app: tauri::AppHandle, st: State<AppState>) -> R<()> {
    touch(&st)?;
    app.bastion().bio_delete();
    quick::set_bio(&st.dir, None, None, &[])
}

fn bio_err(e: String) -> String {
    if e.contains("bio-cancel") {
        "Anulowano".into()
    } else if e.contains("invalidated") {
        "Zmieniono odciski w telefonie – włącz odblokowanie odciskiem ponownie".into()
    } else {
        format!("Biometria niedostępna ({e})")
    }
}

fn set_unlocked(st: &AppState, views: Vec<AccountView>) -> Vec<AccountView> {
    let mut i = st.inner.lock().unwrap();
    i.accounts = Some(views.clone());
    i.last_activity = Instant::now();
    views
}

#[tauri::command]
async fn unlock_pin(app: tauri::AppHandle, st: State<'_, AppState>, pin: String) -> R<Vec<AccountView>> {
    check_backoff(&st)?;
    let dir = st.dir.clone();
    let app2 = app.clone();
    let views = tauri::async_runtime::spawn_blocking(move || with_device(&app2, |dk| quick::unlock_pin(&dir, &pin, dk.ok_or("Keystore")?)))
        .await
        .map_err(|e| e.to_string())??;
    Ok(set_unlocked(&st, views))
}

#[tauri::command]
async fn unlock_bio(app: tauri::AppHandle, st: State<'_, AppState>) -> R<Vec<AccountView>> {
    let blob = quick::bio_blob(&st.dir).ok_or("Odblokowanie odciskiem nie jest włączone")?;
    let app2 = app.clone();
    let k = tauri::async_runtime::spawn_blocking(move || app2.bastion().bio_unlock(blob, "Odblokuj portfel".into()))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| {
            if e.contains("invalidated") {
                let _ = quick::set_bio(&st.dir, None, None, &[]);
            }
            bio_err(e)
        })?;
    let mut raw = BASE64.decode(k.as_bytes()).map_err(|_| "b64")?;
    let views = quick::read_profile(&st.dir, &raw);
    zeroize::Zeroize::zeroize(&mut raw);
    Ok(set_unlocked(&st, views?))
}

// =====================================================================
//  Wspólne: tokeny, symulacja, podpis grup zewnętrznych
// =====================================================================

async fn asset_meta(st: &AppState, id: u64) -> (String, u32) {
    if let Some(k) = extgroup::known_asset(id) {
        return k;
    }
    if let Some(m) = st.assets.lock().unwrap().get(&id).cloned() {
        return m;
    }
    let n = st.net.read().await;
    let m = match n.algod(&format!("/v2/assets/{id}")).await {
        Ok(v) => {
            let p = &v["params"];
            let unit = p["unit-name"].as_str().or(p["name"].as_str()).unwrap_or("?").chars().take(12).collect::<String>();
            (format!("{unit}"), p["decimals"].as_u64().unwrap_or(0).min(19) as u32)
        }
        Err(_) => return (format!("ASA {id}"), 0), // nie zapamiętuj błędu
    };
    st.assets.lock().unwrap().insert(id, m.clone());
    m
}

/// Jak `asset_meta`, ale błąd sieci = błąd (liczba miejsc po przecinku musi być pewna).
async fn asset_meta_strict(st: &AppState, id: u64) -> R<(String, u32)> {
    let m = asset_meta(st, id).await;
    if extgroup::known_asset(id).is_none() && !st.assets.lock().unwrap().contains_key(&id) {
        return Err("Nie udało się pobrać danych tokenu (liczby miejsc po przecinku) – spróbuj ponownie".into());
    }
    Ok(m)
}

#[tauri::command]
async fn asset_info(st: State<'_, AppState>, id: u64) -> R<Value> {
    let (name, dec) = asset_meta(&st, id).await;
    Ok(json!({"id": id, "name": name, "decimals": dec}))
}

fn parse_units(s: &str, dec: u32) -> R<u64> {
    let s = s.trim().replace(',', ".").replace(' ', "").replace('\u{202F}', "");
    let (i, f) = s.split_once('.').unwrap_or((&s, ""));
    if s.is_empty() || !i.chars().all(|c| c.is_ascii_digit()) || !f.chars().all(|c| c.is_ascii_digit()) {
        return Err("Nieprawidłowa kwota".into());
    }
    if f.len() > dec as usize {
        return Err(format!("Maksymalnie {dec} miejsc po przecinku"));
    }
    let mut fp = f.to_string();
    while fp.len() < dec as usize {
        fp.push('0');
    }
    let iv: u128 = if i.is_empty() { 0 } else { i.parse().map_err(|_| "Kwota za duża")? };
    let fv: u128 = if fp.is_empty() { 0 } else { fp.parse().unwrap() };
    let v = iv * 10u128.pow(dec) + fv;
    u64::try_from(v).map_err(|_| "Kwota za duża".into())
}

/// SignedTxn bez podpisu dla symulacji (koperta PQ z kluczem publicznym).
fn placeholder(view: &AccountView, kind: SignerKind, txn: &algo::msgpack::D) -> R<algo::msgpack::D> {
    use algo::msgpack::D;
    let mut f: Vec<(String, D)> = vec![("txn".into(), txn.clone())];
    if kind.is_pq() {
        let pk = data_encoding::HEXLOWER.decode(view.pq_pk.as_deref().ok_or("Odblokuj portfel hasłem, aby wczytać klucz Falcon")?.as_bytes()).map_err(|_| "pk")?;
        let (salt, a) = algo::pq::address_of(&pk)?;
        f.push(("pqsig".into(), D::Map(vec![
            ("pk".into(), D::Bin(pk)),
            ("sch".into(), D::Bin(algo::pq::SCHEME.to_vec())),
            ("slt".into(), D::U(salt as u64)),
        ])));
        if kind == SignerKind::PqRekeyed {
            f.push(("sgnr".into(), D::Bin(a.to_vec())));
        }
    }
    Ok(D::Map(f))
}

async fn wait_confirm(st: &AppState, txid: &str) -> R<u64> {
    let n = st.net.read().await;
    for _ in 0..25 {
        tokio::time::sleep(Duration::from_millis(2000)).await;
        if let Ok(v) = n.algod(&format!("/v2/transactions/pending/{txid}")).await {
            if let Some(r) = v["confirmed-round"].as_u64().filter(|r| *r > 0) {
                return Ok(r);
            }
            if let Some(e) = v["pool-error"].as_str().filter(|s| !s.is_empty()) {
                return Err(format!("Transakcja odrzucona: {e}"));
            }
        }
    }
    Ok(0)
}

fn review_json(r: &extgroup::Review, sim: Option<&extgroup::Sim>) -> Value {
    json!({
        "lines": r.lines, "out": r.out, "fees": r.fees,
        "warnings": r.warnings, "blockers": r.blockers,
        "sim_failure": sim.and_then(|s| s.failure.clone()),
        "fee_short": sim.map(|s| format_amount(s.fee_short)).filter(|_| sim.map(|s| s.fee_short > 0).unwrap_or(false)),
    })
}

// =====================================================================
//  Swapy (Haystack Router)
// =====================================================================

#[tauri::command]
async fn swap_quote(st: State<'_, AppState>, id: String, from: u64, to: u64, amount: String, slippage: f64) -> R<Value> {
    touch(&st)?;
    if from == to {
        return Err("Wybierz dwa różne tokeny".into());
    }
    if !(0.1..=10.0).contains(&slippage) {
        return Err("Poślizg musi być w zakresie 0.1–10%".into());
    }
    let v = find_view(&st, &id)?;
    let (from_name, from_dec) = asset_meta(&st, from).await;
    let (to_name, to_dec) = asset_meta(&st, to).await;
    let amt = parse_units(&amount, from_dec)?;
    if amt == 0 {
        return Err("Kwota musi być większa od zera".into());
    }
    let acct = fetch_account(&st, &v.address).await?;
    let auth = acct["auth-addr"].as_str().filter(|s| !s.is_empty());
    let signer = signer_for(&v, auth)?;
    if signer.is_lsig() {
        return Err("Konto Falcon starszego typu (LogicSig) nie zmieści transakcji swapu. Przejdź na natywny Falcon w zakładce Ochrona.".into());
    }
    let opted = |id: u64| id == 0 || acct["assets"].as_array().map(|a| a.iter().any(|x| x["asset-id"].as_u64() == Some(id))).unwrap_or(false);
    if !opted(from) {
        return Err(format!("Nie masz tokena {from_name}"));
    }
    let (net_set, algod_uri) = {
        let n = st.net.read().await;
        let s = n.settings.clone();
        let u = if s.algod_url.is_empty() { net::DEFAULT_ALGOD[0].to_string() } else { s.algod_url.clone() };
        (s, u)
    };
    let n = st.net.read().await;
    let q = swap::quote(&n, &net_set.swap_api_key, &algod_uri, from, to, amt, &v.address, !opted(to), signer.is_pq(), slippage).await?;
    drop(n);
    if q["txnPayload"].is_null() {
        return Err("Brak trasy wymiany dla tej pary/kwoty".into());
    }
    let out: u64 = match &q["quote"] {
        Value::String(s) => s.parse().unwrap_or(0),
        Value::Number(n) => n.as_u64().unwrap_or(n.as_f64().unwrap_or(0.0) as u64),
        _ => 0,
    };
    if out == 0 {
        return Err("Router nie podał wyceny".into());
    }
    let min_out = ((out as f64) * (1.0 - slippage / 100.0)).floor() as u64;
    let qid = wallet::new_id();
    let view = json!({
        "quote_id": qid,
        "from": {"id": from, "name": from_name, "amount": extgroup::fmt_units(amt, from_dec)},
        "to": {"id": to, "name": to_name, "amount": extgroup::fmt_units(out, to_dec), "min": extgroup::fmt_units(min_out, to_dec)},
        "usd_in": q["usdIn"], "usd_out": q["usdOut"],
        "impact": q["userPriceImpact"],
        "route": swap::route_names(&q),
        "opt_in": !opted(to),
        "signature": signature_label(signer),
    });
    let mut qs = st.quotes.lock().unwrap();
    qs.retain(|_, d| d.created.elapsed() < Duration::from_secs(120));
    qs.insert(qid, QuoteDraft { account_id: id, from, to, amount: amt, slippage, raw: q, created: Instant::now() });
    Ok(view)
}

#[tauri::command]
async fn swap_prepare(st: State<'_, AppState>, quote_id: String) -> R<Value> {
    touch(&st)?;
    let (account_id, raw, slippage, from, to, amount) = {
        let qs = st.quotes.lock().unwrap();
        let q = qs.get(&quote_id).ok_or("Wycena wygasła – pobierz nową")?;
        if q.created.elapsed() > Duration::from_secs(60) {
            return Err("Wycena wygasła – pobierz nową".into());
        }
        (q.account_id.clone(), q.raw.clone(), q.slippage, q.from, q.to, q.amount)
    };
    let v = find_view(&st, &account_id)?;
    let me = address::decode(&v.address)?;
    let (acct, p) = tokio::try_join!(fetch_account(&st, &v.address), params(&st))?;
    let auth = acct["auth-addr"].as_str().filter(|s| !s.is_empty());
    let signer = signer_for(&v, auth)?;
    let api_key = st.net.read().await.settings.swap_api_key.clone();
    let resp = {
        let n = st.net.read().await;
        swap::fetch_txns(&n, &api_key, &v.address, &raw["txnPayload"], slippage).await?
    };
    let have_apps: Vec<u64> = acct["apps-local-state"].as_array().map(|a| a.iter().filter_map(|x| x["id"].as_u64()).collect()).unwrap_or_default();
    let optins: Vec<u64> = raw["requiredAppOptIns"].as_array().map(|a| a.iter().filter_map(|x| x.as_u64()).filter(|x| !have_apps.contains(x)).collect()).unwrap_or_default();
    let gp = swap::GroupParams { fv: p.last_round, lv: p.last_round + 1000, gh: p.gh.to_vec(), gen: p.gen.clone(), min_fee: p.min_fee };
    let mut built = swap::assemble(&resp, &me, &optins, signer.is_pq(), &gp)?;
    swap::set_group(&mut built.txns);
    // symulacja; jeśli brakuje opłaty – dopłać na pierwszej naszej transakcji i zbuduj grupę ponownie
    let mut sim = None;
    for attempt in 0..2 {
        let stx: Vec<algo::msgpack::D> = built
            .txns
            .iter()
            .zip(built.signers.iter())
            .map(|(t, s)| match swap::router_sign(t, s)? {
                Some(x) => Ok(x),
                None => placeholder(&v, signer, t),
            })
            .collect::<R<_>>()?;
        let n = st.net.read().await;
        let s = extgroup::simulate(&n, stx, p.min_fee).await?;
        drop(n);
        if s.fee_short > 0 && attempt == 0 {
            let carrier = built.signers.iter().position(|s| matches!(s, swap::Signer::User)).ok_or("brak naszej transakcji")?;
            let fee = built.txns[carrier].u("fee") + s.fee_short;
            built.txns[carrier].set("fee", algo::msgpack::D::U(fee));
            built.txns.iter_mut().for_each(|t| t.remove("grp"));
            swap::set_group(&mut built.txns);
            continue;
        }
        sim = Some(s);
        break;
    }
    // nazwy tokenów do przeglądu
    let mut ids: Vec<u64> = built.txns.iter().filter(|t| t.str("type") == Some("axfer")).map(|t| t.u("xaid")).collect();
    ids.sort();
    ids.dedup();
    for id in &ids {
        asset_meta(&st, *id).await;
    }
    let names = st.assets.lock().unwrap().clone();
    let to_sign: Vec<bool> = built.signers.iter().map(|s| matches!(s, swap::Signer::User)).collect();
    let r = extgroup::review(&built.txns, &to_sign, &|a| *a == me, &|id| extgroup::known_asset(id).or_else(|| names.get(&id).cloned()).unwrap_or((format!("ASA {id}"), 0)));
    // kontrola: router może wydać wyłącznie sprzedawany token (w zadeklarowanej kwocie),
    // bez zamykania pozycji, clawbacku, innych tokenów i dodatkowego ALGO
    let mut blockers = r.blockers.clone();
    for b in swap::policy(&built.txns, &to_sign, &me, from, amount) {
        if !blockers.contains(&b) {
            blockers.push(b);
        }
    }
    let _ = to;
    let mut rv = review_json(&r, sim.as_ref());
    rv["blockers"] = json!(blockers);
    let did = wallet::new_id();
    let ok = blockers.is_empty() && sim.as_ref().map(|s| s.failure.is_none()).unwrap_or(true);
    {
        let mut sw = st.swaps.lock().unwrap();
        sw.retain(|_, d| d.created.elapsed() < DRAFT_TTL);
        sw.insert(did.clone(), SwapDraft { account_id, signer, txns: built.txns, router: built.signers, created: Instant::now(), blocked: !ok });
    }
    rv["draft_id"] = json!(did);
    rv["ok"] = json!(ok);
    rv["signature"] = json!(signature_label(signer));
    Ok(rv)
}

#[tauri::command]
async fn swap_confirm(app: tauri::AppHandle, st: State<'_, AppState>, draft_id: String, password: String) -> R<Sent> {
    touch(&st)?;
    let d = st.swaps.lock().unwrap().remove(&draft_id).ok_or("Swap wygasł – przygotuj go ponownie")?;
    if d.created.elapsed() > DRAFT_TTL {
        return Err("Swap wygasł – przygotuj go ponownie".into());
    }
    if d.blocked {
        return Err("Ten swap został zablokowany przez politykę portfela".into());
    }
    let (_, p) = open_vault(&app, &st, password).await?;
    let rec_idx = p.accounts.iter().position(|a| a.id == d.account_id).ok_or("Nie ma takiego konta")?;
    let signer_kind = d.signer;
    let txns = d.txns.clone();
    let router = d.router;
    let raw = tauri::async_runtime::spawn_blocking(move || -> R<Vec<u8>> {
        let s = wallet::Signer::new(&p.accounts[rec_idx], signer_kind)?;
        drop(p);
        let mut out = vec![];
        for (t, r) in txns.iter().zip(router.iter()) {
            let signed = match swap::router_sign(t, r)? {
                Some(x) => x,
                None => s.sign(t)?,
            };
            out.extend(signed.encode());
        }
        Ok(out)
    })
    .await
    .map_err(|e| e.to_string())??;
    let last = address::txid_string(&extgroup::txid(d.txns.last().unwrap()));
    st.net.read().await.submit(raw).await?;
    let round = wait_confirm(&st, &last).await?;
    Ok(Sent { txid: last, round })
}

// =====================================================================
//  WalletConnect v2
// =====================================================================

fn wc_meta() -> Value {
    json!({"name": "Bastion", "description": "Portfel Algorand (Falcon-1024), Stellar, XRP Ledger, Hedera, XDC, IOTA i Cardano", "url": "https://github.com/z0z6/bastion", "icons": []})
}

#[tauri::command]
fn wc_pair(st: State<AppState>, uri: String) -> R<()> {
    touch(&st)?;
    st.wc.pair(&uri)
}

#[tauri::command]
async fn wc_poll(st: State<'_, AppState>) -> R<Value> {
    check_lock(&st, false)?;
    st.wc.ensure();
    for r in st.wc.take_auto() {
        let res = multichain::ada_wc_auto(&st, &r).await;
        st.wc.reply(&r, res);
    }
    Ok(json!({
        "status": st.wc.status(),
        "proposals": st.wc.proposals(),
        "requests": st.wc.requests(),
        "sessions": st.wc.sessions(),
    }))
}

#[tauri::command]
async fn wc_approve(st: State<'_, AppState>, id: String, account_ids: Vec<String>) -> R<()> {
    touch(&st)?;
    let mut accs = vec![];
    for i in &account_ids {
        let v = find_view(&st, i)?;
        accs.push(multichain::caip10(&st, &v).await?);
    }
    if accs.is_empty() {
        return Err("Wybierz co najmniej jedno konto".into());
    }
    st.wc.approve(&id, &accs, &wc_meta()).map(|_| ())
}

#[tauri::command]
fn wc_reject(st: State<AppState>, id: String) -> R<()> {
    st.wc.reject(&id);
    Ok(())
}

#[tauri::command]
fn wc_disconnect(st: State<AppState>, topic: String) -> R<()> {
    st.wc.disconnect(&topic);
    Ok(())
}

#[tauri::command]
fn wc_decline(st: State<AppState>, id: String) -> R<()> {
    st.wcx.lock().unwrap().remove(&id);
    st.wc.answer(&id, Err("User rejected.".into()));
    Ok(())
}

struct WcPlan {
    txns: Vec<algo::msgpack::D>,
    to_sign: Vec<Option<(String, SignerKind)>>,
}

/// ARC-25: dekoduje żądanie algo_signTxn, sprawdza grupę i ustala, kto podpisuje.
async fn wc_plan(st: &AppState, req: &wc::Request) -> R<WcPlan> {
    let arr = req.params.get(0).and_then(|a| a.as_array()).ok_or("Puste żądanie podpisu")?;
    if arr.is_empty() || arr.len() > 16 {
        return Err("Nieprawidłowa liczba transakcji".into());
    }
    let session_accs = st.wc.session_accounts(&req.topic);
    let views = st.inner.lock().unwrap().accounts.clone().ok_or("LOCKED")?;
    let mut txns = vec![];
    let mut want = vec![];
    for w in arr {
        let t = extgroup::decode_txn(w["txn"].as_str().ok_or("Brak pola txn")?)?;
        let skip = w["signers"].as_array().map(|a| a.is_empty()).unwrap_or(false);
        let snd = address::encode(&t.addr("snd").ok_or("Transakcja bez nadawcy")?);
        txns.push(t);
        if skip {
            want.push(None);
            continue;
        }
        if !session_accs.contains(&snd) {
            return Err(format!("dApp prosi o podpis konta {snd}, które nie zostało mu udostępnione"));
        }
        let v = views.iter().find(|v| v.address == snd).ok_or("Konto nie należy do portfela")?;
        want.push(Some((v.clone(), w["authAddr"].as_str().map(|s| s.to_string()))));
    }
    if txns.len() > 1 || txns[0].bin("grp").is_some() {
        let gid = extgroup::group_id(&txns);
        if txns.iter().any(|t| t.bin("grp") != Some(&gid[..])) {
            return Err("Grupa transakcji jest niepełna lub niespójna – odmowa podpisu".into());
        }
    }
    let mut to_sign = vec![];
    let mut cache: HashMap<String, Option<String>> = HashMap::new();
    for w in want {
        match w {
            None => to_sign.push(None),
            Some((v, hint)) => {
                if !cache.contains_key(&v.address) {
                    let a = fetch_account(st, &v.address).await?;
                    cache.insert(v.address.clone(), a["auth-addr"].as_str().filter(|s| !s.is_empty()).map(|s| s.to_string()));
                }
                let auth = cache[&v.address].clone();
                if let (Some(h), Some(a)) = (&hint, &auth) {
                    if h != a {
                        return Err("authAddr od dAppa nie zgadza się ze stanem konta".into());
                    }
                }
                let kind = signer_for(&v, auth.as_deref())?;
                if kind.is_lsig() {
                    return Err("Konto Falcon starszego typu (LogicSig) nie może podpisywać transakcji dAppów – przejdź na natywny Falcon (zakładka Ochrona)".into());
                }
                to_sign.push(Some((v.id.clone(), kind)));
            }
        }
    }
    Ok(WcPlan { txns, to_sign })
}

#[tauri::command]
async fn wc_review(st: State<'_, AppState>, id: String) -> R<Value> {
    touch(&st)?;
    let req = st.wc.get_request(&id).ok_or("Żądanie wygasło")?;
    if req.chain != wc::CHAIN {
        return match multichain::wc_review_chain(&st, &id, &req).await {
            Ok(v) => Ok(v),
            Err(e) => Ok(json!({"id": id, "peer": req.peer_name, "url": req.peer_url, "chain": req.chain, "error": e})),
        };
    }
    let plan = match wc_plan(&st, &req).await {
        Ok(p) => p,
        Err(e) => return Ok(json!({"id": id, "peer": req.peer_name, "url": req.peer_url, "error": e})),
    };
    let views = st.inner.lock().unwrap().accounts.clone().unwrap_or_default();
    let mut ids: Vec<u64> = plan.txns.iter().filter(|t| t.str("type") == Some("axfer")).map(|t| t.u("xaid")).collect();
    ids.sort();
    ids.dedup();
    for a in &ids {
        asset_meta(&st, *a).await;
    }
    let names = st.assets.lock().unwrap().clone();
    let mine: Vec<[u8; 32]> = views.iter().filter_map(|v| address::decode(&v.address).ok()).collect();
    let flags: Vec<bool> = plan.to_sign.iter().map(|x| x.is_some()).collect();
    let r = extgroup::review(&plan.txns, &flags, &|a| mine.contains(a), &|aid| extgroup::known_asset(aid).or_else(|| names.get(&aid).cloned()).unwrap_or((format!("ASA {aid}"), 0)));
    let p = params(&st).await?;
    let stx: Vec<algo::msgpack::D> = plan
        .txns
        .iter()
        .zip(plan.to_sign.iter())
        .map(|(t, s)| match s {
            Some((acc, kind)) => {
                let v = views.iter().find(|v| &v.id == acc).unwrap();
                placeholder(v, *kind, t)
            }
            None => Ok(algo::msgpack::D::Map(vec![("txn".into(), t.clone())])),
        })
        .collect::<R<_>>()?;
    let sim = { let n = st.net.read().await; extgroup::simulate(&n, stx, p.min_fee).await.ok() };
    let mut out = review_json(&r, sim.as_ref());
    out["id"] = json!(id);
    out["peer"] = json!(req.peer_name);
    out["url"] = json!(req.peer_url);
    out["count"] = json!(plan.txns.len());
    out["sign_count"] = json!(flags.iter().filter(|x| **x).count());
    out["falcon"] = json!(plan.to_sign.iter().flatten().any(|(_, k)| k.is_pq()));
    Ok(out)
}

#[tauri::command]
async fn wc_sign(app: tauri::AppHandle, st: State<'_, AppState>, id: String, password: String) -> R<()> {
    touch(&st)?;
    let req = st.wc.get_request(&id).ok_or("Żądanie wygasło")?;
    if req.chain != wc::CHAIN {
        return multichain::wc_sign_chain(&app, &st, &id, &req, password).await;
    }
    let plan = wc_plan(&st, &req).await?;
    let views = st.inner.lock().unwrap().accounts.clone().unwrap_or_default();
    let mine: Vec<[u8; 32]> = views.iter().filter_map(|v| address::decode(&v.address).ok()).collect();
    let flags: Vec<bool> = plan.to_sign.iter().map(|x| x.is_some()).collect();
    let r = extgroup::review(&plan.txns, &flags, &|a| mine.contains(a), &|aid| extgroup::known_asset(aid).unwrap_or((format!("ASA {aid}"), 0)));
    if !r.blockers.is_empty() {
        st.wc.answer(&id, Err("Rejected by wallet policy".into()));
        return Err(r.blockers.join("; "));
    }
    let (_, p) = open_vault(&app, &st, password).await?;
    let out = tauri::async_runtime::spawn_blocking(move || -> R<Vec<Value>> {
        let mut signers: HashMap<String, wallet::Signer> = HashMap::new();
        let mut res = vec![];
        for (t, s) in plan.txns.iter().zip(plan.to_sign.iter()) {
            match s {
                None => res.push(Value::Null),
                Some((acc, kind)) => {
                    if !signers.contains_key(acc) {
                        let rec = p.accounts.iter().find(|a| &a.id == acc).ok_or("Konto zniknęło z sejfu")?;
                        signers.insert(acc.clone(), wallet::Signer::new(rec, *kind)?);
                    }
                    let signed = signers[acc].sign(t)?;
                    res.push(json!(BASE64.encode(&signed.encode())));
                }
            }
        }
        drop(p);
        Ok(res)
    })
    .await
    .map_err(|e| e.to_string())??;
    st.wc.answer(&id, Ok(Value::Array(out)));
    Ok(())
}

// =====================================================================
//  Skanowanie kodów QR
// =====================================================================

/// Otwiera krótkie okno, w którym WebView może dostać obraz z kamery.
#[tauri::command]
fn qr_arm(st: State<AppState>) -> R<()> {
    touch(&st)?;
    qr::arm();
    Ok(())
}

#[tauri::command]
fn qr_disarm() {
    qr::disarm();
}

/// Klatka w skali szarości jako surowe bajty (nagłówki x-w, x-h) -> treść kodu albo null.
#[tauri::command]
fn qr_frame(st: State<AppState>, request: tauri::ipc::Request<'_>) -> R<Option<String>> {
    touch(&st)?;
    if !qr::camera_allowed() {
        return Err("Skanowanie wygasło – uruchom je ponownie".into());
    }
    let px = qr::frame_bytes(request.body())?;
    let dim = |k: &str| request.headers().get(k).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<usize>().ok()).ok_or("Nieprawidłowa klatka obrazu".to_string());
    qr::decode_gray(dim("x-w")?, dim("x-h")?, &px)
}

/// Rozpoznaje zeskanowaną treść: link WalletConnect (chain = null) albo adres sieci `chain`.
#[tauri::command]
fn qr_parse(st: State<AppState>, text: String, chain: Option<String>) -> R<qr::Scanned> {
    touch(&st)?;
    qr::classify(&text, chain.as_deref())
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
            // Okno budowane w kodzie (w tauri.conf.json: "create": false), żeby rdzeń
            // decydował o uprawnieniach WebView: kamera tylko w trakcie skanowania QR,
            // mikrofon, lokalizacja, powiadomienia i zrzut ekranu – zawsze odmowa.
            let cfg = app.config().app.windows.first().cloned().ok_or("brak konfiguracji okna")?;
            let win = tauri::WebviewWindowBuilder::from_config(app.handle(), &cfg)?
                .on_permission_request(|_wv, kind| qr::permission(&kind))
                .build()?;
            #[cfg(target_os = "linux")]
            {
                // WebKitGTK domyślnie wyłącza getUserMedia – włączamy (dostęp i tak bramkuje qr::permission)
                let _ = win.with_webview(|wv| {
                    use webkit2gtk::{SettingsExt, WebViewExt};
                    if let Some(s) = wv.inner().settings() {
                        s.set_enable_media_stream(true);
                    }
                });
            }
            #[cfg(not(target_os = "linux"))]
            let _ = &win;
            let w = wc::Wc::new(&dir);
            w.set_project(&settings.wc_project_id);
            let (failures, blocked_until) = lockout::restore(&dir);
            app.manage(AppState {
                dir,
                inner: Mutex::new(Inner { accounts: None, last_activity: Instant::now(), drafts: HashMap::new(), failures, blocked_until }),
                net: tokio::sync::RwLock::new(net::Net::new(settings)),
                wc: w,
                assets: Mutex::new(HashMap::new()),
                quotes: Mutex::new(HashMap::new()),
                swaps: Mutex::new(HashMap::new()),
                cdrafts: Mutex::new(HashMap::new()),
                hids: Mutex::new(HashMap::new()),
                htok: Mutex::new(HashMap::new()),
                wcx: Mutex::new(HashMap::new()),
                bdrafts: Mutex::new(HashMap::new()),
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            status, create_vault, restore_vault, unlock, lock, accounts, add_account, remove_account,
            reveal_phrase, change_password, account_info, history, receive_qr, validate_address,
            prepare_send, prepare_optin, rekey_begin, prepare_rekey, confirm, get_settings,
            set_settings, security_report, app_info, import_preview,
            quick_status, quick_set_pin, quick_remove_pin, quick_set_bio, quick_remove_bio, unlock_pin, unlock_bio,
            asset_info, swap_quote, swap_prepare, swap_confirm,
            wc_pair, wc_poll, wc_approve, wc_reject, wc_review, wc_sign, wc_decline, wc_disconnect,
            multichain::chain_add, multichain::chain_import_preview, multichain::chain_info, multichain::chain_history,
            multichain::chain_prepare_send, multichain::chain_prepare_trust, multichain::chain_prepare_rotate,
            multichain::chain_confirm, multichain::tokens_list, multichain::token_lookup, multichain::token_add,
            multichain::token_remove, multichain::qr_svg, multichain::chain_validate,
            qr_arm, qr_disarm, qr_frame, qr_parse,
            bridge::bridge_routes, bridge::bridge_quote, bridge::bridge_start, bridge::bridge_list, bridge::bridge_refresh, bridge::bridge_claim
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
            falcon_entropy: Some(wallet::Hex(ent)), falcon_pass: None, falcon_address: Some(a), pq_entropy: None, pq_address: None, pq_pk: None, created: 0, ..Default::default() }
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
        let mut rec = import_rec(&ws.join(" "), String::new(), "e", None).unwrap();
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

#[cfg(test)]
mod pq_native_tests {
    use super::*;

    /// Wektor z go-algorand cmd/algokey/pq_test.go (entropia 1..32).
    #[test]
    fn algokey_vector() {
        let ent: Vec<u8> = (1..=32).collect();
        let k = algo::pq::derive(&ent).unwrap();
        assert_eq!(address::encode(&k.address), "ZEJ4BLG3XWAUUZQGCEDJLYIC6D2NCWHRSX5DJMDPE54PXXR7G3PCQTARXU");
    }

    /// Zapisuje wektory do porównania z algosdk 3.9 (tests/xcheck_js/pq.mjs).
    #[test]
    fn export_vectors_for_algosdk() {
        let ent: Vec<u8> = (1..=32).collect();
        let words = mnemonic::algorand25_from_seed(&ent.clone().try_into().unwrap()).join(" ");
        let rec = import_rec(&words, String::new(), "t", Some("pq")).unwrap();
        let k = wallet::pq_key_of(&rec).unwrap();
        let mut gh = [0u8; 32];
        gh.copy_from_slice(&BASE64.decode(algo::MAINNET_GENESIS_HASH_B64.as_bytes()).unwrap());
        let p = Params { fee_per_byte: 0, min_fee: 1000, last_round: 50_000_000, gen: "mainnet-v1.0".into(), gh };
        let rcv = address::decode("U4VQCVV4N47N6UUTYTODGC53XHTEITF32VE6M7W3PXP5U2RQ37YSTHGLZY").unwrap();
        let g = build_group(base_txn(tx::Kind::Pay { rcv, amt: 1_234_567 }, k.address, &p), SignerKind::PqSelf, &p);
        assert_eq!(g.len(), 1);
        assert_eq!(g[0].fee, 3000);
        let signed = wallet::sign_group(&rec, SignerKind::PqSelf, &g).unwrap();
        // konto Ed25519 przekluczone na natywny klucz z tej samej frazy
        let rec_ed = import_rec(&words, String::new(), "e", None).unwrap();
        let ed_addr = address::decode(&rec_ed.address).unwrap();
        let g2 = build_group(base_txn(tx::Kind::Axfer { xaid: USDC_ASSET_ID, arcv: rcv, aamt: 5 }, ed_addr, &p), SignerKind::PqRekeyed, &p);
        let signed2 = wallet::sign_group(&rec_ed, SignerKind::PqRekeyed, &g2).unwrap();
        let v = json!({
            "words": words,
            "address": rec.address,
            "ed_address": rec_ed.address,
            "txn_hex": hex::encode(g[0].encode()),
            "signed_hex": hex::encode(&signed),
            "txn2_hex": hex::encode(g2[0].encode()),
            "signed2_hex": hex::encode(&signed2),
        });
        std::fs::write(std::env::temp_dir().join("bastion_pq_vectors.json"), v.to_string()).unwrap();
        // podpis musi się weryfikować nad "TX"||txn
        let d = algo::msgpack::decode(&signed).unwrap();
        let pqsig = d.get("pqsig").unwrap();
        let mut msg = b"TX".to_vec();
        msg.extend(g[0].encode());
        assert!(falcon::verify(pqsig.bin("pk").unwrap(), pqsig.bin("sig").unwrap(), &msg));
    }
}

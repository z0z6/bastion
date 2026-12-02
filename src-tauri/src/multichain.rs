//! Komendy aplikacji dla sieci Stellar / XRP Ledger / Hedera oraz zaufanych tokenów.

use super::*;
use chains::{ada, evm, hbar, iota, keys, xlm, xrp, xrp_codec, Chain, Keys, Review, Token};

pub struct ChainDraft {
    pub account_id: String,
    pub created: Instant,
    pub kind: DraftKind,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Use {
    Main,
    Rot,
}

pub enum DraftKind {
    Xlm { tx: Vec<u8>, signer: Use },
    Xrp { txs: Vec<Value>, signer: Use },
    Hbar { body: Vec<u8>, node: u64, signers: Vec<Use>, payer: hbar::Id, start: (i64, i32) },
    Xdc { tx: evm::Tx },
    Iota { tx: Vec<u8> },
    Ada { body: Vec<u8>, signers: Vec<[u8; 28]> },
}

/// Przygotowane (przejrzane) żądanie dAppa dla sieci innej niż Algorand.
pub struct WcPending {
    pub created: Instant,
    pub account_id: String,
    pub signer: Use,
    pub data: WcData,
}

pub enum WcData {
    XlmTx { tx: Vec<u8>, sigs: Vec<Vec<u8>>, submit: bool },
    XlmMsg { msg: Vec<u8> },
    XrpTx { tx: Value, submit: bool },
    HbarSign { body: Vec<u8> },
    HbarExec { items: Vec<hbar::ExtTx>, add_sig: bool, payer: Option<hbar::Id> },
    HbarMsg { msg: Vec<u8> },
    XdcTx { tx: evm::Tx, send: bool },
    XdcHash { hash: [u8; 32] },
    AdaTx { hash: [u8; 32], signers: Vec<[u8; 28]>, blockers: Vec<String> },
    AdaData { addr: Vec<u8>, payload: Vec<u8>, role: u32, idx: u32 },
}

/// Adresy i skróty kluczy konta Cardano z klucza publicznego konta (bez sejfu).
fn ada_wallet(v: &AccountView) -> R<ada::Wallet> {
    ada::Wallet::from_xpub(&ada::XPub::from_hex(v.pub_main.as_deref().ok_or("Brak klucza konta Cardano")?)?)
}

/// Metadane monety IOTA (pamięć podręczna).
async fn iota_coin_meta(st: &AppState, ct: &str) -> Option<(String, u32, String)> {
    let key = format!("iota:{ct}");
    if let Some(m) = st.htok.lock().unwrap().get(&key).cloned() {
        return Some(m);
    }
    let n = st.net.read().await;
    let m = iota::coin_meta(&n, ct).await.ok()?;
    st.htok.lock().unwrap().insert(key, m.clone());
    Some(m)
}

/// Metadane tokenu Cardano (pamięć podręczna).
async fn ada_asset_meta(st: &AppState, key: &str) -> Option<(String, u32, String)> {
    let k = format!("ada:{key}");
    if let Some(m) = st.htok.lock().unwrap().get(&k).cloned() {
        return Some(m);
    }
    let (p, nm) = key.split_once('.')?;
    let n = st.net.read().await;
    let m = ada::asset_meta(&n, p, nm).await.ok()?;
    st.htok.lock().unwrap().insert(k, m.clone());
    Some(m)
}

fn ada_names(st: &AppState) -> std::collections::BTreeMap<String, (String, u32)> {
    all_tokens(st, "ada").into_iter().map(|t| (t.key, (t.code, t.decimals))).collect()
}

fn chain_of(v: &AccountView) -> R<Chain> {
    Chain::parse(&v.chain)
}

fn locked_views(st: &AppState) -> R<Vec<AccountView>> {
    st.inner.lock().unwrap().accounts.clone().ok_or_else(|| "LOCKED".to_string())
}

fn tokens_path(st: &AppState) -> PathBuf {
    st.dir.join("tokens.json")
}

fn custom_tokens(st: &AppState) -> Vec<Token> {
    std::fs::read(tokens_path(st)).ok().and_then(|b| serde_json::from_slice::<Vec<Token>>(&b).ok()).unwrap_or_default().into_iter().map(|mut t| {
        t.verified = false;
        t
    }).collect()
}

fn save_custom_tokens(st: &AppState, list: &[Token]) -> R<()> {
    let p = tokens_path(st);
    let tmp = p.with_extension("tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(list).unwrap()).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, &p).map_err(|e| e.to_string())
}

fn all_tokens(st: &AppState, chain: &str) -> Vec<Token> {
    let mut v: Vec<Token> = chains::curated().into_iter().filter(|t| t.chain == chain).collect();
    for t in custom_tokens(st) {
        if t.chain == chain && !v.iter().any(|x| x.key == t.key) {
            v.push(t);
        }
    }
    v
}

fn short(a: &str) -> String {
    if a.chars().count() > 14 {
        let c: Vec<char> = a.chars().collect();
        format!("{}…{}", c[..6].iter().collect::<String>(), c[c.len() - 4..].iter().collect::<String>())
    } else {
        a.to_string()
    }
}

// =====================================================================
//  konta
// =====================================================================

#[tauri::command]
pub async fn chain_add(
    app: tauri::AppHandle,
    st: State<'_, AppState>,
    password: String,
    chain: String,
    label: String,
    phrase: Option<String>,
    passphrase: Option<String>,
    alg: Option<String>,
) -> R<Value> {
    touch(&st)?;
    let _rmw = crate::VAULT_RMW.lock().await;
    let ch = Chain::parse(&chain)?;
    let (f, mut p) = open_vault(&app, &st, password.clone()).await?;
    if p.accounts.len() >= 80 {
        return Err("Limit 80 kont".into());
    }
    let n = p.accounts.iter().filter(|a| a.chain.as_deref() == Some(ch.id())).count();
    let label = if label.trim().is_empty() { format!("{} {}", ch.name(), n + 1) } else { label.trim().chars().take(40).collect() };
    let pass = passphrase.unwrap_or_default();
    let (rec, words) = tauri::async_runtime::spawn_blocking(move || -> R<(AccountRec, Vec<String>)> {
        match phrase.filter(|s| !s.trim().is_empty()) {
            Some(ph) => Ok((chains::import_record(ch, &label, &ph, &pass, alg.as_deref())?, vec![])),
            None => {
                let mut e = SecretBuf::zeroed(32);
                secure::random_bytes(e.as_mut_slice());
                let words: Vec<String> = keys::entropy_to_words(e.as_slice()).iter().map(|s| s.to_string()).collect();
                Ok((chains::make_record(ch, &label, "bip39", e, "", alg.as_deref())?, words))
            }
        }
    })
    .await
    .map_err(|e| e.to_string())??;
    if p.accounts.iter().any(|a| a.chain == rec.chain && a.pub_main == rec.pub_main) {
        return Err("To konto już jest w portfelu".into());
    }
    let new_id = rec.id.clone();
    p.accounts.push(rec);
    let accounts = save_vault(&app, &st, password, Some(f), p).await?;
    Ok(json!({"accounts": accounts, "words": words, "id": new_id}))
}

/// Podgląd importu: które warianty klucza mają konto w sieci (Hedera Ed25519/ECDSA,
/// liczby tajne XRPL secp256k1/Ed25519).
#[tauri::command]
pub async fn chain_import_preview(st: State<'_, AppState>, chain: String, phrase: String, passphrase: Option<String>) -> R<Value> {
    touch(&st)?;
    let ch = Chain::parse(&chain)?;
    let pass = passphrase.unwrap_or_default();
    let variants: Vec<(&str, AccountRec)> = tauri::async_runtime::spawn_blocking(move || -> R<Vec<(&'static str, AccountRec)>> {
        let mut out = vec![];
        match ch {
            Chain::Hbar => {
                for a in ["ed", "secp"] {
                    if let Ok(r) = chains::import_record(ch, "", &phrase, &pass, Some(a)) {
                        out.push((a, r));
                    }
                }
            }
            Chain::Xdc if crate::algo::mnemonic::normalize_words(&phrase).len() >= 12 => {
                for a in ["xdc", "eth"] {
                    out.push((a, chains::import_record(ch, "", &phrase, &pass, Some(a))?));
                }
            }
            Chain::Xrp if phrase.chars().filter(|c| c.is_ascii_digit()).count() == 48 => {
                for a in ["secp", "ed"] {
                    out.push((a, chains::import_record(ch, "", &phrase, "", Some(a))?));
                }
            }
            _ => out.push(("", chains::import_record(ch, "", &phrase, &pass, None)?)),
        }
        Ok(out)
    })
    .await
    .map_err(|e| e.to_string())??;
    let mut res = vec![];
    let n = st.net.read().await;
    for (alg, r) in variants {
        let (addr, found) = match ch {
            Chain::Hbar => {
                let ids = hbar::accounts_for_key(&n, r.pub_main.as_deref().unwrap_or("")).await.unwrap_or_default();
                (ids.first().map(|i| i.to_string()).unwrap_or(r.address.clone()), !ids.is_empty())
            }
            Chain::Xrp => (r.address.clone(), xrp::account_info(&n, &r.address, "validated").await.ok().flatten().is_some()),
            Chain::Xlm => (r.address.clone(), xlm::account(&n, &r.address).await.ok().flatten().is_some()),
            Chain::Xdc => {
                let a = evm::parse_address(&r.address)?;
                let used = evm::nonce(&n, &a).await.unwrap_or(0) > 0 || evm::balance(&n, &a).await.unwrap_or(0) > 0;
                (r.address.clone(), used)
            }
            Chain::Iota => {
                let bal = iota::rpc(&n, "iotax_getBalance", json!([r.address])).await.map(|v| iota::num(&v["totalBalance"])).unwrap_or(0);
                (r.address.clone(), bal > 0)
            }
            Chain::Ada => {
                let w = ada::Wallet::from_xpub(&ada::XPub::from_hex(r.pub_main.as_deref().unwrap_or(""))?)?;
                let stake = ada::addr_text(&w.stake_addr());
                let used = ada::koios(&n, "POST", "/account_info", Some(json!({"_stake_addresses": [stake]})))
                    .await
                    .ok()
                    .and_then(|v| v.get(0).cloned())
                    .map(|a| ada::num(&a["total_balance"]) > 0 || a["status"] == "registered")
                    .unwrap_or(false);
                (r.address.clone(), used)
            }
        };
        res.push(json!({"alg": alg, "address": addr, "exists": found}));
    }
    Ok(json!(res))
}

// =====================================================================
//  stan kont w sieci
// =====================================================================

/// Konto Hedera przypisane do kluczy (pamięć podręczna, weryfikowana z Mirror Node).
pub(crate) async fn hbar_account(st: &AppState, v: &AccountView) -> R<Option<(hbar::Id, Value)>> {
    let n = st.net.read().await;
    let cached = st.hids.lock().unwrap().get(&v.id).cloned();
    let ids = match cached {
        Some(i) => i,
        None => {
            let mut ids = vec![];
            for pk in [v.pub_main.as_deref(), v.pub_rot.as_deref()].into_iter().flatten() {
                for i in hbar::accounts_for_key(&n, pk).await? {
                    if !ids.contains(&i) {
                        ids.push(i);
                    }
                }
            }
            if !ids.is_empty() {
                st.hids.lock().unwrap().insert(v.id.clone(), ids.clone());
            }
            ids
        }
    };
    let Some(id) = ids.first().copied() else { return Ok(None) };
    let a = hbar::mirror(&n, &format!("/api/v1/accounts/{id}?transactions=false")).await?.ok_or("Konto Hedera nie istnieje")?;
    Ok(Some((id, a)))
}

/// Którym kluczem podpisywać (na podstawie stanu konta w sieci).
pub(crate) fn hbar_signer(v: &AccountView, acct: &Value) -> R<Use> {
    let k = acct["key"]["key"].as_str().unwrap_or("").to_ascii_lowercase();
    if Some(k.as_str()) == v.pub_rot.as_deref() {
        Ok(Use::Rot)
    } else if Some(k.as_str()) == v.pub_main.as_deref() {
        Ok(Use::Main)
    } else {
        Err("Klucz tego konta Hedera nie pochodzi z tego portfela (np. klucz progowy) – podpis niemożliwy".into())
    }
}

pub(crate) fn xlm_signer(v: &AccountView, acct: &Value) -> Use {
    let rot = v.pub_rot.as_deref().and_then(|h| keys::unhex(h).ok()).and_then(|b| <[u8; 32]>::try_from(b).ok()).map(|k| xlm::account_id(&k));
    let master = acct["thresholds"].is_object().then(|| acct["signers"].as_array().and_then(|s| s.iter().find(|x| x["key"].as_str() == Some(&v.address)).and_then(|x| x["weight"].as_u64())).unwrap_or(0));
    let rot_w = acct["signers"].as_array().and_then(|s| s.iter().find(|x| x["key"].as_str() == rot.as_deref()).and_then(|x| x["weight"].as_u64())).unwrap_or(0);
    if master == Some(0) && rot_w > 0 {
        Use::Rot
    } else {
        Use::Main
    }
}

fn xrp_signer(v: &AccountView, acct: &Value) -> R<Use> {
    let rot_addr = v.pub_rot.as_deref().and_then(|h| keys::unhex(h).ok()).map(|b| xrp_codec::encode_account(&xrp::account_id_of(&b)));
    let regular = acct["RegularKey"].as_str();
    let disabled = acct["Flags"].as_u64().unwrap_or(0) & 0x0010_0000 != 0;
    if regular.is_some() && regular == rot_addr.as_deref() {
        Ok(Use::Rot)
    } else if disabled {
        Err("Klucz główny konta XRPL jest wyłączony, a klucz zwykły nie pochodzi z tego portfela".into())
    } else {
        Ok(Use::Main)
    }
}

#[derive(Serialize)]
struct TokView {
    key: String,
    code: String,
    name: String,
    decimals: u32,
    balance: Option<String>,
    held: bool,
    verified: bool,
    custom: bool,
    warn: Option<String>,
}

#[tauri::command]
pub async fn chain_info(st: State<'_, AppState>, id: String) -> R<Value> {
    touch(&st)?;
    let v = find_view(&st, &id)?;
    let ch = chain_of(&v)?;
    let mut toks: Vec<TokView> = all_tokens(&st, ch.id())
        .into_iter()
        .map(|t| TokView { key: t.key, code: t.code, name: t.name, decimals: t.decimals, balance: None, held: false, custom: !t.verified, verified: t.verified, warn: None })
        .collect();
    let mut out = json!({"chain": ch.id(), "ticker": ch.ticker(), "address": v.address, "label": v.label});
    match ch {
        Chain::Xlm => {
            let n = st.net.read().await;
            let a = xlm::account(&n, &v.address).await?;
            let Some(a) = a else {
                out["exists"] = json!(false);
                out["balance"] = json!("0");
                out["spendable"] = json!("0");
                out["note"] = json!("Konto Stellar powstanie po pierwszej wpłacie co najmniej 1 XLM (rezerwa sieci).");
                out["protection"] = json!({"state": "single", "can_rotate": false});
                out["tokens"] = serde_json::to_value(&toks).unwrap();
                return Ok(out);
            };
            let base_res = xlm::base_reserve(&n).await as i128;
            let sub = a["subentry_count"].as_i64().unwrap_or(0) as i128;
            let sp = a["num_sponsoring"].as_i64().unwrap_or(0) as i128 - a["num_sponsored"].as_i64().unwrap_or(0) as i128;
            let reserve = ((2 + sub + sp) * base_res).max(0) as u128;
            let mut native: u128 = 0;
            let mut liab: u128 = 0;
            for b in a["balances"].as_array().into_iter().flatten() {
                let bal = chains::parse_units(b["balance"].as_str().unwrap_or("0"), 7).unwrap_or(0);
                if b["asset_type"] == "native" {
                    native = bal;
                    liab = chains::parse_units(b["selling_liabilities"].as_str().unwrap_or("0"), 7).unwrap_or(0);
                    continue;
                }
                let (Some(code), Some(iss)) = (b["asset_code"].as_str(), b["asset_issuer"].as_str()) else { continue };
                let key = format!("{code}-{iss}");
                let disp = chains::fmt_units(bal, 7);
                match toks.iter_mut().find(|t| t.key == key) {
                    Some(t) => {
                        t.balance = Some(disp);
                        t.held = true;
                    }
                    None => toks.push(TokView { key, code: code.into(), name: format!("emitent {}", short(iss)), decimals: 7, balance: Some(disp), held: true, verified: false, custom: false, warn: Some("Token spoza listy zaufanych".into()) }),
                }
                if b["is_authorized"].as_bool() == Some(false) {
                    if let Some(t) = toks.last_mut() {
                        t.warn = Some("Emitent nie autoryzował tej linii".into());
                    }
                }
            }
            let rot_id = v.pub_rot.as_deref().and_then(|h| keys::unhex(h).ok()).and_then(|b| <[u8; 32]>::try_from(b).ok()).map(|k| xlm::account_id(&k));
            let signers = a["signers"].as_array().cloned().unwrap_or_default();
            let mw = signers.iter().find(|s| s["key"].as_str() == Some(&v.address)).and_then(|s| s["weight"].as_u64()).unwrap_or(0);
            let rw = signers.iter().find(|s| s["key"].as_str() == rot_id.as_deref()).and_then(|s| s["weight"].as_u64()).unwrap_or(0);
            let others = signers.iter().filter(|s| s["key"].as_str() != Some(&v.address) && s["key"].as_str() != rot_id.as_deref()).count();
            let state = if mw == 0 && rw > 0 { "rotated" } else if rw > 0 { "partial" } else { "single" };
            out["protection"] = json!({
                "state": state, "can_rotate": state != "rotated" && others == 0,
                "signer": rot_id, "foreign_signers": others,
            });
            out["exists"] = json!(true);
            out["balance"] = json!(chains::fmt_units(native, 7));
            out["reserve"] = json!(chains::fmt_units(reserve, 7));
            out["spendable"] = json!(chains::fmt_units(native.saturating_sub(reserve + liab), 7));
        }
        Chain::Xrp => {
            let n = st.net.read().await;
            let Some(a) = xrp::account_info(&n, &v.address, "validated").await? else {
                let r = xrp::reserve(&n).await;
                out["exists"] = json!(false);
                out["balance"] = json!("0");
                out["spendable"] = json!("0");
                out["note"] = json!(format!("Konto XRPL powstanie po pierwszej wpłacie co najmniej {} XRP (rezerwa sieci).", xrp::drops_to_xrp(r.base as u128)));
                out["protection"] = json!({"state": "single", "can_rotate": false});
                out["tokens"] = serde_json::to_value(&toks).unwrap();
                return Ok(out);
            };
            let r = xrp::reserve(&n).await;
            let bal: u128 = a["Balance"].as_str().and_then(|s| s.parse().ok()).unwrap_or(0);
            let owner = a["OwnerCount"].as_u64().unwrap_or(0);
            let reserve = (r.base + r.inc * owner) as u128;
            for l in xrp::lines(&n, &v.address).await? {
                let cur = l["currency"].as_str().unwrap_or("");
                let iss = l["account"].as_str().unwrap_or("");
                let key = format!("{cur}.{iss}");
                let bal = l["balance"].as_str().unwrap_or("0").to_string();
                match toks.iter_mut().find(|t| t.key == key) {
                    Some(t) => {
                        t.balance = Some(bal);
                        t.held = true;
                    }
                    None => toks.push(TokView { key, code: xrp_codec::currency_label(cur), name: format!("emitent {}", short(iss)), decimals: 15, balance: Some(bal), held: true, verified: false, custom: false, warn: Some("Token spoza listy zaufanych".into()) }),
                }
            }
            let rot_addr = v.pub_rot.as_deref().and_then(|h| keys::unhex(h).ok()).map(|b| xrp_codec::encode_account(&xrp::account_id_of(&b)));
            let regular = a["RegularKey"].as_str().map(|s| s.to_string());
            let disabled = a["Flags"].as_u64().unwrap_or(0) & 0x0010_0000 != 0;
            let state = match (&regular, disabled) {
                (Some(r), true) if Some(r) == rot_addr.as_ref() => "rotated",
                (Some(r), false) if Some(r) == rot_addr.as_ref() => "partial",
                (Some(_), _) => "foreign",
                (None, _) => "single",
            };
            out["protection"] = json!({"state": state, "can_rotate": state == "single" || state == "partial", "signer": rot_addr, "regular_key": regular});
            out["exists"] = json!(true);
            out["balance"] = json!(xrp::drops_to_xrp(bal));
            out["reserve"] = json!(xrp::drops_to_xrp(reserve));
            out["spendable"] = json!(xrp::drops_to_xrp(bal.saturating_sub(reserve)));
        }
        Chain::Xdc => {
            let me = evm::parse_address(&v.address)?;
            let n = st.net.read().await;
            let bal = evm::balance(&n, &me).await?;
            let nonce = evm::nonce(&n, &me).await.unwrap_or(0);
            drop(n);
            for t in toks.iter_mut() {
                let Ok(addr) = evm::parse_address(&t.key) else { continue };
                let n = st.net.read().await;
                let Ok(b) = evm::token_balance(&n, &addr, &me).await else { continue };
                drop(n);
                let meta = xdc_token_meta(&st, &addr).await;
                if let Some((sym, dec)) = &meta {
                    if t.verified && (!sym.eq_ignore_ascii_case(&t.code) || *dec != t.decimals) {
                        t.warn = Some(format!("Dane w sieci ({sym}, {dec} miejsc) różnią się od listy"));
                        t.verified = false;
                    }
                    t.decimals = *dec;
                }
                if b.iter().any(|x| *x != 0) {
                    t.balance = Some(evm::u256_fmt(&b, t.decimals));
                    t.held = true;
                }
            }
            out["exists"] = json!(true);
            out["address"] = json!(evm::to_xdc(&me));
            out["evm"] = json!(evm::to_0x(&me));
            out["receive"] = json!(evm::to_xdc(&me));
            out["balance"] = json!(chains::fmt_units(bal, 18));
            out["spendable"] = json!(chains::fmt_units(bal, 18));
            out["nonce"] = json!(nonce);
            out["protection"] = json!({"state": "eoa", "can_rotate": false, "key_exposed": nonce > 0});
            out["path"] = json!(if v.alg.as_deref() == Some("eth") { "m/44'/60'/0'/0/0 (MetaMask)" } else if v.alg.as_deref() == Some("key") { "klucz prywatny" } else { "m/44'/550'/0'/0/0 (XDC)" });
        }
        Chain::Iota => {
            let n = st.net.read().await;
            let all = iota::rpc(&n, "iotax_getAllBalances", json!([v.address])).await?;
            drop(n);
            let mut bal = 0u64;
            let mut held: Vec<(String, u64)> = vec![];
            for b in all.as_array().into_iter().flatten() {
                let Ok(norm) = iota::normalize_coin_type(b["coinType"].as_str().unwrap_or("")) else { continue };
                let amt = iota::num(&b["totalBalance"]);
                if norm == iota::IOTA_TYPE {
                    bal = amt;
                } else {
                    held.push((norm, amt));
                }
            }
            for t in toks.iter_mut() {
                let Some((_, amt)) = held.iter().find(|(k, _)| *k == t.key) else { continue };
                if *amt == 0 {
                    continue;
                }
                if let Some((sym, dec, _)) = iota_coin_meta(&st, &t.key).await {
                    if t.verified && (!sym.eq_ignore_ascii_case(&t.code) || dec != t.decimals) {
                        t.warn = Some(format!("Dane w sieci ({sym}, {dec} miejsc) różnią się od listy"));
                        t.verified = false;
                    }
                    t.decimals = dec;
                }
                t.balance = Some(chains::fmt_units(*amt as u128, t.decimals));
                t.held = true;
            }
            let other = held.iter().filter(|(k, a)| *a > 0 && !toks.iter().any(|t| t.key == *k)).count();
            if other > 0 {
                out["other_tokens"] = json!(other);
            }
            out["exists"] = json!(true);
            out["receive"] = json!(v.address);
            out["balance"] = json!(chains::fmt_units(bal as u128, iota::DECIMALS));
            out["spendable"] = json!(chains::fmt_units(bal as u128, iota::DECIMALS));
            out["protection"] = json!({"state": "eoa", "can_rotate": false, "key_exposed": false});
            out["path"] = json!("m/44'/4218'/0'/0'/0' (IOTA Wallet, Firefly)");
        }
        Chain::Ada => {
            let w = ada_wallet(&v)?;
            let stake = ada::addr_text(&w.stake_addr());
            let n = st.net.read().await;
            let us = ada::utxos(&n, &stake).await?;
            let info = ada::koios(&n, "POST", "/account_info", Some(json!({"_stake_addresses": [stake]}))).await.ok().and_then(|x| x.get(0).cloned());
            drop(n);
            let mut total = ada::Val::default();
            let mut foreign = 0u64;
            for u in &us {
                if w.owns(&u.addr) {
                    total.add(&u.val);
                } else {
                    foreign += u.val.coin;
                }
            }
            for t in toks.iter_mut() {
                let Some((p, nm)) = t.key.split_once('.') else { continue };
                let (Ok(pb), Ok(nb)) = (keys::unhex(p), keys::unhex(nm)) else { continue };
                let Ok(pa) = <[u8; 28]>::try_from(pb.as_slice()) else { continue };
                let q = total.qty(&pa, &nb);
                if q > 0 {
                    t.balance = Some(chains::fmt_units(q as u128, t.decimals));
                    t.held = true;
                }
            }
            let other: usize = total.assets.iter().map(|(p, m)| m.keys().filter(|nm| !toks.iter().any(|t| t.key == format!("{}.{}", keys::hex(p), keys::hex(nm)))).count()).sum();
            if other > 0 {
                out["other_tokens"] = json!(other);
            }
            // ADA zablokowane przy tokenach (minimum UTxO) – szacunek
            let locked: u64 = if total.assets.is_empty() { 0 } else { 1_500_000 };
            out["exists"] = json!(true);
            out["receive"] = json!(v.address);
            out["balance"] = json!(chains::fmt_units(total.coin as u128, 6));
            out["spendable"] = json!(chains::fmt_units(total.coin.saturating_sub(locked) as u128, 6));
            if locked > 0 {
                out["reserve"] = json!(chains::fmt_units(locked as u128, 6));
            }
            if foreign > 0 {
                out["note"] = json!(format!("{} ADA leży pod adresami spoza pierwszych {} – Bastion ich nie wyda.", chains::fmt_units(foreign as u128, 6), ada::GAP));
            }
            if let Some(i) = info {
                out["staking"] = json!({
                    "registered": i["status"] == "registered",
                    "pool": i["delegated_pool"].as_str(),
                    "drep": i["delegated_drep"].as_str(),
                    "rewards": chains::fmt_units(ada::num(&i["rewards_available"]) as u128, 6),
                });
            }
            out["stake_address"] = json!(stake);
            out["protection"] = json!({"state": "eoa", "can_rotate": false, "key_exposed": false});
            out["path"] = json!("m/1852'/1815'/0' (CIP-1852: Yoroi, Eternl, Lace)");
        }
        Chain::Hbar => {
            let acc = hbar_account(&st, &v).await?;
            let Some((hid, a)) = acc else {
                out["exists"] = json!(false);
                out["balance"] = json!("0");
                out["spendable"] = json!("0");
                out["receive"] = json!(v.address);
                out["note"] = json!("Konto Hedera jeszcze nie istnieje. Powstanie automatycznie po pierwszym przelewie HBAR na alias powyżej (wspierają to m.in. HashPack i Kabila). Giełdy zwykle wymagają identyfikatora 0.0.x – najpierw zasil konto z innego portfela.");
                out["protection"] = json!({"state": "single", "can_rotate": false});
                out["tokens"] = serde_json::to_value(&toks).unwrap();
                return Ok(out);
            };
            let n = st.net.read().await;
            let bal = a["balance"]["balance"].as_u64().unwrap_or(0) as u128;
            let tl = hbar::mirror(&n, &format!("/api/v1/accounts/{hid}/tokens?limit=100")).await?.unwrap_or(Value::Null);
            drop(n);
            for t in tl["tokens"].as_array().cloned().unwrap_or_default() {
                let tid = t["token_id"].as_str().unwrap_or("").to_string();
                let raw = t["balance"].as_u64().unwrap_or(0) as u128;
                let (sym, dec, kind) = hbar_token_meta(&st, &tid).await.unwrap_or(("?".into(), 0, String::new()));
                if kind == "NON_FUNGIBLE_UNIQUE" {
                    continue;
                }
                let disp = chains::fmt_units(raw, dec);
                match toks.iter_mut().find(|x| x.key == tid) {
                    Some(x) => {
                        x.balance = Some(disp);
                        x.held = true;
                        if x.verified && !x.code.eq_ignore_ascii_case(&sym) {
                            x.warn = Some(format!("Symbol w sieci ({sym}) różni się od listy"));
                        }
                    }
                    None => toks.push(TokView { key: tid, code: sym, name: "token HTS".into(), decimals: dec, balance: Some(disp), held: true, verified: false, custom: false, warn: Some("Token spoza listy zaufanych".into()) }),
                }
            }
            let state = match hbar_signer(&v, &a) {
                Ok(Use::Rot) => "rotated",
                Ok(Use::Main) => "single",
                Err(_) => "foreign",
            };
            out["protection"] = json!({"state": state, "can_rotate": state == "single"});
            out["exists"] = json!(true);
            out["hedera_id"] = json!(hid.to_string());
            out["receive"] = json!(hid.with_checksum());
            out["evm"] = json!(a["evm_address"]);
            out["balance"] = json!(chains::fmt_units(bal, 8));
            out["spendable"] = json!(chains::fmt_units(bal.saturating_sub(1_000_000), 8));
            let free = a["max_automatic_token_associations"].as_i64().unwrap_or(0);
            out["auto_assoc"] = json!(free);
        }
    }
    out["tokens"] = serde_json::to_value(&toks).unwrap();
    Ok(out)
}

async fn hbar_token_meta(st: &AppState, tid: &str) -> Option<(String, u32, String)> {
    if let Some(m) = st.htok.lock().unwrap().get(tid).cloned() {
        return Some(m);
    }
    let n = st.net.read().await;
    let v = hbar::mirror(&n, &format!("/api/v1/tokens/{tid}")).await.ok().flatten()?;
    let dec: u32 = v["decimals"].as_str().and_then(|s| s.parse().ok()).or(v["decimals"].as_u64().map(|x| x as u32))?.min(18);
    let m = (v["symbol"].as_str().unwrap_or("?").chars().take(16).collect::<String>(), dec, v["type"].as_str().unwrap_or("").to_string());
    st.htok.lock().unwrap().insert(tid.to_string(), m.clone());
    Some(m)
}

#[derive(Serialize)]
struct HistItem {
    id: String,
    dir: &'static str,
    amount: String,
    asset: String,
    peer: String,
    time: u64,
    ok: bool,
}

fn iso_to_unix(s: &str) -> u64 {
    // RRRR-MM-DDTGG:MM:SSZ
    let b = s.as_bytes();
    if b.len() < 19 {
        return 0;
    }
    let num = |a: usize, l: usize| s.get(a..a + l).and_then(|x| x.parse::<i64>().ok()).unwrap_or(0);
    let (y, m, d, hh, mm, ss) = (num(0, 4), num(5, 2), num(8, 2), num(11, 2), num(14, 2), num(17, 2));
    let (y2, m2) = if m <= 2 { (y - 1, m + 12) } else { (y, m) };
    let days = 365 * y2 + y2 / 4 - y2 / 100 + y2 / 400 + (153 * (m2 - 3) + 2) / 5 + d - 719469;
    (days * 86400 + hh * 3600 + mm * 60 + ss).max(0) as u64
}

#[tauri::command]
pub async fn chain_history(st: State<'_, AppState>, id: String) -> R<Vec<Value>> {
    touch(&st)?;
    let v = find_view(&st, &id)?;
    let ch = chain_of(&v)?;
    let mut out: Vec<HistItem> = vec![];
    match ch {
        Chain::Xlm => {
            let n = st.net.read().await;
            let r = xlm::get(&n, &format!("/accounts/{}/payments?order=desc&limit=25", v.address)).await?.unwrap_or(Value::Null);
            for p in r["_embedded"]["records"].as_array().into_iter().flatten() {
                let ty = p["type"].as_str().unwrap_or("");
                let (from, to, amount, asset) = match ty {
                    "create_account" => (p["funder"].as_str(), p["account"].as_str(), p["starting_balance"].as_str(), "XLM".to_string()),
                    "payment" | "path_payment_strict_send" | "path_payment_strict_receive" => (
                        p["from"].as_str(),
                        p["to"].as_str(),
                        p["amount"].as_str(),
                        if p["asset_type"] == "native" { "XLM".into() } else { p["asset_code"].as_str().unwrap_or("?").to_string() },
                    ),
                    "account_merge" => (p["account"].as_str(), p["into"].as_str(), Some("—"), "XLM".to_string()),
                    _ => continue,
                };
                let mine_from = from == Some(v.address.as_str());
                let mine_to = to == Some(v.address.as_str());
                out.push(HistItem {
                    id: p["transaction_hash"].as_str().unwrap_or("").into(),
                    dir: if mine_from && mine_to { "self" } else if mine_from { "out" } else { "in" },
                    amount: amount.unwrap_or("0").trim_end_matches('0').trim_end_matches('.').to_string(),
                    asset,
                    peer: if mine_from { to.unwrap_or("").into() } else { from.unwrap_or("").into() },
                    time: iso_to_unix(p["created_at"].as_str().unwrap_or("")),
                    ok: p["transaction_successful"].as_bool().unwrap_or(true),
                });
            }
        }
        Chain::Xrp => {
            let n = st.net.read().await;
            let r = match xrp::rpc(&n, "account_tx", json!({"account": v.address, "limit": 25, "ledger_index_min": -1, "ledger_index_max": -1})).await {
                Ok(r) => r,
                Err(e) if e == "XRPL:actNotFound" => Value::Null,
                Err(e) => return Err(e),
            };
            for t in r["transactions"].as_array().into_iter().flatten() {
                let tx = if t["tx_json"].is_object() { &t["tx_json"] } else { &t["tx"] };
                if tx["TransactionType"] != "Payment" {
                    continue;
                }
                let meta = &t["meta"];
                let amt = if meta["delivered_amount"].is_null() { &tx["Amount"] } else { &meta["delivered_amount"] };
                let (amount, asset) = match amt {
                    Value::String(d) => (xrp::drops_to_xrp(d.parse().unwrap_or(0)), "XRP".to_string()),
                    Value::Object(o) => (o.get("value").and_then(|x| x.as_str()).unwrap_or("?").to_string(), xrp_codec::currency_label(o.get("currency").and_then(|x| x.as_str()).unwrap_or("?"))),
                    _ => continue,
                };
                let from = tx["Account"].as_str().unwrap_or("");
                let to = tx["Destination"].as_str().unwrap_or("");
                let mine_from = from == v.address;
                out.push(HistItem {
                    id: t["hash"].as_str().or(tx["hash"].as_str()).unwrap_or("").into(),
                    dir: if mine_from && to == v.address { "self" } else if mine_from { "out" } else { "in" },
                    amount,
                    asset,
                    peer: if mine_from { to.into() } else { from.into() },
                    time: tx["date"].as_u64().or(t["close_time_iso"].as_str().map(iso_to_unix).map(|x| x.saturating_sub(946_684_800))).map(|d| d + 946_684_800).unwrap_or(0),
                    ok: meta["TransactionResult"] == "tesSUCCESS",
                });
            }
        }
        Chain::Xdc => {
            let me = evm::parse_address(&v.address)?;
            let key = st.net.read().await.settings.xdc_api_key.clone();
            if key.is_empty() {
                return Err("HIST_KEY".into());
            }
            let n = st.net.read().await;
            let base = "https://api.etherscan.io/v2/api?chainid=50&module=account";
            let addr = evm::to_0x(&me);
            let mut items = vec![];
            for action in ["txlist", "tokentx"] {
                let (_, body) = n.http("GET", &format!("{base}&action={action}&address={addr}&page=1&offset=25&sort=desc&apikey={key}"), &[], None).await?;
                let r: Value = serde_json::from_slice(&body).map_err(|_| "XDCScan: zła odpowiedź")?;
                if r["status"] != "1" && !r["result"].is_array() {
                    return Err(format!("XDCScan: {}", r["result"].as_str().or(r["message"].as_str()).unwrap_or("błąd")));
                }
                for t in r["result"].as_array().into_iter().flatten() {
                    let from = t["from"].as_str().unwrap_or("").to_ascii_lowercase();
                    let to = t["to"].as_str().unwrap_or("").to_ascii_lowercase();
                    let mine = addr.to_ascii_lowercase();
                    let val = evm::parse_u256(t["value"].as_str().unwrap_or("0")).unwrap_or([0u8; 32]);
                    let (asset, dec) = if action == "tokentx" { (t["tokenSymbol"].as_str().unwrap_or("?").to_string(), t["tokenDecimal"].as_str().and_then(|d| d.parse().ok()).unwrap_or(0)) } else { ("XDC".to_string(), 18) };
                    if action == "txlist" && val.iter().all(|x| *x == 0) {
                        continue; // wywołania kontraktów bez XDC pokazuje lista tokenów
                    }
                    let dir = if from == mine && to == mine { "self" } else if from == mine { "out" } else { "in" };
                    items.push(HistItem {
                        id: t["hash"].as_str().unwrap_or("").into(),
                        dir,
                        amount: evm::u256_fmt(&val, dec),
                        asset,
                        peer: if dir == "out" { to.replacen("0x", "xdc", 1) } else { from.replacen("0x", "xdc", 1) },
                        time: t["timeStamp"].as_str().and_then(|x| x.parse().ok()).unwrap_or(0),
                        ok: t["isError"].as_str().map(|e| e == "0").unwrap_or(true),
                    });
                }
            }
            items.sort_by(|a, b| b.time.cmp(&a.time));
            items.truncate(30);
            out = items;
        }
        Chain::Iota => {
            let n = st.net.read().await;
            let mut raw = vec![];
            for f in ["FromAddress", "ToAddress"] {
                let r = iota::rpc(&n, "iotax_queryTransactionBlocks", json!([{"filter": {f: v.address}, "options": {"showBalanceChanges": true, "showEffects": true}}, null, 20, true])).await?;
                raw.extend(r["data"].as_array().cloned().unwrap_or_default());
            }
            drop(n);
            let mut seen = std::collections::HashSet::new();
            let mut items = vec![];
            for t in raw {
                let d = t["digest"].as_str().unwrap_or("").to_string();
                if !seen.insert(d.clone()) {
                    continue;
                }
                let ok = t["effects"]["status"]["status"] == "success";
                let time = t["timestampMs"].as_str().and_then(|x| x.parse::<u64>().ok()).unwrap_or(0) / 1000;
                let ch: Vec<Value> = t["balanceChanges"].as_array().cloned().unwrap_or_default();
                let owner = |c: &Value| c["owner"]["AddressOwner"].as_str().unwrap_or("").to_string();
                let is_iota = |c: &Value| c["coinType"].as_str().and_then(|x| iota::normalize_coin_type(x).ok()).as_deref() == Some(iota::IOTA_TYPE);
                let mine: Vec<&Value> = ch.iter().filter(|c| owner(c) == v.address).collect();
                // najpierw tokeny, potem IOTA
                let Some(c) = mine.iter().find(|c| !is_iota(c)).or(mine.first()).copied() else { continue };
                let amt: i128 = c["amount"].as_str().and_then(|x| x.parse().ok()).unwrap_or(0);
                if amt == 0 {
                    continue;
                }
                let ct = iota::normalize_coin_type(c["coinType"].as_str().unwrap_or("")).unwrap_or_default();
                let (sym, dec) = if ct == iota::IOTA_TYPE {
                    ("IOTA".to_string(), iota::DECIMALS)
                } else {
                    iota_coin_meta(&st, &ct).await.map(|(s, d, _)| (s, d)).unwrap_or((ct.rsplit("::").next().unwrap_or("?").to_string(), 0))
                };
                let peer = ch.iter().filter(|x| owner(x) != v.address && x["coinType"] == c["coinType"]).map(owner).next().unwrap_or_default();
                items.push(HistItem { id: d, dir: if amt < 0 { "out" } else { "in" }, amount: chains::fmt_units(amt.unsigned_abs(), dec), asset: sym, peer, time, ok });
            }
            items.sort_by(|a, b| b.time.cmp(&a.time));
            items.truncate(25);
            out = items;
        }
        Chain::Ada => {
            let w = ada_wallet(&v)?;
            let stake = ada::addr_text(&w.stake_addr());
            let n = st.net.read().await;
            let r = ada::koios(&n, "GET", &format!("/account_txs?_stake_address={stake}&order=block_height.desc.nullsfirst&limit=15"), None).await?;
            let hashes: Vec<String> = r.as_array().into_iter().flatten().filter_map(|t| t["tx_hash"].as_str().map(|s| s.to_string())).take(15).collect();
            if hashes.is_empty() {
                return Ok(vec![]);
            }
            let info = ada::koios(&n, "POST", "/tx_info", Some(json!({"_tx_hashes": hashes, "_inputs": true, "_metadata": false, "_assets": false, "_withdrawals": false, "_certs": false, "_scripts": false, "_bytecode": false}))).await?;
            drop(n);
            let names = ada_names(&st);
            for t in info.as_array().cloned().unwrap_or_default() {
                let mine = |x: &Value| x["stake_addr"].as_str() == Some(stake.as_str());
                let mut ada_net: i128 = 0;
                let mut toks: std::collections::BTreeMap<String, i128> = Default::default();
                let mut paid = false;
                for (side, sign) in [("inputs", -1i128), ("outputs", 1i128)] {
                    for x in t[side].as_array().into_iter().flatten().filter(|x| mine(x)) {
                        if sign < 0 {
                            paid = true;
                        }
                        ada_net += sign * ada::num(&x["value"]) as i128;
                        for a in x["asset_list"].as_array().into_iter().flatten() {
                            *toks.entry(format!("{}.{}", a["policy_id"].as_str().unwrap_or(""), a["asset_name"].as_str().unwrap_or(""))).or_default() += sign * ada::num(&a["quantity"]) as i128;
                        }
                    }
                }
                let fee = ada::num(&t["fee"]) as i128;
                let peer = t["outputs"].as_array().into_iter().flatten().find(|x| !mine(x)).or_else(|| t["inputs"].as_array().into_iter().flatten().find(|x| !mine(x))).and_then(|x| x["payment_addr"]["bech32"].as_str()).unwrap_or("").to_string();
                let time = ada::num(&t["tx_timestamp"]);
                let id = t["tx_hash"].as_str().unwrap_or("").to_string();
                if let Some((k, q)) = toks.iter().find(|(_, q)| **q != 0) {
                    let (sym, dec) = names.get(k).cloned().unwrap_or_else(|| {
                        let (p, nm) = k.split_once('.').unwrap_or(("", ""));
                        let pb: [u8; 28] = keys::unhex(p).ok().and_then(|b| b.try_into().ok()).unwrap_or([0; 28]);
                        ada::asset_label(&pb, &keys::unhex(nm).unwrap_or_default(), &Default::default())
                    });
                    out.push(HistItem { id, dir: if *q < 0 { "out" } else { "in" }, amount: chains::fmt_units(q.unsigned_abs(), dec), asset: sym, peer, time, ok: true });
                    continue;
                }
                let shown = if ada_net < 0 && paid { ada_net + fee } else { ada_net };
                if shown == 0 {
                    continue;
                }
                out.push(HistItem { id, dir: if shown < 0 { "out" } else { "in" }, amount: chains::fmt_units(shown.unsigned_abs(), 6), asset: "ADA".into(), peer, time, ok: true });
            }
        }
        Chain::Hbar => {
            let Some((hid, _)) = hbar_account(&st, &v).await? else { return Ok(vec![]) };
            let me = hid.to_string();
            let n = st.net.read().await;
            let r = hbar::mirror(&n, &format!("/api/v1/transactions?account.id={me}&limit=25&order=desc")).await?.unwrap_or(Value::Null);
            drop(n);
            for t in r["transactions"].as_array().cloned().unwrap_or_default() {
                let ts = t["consensus_timestamp"].as_str().and_then(|s| s.split('.').next()).and_then(|s| s.parse().ok()).unwrap_or(0);
                let ok = t["result"] == "SUCCESS";
                let tid = t["transaction_id"].as_str().unwrap_or("").to_string();
                let payer = tid.split('-').next().unwrap_or("").to_string();
                // tokeny
                let mut done = false;
                for tt in t["token_transfers"].as_array().into_iter().flatten() {
                    if tt["account"].as_str() != Some(&me) {
                        continue;
                    }
                    let amt = tt["amount"].as_i64().unwrap_or(0);
                    let tok = tt["token_id"].as_str().unwrap_or("");
                    let (sym, dec, _) = hbar_token_meta(&st, tok).await.unwrap_or((tok.to_string(), 0, String::new()));
                    let peer = t["token_transfers"].as_array().into_iter().flatten().find(|x| x["token_id"] == tt["token_id"] && x["account"].as_str() != Some(&me)).and_then(|x| x["account"].as_str()).unwrap_or("").to_string();
                    out.push(HistItem { id: tid.clone(), dir: if amt < 0 { "out" } else { "in" }, amount: chains::fmt_units(amt.unsigned_abs() as u128, dec), asset: sym, peer, time: ts, ok });
                    done = true;
                }
                if done {
                    continue;
                }
                let mine: i64 = t["transfers"].as_array().into_iter().flatten().filter(|x| x["account"].as_str() == Some(&me)).map(|x| x["amount"].as_i64().unwrap_or(0)).sum();
                if mine == 0 {
                    continue;
                }
                let fee = t["charged_tx_fee"].as_i64().unwrap_or(0);
                let net = if payer == me { mine + fee } else { mine };
                if net == 0 {
                    continue; // sama opłata (np. powiązanie tokenu)
                }
                let peer = t["transfers"].as_array().into_iter().flatten()
                    .filter(|x| x["account"].as_str() != Some(&me) && x["amount"].as_i64().map(|a| (a > 0) == (net < 0)).unwrap_or(false))
                    .filter(|x| x["account"].as_str().and_then(|s| s.rsplit('.').next()).and_then(|s| s.parse::<u64>().ok()).map(|n| n > 1000).unwrap_or(true))
                    .max_by_key(|x| x["amount"].as_i64().unwrap_or(0).abs())
                    .and_then(|x| x["account"].as_str()).unwrap_or("").to_string();
                out.push(HistItem { id: tid, dir: if net < 0 { "out" } else { "in" }, amount: hbar::hbar_text(net.abs()), asset: "HBAR".into(), peer, time: ts, ok });
            }
        }
    }
    Ok(out.into_iter().map(|h| serde_json::to_value(h).unwrap()).collect())
}

// =====================================================================
//  przygotowanie transakcji
// =====================================================================

fn store_cdraft(st: &AppState, d: ChainDraft) -> String {
    let mut id = [0u8; 12];
    secure::random_bytes(&mut id);
    let k = data_encoding::HEXLOWER.encode(&id);
    let mut m = st.cdrafts.lock().unwrap();
    m.retain(|_, x| x.created.elapsed() < DRAFT_TTL);
    m.insert(k.clone(), d);
    k
}

fn draft_view(title: &str, from: &str, to: &str, amount: &str, asset: &str, fee: String, signature: &str, warnings: Vec<String>, count: usize) -> Value {
    json!({"title": title, "from": from, "to": to, "amount": amount, "asset": asset, "fee": fee, "total_algo": "", "signature": signature, "warnings": warnings, "txn_count": count})
}

pub(crate) fn sig_label(ch: Chain, u: Use, alg: Option<&str>) -> String {
    let a = match (ch, alg) {
        (Chain::Xrp, Some("secp")) => "secp256k1",
        (Chain::Hbar, Some("secp")) => "ECDSA secp256k1",
        _ => "Ed25519",
    };
    match u {
        Use::Main => format!("{a} · klucz adresu"),
        Use::Rot => "Ed25519 · oddzielony klucz podpisu".into(),
    }
}

pub(crate) fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn token_of(st: &AppState, chain: &str, key: &str) -> R<Token> {
    let k = chains::normalize_token_key(chain, key)?;
    all_tokens(st, chain).into_iter().find(|t| t.key == k).ok_or_else(|| "Najpierw dodaj ten token do listy zaufanych".to_string())
}

#[tauri::command]
pub async fn chain_prepare_send(st: State<'_, AppState>, id: String, to: String, amount: String, token: Option<String>, memo: Option<String>) -> R<Value> {
    touch(&st)?;
    let v = find_view(&st, &id)?;
    let ch = chain_of(&v)?;
    let token = token.filter(|t| !t.is_empty() && t != ch.ticker());
    let memo = memo.map(|m| m.trim().to_string()).filter(|m| !m.is_empty());
    let mut warnings = vec![];
    match ch {
        Chain::Xlm => {
            let (dest, mux) = xlm::parse_destination(&to)?;
            let me = xlm::parse_account(&v.address)?;
            let n = st.net.read().await;
            let a = xlm::account(&n, &v.address).await?.ok_or("Konto Stellar nie jest jeszcze aktywne – wpłać na nie co najmniej 1 XLM")?;
            let seq: i64 = a["sequence"].as_str().and_then(|s| s.parse().ok()).ok_or("Horizon: brak numeru sekwencji")?;
            let (asset, dec, code) = match &token {
                None => (xlm::Asset::Native, 7, "XLM".to_string()),
                Some(k) => {
                    let t = token_of(&st, "xlm", k)?;
                    let (c, i) = t.key.split_once('-').unwrap();
                    (xlm::Asset::parse(c, i)?, 7, t.code)
                }
            };
            let amt = chains::parse_units(&amount, dec)?;
            if amt == 0 || amt > i64::MAX as u128 {
                return Err("Niepoprawna kwota".into());
            }
            let memo_v = match &memo {
                None => xlm::Memo::None,
                Some(m) if m.chars().all(|c| c.is_ascii_digit()) && m.len() <= 19 => xlm::Memo::Id(m.parse().map_err(|_| "memo")?),
                Some(m) => {
                    if m.len() > 28 {
                        return Err("Memo Stellar: maks. 28 bajtów".into());
                    }
                    xlm::Memo::Text(m.clone())
                }
            };
            let dest_acc = xlm::account(&n, &xlm::account_id(&dest)).await?;
            let op = match (&asset, &dest_acc) {
                (xlm::Asset::Native, None) => {
                    if amt < 10_000_000 {
                        return Err("Konto odbiorcy nie istnieje – pierwsza wpłata musi wynosić co najmniej 1 XLM".into());
                    }
                    if mux.is_some() {
                        return Err("Nie można utworzyć konta pod adresem M…".into());
                    }
                    warnings.push("Konto odbiorcy nie istnieje – zostanie utworzone tą wpłatą".into());
                    xlm::Op::CreateAccount { dest, amount: amt as i64 }
                }
                (_, None) => return Err("Konto odbiorcy nie istnieje".into()),
                (xlm::Asset::Credit { code, issuer }, Some(d)) => {
                    let iss = xlm::account_id(issuer);
                    if dest != *issuer {
                        let line = d["balances"].as_array().into_iter().flatten().find(|b| b["asset_code"].as_str() == Some(code) && b["asset_issuer"].as_str() == Some(&iss));
                        let Some(line) = line else { return Err(format!("Odbiorca nie ma linii zaufania do {code} – nie może przyjąć tokenu")) };
                        if line["is_authorized"].as_bool() == Some(false) {
                            return Err("Emitent nie autoryzował linii zaufania odbiorcy".into());
                        }
                    }
                    let mine = a["balances"].as_array().into_iter().flatten().find(|b| b["asset_code"].as_str() == Some(code) && b["asset_issuer"].as_str() == Some(&iss));
                    let have = mine.and_then(|b| b["balance"].as_str()).map(|s| chains::parse_units(s, 7).unwrap_or(0)).ok_or(format!("Nie masz linii zaufania do {code}"))?;
                    if have < amt {
                        return Err(format!("Za mało {code} (dostępne {})", chains::fmt_units(have, 7)));
                    }
                    xlm::Op::Payment { dest, mux, asset: asset.clone(), amount: amt as i64 }
                }
                (xlm::Asset::Native, Some(_)) => xlm::Op::Payment { dest, mux, asset: asset.clone(), amount: amt as i64 },
            };
            let fee = xlm::base_fee(&n).await;
            if asset == xlm::Asset::Native {
                let base_res = xlm::base_reserve(&n).await as u128;
                let sub = a["subentry_count"].as_u64().unwrap_or(0) as u128;
                let native = a["balances"].as_array().into_iter().flatten().find(|b| b["asset_type"] == "native").and_then(|b| b["balance"].as_str()).map(|s| chains::parse_units(s, 7).unwrap_or(0)).unwrap_or(0);
                let need = amt + fee as u128 + (2 + sub) * base_res;
                if native < need {
                    return Err(format!("Za mało XLM: rezerwa konta to {} XLM, dostępne do wysłania {}", chains::fmt_units((2 + sub) * base_res, 7), chains::fmt_units(native.saturating_sub((2 + sub) * base_res + fee as u128), 7)));
                }
            }
            if dest == me {
                warnings.push("Wysyłasz do samego siebie".into());
            }
            let signer = xlm_signer(&v, &a);
            let tx = xlm::encode_tx(&xlm::TxSpec { source: me, fee, seq: seq + 1, max_time: now_secs() + 300, memo: memo_v, ops: vec![op] });
            let mut dv = draft_view(&format!("Wyślij {code}"), &v.address, &to.trim().to_string(), &chains::fmt_units(amt, dec), &code, format!("{} XLM", chains::fmt_units(fee as u128, 7)), &sig_label(ch, signer, v.alg.as_deref()), warnings, 1);
            if let Some(m) = &memo {
                dv["memo"] = json!(m);
            }
            dv["draft_id"] = json!(store_cdraft(&st, ChainDraft { account_id: id, created: Instant::now(), kind: DraftKind::Xlm { tx, signer } }));
            Ok(dv)
        }
        Chain::Xrp => {
            let dest = to.trim().to_string();
            xrp_codec::decode_account(&dest)?;
            let tag: Option<u32> = match &memo {
                None => None,
                Some(m) => Some(m.parse().map_err(|_| "Tag docelowy XRPL to liczba 0–4294967295".to_string())?),
            };
            let n = st.net.read().await;
            let a = xrp::account_info(&n, &v.address, "current").await?.ok_or("Konto XRPL nie jest jeszcze aktywne – wpłać na nie rezerwę (1 XRP)")?;
            let signer = xrp_signer(&v, &a)?;
            let (fee, ledger) = xrp::fee_and_ledger(&n).await?;
            let r = xrp::reserve(&n).await;
            let bal: u128 = a["Balance"].as_str().and_then(|s| s.parse().ok()).unwrap_or(0);
            let owner = a["OwnerCount"].as_u64().unwrap_or(0);
            let dest_info = xrp::account_info(&n, &dest, "validated").await?;
            if let Some(d) = &dest_info {
                if d["Flags"].as_u64().unwrap_or(0) & 0x0002_0000 != 0 && tag.is_none() {
                    return Err("Odbiorca wymaga tagu docelowego (Destination Tag) – wpisz go w polu memo/tag".into());
                }
            }
            let mut tx = json!({"TransactionType": "Payment", "Account": v.address, "Destination": dest, "Fee": fee.to_string(), "Sequence": a["Sequence"], "LastLedgerSequence": ledger + 20});
            if let Some(t) = tag {
                tx["DestinationTag"] = json!(t);
            }
            let (amount_text, code) = match &token {
                None => {
                    let drops = chains::parse_units(&amount, 6)?;
                    if drops == 0 {
                        return Err("Niepoprawna kwota".into());
                    }
                    if dest_info.is_none() && drops < r.base as u128 {
                        return Err(format!("Konto odbiorcy nie istnieje – pierwsza wpłata musi wynosić co najmniej {} XRP", xrp::drops_to_xrp(r.base as u128)));
                    }
                    let reserve = (r.base + r.inc * owner) as u128;
                    if bal < drops + fee as u128 + reserve {
                        return Err(format!("Za mało XRP: rezerwa konta to {} XRP, dostępne do wysłania {}", xrp::drops_to_xrp(reserve), xrp::drops_to_xrp(bal.saturating_sub(reserve + fee as u128))));
                    }
                    tx["Amount"] = json!(drops.to_string());
                    (xrp::drops_to_xrp(drops), "XRP".to_string())
                }
                Some(k) => {
                    let t = token_of(&st, "xrp", k)?;
                    let (cur, iss) = t.key.split_once('.').unwrap();
                    let value = amount.trim().replace(',', ".");
                    xrp_codec::iou_value_bytes(&value)?;
                    let val_f: f64 = value.parse().map_err(|_| "Niepoprawna kwota")?;
                    if val_f <= 0.0 {
                        return Err("Niepoprawna kwota".into());
                    }
                    let lines = xrp::lines(&n, &v.address).await?;
                    let have: f64 = lines.iter().find(|l| l["currency"].as_str() == Some(cur) && l["account"].as_str() == Some(iss)).and_then(|l| l["balance"].as_str()).and_then(|s| s.parse().ok()).ok_or(format!("Nie masz linii zaufania do {}", t.code))?;
                    if have < val_f {
                        return Err(format!("Za mało {} (dostępne {have})", t.code));
                    }
                    if dest_info.is_none() {
                        return Err("Konto odbiorcy nie istnieje".into());
                    }
                    if dest != iss {
                        let dl = xrp::lines(&n, &dest).await?;
                        if !dl.iter().any(|l| l["currency"].as_str() == Some(cur) && l["account"].as_str() == Some(iss)) {
                            return Err(format!("Odbiorca nie ma linii zaufania do {} – nie może przyjąć tokenu", t.code));
                        }
                    }
                    let amt = json!({"currency": cur, "issuer": iss, "value": value});
                    tx["Amount"] = amt.clone();
                    // prowizja emitenta (TransferRate) – SendMax z zapasem
                    if let Some(ia) = xrp::account_info(&n, iss, "validated").await? {
                        if let Some(rate) = ia["TransferRate"].as_u64().filter(|r| *r > 1_000_000_000) {
                            let max = val_f * rate as f64 / 1e9;
                            let s = format!("{:.15}", max * 1.000001);
                            let s = s.trim_end_matches('0').trim_end_matches('.').to_string();
                            let digits: String = s.chars().filter(|c| c.is_ascii_digit()).collect::<String>().trim_start_matches('0').to_string();
                            let s = if digits.len() > 15 { format!("{max:.6e}") } else { s };
                            tx["SendMax"] = json!({"currency": cur, "issuer": iss, "value": s});
                            warnings.push(format!("Emitent pobiera prowizję {:.2}% od transferu", (rate as f64 / 1e7) - 100.0));
                        }
                    }
                    (value.clone(), t.code.clone())
                }
            };
            if dest == v.address {
                return Err("Nie można wysłać do samego siebie".into());
            }
            let rv = xrp::review(&tx, &v.address);
            if !rv.blockers.is_empty() {
                return Err(rv.blockers.join("; "));
            }
            let mut dv = draft_view(&format!("Wyślij {code}"), &v.address, &dest, &amount_text, &code, format!("{} XRP", xrp::drops_to_xrp(fee as u128)), &sig_label(ch, signer, v.alg.as_deref()), warnings, 1);
            if let Some(t) = tag {
                dv["memo"] = json!(format!("tag {t}"));
            }
            dv["draft_id"] = json!(store_cdraft(&st, ChainDraft { account_id: id, created: Instant::now(), kind: DraftKind::Xrp { txs: vec![tx], signer } }));
            Ok(dv)
        }
        Chain::Xdc => {
            let me = evm::parse_address(&v.address)?;
            let dest = evm::parse_address(&to)?;
            if dest == me {
                return Err("Nie można wysłać do samego siebie".into());
            }
            if memo.is_some() {
                warnings.push("Sieć XDC nie ma pola memo – pominięto".into());
            }
            let n = st.net.read().await;
            let bal = evm::balance(&n, &me).await?;
            let fee = evm::fee(&n).await?;
            let nonce = evm::nonce(&n, &me).await?;
            let (tx, amount_text, code) = match &token {
                None => {
                    let wei = chains::parse_units(&amount, 18)?;
                    if wei == 0 {
                        return Err("Niepoprawna kwota".into());
                    }
                    let gas = evm::estimate_gas(&n, &me, Some(&dest), wei, &[]).await.unwrap_or(21_000);
                    let gas = if gas <= 21_000 { 21_000 } else { gas + gas / 5 };
                    if gas > 21_000 {
                        warnings.push("Odbiorca to kontrakt – przelew wywoła jego kod".into());
                    }
                    if bal < wei.saturating_add(fee.max_price().saturating_mul(gas as u128)) {
                        return Err(format!("Za mało XDC (dostępne {}, opłata maks. {})", chains::fmt_units(bal, 18), chains::fmt_units(fee.max_price().saturating_mul(gas as u128), 18)));
                    }
                    (evm::Tx { nonce, gas, to: Some(dest), value: wei, data: vec![], fee: fee.clone() }, chains::fmt_units(wei, 18), "XDC".to_string())
                }
                Some(k) => {
                    let t = token_of(&st, "xdc", k)?;
                    let ta = evm::parse_address(&t.key)?;
                    drop(n);
                    let (sym, dec) = xdc_token_meta(&st, &ta).await.ok_or("Nie udało się pobrać danych tokenu")?;
                    if t.verified && (!sym.eq_ignore_ascii_case(&t.code) || dec != t.decimals) {
                        return Err(format!("Dane tokenu w sieci ({sym}, {dec}) nie zgadzają się z listą – przerwano"));
                    }
                    let units = chains::parse_units(&amount, dec)?;
                    if units == 0 {
                        return Err("Niepoprawna kwota".into());
                    }
                    let n = st.net.read().await;
                    let have = evm::token_balance(&n, &ta, &me).await?;
                    if evm::u256_to_u128(&have).map(|h| h < units).unwrap_or(false) {
                        return Err(format!("Za mało {} (dostępne {})", t.code, evm::u256_fmt(&have, dec)));
                    }
                    let data = evm::call_transfer(&dest, &evm::u256_from_u128(units));
                    let est = evm::estimate_gas(&n, &me, Some(&ta), 0, &data).await.map_err(|e| format!("Symulacja przelewu tokenu nie powiodła się: {e}"))?;
                    let gas = est + est / 5;
                    if bal < fee.max_price().saturating_mul(gas as u128) {
                        return Err("Za mało XDC na opłatę".into());
                    }
                    (evm::Tx { nonce, gas, to: Some(ta), value: 0, data, fee: fee.clone() }, chains::fmt_units(units, dec), t.code)
                }
            };
            let fee_txt = format!("maks. {} XDC", chains::fmt_units(tx.fee.max_price().saturating_mul(tx.gas as u128), 18));
            let mut dv = draft_view(&format!("Wyślij {code}"), &v.address, &evm::to_xdc(&dest), &amount_text, &code, fee_txt, &sig_label(ch, Use::Main, v.alg.as_deref()), warnings, 1);
            dv["draft_id"] = json!(store_cdraft(&st, ChainDraft { account_id: id, created: Instant::now(), kind: DraftKind::Xdc { tx } }));
            Ok(dv)
        }
        Chain::Iota => {
            let me = iota::parse_address(&v.address)?;
            let dest = iota::parse_address(&to)?;
            if dest == me {
                return Err("Nie można wysłać do samego siebie".into());
            }
            if memo.is_some() {
                warnings.push("Sieć IOTA nie ma pola memo – pominięto".into());
            }
            let n = st.net.read().await;
            let mut gas_coins = iota::coins(&n, &me, iota::IOTA_TYPE).await?;
            let price = iota::gas_price(&n).await?;
            drop(n);
            if gas_coins.is_empty() {
                return Err("Brak IOTA na koncie (potrzebne także na opłatę)".into());
            }
            gas_coins.sort_by_key(|c| std::cmp::Reverse(c.1));
            gas_coins.truncate(50);
            let total: u64 = gas_coins.iter().map(|c| c.1).sum();
            let payment: Vec<iota::ObjRef> = gas_coins.iter().map(|c| c.0.clone()).collect();
            let (spec, code, dec) = match &token {
                None => {
                    let units = u64::try_from(chains::parse_units(&amount, iota::DECIMALS)?).map_err(|_| "Kwota za duża")?;
                    if units == 0 {
                        return Err("Niepoprawna kwota".into());
                    }
                    if units > total {
                        return Err(format!("Za mało IOTA (dostępne {})", chains::fmt_units(total as u128, iota::DECIMALS)));
                    }
                    (iota::Transfer::Iota { amount: units, all: units == total }, "IOTA".to_string(), iota::DECIMALS)
                }
                Some(k) => {
                    let t = token_of(&st, "iota", k)?;
                    let (sym, dec, _) = iota_coin_meta(&st, &t.key).await.ok_or("Nie udało się pobrać danych tokenu")?;
                    if t.verified && (!sym.eq_ignore_ascii_case(&t.code) || dec != t.decimals) {
                        return Err(format!("Dane tokenu w sieci ({sym}, {dec}) nie zgadzają się z listą – przerwano"));
                    }
                    let units = u64::try_from(chains::parse_units(&amount, dec)?).map_err(|_| "Kwota za duża")?;
                    if units == 0 {
                        return Err("Niepoprawna kwota".into());
                    }
                    let n = st.net.read().await;
                    let mut cs = iota::coins(&n, &me, &t.key).await?;
                    drop(n);
                    cs.sort_by_key(|c| std::cmp::Reverse(c.1));
                    let mut sel = vec![];
                    let mut have = 0u64;
                    for c in cs.into_iter().take(50) {
                        if have >= units {
                            break;
                        }
                        have += c.1;
                        sel.push(c.0);
                    }
                    if have < units {
                        return Err(format!("Za mało {} (dostępne {})", t.code, chains::fmt_units(have as u128, dec)));
                    }
                    (iota::Transfer::Coin { coins: sel, amount: units }, t.code, dec)
                }
            };
            let reserve_for = |t: &iota::Transfer| match t {
                iota::Transfer::Iota { amount, all: false } => total - amount,
                _ => total,
            };
            let budget0 = reserve_for(&spec).min(50_000_000);
            if budget0 < price * 1000 {
                return Err("Za mało IOTA na opłatę".into());
            }
            let n = st.net.read().await;
            let probe = iota::build_transfer(&me, &dest, &spec, &iota::Gas { payment: payment.clone(), price, budget: budget0 });
            let (cost, budget) = iota::dry_run(&n, &probe).await?;
            drop(n);
            let budget = budget.max(price * 1000);
            if budget > reserve_for(&spec) {
                return Err(format!("Za mało IOTA na kwotę i opłatę (opłata maks. {} IOTA)", chains::fmt_units(budget as u128, iota::DECIMALS)));
            }
            let tx = iota::build_transfer(&me, &dest, &spec, &iota::Gas { payment, price, budget });
            let amount_text = match &spec {
                iota::Transfer::Iota { amount, all: false } => chains::fmt_units(*amount as u128, dec),
                iota::Transfer::Iota { all: true, .. } => {
                    warnings.push("Wysyłasz całe saldo – opłata zostanie potrącona z kwoty".into());
                    format!("≈ {}", chains::fmt_units(total.saturating_sub(cost.max(0) as u64) as u128, dec))
                }
                iota::Transfer::Coin { amount, .. } => chains::fmt_units(*amount as u128, dec),
            };
            let fee_txt = format!("≈ {} IOTA (maks. {})", chains::fmt_units(cost.max(0) as u128, iota::DECIMALS), chains::fmt_units(budget as u128, iota::DECIMALS));
            let mut dv = draft_view(&format!("Wyślij {code}"), &v.address, &iota::to_str(&dest), &amount_text, &code, fee_txt, &sig_label(ch, Use::Main, v.alg.as_deref()), warnings, 1);
            dv["draft_id"] = json!(store_cdraft(&st, ChainDraft { account_id: id, created: Instant::now(), kind: DraftKind::Iota { tx } }));
            Ok(dv)
        }
        Chain::Ada => {
            let w = ada_wallet(&v)?;
            let dest = ada::parse_address(&to)?;
            if w.owns(&dest) {
                return Err("To adres tego samego konta".into());
            }
            if memo.is_some() {
                warnings.push("Notatka nie jest dołączana do transakcji Cardano – pominięto".into());
            }
            let stake = ada::addr_text(&w.stake_addr());
            let n = st.net.read().await;
            let us: Vec<ada::Utxo> = ada::utxos(&n, &stake).await?.into_iter().filter(|u| w.owns(&u.addr)).collect();
            let p = ada::params(&n).await?;
            let slot = ada::tip_slot(&n).await?;
            drop(n);
            let mut total = ada::Val::default();
            for u in &us {
                total.add(&u.val);
            }
            let (send, all, code, dec) = match &token {
                None => {
                    let units = u64::try_from(chains::parse_units(&amount, 6)?).map_err(|_| "Kwota za duża")?;
                    if units == 0 {
                        return Err("Niepoprawna kwota".into());
                    }
                    if units > total.coin {
                        return Err(format!("Za mało ADA (dostępne {})", chains::fmt_units(total.coin as u128, 6)));
                    }
                    (ada::Val::ada(units), units == total.coin, "ADA".to_string(), 6)
                }
                Some(k) => {
                    let t = token_of(&st, "ada", k)?;
                    let (pp, nn) = t.key.split_once('.').ok_or("Zły token")?;
                    let pol: [u8; 28] = keys::unhex(pp)?.try_into().map_err(|_| "Zła polityka")?;
                    let name = keys::unhex(nn)?;
                    let q = u64::try_from(chains::parse_units(&amount, t.decimals)?).map_err(|_| "Kwota za duża")?;
                    if q == 0 {
                        return Err("Niepoprawna kwota".into());
                    }
                    if total.qty(&pol, &name) < q {
                        return Err(format!("Za mało {} (dostępne {})", t.code, chains::fmt_units(total.qty(&pol, &name) as u128, t.decimals)));
                    }
                    let mut v = ada::Val::ada(0);
                    v.assets.entry(pol).or_default().insert(name, q);
                    (v, false, t.code, t.decimals)
                }
            };
            let pl = ada::plan_send(&us, &dest, &send, all, &w.base0, &p, slot + 7200)?;
            if pl.ada_with_token > 0 {
                warnings.push(format!("Do tokenu dołączono {} ADA – minimum wymagane przez sieć", chains::fmt_units(pl.sent.coin as u128, 6)));
            }
            if pl.dust > 0 {
                warnings.push(format!("Drobna reszta {} ADA trafi do opłaty (poniżej minimum wyjścia)", chains::fmt_units(pl.dust as u128, 6)));
            }
            if all {
                warnings.push("Wysyłasz całe saldo ADA – opłata zostanie potrącona z kwoty".into());
            }
            let amount_text = if token.is_some() {
                let (pol, m) = pl.sent.assets.iter().next().unwrap();
                let (_, q) = m.iter().next().unwrap();
                let _ = pol;
                chains::fmt_units(*q as u128, dec)
            } else {
                chains::fmt_units(pl.sent.coin as u128, 6)
            };
            let fee_txt = format!("{} ADA", chains::fmt_units(pl.fee as u128, 6));
            let mut dv = draft_view(&format!("Wyślij {code}"), &v.address, &ada::addr_text(&dest), &amount_text, &code, fee_txt, &sig_label(ch, Use::Main, v.alg.as_deref()), warnings, 1);
            dv["draft_id"] = json!(store_cdraft(&st, ChainDraft { account_id: id, created: Instant::now(), kind: DraftKind::Ada { body: pl.body(), signers: pl.signers } }));
            Ok(dv)
        }
        Chain::Hbar => {
            let dest = hbar::Dest::parse(&to)?;
            if let Some(m) = &memo {
                if m.len() > 100 {
                    return Err("Memo Hedera: maks. 100 bajtów".into());
                }
            }
            let (hid, a) = hbar_account(&st, &v).await?.ok_or("Konto Hedera jeszcze nie istnieje – najpierw je zasil")?;
            let signer = hbar_signer(&v, &a)?;
            let bal = a["balance"]["balance"].as_u64().unwrap_or(0) as u128;
            let fee: u64 = 100_000_000; // maks. 1 HBAR (rzeczywista opłata to ułamek)
            let n = st.net.read().await;
            let dest_acc = match &dest {
                hbar::Dest::Id(i) => hbar::mirror(&n, &format!("/api/v1/accounts/{i}?transactions=false")).await?,
                hbar::Dest::Evm(e) => hbar::mirror(&n, &format!("/api/v1/accounts/0x{}?transactions=false", keys::hex(e))).await?,
            };
            if let hbar::Dest::Id(i) = &dest {
                if dest_acc.is_none() {
                    return Err(format!("Konto {i} nie istnieje"));
                }
                if *i == hid {
                    return Err("Nie można wysłać do samego siebie".into());
                }
            }
            if let Some(d) = &dest_acc {
                if d["deleted"].as_bool() == Some(true) {
                    return Err("Konto odbiorcy zostało usunięte".into());
                }
                if d["receiver_sig_required"].as_bool() == Some(true) {
                    return Err("Odbiorca wymaga podpisu przy wpłatach – przelew się nie powiedzie".into());
                }
            } else {
                warnings.push("Adres EVM bez konta – sieć utworzy „puste” konto, które odbiorca aktywuje swoim kluczem".into());
            }
            drop(n);
            let me = hbar::Dest::Id(hid);
            let (data, amount_text, code) = match &token {
                None => {
                    let t = chains::parse_units(&amount, 8)?;
                    if t == 0 || t > i64::MAX as u128 {
                        return Err("Niepoprawna kwota".into());
                    }
                    if bal < t + 1_000_000 {
                        return Err(format!("Za mało HBAR (dostępne {}, zostaw ~0,01 HBAR na opłaty)", chains::fmt_units(bal, 8)));
                    }
                    (hbar::Data::Transfer { hbar: vec![(me, -(t as i64)), (dest.clone(), t as i64)], tokens: vec![] }, chains::fmt_units(t, 8), "HBAR".to_string())
                }
                Some(k) => {
                    let tk = token_of(&st, "hbar", k)?;
                    let tid = hbar::Id::parse(&tk.key)?;
                    let (sym, dec, _) = hbar_token_meta(&st, &tk.key).await.ok_or("Nie udało się pobrać danych tokenu")?;
                    if tk.verified && !sym.eq_ignore_ascii_case(&tk.code) {
                        return Err(format!("Symbol tokenu w sieci ({sym}) nie zgadza się z listą – przerwano"));
                    }
                    let units = chains::parse_units(&amount, dec)?;
                    if units == 0 || units > i64::MAX as u128 {
                        return Err("Niepoprawna kwota".into());
                    }
                    let n = st.net.read().await;
                    let mine = hbar::mirror(&n, &format!("/api/v1/accounts/{hid}/tokens?token.id={}", tk.key)).await?.unwrap_or(Value::Null);
                    let have = mine["tokens"][0]["balance"].as_u64().ok_or(format!("Konto nie jest powiązane z {}", tk.code))? as u128;
                    if have < units {
                        return Err(format!("Za mało {} (dostępne {})", tk.code, chains::fmt_units(have, dec)));
                    }
                    if let (hbar::Dest::Id(di), Some(d)) = (&dest, &dest_acc) {
                        let rel = hbar::mirror(&n, &format!("/api/v1/accounts/{di}/tokens?token.id={}", tk.key)).await?.unwrap_or(Value::Null);
                        let assoc = rel["tokens"].as_array().map(|x| !x.is_empty()).unwrap_or(false);
                        let auto = d["max_automatic_token_associations"].as_i64().unwrap_or(0);
                        if !assoc && auto == 0 {
                            return Err(format!("Odbiorca nie powiązał tokenu {} i nie ma wolnych automatycznych powiązań", tk.code));
                        }
                        if !assoc {
                            warnings.push("Odbiorca nie ma jeszcze powiązania – użyje automatycznego slotu (jeśli wolny)".into());
                        }
                    }
                    if bal < 1_000_000 {
                        return Err("Za mało HBAR na opłatę".into());
                    }
                    (hbar::Data::Transfer { hbar: vec![], tokens: vec![(tid, dec, vec![(me, -(units as i64)), (dest.clone(), units as i64)])] }, chains::fmt_units(units, dec), tk.code)
                }
            };
            let (_, node) = hbar::random_node();
            let start = hbar::valid_start_now();
            let body = hbar::encode_body(&hbar::Body { payer: hid, valid_start: start, node: hbar::Id { shard: 0, realm: 0, num: node }, fee, memo: memo.clone().unwrap_or_default(), data });
            let mut dv = draft_view(&format!("Wyślij {code}"), &hid.to_string(), &dest.text(), &amount_text, &code, "~0,001 HBAR (maks. 1)".into(), &sig_label(ch, signer, v.alg.as_deref()), warnings, 1);
            if let Some(m) = &memo {
                dv["memo"] = json!(m);
            }
            dv["draft_id"] = json!(store_cdraft(&st, ChainDraft { account_id: id, created: Instant::now(), kind: DraftKind::Hbar { body, node, signers: vec![signer], payer: hid, start } }));
            Ok(dv)
        }
    }
}

/// Linia zaufania (Stellar/XRPL) albo powiązanie tokenu (Hedera).
#[tauri::command]
pub async fn chain_prepare_trust(st: State<'_, AppState>, id: String, token: String) -> R<Value> {
    touch(&st)?;
    let v = find_view(&st, &id)?;
    let ch = chain_of(&v)?;
    let t = token_of(&st, ch.id(), &token)?;
    let mut warnings = vec![];
    if !t.verified {
        warnings.push("Token spoza listy zweryfikowanej – upewnij się, że emitent jest tym, za kogo się podaje".into());
    }
    match ch {
        Chain::Xlm => {
            let me = xlm::parse_account(&v.address)?;
            let n = st.net.read().await;
            let a = xlm::account(&n, &v.address).await?.ok_or("Konto Stellar nie jest aktywne")?;
            let (c, i) = t.key.split_once('-').unwrap();
            if a["balances"].as_array().into_iter().flatten().any(|b| b["asset_code"].as_str() == Some(c) && b["asset_issuer"].as_str() == Some(i)) {
                return Err("Linia zaufania już istnieje".into());
            }
            if xlm::account(&n, i).await?.is_none() {
                return Err("Konto emitenta nie istnieje".into());
            }
            let fee = xlm::base_fee(&n).await;
            let seq: i64 = a["sequence"].as_str().and_then(|s| s.parse().ok()).ok_or("Horizon: brak sekwencji")?;
            let signer = xlm_signer(&v, &a);
            let tx = xlm::encode_tx(&xlm::TxSpec { source: me, fee, seq: seq + 1, max_time: now_secs() + 300, memo: xlm::Memo::None, ops: vec![xlm::Op::ChangeTrust { asset: xlm::Asset::parse(c, i)?, limit: i64::MAX }] });
            warnings.push("Rezerwa konta wzrośnie o 0,5 XLM".into());
            let mut dv = draft_view(&format!("Dodaj {}", t.code), &v.address, i, "0", &t.code, format!("{} XLM", chains::fmt_units(fee as u128, 7)), &sig_label(ch, signer, v.alg.as_deref()), warnings, 1);
            dv["draft_id"] = json!(store_cdraft(&st, ChainDraft { account_id: id, created: Instant::now(), kind: DraftKind::Xlm { tx, signer } }));
            Ok(dv)
        }
        Chain::Xrp => {
            let (cur, iss) = t.key.split_once('.').unwrap();
            let n = st.net.read().await;
            let a = xrp::account_info(&n, &v.address, "current").await?.ok_or("Konto XRPL nie jest aktywne")?;
            if xrp::lines(&n, &v.address).await?.iter().any(|l| l["currency"].as_str() == Some(cur) && l["account"].as_str() == Some(iss)) {
                return Err("Linia zaufania już istnieje".into());
            }
            let ia = xrp::account_info(&n, iss, "validated").await?.ok_or("Konto emitenta nie istnieje")?;
            if ia["Flags"].as_u64().unwrap_or(0) & 0x0004_0000 != 0 {
                warnings.push("Emitent wymaga autoryzacji linii – token pojawi się dopiero po jego zgodzie".into());
            }
            let signer = xrp_signer(&v, &a)?;
            let (fee, ledger) = xrp::fee_and_ledger(&n).await?;
            let r = xrp::reserve(&n).await;
            let bal: u128 = a["Balance"].as_str().and_then(|s| s.parse().ok()).unwrap_or(0);
            let need = (r.base + r.inc * (a["OwnerCount"].as_u64().unwrap_or(0) + 1)) as u128 + fee as u128;
            if bal < need {
                return Err(format!("Za mało XRP na rezerwę linii zaufania (potrzeba {} XRP)", xrp::drops_to_xrp(need)));
            }
            let tx = json!({"TransactionType": "TrustSet", "Account": v.address, "LimitAmount": {"currency": cur, "issuer": iss, "value": "100000000000"}, "Flags": 0x0002_0000u32, "Fee": fee.to_string(), "Sequence": a["Sequence"], "LastLedgerSequence": ledger + 20});
            warnings.push(format!("Rezerwa konta wzrośnie o {} XRP", xrp::drops_to_xrp(r.inc as u128)));
            let mut dv = draft_view(&format!("Dodaj {}", t.code), &v.address, iss, "0", &t.code, format!("{} XRP", xrp::drops_to_xrp(fee as u128)), &sig_label(ch, signer, v.alg.as_deref()), warnings, 1);
            dv["draft_id"] = json!(store_cdraft(&st, ChainDraft { account_id: id, created: Instant::now(), kind: DraftKind::Xrp { txs: vec![tx], signer } }));
            Ok(dv)
        }
        Chain::Xdc => Err("W sieci XDC tokenu nie trzeba włączać – wystarczy, że jest na liście zaufanych".into()),
        Chain::Iota | Chain::Ada => Err(format!("W sieci {} tokenu nie trzeba włączać – wystarczy, że jest na liście zaufanych", ch.name())),
        Chain::Hbar => {
            let (hid, a) = hbar_account(&st, &v).await?.ok_or("Konto Hedera jeszcze nie istnieje")?;
            let signer = hbar_signer(&v, &a)?;
            let tid = hbar::Id::parse(&t.key)?;
            let (sym, _, kind) = hbar_token_meta(&st, &t.key).await.ok_or("Nie udało się pobrać danych tokenu")?;
            if kind == "NON_FUNGIBLE_UNIQUE" {
                return Err("To kolekcja NFT, nie token".into());
            }
            if t.verified && !sym.eq_ignore_ascii_case(&t.code) {
                return Err(format!("Symbol tokenu w sieci ({sym}) nie zgadza się z listą – przerwano"));
            }
            let n = st.net.read().await;
            let rel = hbar::mirror(&n, &format!("/api/v1/accounts/{hid}/tokens?token.id={}", t.key)).await?.unwrap_or(Value::Null);
            if rel["tokens"].as_array().map(|x| !x.is_empty()).unwrap_or(false) {
                return Err("Token jest już powiązany z kontem".into());
            }
            let (_, node) = hbar::random_node();
            let start = hbar::valid_start_now();
            let body = hbar::encode_body(&hbar::Body { payer: hid, valid_start: start, node: hbar::Id { shard: 0, realm: 0, num: node }, fee: 500_000_000, memo: String::new(), data: hbar::Data::Associate { account: hid, tokens: vec![tid] } });
            warnings.push("Powiązanie kosztuje ok. 0,05 USD w HBAR".into());
            let mut dv = draft_view(&format!("Powiąż {}", t.code), &hid.to_string(), &t.key, "0", &t.code, "~0,05 USD w HBAR (maks. 5)".into(), &sig_label(ch, signer, v.alg.as_deref()), warnings, 1);
            dv["draft_id"] = json!(store_cdraft(&st, ChainDraft { account_id: id, created: Instant::now(), kind: DraftKind::Hbar { body, node, signers: vec![signer], payer: hid, start } }));
            Ok(dv)
        }
    }
}

/// Oddzielenie klucza podpisu od adresu (gotowość do rotacji na klucz postkwantowy).
#[tauri::command]
pub async fn chain_prepare_rotate(st: State<'_, AppState>, id: String) -> R<Value> {
    touch(&st)?;
    let v = find_view(&st, &id)?;
    let ch = chain_of(&v)?;
    if ch == Chain::Xdc {
        return Err("Konto XDC (EVM) to klucz = adres: sieć nie pozwala wymienić klucza bez zmiany adresu. Gdy pojawią się podpisy postkwantowe, środki przeniesiesz na nowy adres.".into());
    }
    if ch == Chain::Iota || ch == Chain::Ada {
        return Err(format!("W sieci {} adres jest skrótem klucza: wymiana klucza oznacza nowy adres. Gdy pojawią się podpisy postkwantowe, środki przeniesiesz na nowe konto.", ch.name()));
    }
    let rot_hex = v.pub_rot.clone().ok_or("Brak klucza rotacji")?;
    let rot_b = keys::unhex(&rot_hex)?;
    let mut warnings = vec![];
    match ch {
        Chain::Xlm => {
            let me = xlm::parse_account(&v.address)?;
            let n = st.net.read().await;
            let a = xlm::account(&n, &v.address).await?.ok_or("Konto Stellar nie jest aktywne")?;
            if xlm_signer(&v, &a) == Use::Rot {
                return Err("Klucz podpisu jest już oddzielony".into());
            }
            if a["signers"].as_array().map(|s| s.len() > 1).unwrap_or(false) {
                warnings.push("Konto ma już dodatkowych sygnatariuszy – zostaną zachowani".into());
            }
            let fee = xlm::base_fee(&n).await;
            let seq: i64 = a["sequence"].as_str().and_then(|s| s.parse().ok()).ok_or("Horizon: brak sekwencji")?;
            let rk: [u8; 32] = rot_b.try_into().map_err(|_| "klucz")?;
            let tx = xlm::encode_tx(&xlm::TxSpec { source: me, fee, seq: seq + 1, max_time: now_secs() + 300, memo: xlm::Memo::None, ops: vec![xlm::Op::Rotate { signer: rk, master_weight: 0 }] });
            warnings.push("Po zmianie ta fraza nadal odtwarza konto w Bastion, ale portfele bez obsługi sygnatariuszy (np. importujące tylko klucz adresu) nie będą mogły podpisywać".into());
            warnings.push("Rezerwa konta wzrośnie o 0,5 XLM (dodatkowy sygnatariusz)".into());
            let mut dv = draft_view("Oddziel klucz podpisu", &v.address, &xlm::account_id(&rk), "0", "XLM", format!("{} XLM", chains::fmt_units(fee as u128, 7)), &sig_label(ch, Use::Main, v.alg.as_deref()), warnings, 1);
            dv["draft_id"] = json!(store_cdraft(&st, ChainDraft { account_id: id, created: Instant::now(), kind: DraftKind::Xlm { tx, signer: Use::Main } }));
            Ok(dv)
        }
        Chain::Xrp => {
            let n = st.net.read().await;
            let a = xrp::account_info(&n, &v.address, "current").await?.ok_or("Konto XRPL nie jest aktywne")?;
            let rot_addr = xrp_codec::encode_account(&xrp::account_id_of(&rot_b));
            let (fee, ledger) = xrp::fee_and_ledger(&n).await?;
            let seq = a["Sequence"].as_u64().ok_or("XRPL: brak sekwencji")?;
            let disabled = a["Flags"].as_u64().unwrap_or(0) & 0x0010_0000 != 0;
            if disabled {
                return Err("Klucz główny jest już wyłączony".into());
            }
            let mut txs = vec![];
            let mut s = seq;
            if a["RegularKey"].as_str() != Some(&rot_addr) {
                txs.push(json!({"TransactionType": "SetRegularKey", "Account": v.address, "RegularKey": rot_addr, "Fee": fee.to_string(), "Sequence": s, "LastLedgerSequence": ledger + 30}));
                s += 1;
            }
            txs.push(json!({"TransactionType": "AccountSet", "Account": v.address, "SetFlag": 4, "Fee": fee.to_string(), "Sequence": s, "LastLedgerSequence": ledger + 30}));
            warnings.push("Klucz główny (z frazy) zostanie wyłączony – podpisuje tylko oddzielony klucz Ed25519 z tej samej frazy w Bastion".into());
            warnings.push("Portfele importujące wyłącznie klucz główny (np. Xaman z frazy) nie będą mogły podpisywać".into());
            let mut dv = draft_view("Oddziel klucz podpisu", &v.address, &rot_addr, "0", "XRP", format!("{} XRP", xrp::drops_to_xrp((fee * txs.len() as u64) as u128)), &sig_label(ch, Use::Main, v.alg.as_deref()), warnings, txs.len());
            dv["draft_id"] = json!(store_cdraft(&st, ChainDraft { account_id: id, created: Instant::now(), kind: DraftKind::Xrp { txs, signer: Use::Main } }));
            Ok(dv)
        }
        Chain::Xdc | Chain::Iota | Chain::Ada => unreachable!(),
        Chain::Hbar => {
            let (hid, a) = hbar_account(&st, &v).await?.ok_or("Konto Hedera jeszcze nie istnieje")?;
            if hbar_signer(&v, &a)? == Use::Rot {
                return Err("Klucz konta jest już wymieniony".into());
            }
            let (_, node) = hbar::random_node();
            let start = hbar::valid_start_now();
            let key = hbar::key_proto(hbar::Alg::Ed, &rot_b);
            let body = hbar::encode_body(&hbar::Body { payer: hid, valid_start: start, node: hbar::Id { shard: 0, realm: 0, num: node }, fee: 200_000_000, memo: String::new(), data: hbar::Data::UpdateKey { account: hid, key } });
            warnings.push("Identyfikator konta zostaje ten sam; nowy klucz Ed25519 pochodzi z tej samej frazy (ścieżka rotacji)".into());
            warnings.push("Inne portfele (HashPack itp.) z tą frazą nie odnajdą klucza konta, dopóki go nie zaimportujesz w Bastion".into());
            let mut dv = draft_view("Wymień klucz konta", &hid.to_string(), &format!("Ed25519 {}…", &rot_hex[..12]), "0", "HBAR", "~0,001 HBAR (maks. 2)".into(), "stary + nowy klucz", warnings, 1);
            dv["draft_id"] = json!(store_cdraft(&st, ChainDraft { account_id: id, created: Instant::now(), kind: DraftKind::Hbar { body, node, signers: vec![Use::Main, Use::Rot], payer: hid, start } }));
            Ok(dv)
        }
    }
}

// =====================================================================
//  podpis i wysyłka
// =====================================================================

pub(crate) fn rec_keys(p: &Payload, account_id: &str) -> R<Keys> {
    let rec = p.accounts.iter().find(|a| a.id == account_id).ok_or("Konto zniknęło z sejfu")?;
    chains::keys_of(rec)
}

pub(crate) fn xlm_seed(k: &Keys, u: Use) -> R<&SecretBuf> {
    match (k, u) {
        (Keys::Xlm { main, .. }, Use::Main) => Ok(main),
        (Keys::Xlm { rot: Some(r), .. }, Use::Rot) => Ok(r),
        _ => Err("Zły typ klucza".into()),
    }
}

fn xrp_key(k: &Keys, u: Use) -> R<&xrp::XKey> {
    match (k, u) {
        (Keys::Xrp { main, .. }, Use::Main) => Ok(main),
        (Keys::Xrp { rot, .. }, Use::Rot) => Ok(rot),
        _ => Err("Zły typ klucza".into()),
    }
}

pub(crate) fn hbar_key(k: &Keys, u: Use) -> R<&hbar::HKey> {
    match (k, u) {
        (Keys::Hbar { main, .. }, Use::Main) => Ok(main),
        (Keys::Hbar { rot, .. }, Use::Rot) => Ok(rot),
        _ => Err("Zły typ klucza".into()),
    }
}

fn iota_key(k: &Keys) -> R<&iota::IKey> {
    match k {
        Keys::Iota { main } => Ok(main),
        _ => Err("Zły typ klucza".into()),
    }
}

fn ada_acct(k: &Keys) -> R<&ada::Acct> {
    match k {
        Keys::Ada { acct } => Ok(acct),
        _ => Err("Zły typ klucza".into()),
    }
}

fn ada_witnesses(acct: &ada::Acct, hash: &[u8; 32], signers: &[[u8; 28]]) -> R<Vec<([u8; 32], [u8; 64])>> {
    signers
        .iter()
        .map(|kh| acct.find(kh).map(|k| (k.public(), k.sign(hash))).ok_or_else(|| "Brak klucza dla jednego z wejść (adres spoza pierwszych 20)".to_string()))
        .collect()
}

pub(crate) fn xdc_key(k: &Keys) -> R<&evm::EKey> {
    match k {
        Keys::Xdc { main } => Ok(main),
        _ => Err("Zły typ klucza".into()),
    }
}

enum Signed {
    Xdc(Vec<u8>),
    Iota { tx: Vec<u8>, sig: String },
    Ada(Vec<u8>),
    Xlm(Vec<u8>),
    Xrp(Vec<xrp::Signed>),
    Hbar { tx: Vec<u8>, node: u64, method: &'static str, mirror_id: String },
}

#[tauri::command]
pub async fn chain_confirm(app: tauri::AppHandle, st: State<'_, AppState>, draft_id: String, password: String) -> R<Value> {
    touch(&st)?;
    let d = {
        let mut m = st.cdrafts.lock().unwrap();
        let d = m.remove(&draft_id).ok_or("Szkic wygasł – przygotuj transakcję ponownie")?;
        if d.created.elapsed() > DRAFT_TTL {
            return Err("Szkic wygasł – przygotuj transakcję ponownie".into());
        }
        d
    };
    let (_, p) = open_vault(&app, &st, password).await?;
    let account_id = d.account_id.clone();
    let signed = tauri::async_runtime::spawn_blocking(move || -> R<Signed> {
        let k = rec_keys(&p, &account_id)?;
        drop(p);
        let r = match d.kind {
            DraftKind::Xlm { tx, signer } => Signed::Xlm(xlm::envelope(&tx, &[], xlm_seed(&k, signer)?.as_slice())),
            DraftKind::Xdc { tx } => Signed::Xdc(tx.sign(xdc_key(&k)?)?.0),
            DraftKind::Iota { tx } => {
                let sig = iota_key(&k)?.sign_tx(&tx);
                Signed::Iota { tx, sig }
            }
            DraftKind::Ada { body, signers } => {
                let wits = ada_witnesses(ada_acct(&k)?, &ada::tx_id(&body), &signers)?;
                Signed::Ada(ada::tx_bytes(&body, &wits))
            }
            DraftKind::Xrp { txs, signer } => Signed::Xrp(txs.into_iter().map(|t| xrp::sign_tx(t, xrp_key(&k, signer)?)).collect::<R<Vec<_>>>()?),
            DraftKind::Hbar { body, node, signers, payer, start } => {
                let pairs = signers.iter().map(|u| hbar_key(&k, *u)?.sig_pair(&body)).collect::<R<Vec<_>>>()?;
                let method = hbar::grpc_method(&body)?;
                Signed::Hbar { tx: hbar::signed_transaction(&body, &pairs), node, method, mirror_id: hbar::mirror_tx_id(&payer, start) }
            }
        };
        secure::scrub_stack();
        Ok(r)
    })
    .await
    .map_err(|e| e.to_string())??;
    let n = st.net.read().await;
    match signed {
        Signed::Xdc(raw) => {
            let h = evm::send_raw(&n, &raw).await?;
            let r = evm::wait(&n, &h).await?;
            Ok(json!({"txid": h, "status": r}))
        }
        Signed::Iota { tx, sig } => {
            let (d, status) = iota::execute(&n, &tx, &sig).await?;
            Ok(json!({"txid": d, "status": status}))
        }
        Signed::Ada(tx) => {
            let h = ada::submit(&n, &tx).await?;
            let r = ada::wait(&n, &h).await?;
            Ok(json!({"txid": h, "status": r}))
        }
        Signed::Xlm(env) => {
            let h = xlm::submit(&n, &env).await?;
            Ok(json!({"txid": h, "status": "ok"}))
        }
        Signed::Xrp(list) => {
            let mut last = String::new();
            let total = list.len();
            for (i, s) in list.into_iter().enumerate() {
                last = xrp::submit(&n, &s.blob).await?;
                if i + 1 < total {
                    xrp::wait(&n, &last).await?;
                }
            }
            let r = xrp::wait(&n, &last).await?;
            Ok(json!({"txid": last, "status": r}))
        }
        Signed::Hbar { tx, node, method, mirror_id } => {
            let mut last = String::new();
            for attempt in 0..3 {
                match hbar::submit(&n, node, method, &tx).await {
                    Ok(()) => {
                        let r = hbar::wait(&n, &mirror_id).await?;
                        return Ok(json!({"txid": mirror_id, "status": r}));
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
    }
}

// =====================================================================
//  zaufane tokeny
// =====================================================================

#[tauri::command]
pub async fn tokens_list(st: State<'_, AppState>, chain: String) -> R<Vec<Token>> {
    let mut v = all_tokens(&st, &chain);
    if chain == "algo" {
        for t in v.iter_mut().filter(|t| t.verified) {
            if let Ok(id) = t.key.parse::<u64>() {
                let (unit, dec) = asset_meta(&st, id).await;
                if !unit.starts_with("ASA ") && (!unit.eq_ignore_ascii_case(&t.code) || dec != t.decimals) {
                    t.verified = false;
                    t.name = format!("{} – UWAGA: dane w sieci ({unit}, {dec} miejsc) nie zgadzają się z listą", t.name);
                }
            }
        }
    }
    Ok(v)
}

/// Sprawdza token w sieci i zwraca jego dane (przed dodaniem).
#[tauri::command]
pub async fn token_lookup(st: State<'_, AppState>, chain: String, key: String) -> R<Token> {
    let k = chains::normalize_token_key(&chain, &key)?;
    if let Some(t) = chains::curated().into_iter().find(|t| t.chain == chain && t.key == k) {
        return Ok(t);
    }
    let n = st.net.read().await;
    let t = match chain.as_str() {
        "algo" => {
            let v = n.algod(&format!("/v2/assets/{k}")).await.map_err(|_| "Nie ma takiego tokenu ASA".to_string())?;
            let p = &v["params"];
            Token { chain, key: k, code: p["unit-name"].as_str().unwrap_or("?").chars().take(12).collect(), name: p["name"].as_str().unwrap_or("").chars().take(40).collect(), decimals: p["decimals"].as_u64().unwrap_or(0).min(19) as u32, verified: false }
        }
        "xlm" => {
            let (c, i) = k.split_once('-').unwrap();
            let r = xlm::get(&n, &format!("/assets?asset_code={c}&asset_issuer={i}")).await?.unwrap_or(Value::Null);
            let rec = r["_embedded"]["records"].get(0).ok_or("Token nie istnieje w sieci Stellar")?;
            let home = rec["_links"]["toml"]["href"].as_str().unwrap_or("").to_string();
            Token { chain, key: k.clone(), code: c.into(), name: if home.is_empty() { format!("emitent {}", short(i)) } else { home.replace("https://", "").replace("/.well-known/stellar.toml", "") }, decimals: 7, verified: false }
        }
        "xrp" => {
            let (c, i) = k.split_once('.').unwrap();
            let a = xrp::account_info(&n, i, "validated").await?.ok_or("Konto emitenta nie istnieje")?;
            let domain = a["Domain"].as_str().and_then(|d| keys::unhex(d).ok()).and_then(|b| String::from_utf8(b).ok()).unwrap_or_default();
            Token { chain, key: k.clone(), code: xrp_codec::currency_label(c), name: if domain.is_empty() { format!("emitent {}", short(i)) } else { domain }, decimals: 15, verified: false }
        }
        "xdc" => {
            drop(n);
            let a = evm::parse_address(&k)?;
            let (sym, dec) = xdc_token_meta(&st, &a).await.ok_or("Pod tym adresem nie ma tokenu XRC-20")?;
            Token { chain, key: k, code: sym, name: "token XRC-20".into(), decimals: dec, verified: false }
        }
        "iota" => {
            drop(n);
            let (sym, dec, name) = iota_coin_meta(&st, &k).await.ok_or("Nie ma takiej monety w sieci IOTA")?;
            Token { chain, key: k, code: sym, name: if name.is_empty() { "moneta IOTA (Move)".into() } else { name }, decimals: dec, verified: false }
        }
        "ada" => {
            drop(n);
            let (sym, dec, name) = ada_asset_meta(&st, &k).await.ok_or("Token nie istnieje w sieci Cardano")?;
            Token { chain, key: k, code: sym, name: if name.is_empty() { "token natywny Cardano".into() } else { name }, decimals: dec, verified: false }
        }
        "hbar" => {
            drop(n);
            let (sym, dec, kind) = hbar_token_meta(&st, &k).await.ok_or("Token nie istnieje w sieci Hedera")?;
            if kind == "NON_FUNGIBLE_UNIQUE" {
                return Err("To kolekcja NFT, nie token".into());
            }
            Token { chain, key: k, code: sym, name: "token HTS".into(), decimals: dec, verified: false }
        }
        _ => return Err("Nieznana sieć".into()),
    };
    Ok(t)
}

#[tauri::command]
pub async fn token_add(st: State<'_, AppState>, chain: String, key: String) -> R<Vec<Token>> {
    touch(&st)?;
    let t = token_lookup(st.clone(), chain.clone(), key).await?;
    if !t.verified {
        let mut list = custom_tokens(&st);
        if list.len() >= 200 {
            return Err("Limit 200 własnych tokenów".into());
        }
        if !list.iter().any(|x| x.chain == t.chain && x.key == t.key) {
            list.push(t);
            save_custom_tokens(&st, &list)?;
        }
    }
    Ok(all_tokens(&st, &chain))
}

#[tauri::command]
pub fn token_remove(st: State<AppState>, chain: String, key: String) -> R<Vec<Token>> {
    touch(&st)?;
    let mut list = custom_tokens(&st);
    list.retain(|x| !(x.chain == chain && x.key == key));
    save_custom_tokens(&st, &list)?;
    Ok(all_tokens(&st, &chain))
}

#[tauri::command]
pub fn qr_svg(st: State<AppState>, text: String) -> R<String> {
    touch(&st)?;
    if text.is_empty() || text.len() > 300 {
        return Err("Zły tekst kodu QR".into());
    }
    let code = qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::M).map_err(|e| e.to_string())?;
    Ok(code
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(240, 240)
        .quiet_zone(true)
        .dark_color(qrcode::render::svg::Color("#111112"))
        .light_color(qrcode::render::svg::Color("#FFFFFF"))
        .build())
}

#[tauri::command]
pub fn chain_validate(chain: String, addr: String) -> R<String> {
    match Chain::parse(&chain)? {
        Chain::Xlm => xlm::parse_destination(&addr).map(|_| addr.trim().to_string()),
        Chain::Xrp => xrp_codec::decode_account(&addr).map(|_| addr.trim().to_string()),
        Chain::Hbar => hbar::Dest::parse(&addr).map(|d| d.text()),
        Chain::Xdc => evm::parse_address(&addr).map(|a| evm::to_xdc(&a)),
        Chain::Iota => iota::parse_address(&addr).map(|a| iota::to_str(&a)),
        Chain::Ada => ada::parse_address(&addr).map(|a| ada::addr_text(&a)),
    }
}

// =====================================================================
//  WalletConnect – Stellar / XRPL / Hedera
// =====================================================================

/// CAIP-10 dla konta (Hedera wymaga istniejącego identyfikatora 0.0.x).
pub async fn caip10(st: &AppState, v: &AccountView) -> R<String> {
    match v.chain.as_str() {
        "algo" => Ok(format!("{}:{}", wc::CHAIN, v.address)),
        "xlm" => Ok(format!("{}:{}", xlm::CAIP2, v.address)),
        "xrp" => Ok(format!("{}:{}", xrp::CAIP2, v.address)),
        "xdc" => Ok(format!("{}:{}", evm::CAIP2, evm::to_0x(&evm::parse_address(&v.address)?))),
        // CIP-34 (Minswap wc-dapp): cip34:1-764824073:<adres stake>-<adres bazowy>
        "ada" => {
            let w = ada_wallet(v)?;
            Ok(format!("{}:{}-{}", ada::CAIP2, ada::addr_text(&w.stake_addr()), ada::addr_text(&w.base0)))
        }
        "hbar" => {
            let (id, _) = hbar_account(st, v).await?.ok_or("Konto Hedera jeszcze nie istnieje – zasil je przed połączeniem z dAppem")?;
            Ok(format!("{}:{id}", hbar::CAIP2))
        }
        _ => Err("Nieznana sieć".into()),
    }
}

async fn find_session_account(st: &AppState, topic: &str, caip: &str) -> R<AccountView> {
    if !st.wc.session_caip10(topic).iter().any(|a| a == caip) {
        return Err(format!("dApp prosi o konto {caip}, które nie zostało mu udostępnione"));
    }
    let (chain, addr) = caip.rsplit_once(':').ok_or("zły CAIP-10")?;
    let views = locked_views(st)?;
    let ch = Chain::from_caip2(chain).ok_or("Nieobsługiwana sieć")?;
    if ch == Chain::Hbar {
        let id = hbar::Id::parse(addr)?;
        for v in views.into_iter().filter(|v| v.chain == "hbar") {
            // pamięć podręczna albo (po restarcie aplikacji) Mirror Node
            if let Some((hid, _)) = hbar_account(st, &v).await? {
                if hid == id {
                    return Ok(v);
                }
            }
        }
        return Err("Konto nie należy do portfela".into());
    }
    if ch == Chain::Ada {
        for v in views.into_iter().filter(|v| v.chain == "ada") {
            if caip10(st, &v).await.ok().as_deref() == Some(caip) {
                return Ok(v);
            }
        }
        return Err("Konto nie należy do portfela".into());
    }
    if ch == Chain::Xdc {
        let a = evm::parse_address(addr)?;
        return views.into_iter().find(|v| v.chain == "xdc" && evm::parse_address(&v.address).ok() == Some(a)).ok_or_else(|| "Konto nie należy do portfela".into());
    }
    views.into_iter().find(|v| v.chain == ch.id() && v.address == addr).ok_or_else(|| "Konto nie należy do portfela".into())
}

/// Metadane tokenu XRC-20 (pamięć podręczna).
async fn xdc_token_meta(st: &AppState, a: &[u8; 20]) -> Option<(String, u32)> {
    let key = format!("xdc:{}", evm::to_0x(a));
    if let Some((s, d, _)) = st.htok.lock().unwrap().get(&key).cloned() {
        return Some((s, d));
    }
    let n = st.net.read().await;
    let m = evm::token_meta(&n, a).await.ok()?;
    st.htok.lock().unwrap().insert(key, (m.0.clone(), m.1, "xrc20".into()));
    Some(m)
}

fn caip_eip155(addr: &str) -> String {
    match evm::parse_address(addr) {
        Ok(a) => format!("{}:{}", evm::CAIP2, evm::to_0x(&a)),
        Err(_) => String::new(),
    }
}

async fn xdc_session_account(st: &AppState, topic: &str, addr: Option<&str>) -> R<AccountView> {
    let caip = match addr {
        Some(a) => caip_eip155(a),
        None => st.wc.session_caip10(topic).into_iter().find(|c| c.starts_with("eip155:50:")).ok_or("Brak konta XDC w sesji")?,
    };
    find_session_account(st, topic, &caip).await
}

async fn ada_session_account(st: &AppState, topic: &str) -> R<AccountView> {
    let caip = st.wc.session_caip10(topic).into_iter().find(|c| c.starts_with(&format!("{}:", ada::CAIP2))).ok_or("Brak konta Cardano w sesji")?;
    find_session_account(st, topic, &caip).await
}

/// Odpowiedzi CIP-30 bez udziału użytkownika (odczyt stanu, wysłanie już podpisanej transakcji).
pub async fn ada_wc_auto(st: &AppState, req: &wc::Request) -> R<Value> {
    let v = ada_session_account(st, &req.topic).await?;
    let w = ada_wallet(&v)?;
    let n = st.net.read().await;
    match req.method.as_str() {
        "cardano_submitTx" => {
            let hex = req.params.get(0).and_then(|x| x.as_str()).or(req.params["tx"].as_str()).ok_or("Brak transakcji")?;
            let tx = keys::unhex(hex)?;
            ada::parse_tx(&tx)?;
            Ok(json!(ada::submit(&n, &tx).await?))
        }
        m => {
            let us: Vec<ada::Utxo> = ada::utxos(&n, &ada::addr_text(&w.stake_addr())).await?.into_iter().filter(|u| w.owns(&u.addr)).collect();
            let enc = |u: &ada::Utxo| {
                let mut c = ada::Cbor::default();
                c.arr(2);
                c.arr(2);
                c.bytes(&u.tx);
                c.uint(u.ix as u64);
                c.raw(&ada::output_bytes(&u.addr, &u.val));
                keys::hex(&c.0)
            };
            match m {
                "cardano_getBalance" => {
                    let mut t = ada::Val::default();
                    for u in &us {
                        t.add(&u.val);
                    }
                    let mut c = ada::Cbor::default();
                    t.write(&mut c);
                    Ok(json!(keys::hex(&c.0)))
                }
                "cardano_getUtxos" => Ok(json!(us.iter().take(200).map(enc).collect::<Vec<_>>())),
                "cardano_getCollateral" => {
                    let mut c: Vec<&ada::Utxo> = us.iter().filter(|u| u.val.assets.is_empty() && u.val.coin >= 5_000_000).collect();
                    c.sort_by_key(|u| u.val.coin);
                    Ok(json!(c.into_iter().take(1).map(enc).collect::<Vec<_>>()))
                }
                _ => Err("Nieobsługiwana metoda".into()),
            }
        }
    }
}

fn review_out(id: &str, req: &wc::Request, rv: &Review, extra: Value) -> Value {
    let mut o = json!({
        "id": id, "peer": req.peer_name, "url": req.peer_url, "chain": req.chain, "method": req.method,
        "lines": rv.lines, "out": rv.out, "fees": rv.fees, "warnings": rv.warnings, "blockers": rv.blockers,
        "count": rv.lines.iter().filter(|l| !l.info).count().max(1), "sign_count": 1,
    });
    if let (Some(o), Some(e)) = (o.as_object_mut(), extra.as_object()) {
        for (k, v) in e {
            o.insert(k.clone(), v.clone());
        }
    }
    o
}

pub async fn wc_review_chain(st: &AppState, id: &str, req: &wc::Request) -> R<Value> {
    let p = &req.params;
    let ch = Chain::from_caip2(&req.chain).ok_or("Nieobsługiwana sieć")?;
    let n_lock = || st.net.read();
    let (v, rv, signer, data, extra) = match req.method.as_str() {
        "stellar_signXDR" | "stellar_signAndSubmitXDR" => {
            let xdr = p["xdr"].as_str().ok_or("Brak pola xdr")?;
            let me_guess = p["account"].as_str().map(|s| s.to_string());
            let caip = match me_guess {
                Some(a) => a,
                None => {
                    // bez pola account – źródło transakcji
                    let env = data_encoding::BASE64.decode(xdr.trim().as_bytes()).map_err(|_| "XDR")?;
                    let src = env.get(8..40).ok_or("XDR")?;
                    format!("{}:{}", xlm::CAIP2, xlm::account_id(&<[u8; 32]>::try_from(src).unwrap()))
                }
            };
            let v = find_session_account(st, &req.topic, &caip).await?;
            let me = xlm::parse_account(&v.address)?;
            let parsed = xlm::parse_envelope(xdr, &me)?;
            let n = n_lock().await;
            let a = xlm::account(&n, &v.address).await?.ok_or("Konto Stellar nie jest aktywne")?;
            let signer = xlm_signer(&v, &a);
            let submit = req.method == "stellar_signAndSubmitXDR";
            (v, parsed.review, signer, WcData::XlmTx { tx: parsed.tx, sigs: parsed.sigs, submit }, json!({"submit": submit}))
        }
        "stellar_signMessage" => {
            let caip = p["account"].as_str().ok_or("Brak pola account")?;
            let v = find_session_account(st, &req.topic, caip).await?;
            let raw = p["message"].as_str().ok_or("Brak wiadomości")?;
            let msg = if p["messageEncoding"].as_str() == Some("base64") { data_encoding::BASE64.decode(raw.as_bytes()).map_err(|_| "base64")? } else { raw.as_bytes().to_vec() };
            let mut rv = Review::default();
            rv.lines.push(chains::Line::op(1, "Podpis wiadomości (SEP-53) – bez transakcji, bez opłat"));
            rv.lines.push(chains::Line::kv("Treść", &String::from_utf8_lossy(&msg).chars().take(400).collect::<String>()));
            rv.fees = "0 XLM".into();
            (v, rv, Use::Main, WcData::XlmMsg { msg }, json!({"message": true}))
        }
        "xrpl_signTransaction" => {
            let mut tx = p["tx_json"].clone();
            if !tx.is_object() {
                tx = p["transaction"].clone();
            }
            let acct = tx["Account"].as_str().ok_or("Brak pola Account")?.to_string();
            let v = find_session_account(st, &req.topic, &format!("{}:{acct}", xrp::CAIP2)).await?;
            let autofill = p["autofill"].as_bool().unwrap_or(true);
            let submit = p["submit"].as_bool().unwrap_or(true);
            let n = n_lock().await;
            let a = xrp::account_info(&n, &v.address, "current").await?.ok_or("Konto XRPL nie jest aktywne")?;
            let signer = xrp_signer(&v, &a)?;
            if autofill {
                let (fee, ledger) = xrp::fee_and_ledger(&n).await?;
                if tx.get("Fee").is_none() {
                    tx["Fee"] = json!(fee.to_string());
                }
                if tx.get("Sequence").is_none() && tx.get("TicketSequence").is_none() {
                    tx["Sequence"] = a["Sequence"].clone();
                }
                if tx.get("LastLedgerSequence").is_none() {
                    tx["LastLedgerSequence"] = json!(ledger + 20);
                }
            }
            if let Some(o) = tx.as_object_mut() {
                o.remove("SigningPubKey");
                o.remove("TxnSignature");
            }
            let rv = xrp::review(&tx, &v.address);
            (v, rv, signer, WcData::XrpTx { tx, submit }, json!({"submit": submit}))
        }
        "hedera_signTransaction" => {
            let caip = p["signerAccountId"].as_str().ok_or("Brak signerAccountId")?;
            let caip = if caip.starts_with("hedera:") { caip.to_string() } else { format!("{}:{caip}", hbar::CAIP2) };
            let v = find_session_account(st, &req.topic, &caip).await?;
            let body = data_encoding::BASE64.decode(p["transactionBody"].as_str().ok_or("Brak transactionBody")?.as_bytes()).map_err(|_| "base64")?;
            let (hid, a) = hbar_account(st, &v).await?.ok_or("Konto Hedera nie istnieje")?;
            let signer = hbar_signer(&v, &a)?;
            let rv = hbar_review(st, &body, &hid).await;
            (v, rv, signer, WcData::HbarSign { body }, json!({}))
        }
        "hedera_signAndExecuteTransaction" | "hedera_executeTransaction" => {
            let add_sig = req.method == "hedera_signAndExecuteTransaction";
            let list = data_encoding::BASE64.decode(p["transactionList"].as_str().ok_or("Brak transactionList")?.as_bytes()).map_err(|_| "base64")?;
            let items = hbar::parse_transaction_list(&list)?;
            // wszystkie warianty (dla różnych węzłów) muszą mieć identyczną treść
            let strip = |b: &[u8]| -> R<Vec<(u32, Vec<u8>)>> {
                Ok(chains::proto::parse(b)?.into_iter().filter(|(f, _)| *f != 2).map(|(f, v)| (f, format!("{v:?}").into_bytes())).collect())
            };
            let first = strip(&items[0].body)?;
            for it in &items[1..] {
                if strip(&it.body)? != first {
                    return Err("Lista transakcji zawiera różne treści – odmowa".into());
                }
            }
            let info = hbar::body_info(&items[0].body)?;
            let (v, hid, signer) = if add_sig {
                let caip = p["signerAccountId"].as_str().ok_or("Brak signerAccountId")?;
                let caip = if caip.starts_with("hedera:") { caip.to_string() } else { format!("{}:{caip}", hbar::CAIP2) };
                let v = find_session_account(st, &req.topic, &caip).await?;
                let (hid, a) = hbar_account(st, &v).await?.ok_or("Konto Hedera nie istnieje")?;
                let s = hbar_signer(&v, &a)?;
                (v, hid, s)
            } else {
                let accs = st.wc.session_caip10(&req.topic);
                let caip = accs.iter().find(|a| a.starts_with("hedera:")).ok_or("Brak konta Hedera w sesji")?.clone();
                let v = find_session_account(st, &req.topic, &caip).await?;
                let (hid, _) = hbar_account(st, &v).await?.ok_or("Konto Hedera nie istnieje")?;
                (v, hid, Use::Main)
            };
            if !items.iter().any(|it| hbar::body_info(&it.body).ok().and_then(|b| b.node).map(|nd| hbar::node_host(nd.num).is_some()).unwrap_or(info.node.is_none())) {
                return Err("Żaden z węzłów transakcji nie jest na liście zaufanych bramek".into());
            }
            let mut rv = hbar_review(st, &items[0].body, &hid).await;
            if !add_sig {
                rv.lines.insert(0, chains::Line::kv("Tryb", "wysłanie transakcji podpisanej wcześniej (bez Twojego podpisu)"));
            }
            (v, rv, signer, WcData::HbarExec { items, add_sig, payer: info.payer }, json!({"submit": true}))
        }
        "hedera_signMessage" => {
            let caip = p["signerAccountId"].as_str().ok_or("Brak signerAccountId")?;
            let caip = if caip.starts_with("hedera:") { caip.to_string() } else { format!("{}:{caip}", hbar::CAIP2) };
            let v = find_session_account(st, &req.topic, &caip).await?;
            let (_, a) = hbar_account(st, &v).await?.ok_or("Konto Hedera nie istnieje")?;
            let signer = hbar_signer(&v, &a)?;
            let m = p["message"].as_str().ok_or("Brak wiadomości")?;
            let mut rv = Review::default();
            rv.lines.push(chains::Line::op(1, "Podpis wiadomości – bez transakcji, bez opłat"));
            rv.lines.push(chains::Line::kv("Treść", &m.chars().take(400).collect::<String>()));
            rv.fees = "0 HBAR".into();
            (v, rv, signer, WcData::HbarMsg { msg: hbar::message_prefixed(m) }, json!({"message": true}))
        }
        "eth_sendTransaction" | "eth_signTransaction" => {
            let tx0 = p.get(0).ok_or("Brak transakcji")?;
            let v = xdc_session_account(st, &req.topic, tx0["from"].as_str()).await?;
            let me = evm::parse_address(&v.address)?;
            let dt = evm::parse_dapp_tx(tx0, &me)?;
            let meta = match dt.to {
                Some(t) if dt.data.len() >= 4 => xdc_token_meta(st, &t).await,
                _ => None,
            };
            let n = n_lock().await;
            let mut rv = evm::review_tx(&dt, &me, &|a| if Some(*a) == dt.to { meta.clone() } else { None });
            // symulacja na węźle
            let mut sim_failure = None;
            if let Some(to) = dt.to {
                if let Err(e) = evm::eth_call(&n, Some(&me), &to, dt.value, &dt.data).await {
                    sim_failure = Some(e.replace("XDC: ", ""));
                }
            }
            let gas = match dt.gas {
                Some(g) => g,
                None => match evm::estimate_gas(&n, &me, dt.to.as_ref(), dt.value, &dt.data).await {
                    Ok(g) => g + g / 5,
                    Err(e) => {
                        sim_failure.get_or_insert(e.replace("XDC: ", ""));
                        300_000
                    }
                },
            };
            if gas > 15_000_000 {
                rv.blockers.push("Limit gazu przekracza 15 mln – zablokowano".into());
            }
            let fee = evm::fee(&n).await?;
            let nonce = evm::nonce(&n, &me).await?;
            let bal = evm::balance(&n, &me).await?;
            // dt.value pochodzi od dAppa (do 2^128-1) – bez nasycenia przepełnienie zamykało portfel
            let max_cost = fee.max_price().saturating_mul(gas as u128);
            if bal < max_cost.saturating_add(dt.value) {
                rv.warnings.push(format!("Za mało XDC na kwotę i opłatę (dostępne {})", chains::fmt_units(bal, 18)));
            }
            rv.fees = format!("maks. {} XDC", chains::fmt_units(max_cost, 18));
            let send = req.method == "eth_sendTransaction";
            let tx = evm::Tx { nonce, gas, to: dt.to, value: dt.value, data: dt.data, fee };
            (v, rv, Use::Main, WcData::XdcTx { tx, send }, json!({"submit": send, "sim_failure": sim_failure}))
        }
        "personal_sign" => {
            let a0 = p.get(0).and_then(|x| x.as_str()).unwrap_or("");
            let a1 = p.get(1).and_then(|x| x.as_str()).unwrap_or("");
            // kolejność: [wiadomość, adres]; część dAppów odwraca
            let (msg_s, addr) = if evm::parse_address(a0).is_ok() && evm::parse_address(a1).is_err() { (a1, a0) } else { (a0, a1) };
            let v = xdc_session_account(st, &req.topic, Some(addr)).await?;
            let msg = if let Some(h) = msg_s.strip_prefix("0x") { keys::unhex(h).unwrap_or_else(|_| msg_s.as_bytes().to_vec()) } else { msg_s.as_bytes().to_vec() };
            let k = evm::keccak(&[format!("\x19Ethereum Signed Message:\n{}", msg.len()).as_bytes(), &msg]);
            let mut rv = Review::default();
            rv.lines.push(chains::Line::op(1, "Podpis wiadomości (EIP-191) – bez transakcji, bez opłat"));
            let text = String::from_utf8(msg.clone()).unwrap_or_else(|_| format!("0x{}", keys::hex(&msg)));
            rv.lines.push(chains::Line::kv("Treść", &text.chars().take(400).collect::<String>()));
            if msg.len() == 32 && String::from_utf8(msg.clone()).is_err() {
                rv.warnings.push("Wiadomość to 32-bajtowy skrót – nie wiesz, co podpisujesz".into());
            }
            rv.fees = "0 XDC".into();
            (v, rv, Use::Main, WcData::XdcHash { hash: k }, json!({"message": true}))
        }
        "eth_signTypedData_v4" | "eth_signTypedData" => {
            let addr = p.get(0).and_then(|x| x.as_str()).unwrap_or("");
            let v = xdc_session_account(st, &req.topic, Some(addr)).await?;
            let td = evm::typed_data(p.get(1).ok_or("Brak danych do podpisu")?)?;
            let rv = evm::review_typed(&td);
            (v, rv, Use::Main, WcData::XdcHash { hash: td.hash }, json!({"message": true}))
        }
        "cardano_signTx" => {
            let v = ada_session_account(st, &req.topic).await?;
            let w = ada_wallet(&v)?;
            let hex = p.get(0).and_then(|x| x.as_str()).or(p["tx"].as_str()).ok_or("Brak transakcji")?;
            let tx = keys::unhex(hex.trim())?;
            let d = ada::parse_tx(&tx)?;
            let mut refs = d.inputs.clone();
            refs.extend(d.collateral.iter().cloned());
            let n = n_lock().await;
            let owned = ada::utxo_info(&n, &refs).await?;
            drop(n);
            let (mut rv, signers) = ada::review(&d, &w, &owned, &ada_names(st));
            if owned.len() < refs.len() {
                rv.warnings.push(format!("Nie udało się odczytać {} z {} wejść – mogą być jeszcze niepotwierdzone", refs.len() - owned.len(), refs.len()));
            }
            if signers.is_empty() {
                rv.blockers.push("Ta transakcja nie wymaga podpisu żadnego klucza tego konta".into());
            }
            if let Some(ttl) = d.ttl {
                let n = n_lock().await;
                if let Ok(slot) = ada::tip_slot(&n).await {
                    if ttl <= slot {
                        rv.blockers.push("Transakcja już wygasła".into());
                    }
                }
            }
            let extra = json!({"sign_count": signers.len()});
            (v, rv.clone(), Use::Main, WcData::AdaTx { hash: d.body_hash, signers, blockers: rv.blockers.clone() }, extra)
        }
        "cardano_signData" => {
            let v = ada_session_account(st, &req.topic).await?;
            let w = ada_wallet(&v)?;
            let a = p.get(0).and_then(|x| x.as_str()).or(p["address"].as_str()).ok_or("Brak adresu")?;
            let addr = if a.starts_with("addr") || a.starts_with("stake") { ada::bech32_decode(a)?.1 } else { keys::unhex(a)? };
            let payload = keys::unhex(p.get(1).and_then(|x| x.as_str()).or(p["payload"].as_str()).ok_or("Brak danych")?)?;
            let (role, idx) = if addr == w.stake_addr() {
                (2, 0)
            } else {
                *ada::payment_key_hash(&addr).and_then(|k| w.pay.get(&k)).ok_or("Adres nie należy do tego konta")?
            };
            let mut rv = Review::default();
            rv.lines.push(chains::Line::op(1, "Podpis wiadomości (CIP-8) – bez transakcji, bez opłat"));
            rv.lines.push(chains::Line::kv("Adres", &ada::addr_text(&addr)));
            let text = String::from_utf8(payload.clone()).unwrap_or_else(|_| keys::hex(&payload));
            rv.lines.push(chains::Line::kv("Treść", &text.chars().take(400).collect::<String>()));
            if ada::parse_tx(&payload).is_ok() {
                rv.blockers.push("Treść to transakcja Cardano – podpis jako „wiadomość” odrzucony".into());
            } else if payload.len() == 32 && String::from_utf8(payload.clone()).is_err() {
                rv.warnings.push("Wiadomość to 32-bajtowy skrót – nie wiesz, co podpisujesz".into());
            }
            rv.fees = "0 ADA".into();
            (v, rv, Use::Main, WcData::AdaData { addr, payload, role, idx }, json!({"message": true}))
        }
        m => return Err(format!("Nieobsługiwana metoda {m}")),
    };
    let _ = ch;
    let out = review_out(id, req, &rv, extra);
    let mut out = out;
    out["account"] = json!(v.label);
    out["signature"] = json!(sig_label(Chain::parse(&v.chain)?, signer, v.alg.as_deref()));
    st.wcx.lock().unwrap().insert(id.to_string(), WcPending { created: Instant::now(), account_id: v.id.clone(), signer, data });
    Ok(out)
}

async fn hbar_review(st: &AppState, body: &[u8], me: &hbar::Id) -> Review {
    // dane tokenów do czytelnego opisu
    if let Ok(m) = chains::proto::parse(body) {
        let mut ids = vec![];
        for (f, v) in &m {
            if let chains::proto::WV::B(b) = v {
                if [14u32, 40, 41, 48].contains(f) {
                    collect_token_ids(b, 0, &mut ids);
                }
            }
        }
        for t in ids.into_iter().take(10) {
            let _ = hbar_token_meta(st, &t).await;
        }
    }
    let cache = st.htok.lock().unwrap().clone();
    hbar::review_body(body, me, &|i| cache.get(&i.to_string()).map(|(s, d, _)| (s.clone(), *d)))
}

fn collect_token_ids(b: &[u8], depth: u32, out: &mut Vec<String>) {
    if depth > 3 {
        return;
    }
    if let Ok(m) = chains::proto::parse(b) {
        for (f, v) in &m {
            if let chains::proto::WV::B(inner) = v {
                if let Ok(x) = chains::proto::parse(inner) {
                    // TokenID: shard(1) realm(2) tokenNum(3) – same varinty
                    if (*f == 1 || *f == 2) && x.iter().all(|(k, w)| *k <= 3 && matches!(w, chains::proto::WV::V(_))) && x.iter().any(|(k, _)| *k == 3) {
                        let id = format!("{}.{}.{}", chains::proto::get_u(&x, 1), chains::proto::get_u(&x, 2), chains::proto::get_u(&x, 3));
                        if !out.contains(&id) {
                            out.push(id);
                        }
                    }
                }
                collect_token_ids(inner, depth + 1, out);
            }
        }
    }
}

pub async fn wc_sign_chain(app: &tauri::AppHandle, st: &AppState, id: &str, _req: &wc::Request, password: String) -> R<()> {
    let pend = st.wcx.lock().unwrap().remove(id).ok_or("Najpierw przejrzyj żądanie")?;
    if pend.created.elapsed() > DRAFT_TTL {
        return Err("Przegląd wygasł – otwórz żądanie ponownie".into());
    }
    // ponowne sprawdzenie blokad (z tych samych danych, które zobaczył użytkownik)
    let blockers: Vec<String> = match &pend.data {
        WcData::XrpTx { tx, .. } => {
            let v = find_view(st, &pend.account_id)?;
            xrp::review(tx, &v.address).blockers
        }
        WcData::XlmTx { tx, .. } => {
            let v = find_view(st, &pend.account_id)?;
            let me = xlm::parse_account(&v.address)?;
            let mut env = vec![0, 0, 0, 2];
            env.extend_from_slice(tx);
            env.extend_from_slice(&[0, 0, 0, 0]);
            xlm::parse_envelope(&data_encoding::BASE64.encode(&env), &me)?.review.blockers
        }
        WcData::HbarSign { body } => {
            let (hid, _) = hbar_account(st, &find_view(st, &pend.account_id)?).await?.ok_or("Konto Hedera nie istnieje")?;
            hbar::review_body(body, &hid, &|_| None).blockers
        }
        WcData::HbarExec { items, .. } => {
            let (hid, _) = hbar_account(st, &find_view(st, &pend.account_id)?).await?.ok_or("Konto Hedera nie istnieje")?;
            hbar::review_body(&items[0].body, &hid, &|_| None).blockers
        }
        WcData::AdaTx { blockers, .. } => blockers.clone(),
        WcData::XdcTx { tx, .. } => {
            let v = find_view(st, &pend.account_id)?;
            let me = evm::parse_address(&v.address)?;
            let dt = evm::DappTx { to: tx.to, value: tx.value, data: tx.data.clone(), gas: Some(tx.gas) };
            evm::review_tx(&dt, &me, &|_| None).blockers
        }
        _ => vec![],
    };
    if !blockers.is_empty() {
        st.wc.answer(id, Err("Rejected by wallet policy".into()));
        return Err(blockers.join("; "));
    }
    let v = find_view(st, &pend.account_id)?;
    let needs_keys = !matches!(&pend.data, WcData::HbarExec { add_sig: false, .. });
    let k = if needs_keys {
        let (_, p) = open_vault(app, st, password).await?;
        let acc = pend.account_id.clone();
        Some(tauri::async_runtime::spawn_blocking(move || rec_keys(&p, &acc)).await.map_err(|e| e.to_string())??)
    } else {
        None
    };
    let n = st.net.read().await;
    let result: R<Value> = async {
        match pend.data {
            WcData::XlmTx { tx, sigs, submit } => {
                let env = xlm::envelope(&tx, &sigs, xlm_seed(k.as_ref().unwrap(), pend.signer)?.as_slice());
                let b64 = data_encoding::BASE64.encode(&env);
                let caip = format!("{}:{}", xlm::CAIP2, v.address);
                if submit {
                    let h = xlm::submit(&n, &env).await?;
                    Ok(json!({"tx_hash": h, "signedXDR": b64, "status": "success", "successful": true}))
                } else {
                    Ok(json!({"signedXDR": b64, "signerAddress": caip}))
                }
            }
            WcData::XlmMsg { msg } => {
                let sig = xlm::sign_message(xlm_seed(k.as_ref().unwrap(), Use::Main)?.as_slice(), &msg);
                Ok(json!({"signature": data_encoding::BASE64.encode(&sig), "signerAddress": format!("{}:{}", xlm::CAIP2, v.address)}))
            }
            WcData::XrpTx { tx, submit } => {
                let s = xrp::sign_tx(tx, xrp_key(k.as_ref().unwrap(), pend.signer)?)?;
                if submit {
                    xrp::submit(&n, &s.blob).await?;
                }
                Ok(json!({"tx_json": s.tx_json}))
            }
            WcData::HbarSign { body } => {
                let pair = hbar_key(k.as_ref().unwrap(), pend.signer)?.sig_pair(&body)?;
                Ok(json!({"signatureMap": hbar::signature_map_b64(&[pair])}))
            }
            WcData::XdcTx { tx, send } => {
                let (raw, h) = tx.sign(xdc_key(k.as_ref().unwrap())?)?;
                if send {
                    let hash = evm::send_raw(&n, &raw).await?;
                    Ok(json!(hash))
                } else {
                    let _ = h;
                    Ok(json!(format!("0x{}", keys::hex(&raw))))
                }
            }
            WcData::AdaTx { hash, signers, .. } => {
                let wits = ada_witnesses(ada_acct(k.as_ref().unwrap())?, &hash, &signers)?;
                Ok(json!(keys::hex(&ada::witness_set(&wits))))
            }
            WcData::AdaData { addr, payload, role, idx } => {
                let key = ada_acct(k.as_ref().unwrap())?.key(role, idx);
                let (signature, ck) = ada::sign_data(&key, &addr, &payload);
                Ok(json!({"signature": signature, "key": ck}))
            }
            WcData::XdcHash { hash } => {
                let sig = xdc_key(k.as_ref().unwrap())?.sig65(&hash)?;
                Ok(json!(format!("0x{}", keys::hex(&sig))))
            }
            WcData::HbarMsg { msg } => {
                let pair = hbar_key(k.as_ref().unwrap(), pend.signer)?.sig_pair(&msg)?;
                Ok(json!({"signatureMap": hbar::signature_map_b64(&[pair])}))
            }
            WcData::HbarExec { items, add_sig, payer } => {
                // wybierz wariant dla znanego węzła
                let mut chosen = None;
                for it in &items {
                    let bi = hbar::body_info(&it.body)?;
                    let node = bi.node.map(|n| n.num);
                    if node.map(|x| hbar::node_host(x).is_some()).unwrap_or(false) {
                        chosen = Some((it, node.unwrap()));
                        break;
                    }
                }
                let (it, node) = chosen.ok_or("Brak wariantu transakcji dla zaufanego węzła")?;
                let mut pairs: Vec<chains::proto::PW> = it.sig_pairs.iter().map(|p| chains::proto::PW(p.clone())).collect();
                if add_sig {
                    let key = hbar_key(k.as_ref().unwrap(), pend.signer)?;
                    pairs.retain(|p| !p.0.windows(key.public.len()).any(|w| w == key.public.as_slice()));
                    pairs.push(key.sig_pair(&it.body)?);
                }
                let tx = hbar::signed_transaction(&it.body, &pairs);
                let method = hbar::grpc_method(&it.body)?;
                hbar::submit(&n, node, method, &tx).await?;
                let bi = hbar::body_info(&it.body)?;
                let payer = bi.payer.or(payer).ok_or("Brak płatnika")?;
                Ok(json!({
                    "nodeId": format!("0.0.{node}"),
                    "transactionHash": keys::hex(&hbar::tx_hash(&tx)?),
                    "transactionId": hbar::tx_id_string(&payer, bi.valid_start),
                }))
            }
        }
    }
    .await;
    drop(k);
    match result {
        Ok(v) => {
            st.wc.answer(id, Ok(v));
            Ok(())
        }
        Err(e) => {
            st.wc.answer(id, Err(e.chars().take(140).collect()));
            Err(e)
        }
    }
}

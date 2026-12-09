//! WalletConnect v2 (Sign API) – strona portfela, napisana od zera w Rust.
//!
//! * relay: wss://relay.walletconnect.org (JSON-RPC irn_*), autoryzacja JWT
//!   podpisanym kluczem Ed25519 klienta (did:key), Project ID z Reown Cloud,
//! * szyfrowanie wiadomości: ChaCha20-Poly1305, koperta typu 0
//!   (0x00 || nonce12 || szyfrogram) w base64,
//! * klucz sesji: X25519 + HKDF-SHA256, temat = SHA-256(klucz sesji),
//! * przestrzenie nazw i metody (tylko MainNet):
//!   - algorand:wGHE2Pwdvd7S12BL5FaOP20EGYesN73k – `algo_signTxn` (ARC-25),
//!   - stellar:pubnet – `stellar_signXDR`, `stellar_signAndSubmitXDR`, `stellar_signMessage`,
//!   - xrpl:0 – `xrpl_signTransaction`,
//!   - hedera:mainnet – `hedera_signTransaction`, `hedera_signAndExecuteTransaction`,
//!     `hedera_executeTransaction`, `hedera_signMessage`, `hedera_getNodeAddresses`,
//!   - eip155:50 (XDC) – `eth_sendTransaction`, `eth_signTransaction`, `personal_sign`,
//!     `eth_signTypedData_v4`, `wallet_switchEthereumChain` (tylko 0x32).
//! TLS relaya używa tej samej konfiguracji co węzeł (X25519MLKEM768, wbudowane CA).
//! Klucze sesji pozwalają tylko rozmawiać z dAppem – każdy podpis i tak wymaga hasła.

use crate::secure::random_bytes;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use data_encoding::{BASE64, BASE64URL_NOPAD, HEXLOWER};
use futures_util::{SinkExt, StreamExt};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;

pub const RELAY: &str = "wss://relay.walletconnect.org";
pub const CHAIN: &str = "algorand:wGHE2Pwdvd7S12BL5FaOP20EGYesN73k";

/// (przestrzeń nazw, łańcuch MainNet, obsługiwane metody, zdarzenia)
pub const NAMESPACES: &[(&str, &str, &[&str], &[&str])] = &[
    ("algorand", CHAIN, &["algo_signTxn"], &[]),
    ("stellar", "stellar:pubnet", &["stellar_signXDR", "stellar_signAndSubmitXDR", "stellar_signMessage"], &["accountsChanged", "chainChanged"]),
    ("xrpl", "xrpl:0", &["xrpl_signTransaction"], &[]),
    (
        "hedera",
        "hedera:mainnet",
        &["hedera_signTransaction", "hedera_signAndExecuteTransaction", "hedera_executeTransaction", "hedera_signMessage", "hedera_getNodeAddresses"],
        &["chainChanged", "accountsChanged"],
    ),
    (
        "eip155",
        "eip155:50",
        &["eth_sendTransaction", "eth_signTransaction", "personal_sign", "eth_signTypedData_v4", "eth_signTypedData", "wallet_switchEthereumChain"],
        &["chainChanged", "accountsChanged"],
    ),
    (
        "cip34",
        "cip34:1-764824073",
        &[
            "cardano_signTx",
            "cardano_signData",
            "cardano_getBalance",
            "cardano_getUtxos",
            "cardano_getCollateral",
            "cardano_submitTx",
            "cardano_getUsedAddresses",
            "cardano_getUnusedAddresses",
            "cardano_getChangeAddress",
            "cardano_getRewardAddress",
            "cardano_getRewardAddresses",
            "cardano_getNetworkId",
        ],
        &["chainChanged", "accountsChanged"],
    ),
];

/// Metody CIP-30 obsługiwane automatycznie z dostępem do sieci (bez okna potwierdzenia).
pub const ADA_AUTO: &[&str] = &["cardano_getBalance", "cardano_getUtxos", "cardano_getCollateral", "cardano_submitTx"];

fn ns_of(name: &str) -> Option<&'static (&'static str, &'static str, &'static [&'static str], &'static [&'static str])> {
    NAMESPACES.iter().find(|n| n.0 == name)
}

/// Prośba dAppa o jedną przestrzeń nazw (po zawężeniu do tego, co obsługujemy).
#[derive(Clone, Serialize, serde::Deserialize, Debug)]
pub struct NsReq {
    pub ns: String,
    pub chain: String,
    pub methods: Vec<String>,
    pub events: Vec<String>,
    pub required: bool,
}
const FIVE_MIN: u64 = 300;
const MAX_PENDING_PER_SESSION: usize = 16;
const ONE_DAY: u64 = 86400;
const SEVEN_DAYS: u64 = 7 * 86400;
/// Najdłuższe życie sesji z dAppem. Standard WalletConnect to 7 dni; krótsza sesja
/// to krótsze okno, w którym dApp może wysyłać prośby i zna adresy kont.
/// Kanał WC szyfruje klasyczny X25519 – im krócej żyje klucz sesji, tym mniej
/// ruchu da się nagrać pod jednym kluczem.
const SESSION_TTL: u64 = ONE_DAY;

/// Adres relaya. Zmienna BASTION_WC_RELAY działa tylko w buildach debug (testy z lokalnym relayem).
fn relay_url() -> String {
    if cfg!(debug_assertions) {
        if let Ok(u) = std::env::var("BASTION_WC_RELAY") {
            return u;
        }
    }
    RELAY.to_string()
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

// ---------------- kryptografia ----------------

pub fn encrypt(sym: &[u8; 32], plaintext: &[u8], iv: Option<[u8; 12]>) -> String {
    let iv = iv.unwrap_or_else(|| {
        let mut n = [0u8; 12];
        random_bytes(&mut n);
        n
    });
    let c = ChaCha20Poly1305::new(sym.into());
    let sealed = c.encrypt((&iv).into(), plaintext).expect("encrypt");
    let mut out = Vec::with_capacity(1 + 12 + sealed.len());
    out.push(0);
    out.extend_from_slice(&iv);
    out.extend_from_slice(&sealed);
    BASE64.encode(&out)
}

pub fn decrypt(sym: &[u8; 32], b64: &str) -> Result<Vec<u8>, String> {
    let raw = BASE64.decode(b64.as_bytes()).map_err(|_| "wc: base64")?;
    if raw.len() < 1 + 12 + 16 {
        return Err("wc: krótka wiadomość".into());
    }
    let (iv, sealed) = match raw[0] {
        0 => (&raw[1..13], &raw[13..]),
        1 => {
            if raw.len() < 1 + 32 + 12 + 16 {
                return Err("wc: krótka wiadomość".into());
            }
            (&raw[33..45], &raw[45..])
        }
        t => return Err(format!("wc: nieobsługiwany typ koperty {t}")),
    };
    let c = ChaCha20Poly1305::new(sym.into());
    c.decrypt(iv.into(), sealed).map_err(|_| "wc: nie można odszyfrować".into())
}

pub fn derive_sym_key(self_priv: &[u8; 32], peer_pub: &[u8; 32]) -> [u8; 32] {
    let s = x25519_dalek::StaticSecret::from(*self_priv);
    let shared = s.diffie_hellman(&x25519_dalek::PublicKey::from(*peer_pub));
    let hk = hkdf::Hkdf::<Sha256>::new(None, shared.as_bytes());
    let mut out = [0u8; 32];
    hk.expand(&[], &mut out).expect("hkdf");
    out
}

pub fn x25519_public(priv_: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*priv_)).to_bytes()
}

pub fn topic_of(sym: &[u8; 32]) -> String {
    HEXLOWER.encode(&Sha256::digest(sym))
}

/// did:key dla klucza Ed25519 (multicodec 0xed01, base58btc).
pub fn did_key(pk: &[u8; 32]) -> String {
    let mut v = vec![0xed, 0x01];
    v.extend_from_slice(pk);
    format!("did:key:z{}", bs58::encode(v).into_string())
}

/// JWT dla relaya (alg EdDSA) – zgodny z @walletconnect/relay-auth.
pub fn relay_jwt(seed: &[u8; 32], sub: &str, aud: &str, iat: u64, ttl: u64) -> String {
    use ed25519_dalek::Signer;
    let sk = ed25519_dalek::SigningKey::from_bytes(seed);
    let header = json!({"alg": "EdDSA", "typ": "JWT"});
    let payload = json!({"iss": did_key(&sk.verifying_key().to_bytes()), "sub": sub, "aud": aud, "iat": iat, "exp": iat + ttl});
    let data = format!(
        "{}.{}",
        BASE64URL_NOPAD.encode(header.to_string().as_bytes()),
        BASE64URL_NOPAD.encode(payload.to_string().as_bytes())
    );
    let sig = sk.sign(data.as_bytes());
    format!("{data}.{}", BASE64URL_NOPAD.encode(&sig.to_bytes()))
}

// ---------------- stan ----------------

#[derive(Clone, Serialize, serde::Deserialize)]
pub struct Pairing {
    pub topic: String,
    pub sym_key: String,
    pub expiry: u64,
}

#[derive(Clone, Serialize, serde::Deserialize)]
pub struct Session {
    pub topic: String,
    pub sym_key: String,
    pub pairing_topic: String,
    pub peer_name: String,
    pub peer_url: String,
    /// konta: CAIP-10 (np. stellar:pubnet:G…); starsze sesje – sam adres Algorand
    pub accounts: Vec<String>,
    pub expiry: u64,
    #[serde(default)]
    pub namespaces: Vec<NsReq>,
}

#[derive(Clone, Serialize)]
pub struct Proposal {
    pub id: String,
    #[serde(skip)]
    pub rpc_id: Value,
    pub pairing_topic: String,
    #[serde(skip)]
    pub proposer_pub: [u8; 32],
    pub name: String,
    pub url: String,
    pub description: String,
    pub methods: Vec<String>,
    pub events: Vec<String>,
    /// przestrzenie nazw obsługiwane przez Bastion, o które prosi dApp
    pub namespaces: Vec<NsReq>,
    /// dApp wymaga sieci, której Bastion nie obsługuje (albo innej niż MainNet)
    pub unsupported: Option<String>,
    pub received: u64,
}

#[derive(Clone, Serialize)]
pub struct Request {
    pub id: String,
    #[serde(skip)]
    pub rpc_id: Value,
    pub topic: String,
    pub peer_name: String,
    pub peer_url: String,
    pub method: String,
    /// łańcuch CAIP-2 żądania
    pub chain: String,
    #[serde(skip)]
    pub params: Value,
    pub received: u64,
}

#[derive(Default, Serialize, serde::Deserialize)]
struct Persist {
    client_seed: String,
    pairings: Vec<Pairing>,
    sessions: Vec<Session>,
}

pub struct State {
    client_seed: [u8; 32],
    pairings: HashMap<String, Pairing>,
    sessions: HashMap<String, Session>,
    proposals: Vec<Proposal>,
    requests: Vec<Request>,
    pub status: String,
    project_id: String,
}

pub struct Wc {
    file: PathBuf,
    st: Arc<Mutex<State>>,
    tx: Arc<Mutex<Option<mpsc::UnboundedSender<String>>>>,
    seq: Arc<Mutex<u64>>,
}

fn key_of(hex: &str) -> Result<[u8; 32], String> {
    let v = HEXLOWER.decode(hex.to_ascii_lowercase().as_bytes()).map_err(|_| "wc: zły klucz")?;
    v.try_into().map_err(|_| "wc: zły klucz".into())
}

impl Wc {
    pub fn new(dir: &std::path::Path) -> Wc {
        let file = dir.join("walletconnect.json");
        let p: Persist = std::fs::read(&file).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        let client_seed = key_of(&p.client_seed).unwrap_or_else(|_| {
            let mut s = [0u8; 32];
            random_bytes(&mut s);
            s
        });
        let t = now();
        let st = State {
            client_seed,
            pairings: p.pairings.into_iter().filter(|x| x.expiry > t).map(|x| (x.topic.clone(), x)).collect(),
            sessions: p.sessions.into_iter().filter(|x| x.expiry > t).map(|x| (x.topic.clone(), x)).collect(),
            proposals: vec![],
            requests: vec![],
            status: "rozłączony".into(),
            project_id: String::new(),
        };
        let w = Wc {
            file,
            st: Arc::new(Mutex::new(st)),
            tx: Arc::new(Mutex::new(None)),
            seq: Arc::new(Mutex::new(now() * 1000)),
        };
        w.save();
        w
    }

    fn save(&self) {
        let s = self.st.lock().unwrap();
        let p = Persist {
            client_seed: HEXLOWER.encode(&s.client_seed),
            pairings: s.pairings.values().cloned().collect(),
            sessions: s.sessions.values().cloned().collect(),
        };
        drop(s);
        save_file(&self.file, &p);
    }

    fn next_id(&self) -> u64 {
        let mut s = self.seq.lock().unwrap();
        *s += 1;
        *s
    }

    pub fn set_project(&self, id: &str) {
        self.st.lock().unwrap().project_id = id.trim().to_string();
    }

    pub fn status(&self) -> String {
        self.st.lock().unwrap().status.clone()
    }

    /// Uruchamia połączenie z relayem, jeśli jest Project ID i coś do obsługi.
    pub fn ensure(&self) {
        {
            let s = self.st.lock().unwrap();
            if s.project_id.is_empty() || (s.pairings.is_empty() && s.sessions.is_empty()) {
                return;
            }
        }
        let mut tx = self.tx.lock().unwrap();
        if tx.as_ref().map(|t| !t.is_closed()).unwrap_or(false) {
            return;
        }
        let (s, r) = mpsc::unbounded_channel::<String>();
        *tx = Some(s);
        let me = Wc { file: self.file.clone(), st: self.st.clone(), tx: self.tx.clone(), seq: self.seq.clone() };
        tauri::async_runtime::spawn(async move { me.run(r).await });
    }

    fn send(&self, v: Value) {
        if let Some(t) = self.tx.lock().unwrap().as_ref() {
            let _ = t.send(v.to_string());
        }
    }

    fn relay_req(&self, method: &str, params: Value) -> u64 {
        let id = self.next_id();
        self.send(json!({"id": id, "jsonrpc": "2.0", "method": method, "params": params}));
        id
    }

    fn publish(&self, topic: &str, sym: &[u8; 32], payload: &Value, ttl: u64, tag: u32) {
        let msg = encrypt(sym, payload.to_string().as_bytes(), None);
        self.relay_req("irn_publish", json!({"topic": topic, "message": msg, "ttl": ttl, "tag": tag, "prompt": false}));
    }

    fn subscribe_all(&self) {
        let topics: Vec<String> = {
            let s = self.st.lock().unwrap();
            s.pairings.keys().chain(s.sessions.keys()).cloned().collect()
        };
        for t in &topics {
            self.relay_req("irn_subscribe", json!({"topic": t}));
        }
        if !topics.is_empty() {
            self.relay_req("irn_batchFetchMessages", json!({"topics": topics}));
        }
    }

    async fn run(self, mut rx: mpsc::UnboundedReceiver<String>) {
        let mut backoff = 2u64;
        loop {
            let (pid, seed) = {
                let s = self.st.lock().unwrap();
                if s.project_id.is_empty() || (s.pairings.is_empty() && s.sessions.is_empty()) {
                    drop(s);
                    self.set_status("rozłączony");
                    *self.tx.lock().unwrap() = None;
                    return;
                }
                (s.project_id.clone(), s.client_seed)
            };
            self.set_status("łączenie…");
            let mut sub = [0u8; 32];
            random_bytes(&mut sub);
            let relay = relay_url();
            let jwt = relay_jwt(&seed, &HEXLOWER.encode(&sub), &relay, now(), ONE_DAY);
            // ścieżka "/" jest wymagana w linii żądania HTTP (bez niej relay odpowiada 400)
            let base = if relay.ends_with('/') { relay.clone() } else { format!("{relay}/") };
            let url = format!("{base}?auth={jwt}&projectId={pid}&ua=wc-2%2Frust-bastion%2Fandroid-linux%2Fwallet");
            match self.session_loop(&url, &mut rx).await {
                Ok(()) => backoff = 2,
                Err(e) => {
                    self.set_status(&format!("błąd: {e}"));
                }
            }
            tokio::time::sleep(Duration::from_secs(backoff)).await;
            backoff = (backoff * 2).min(60);
        }
    }

    fn set_status(&self, s: &str) {
        self.st.lock().unwrap().status = s.to_string();
    }

    async fn session_loop(&self, url: &str, rx: &mut mpsc::UnboundedReceiver<String>) -> Result<(), String> {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        use tokio_tungstenite::tungstenite::Message;
        let req = url.into_client_request().map_err(|e| e.to_string())?;
        let conn = tokio_tungstenite::Connector::Rustls(Arc::new(crate::net::tls_config()));
        let (ws, _) = tokio::time::timeout(
            Duration::from_secs(20),
            tokio_tungstenite::connect_async_tls_with_config(req, None, false, Some(conn)),
        )
        .await
        .map_err(|_| "przekroczony czas połączenia".to_string())?
        .map_err(|e| short_err(&e.to_string()))?;
        let (mut sink, mut stream) = ws.split();
        self.set_status("połączony");
        self.subscribe_all();
        let mut ping = tokio::time::interval(Duration::from_secs(25));
        loop {
            tokio::select! {
                m = stream.next() => match m {
                    Some(Ok(Message::Text(t))) => self.on_relay(t.as_str()),
                    Some(Ok(Message::Ping(p))) => { let _ = sink.send(Message::Pong(p)).await; }
                    Some(Ok(Message::Close(_))) | None => return Err("relay zamknął połączenie".into()),
                    Some(Err(e)) => return Err(short_err(&e.to_string())),
                    _ => {}
                },
                out = rx.recv() => match out {
                    Some(o) => sink.send(Message::Text(o.into())).await.map_err(|e| short_err(&e.to_string()))?,
                    None => return Ok(()),
                },
                _ = ping.tick() => {
                    sink.send(Message::Ping(Vec::new().into())).await.map_err(|e| short_err(&e.to_string()))?;
                    let empty = { let s = self.st.lock().unwrap(); s.pairings.is_empty() && s.sessions.is_empty() };
                    if empty { return Ok(()); }
                }
            }
        }
    }

    fn on_relay(&self, text: &str) {
        let v: Value = match serde_json::from_str(text) {
            Ok(v) => v,
            Err(_) => return,
        };
        // wiadomość push z relaya
        if v["method"].as_str() == Some("irn_subscription") {
            self.send(json!({"id": v["id"], "jsonrpc": "2.0", "result": true}));
            let d = &v["params"]["data"];
            if let (Some(t), Some(m)) = (d["topic"].as_str(), d["message"].as_str()) {
                self.on_message(t, m);
            }
            return;
        }
        // wynik irn_batchFetchMessages
        if let Some(msgs) = v["result"]["messages"].as_array() {
            for m in msgs {
                if let (Some(t), Some(mm)) = (m["topic"].as_str(), m["message"].as_str()) {
                    self.on_message(t, mm);
                }
            }
        }
    }

    fn sym_for(&self, topic: &str) -> Option<[u8; 32]> {
        let s = self.st.lock().unwrap();
        s.sessions
            .get(topic)
            .map(|x| x.sym_key.clone())
            .or_else(|| s.pairings.get(topic).map(|x| x.sym_key.clone()))
            .and_then(|k| key_of(&k).ok())
    }

    fn on_message(&self, topic: &str, msg: &str) {
        let Some(sym) = self.sym_for(topic) else { return };
        let Ok(pt) = decrypt(&sym, msg) else { return };
        let Ok(v) = serde_json::from_slice::<Value>(&pt) else { return };
        let Some(method) = v["method"].as_str() else { return }; // odpowiedzi dAppa ignorujemy
        let id = v["id"].clone();
        match method {
            "wc_sessionPropose" => self.on_proposal(topic, id, &v["params"]),
            "wc_sessionRequest" => {
                let (name, url) = {
                    let s = self.st.lock().unwrap();
                    match s.sessions.get(topic) {
                        Some(x) => (x.peer_name.clone(), x.peer_url.clone()),
                        None => return,
                    }
                };
                let r = &v["params"]["request"];
                let rm = r["method"].as_str().unwrap_or("").to_string();
                let chain = v["params"]["chainId"].as_str().unwrap_or(if rm == "algo_signTxn" { CHAIN } else { "" }).to_string();
                let allowed = NAMESPACES.iter().any(|(_, c, ms, _)| *c == chain && ms.contains(&rm.as_str()));
                let in_session = {
                    let s = self.st.lock().unwrap();
                    s.sessions.get(topic).map(|x| x.namespaces.is_empty() && chain == CHAIN || x.namespaces.iter().any(|n| n.chain == chain)).unwrap_or(false)
                };
                if !allowed || !in_session {
                    self.respond_error(topic, &sym, id, 5101, "Nieobsługiwana metoda lub sieć", 1109);
                    return;
                }
                if rm == "wallet_switchEthereumChain" {
                    let want = r["params"][0]["chainId"].as_str().unwrap_or("").to_ascii_lowercase();
                    if want == "0x32" {
                        self.publish(topic, &sym, &json!({"id": id, "jsonrpc": "2.0", "result": null}), FIVE_MIN * 3, 1109);
                    } else {
                        self.respond_error(topic, &sym, id, 4902, "Bastion obsługuje tylko XDC MainNet (0x32)", 1109);
                    }
                    return;
                }
                if chain.starts_with("cip34:") && !ADA_AUTO.contains(&rm.as_str()) && rm != "cardano_signTx" && rm != "cardano_signData" {
                    // adresy wynikają z konta udostępnionego w sesji (cip34:…:<stake>-<adres>)
                    let acc = self.session_caip10(topic).into_iter().find(|a| a.starts_with(&format!("{chain}:")));
                    let Some(acc) = acc else {
                        self.respond_error(topic, &sym, id, 5101, "Brak konta Cardano w sesji", 1109);
                        return;
                    };
                    let tail = acc.rsplit(':').next().unwrap_or("");
                    let (stake, base) = tail.split_once('-').unwrap_or(("", ""));
                    let hx = |b: &str| crate::chains::ada::bech32_decode(b).map(|x| HEXLOWER.encode(&x.1)).unwrap_or_default();
                    let result = match rm.as_str() {
                        "cardano_getNetworkId" => json!(1),
                        "cardano_getUsedAddresses" => json!([hx(base)]),
                        "cardano_getUnusedAddresses" => json!([]),
                        "cardano_getChangeAddress" => json!(hx(base)),
                        "cardano_getRewardAddress" => json!(hx(stake)),
                        _ => json!([hx(stake)]),
                    };
                    self.publish(topic, &sym, &json!({"id": id, "jsonrpc": "2.0", "result": result}), FIVE_MIN * 3, 1109);
                    return;
                }
                if rm == "hedera_getNodeAddresses" {
                    let nodes: Vec<String> = crate::chains::hbar::NODES.iter().map(|(_, n)| format!("0.0.{n}")).collect();
                    self.publish(topic, &sym, &json!({"id": id, "jsonrpc": "2.0", "result": {"nodes": nodes}}), FIVE_MIN * 3, 1109);
                    return;
                }
                let mut s = self.st.lock().unwrap();
                if s.requests.iter().any(|q| q.rpc_id == id && q.topic == topic) {
                    return;
                }
                // dApp nie może zalać portfela żądaniami (pamięć, okna jedno po drugim)
                if s.requests.iter().filter(|q| q.topic == topic).count() >= MAX_PENDING_PER_SESSION {
                    drop(s);
                    self.respond_error(topic, &sym, id, 5000, "Zbyt wiele oczekujących żądań", 1109);
                    return;
                }
                s.requests.push(Request {
                    id: format!("{}", self.next_id()),
                    rpc_id: id,
                    topic: topic.into(),
                    peer_name: name,
                    peer_url: url,
                    method: rm,
                    chain,
                    params: r["params"].clone(),
                    received: now(),
                });
            }
            "wc_sessionPing" => self.publish(topic, &sym, &json!({"id": id, "jsonrpc": "2.0", "result": true}), ONE_DAY, 1115),
            "wc_pairingPing" => self.publish(topic, &sym, &json!({"id": id, "jsonrpc": "2.0", "result": true}), 30, 1003),
            "wc_sessionExtend" => {
                if let Some(e) = v["params"]["expiry"].as_u64() {
                    if let Some(x) = self.st.lock().unwrap().sessions.get_mut(topic) {
                        x.expiry = e.min(now() + SESSION_TTL);
                    }
                    self.save();
                }
                self.publish(topic, &sym, &json!({"id": id, "jsonrpc": "2.0", "result": true}), ONE_DAY, 1107);
            }
            "wc_sessionDelete" => {
                self.publish(topic, &sym, &json!({"id": id, "jsonrpc": "2.0", "result": true}), ONE_DAY, 1113);
                self.st.lock().unwrap().sessions.remove(topic);
                self.save();
            }
            "wc_pairingDelete" => {
                self.publish(topic, &sym, &json!({"id": id, "jsonrpc": "2.0", "result": true}), ONE_DAY, 1001);
                self.st.lock().unwrap().pairings.remove(topic);
                self.save();
            }
            "wc_sessionUpdate" => self.publish(topic, &sym, &json!({"id": id, "jsonrpc": "2.0", "result": true}), ONE_DAY, 1105),
            "wc_sessionEvent" => self.publish(topic, &sym, &json!({"id": id, "jsonrpc": "2.0", "result": true}), FIVE_MIN, 1111),
            _ => {}
        }
    }

    fn on_proposal(&self, pairing_topic: &str, rpc_id: Value, p: &Value) {
        let meta = &p["proposer"]["metadata"];
        let Ok(proposer_pub) = key_of(p["proposer"]["publicKey"].as_str().unwrap_or("")) else { return };
        let mut unsupported = None;
        let mut reqs: Vec<NsReq> = vec![];
        for (kind, ns) in [("required", &p["requiredNamespaces"]), ("optional", &p["optionalNamespaces"])] {
            let Some(o) = ns.as_object() else { continue };
            for (key, n) in o {
                let (name, mut chains) = match key.split_once(':') {
                    Some((a, _)) => (a.to_string(), vec![key.clone()]),
                    None => (key.clone(), vec![]),
                };
                if chains.is_empty() {
                    chains = n["chains"].as_array().map(|a| a.iter().filter_map(|c| c.as_str().map(|s| s.to_string())).collect()).unwrap_or_default();
                }
                let Some((nsn, main, ms, evs)) = ns_of(&name) else {
                    if kind == "required" {
                        unsupported = Some(format!("dApp wymaga sieci „{name}”, której Bastion nie obsługuje"));
                    }
                    continue;
                };
                if kind == "required" && chains.iter().any(|c| c != main) {
                    unsupported = Some(format!("dApp wymaga sieci innej niż {main} (MainNet)"));
                }
                if !chains.is_empty() && !chains.iter().any(|c| c == main) {
                    continue; // prosi tylko o testnet itp.
                }
                let mut methods: Vec<String> = n["methods"].as_array().into_iter().flatten().filter_map(|m| m.as_str()).filter(|m| ms.contains(m)).map(|m| m.to_string()).collect();
                if kind == "required" {
                    if let Some(bad) = n["methods"].as_array().into_iter().flatten().filter_map(|m| m.as_str()).find(|m| !ms.contains(m)) {
                        unsupported = Some(format!("dApp wymaga metody „{bad}”, której Bastion nie obsługuje"));
                    }
                }
                if methods.is_empty() {
                    methods = ms.iter().map(|m| m.to_string()).collect();
                }
                let events: Vec<String> = n["events"].as_array().into_iter().flatten().filter_map(|m| m.as_str()).filter(|e| evs.contains(e)).map(|m| m.to_string()).collect();
                match reqs.iter_mut().find(|r| r.ns == *nsn) {
                    Some(r) => {
                        r.required |= kind == "required";
                        for m in methods {
                            if !r.methods.contains(&m) {
                                r.methods.push(m);
                            }
                        }
                        for e in events {
                            if !r.events.contains(&e) {
                                r.events.push(e);
                            }
                        }
                    }
                    None => reqs.push(NsReq { ns: nsn.to_string(), chain: main.to_string(), methods, events, required: kind == "required" }),
                }
            }
        }
        if reqs.is_empty() && unsupported.is_none() {
            unsupported = Some("dApp nie prosi o konto w sieci obsługiwanej przez Bastion".into());
        }
        let methods: Vec<String> = reqs.iter().flat_map(|r| r.methods.clone()).collect();
        let events: Vec<String> = reqs.iter().flat_map(|r| r.events.clone()).collect();
        let mut s = self.st.lock().unwrap();
        if s.proposals.iter().any(|x| x.rpc_id == rpc_id) || s.proposals.len() >= MAX_PENDING_PER_SESSION {
            return;
        }
        s.proposals.push(Proposal {
            id: format!("{}", self.next_id()),
            rpc_id,
            pairing_topic: pairing_topic.into(),
            proposer_pub,
            name: meta["name"].as_str().unwrap_or("dApp").chars().take(60).collect(),
            url: meta["url"].as_str().unwrap_or("").chars().take(120).collect(),
            description: meta["description"].as_str().unwrap_or("").chars().take(200).collect(),
            methods,
            events,
            namespaces: reqs,
            unsupported,
            received: now(),
        });
    }

    fn respond_error(&self, topic: &str, sym: &[u8; 32], id: Value, code: i64, msg: &str, tag: u32) {
        self.publish(topic, sym, &json!({"id": id, "jsonrpc": "2.0", "error": {"code": code, "message": msg}}), FIVE_MIN * 3, tag);
    }

    // ---------------- API dla komend ----------------

    pub fn pair(&self, uri: &str) -> Result<(), String> {
        let uri = uri.trim();
        let rest = uri.strip_prefix("wc:").ok_or("To nie jest link WalletConnect (wc:…)")?;
        let (topic, query) = rest.split_once('@').ok_or("Zły link WalletConnect")?;
        let (ver, q) = query.split_once('?').ok_or("Zły link WalletConnect")?;
        if ver != "2" {
            return Err("Obsługiwany jest tylko WalletConnect v2".into());
        }
        let mut sym = None;
        let mut expiry = now() + FIVE_MIN;
        for kv in q.split('&') {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            match k {
                "symKey" => sym = Some(v.to_string()),
                "expiryTimestamp" => expiry = v.parse().unwrap_or(expiry),
                "relay-protocol" if v != "irn" => return Err("Nieobsługiwany relay".into()),
                _ => {}
            }
        }
        let sym = sym.ok_or("Link nie zawiera klucza")?;
        key_of(&sym)?;
        if topic.len() != 64 || !topic.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("Zły temat parowania".into());
        }
        if self.st.lock().unwrap().project_id.is_empty() {
            return Err("Wpisz WalletConnect Project ID w Ustawieniach".into());
        }
        self.st.lock().unwrap().pairings.insert(
            topic.to_string(),
            // expiryTimestamp pochodzi z linku – bez górnej granicy parowanie żyło dowolnie długo
            Pairing { topic: topic.to_string(), sym_key: sym.to_ascii_lowercase(), expiry: expiry.clamp(now() + FIVE_MIN, now() + ONE_DAY) },
        );
        self.save();
        let running = self.tx.lock().unwrap().as_ref().map(|t| !t.is_closed()).unwrap_or(false);
        if running {
            self.relay_req("irn_subscribe", json!({"topic": topic}));
            self.relay_req("irn_batchFetchMessages", json!({"topics": [topic]}));
        } else {
            self.ensure();
        }
        Ok(())
    }

    pub fn proposals(&self) -> Vec<Proposal> {
        let mut s = self.st.lock().unwrap();
        let t = now();
        s.proposals.retain(|p| t - p.received < FIVE_MIN);
        s.proposals.clone()
    }

    pub fn requests(&self) -> Vec<Request> {
        let mut s = self.st.lock().unwrap();
        let t = now();
        s.requests.retain(|p| t - p.received < FIVE_MIN * 3);
        s.requests.iter().filter(|r| !is_auto(r)).cloned().collect()
    }

    /// Żądania obsługiwane automatycznie (odczyt stanu Cardano) – zdejmowane z kolejki.
    pub fn take_auto(&self) -> Vec<Request> {
        let mut s = self.st.lock().unwrap();
        let (a, rest): (Vec<Request>, Vec<Request>) = s.requests.drain(..).partition(is_auto);
        s.requests = rest;
        a
    }

    /// Odpowiedź na żądanie już zdjęte z kolejki.
    pub fn reply(&self, r: &Request, result: Result<Value, String>) {
        let Some(sym) = self.sym_for(&r.topic) else { return };
        match result {
            Ok(v) => self.publish(&r.topic, &sym, &json!({"id": r.rpc_id, "jsonrpc": "2.0", "result": v}), FIVE_MIN * 3, 1109),
            Err(m) => self.respond_error(&r.topic, &sym, r.rpc_id.clone(), 2, &m.chars().take(140).collect::<String>(), 1109),
        }
    }

    pub fn get_request(&self, id: &str) -> Option<Request> {
        self.st.lock().unwrap().requests.iter().find(|r| r.id == id).cloned()
    }

    pub fn approve(&self, id: &str, accounts: &[String], meta: &Value) -> Result<Session, String> {
        let p = {
            let mut s = self.st.lock().unwrap();
            let i = s.proposals.iter().position(|x| x.id == id).ok_or("Propozycja wygasła")?;
            s.proposals.remove(i)
        };
        if let Some(u) = &p.unsupported {
            return Err(u.clone());
        }
        // przestrzenie nazw z co najmniej jednym udostępnionym kontem
        let mut nss: Vec<NsReq> = vec![];
        let mut ns_json = serde_json::Map::new();
        for r in &p.namespaces {
            let accs: Vec<String> = accounts.iter().filter(|a| a.starts_with(&format!("{}:", r.chain))).cloned().collect();
            if accs.is_empty() {
                if r.required {
                    return Err(format!("dApp wymaga konta w sieci {}", r.chain));
                }
                continue;
            }
            ns_json.insert(r.ns.clone(), json!({"chains": [r.chain], "accounts": accs, "methods": r.methods, "events": r.events}));
            nss.push(r.clone());
        }
        if nss.is_empty() {
            return Err("Wybierz konto w sieci, o którą prosi dApp".into());
        }
        let psym = self.sym_for(&p.pairing_topic).ok_or("Parowanie wygasło")?;
        let mut sk = [0u8; 32];
        random_bytes(&mut sk);
        let pk = x25519_public(&sk);
        let sym = derive_sym_key(&sk, &p.proposer_pub);
        zeroize::Zeroize::zeroize(&mut sk);
        let topic = topic_of(&sym);
        let expiry = now() + SESSION_TTL;
        let session = Session {
            topic: topic.clone(),
            sym_key: HEXLOWER.encode(&sym),
            pairing_topic: p.pairing_topic.clone(),
            peer_name: p.name.clone(),
            peer_url: p.url.clone(),
            accounts: accounts.to_vec(),
            expiry,
            namespaces: nss,
        };
        {
            let mut s = self.st.lock().unwrap();
            s.sessions.insert(topic.clone(), session.clone());
            if let Some(x) = s.pairings.get_mut(&p.pairing_topic) {
                x.expiry = now() + SEVEN_DAYS;
            }
        }
        self.save();
        self.ensure();
        self.relay_req("irn_subscribe", json!({"topic": topic}));
        // 1) odpowiedź na propozycję (temat parowania)
        self.publish(
            &p.pairing_topic,
            &psym,
            &json!({"id": p.rpc_id, "jsonrpc": "2.0", "result": {"relay": {"protocol": "irn"}, "responderPublicKey": HEXLOWER.encode(&pk)}}),
            FIVE_MIN,
            1101,
        );
        // 2) ustalenie sesji (temat sesji)
        let settle = json!({
            "id": self.next_id(), "jsonrpc": "2.0", "method": "wc_sessionSettle",
            "params": {
                "relay": {"protocol": "irn"},
                "namespaces": Value::Object(ns_json),
                "controller": {"publicKey": HEXLOWER.encode(&pk), "metadata": meta},
                "expiry": expiry,
                "pairingTopic": p.pairing_topic,
            }
        });
        self.publish(&topic, &sym, &settle, FIVE_MIN, 1102);
        Ok(session)
    }

    pub fn reject(&self, id: &str) {
        let p = {
            let mut s = self.st.lock().unwrap();
            match s.proposals.iter().position(|x| x.id == id) {
                Some(i) => s.proposals.remove(i),
                None => return,
            }
        };
        if let Some(sym) = self.sym_for(&p.pairing_topic) {
            self.respond_error(&p.pairing_topic, &sym, p.rpc_id, 5000, "User rejected.", 1120);
        }
    }

    /// Odpowiedź na żądanie dAppa (wynik lub odrzucenie) i usunięcie z kolejki.
    pub fn answer(&self, id: &str, result: Result<Value, String>) {
        let r = {
            let mut s = self.st.lock().unwrap();
            match s.requests.iter().position(|x| x.id == id) {
                Some(i) => s.requests.remove(i),
                None => return,
            }
        };
        let Some(sym) = self.sym_for(&r.topic) else { return };
        match result {
            Ok(v) => self.publish(&r.topic, &sym, &json!({"id": r.rpc_id, "jsonrpc": "2.0", "result": v}), FIVE_MIN * 3, 1109),
            Err(m) => self.respond_error(&r.topic, &sym, r.rpc_id, 4001, &m, 1109),
        }
    }

    pub fn sessions(&self) -> Vec<Session> {
        // Wygasłe sesje kończymy jawnie (wc_sessionDelete), żeby dApp nie myślał,
        // że nadal jest połączony.
        let t = now();
        let expired: Vec<String> =
            self.st.lock().unwrap().sessions.values().filter(|x| x.expiry <= t).map(|x| x.topic.clone()).collect();
        for topic in &expired {
            self.disconnect(topic);
        }
        let s = self.st.lock().unwrap();
        let mut v: Vec<Session> = s.sessions.values().cloned().collect();
        v.sort_by(|a, b| a.peer_name.cmp(&b.peer_name));
        v
    }

    pub fn disconnect(&self, topic: &str) {
        if let Some(sym) = self.sym_for(topic) {
            self.publish(
                topic,
                &sym,
                &json!({"id": self.next_id(), "jsonrpc": "2.0", "method": "wc_sessionDelete", "params": {"code": 6000, "message": "User disconnected."}}),
                ONE_DAY,
                1112,
            );
        }
        self.st.lock().unwrap().sessions.remove(topic);
        self.save();
    }

    /// Kończy wszystkie sesje – przy ręcznej blokadzie portfela. Każdy dApp dostaje
    /// wc_sessionDelete, a czekające prośby i propozycje przepadają: po odblokowaniu
    /// trzeba połączyć się od nowa, świadomie.
    pub fn disconnect_all(&self) {
        let topics: Vec<String> = self.st.lock().unwrap().sessions.keys().cloned().collect();
        for topic in &topics {
            self.disconnect(topic);
        }
        let mut s = self.st.lock().unwrap();
        s.requests.clear();
        s.proposals.clear();
    }

    /// Adresy Algorand udostępnione w sesji (bez prefiksu CAIP).
    pub fn session_accounts(&self, topic: &str) -> Vec<String> {
        self.session_caip10(topic).iter().filter_map(|a| a.strip_prefix(&format!("{CHAIN}:")).map(|s| s.to_string())).collect()
    }

    /// Wszystkie konta sesji w zapisie CAIP-10 (starsze sesje miały same adresy Algorand).
    pub fn session_caip10(&self, topic: &str) -> Vec<String> {
        self.st
            .lock()
            .unwrap()
            .sessions
            .get(topic)
            .map(|s| s.accounts.iter().map(|a| if a.contains(':') { a.clone() } else { format!("{CHAIN}:{a}") }).collect())
            .unwrap_or_default()
    }
}

fn is_auto(r: &Request) -> bool {
    r.chain.starts_with("cip34:") && ADA_AUTO.contains(&r.method.as_str())
}

fn short_err(s: &str) -> String {
    s.chars().take(140).collect()
}

fn save_file(path: &std::path::Path, p: &Persist) {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    if let Ok(mut f) = opts.open(&tmp) {
        let _ = f.write_all(&serde_json::to_vec(p).unwrap_or_default());
        let _ = f.sync_all();
        let _ = std::fs::rename(&tmp, path);
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    fn session(topic: &str, expiry: u64) -> Session {
        Session {
            topic: topic.into(),
            sym_key: HEXLOWER.encode(&[5u8; 32]),
            pairing_topic: "p".into(),
            peer_name: "dApp".into(),
            peer_url: "https://example.org".into(),
            accounts: vec![],
            expiry,
            namespaces: vec![],
        }
    }

    /// Wygasłe sesje znikają z listy, a ręczna blokada kończy wszystkie (bez relaya
    /// wiadomości wc_sessionDelete po prostu przepadają – test sprawdza stan).
    #[test]
    fn sessions_expire_and_end_on_lock() {
        let dir = std::env::temp_dir().join(format!("bastion-wc-ttl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let w = Wc::new(&dir);
        {
            let mut s = w.st.lock().unwrap();
            s.sessions.insert("old".into(), session("old", now() - 1));
            s.sessions.insert("a".into(), session("a", now() + SESSION_TTL));
            s.sessions.insert("b".into(), session("b", now() + SESSION_TTL));
        }
        let left: Vec<String> = w.sessions().into_iter().map(|x| x.topic).collect();
        assert_eq!(left.len(), 2);
        assert!(!left.contains(&"old".to_string()));
        w.disconnect_all();
        assert!(w.sessions().is_empty());
        assert!(SESSION_TTL <= ONE_DAY);
        let _ = std::fs::remove_dir_all(&dir);
    }
    /// Wektory do porównania z @walletconnect/utils i relay-auth (tests/xcheck_js/wc.mjs).
    #[test]
    fn export_wc_vectors() {
        let a_priv = [1u8; 32];
        let b_priv = [2u8; 32];
        let b_pub = x25519_public(&b_priv);
        let sym = derive_sym_key(&a_priv, &b_pub);
        assert_eq!(sym, derive_sym_key(&b_priv, &x25519_public(&a_priv)));
        let msg = br#"{"id":1,"jsonrpc":"2.0","method":"wc_sessionPing","params":{}}"#;
        let env = encrypt(&sym, msg, Some([9u8; 12]));
        assert_eq!(decrypt(&sym, &env).unwrap(), msg);
        let seed = [3u8; 32];
        let jwt = relay_jwt(&seed, "abc", RELAY, 1_700_000_000, 86400);
        let v = json!({
            "a_priv": HEXLOWER.encode(&a_priv), "b_pub": HEXLOWER.encode(&b_pub),
            "sym": HEXLOWER.encode(&sym), "topic": topic_of(&sym),
            "env": env, "msg": String::from_utf8_lossy(msg),
            "seed": HEXLOWER.encode(&seed), "jwt": jwt,
        });
        std::fs::write(std::env::temp_dir().join("bastion_wc_vectors.json"), v.to_string()).unwrap();
    }

    /// Pełny test z oficjalnym SDK dAppa (@walletconnect/sign-client) przez lokalny relay:
    ///   node tests/xcheck_js/mock_relay.mjs & node tests/xcheck_js/dapp.mjs &
    ///   BASTION_WC_RELAY=ws://127.0.0.1:8787 cargo test --lib e2e_mock_relay -- --ignored --nocapture
    #[tokio::test(flavor = "multi_thread")]
    #[ignore]
    async fn e2e_mock_relay() {
        let uri_file = std::env::temp_dir().join("bastion_wc_uri.txt");
        let mut uri = String::new();
        for _ in 0..100 {
            if let Ok(u) = std::fs::read_to_string(&uri_file) {
                uri = u.trim().to_string();
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert!(uri.starts_with("wc:"), "brak URI od dAppa");
        let dir = std::env::temp_dir().join(format!("bastion-wc-e2e-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let w = Wc::new(&dir);
        w.set_project("0123456789abcdef0123456789abcdef");
        w.pair(&uri).unwrap();
        let mut props = vec![];
        for _ in 0..100 {
            props = w.proposals();
            if !props.is_empty() { break; }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert_eq!(props.len(), 1, "propozycja nie dotarła; status: {}", w.status());
        println!("propozycja od: {} ({})", props[0].name, props[0].url);
        assert!(props[0].unsupported.is_none());
        let addr = format!("{CHAIN}:U4VQCVV4N47N6UUTYTODGC53XHTEITF32VE6M7W3PXP5U2RQ37YSTHGLZY");
        w.approve(&props[0].id, &[addr], &json!({"name":"Bastion","description":"t","url":"https://x","icons":[]})).unwrap();
        let mut reqs = vec![];
        for _ in 0..150 {
            reqs = w.requests();
            if !reqs.is_empty() { break; }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert_eq!(reqs.len(), 1, "żądanie podpisu nie dotarło");
        assert_eq!(reqs[0].method, "algo_signTxn");
        println!("żądanie: {}", reqs[0].params);
        w.answer(&reqs[0].id, Ok(json!(["U0lHTkVE"])));
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(w.sessions().len(), 1);
        let topic = w.sessions()[0].topic.clone();
        w.disconnect(&topic);
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    /// Jak wyżej, ale dApp prosi o Stellar + XRPL + Hedera (+ EVM, którego nie obsługujemy).
    #[tokio::test(flavor = "multi_thread")]
    #[ignore]
    async fn e2e_mock_relay_multi() {
        let uri_file = std::env::temp_dir().join("bastion_wc_uri_multi.txt");
        let mut uri = String::new();
        for _ in 0..100 {
            if let Ok(u) = std::fs::read_to_string(&uri_file) {
                uri = u;
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let dir = std::env::temp_dir().join(format!("bastion-wc-e2e-m-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let w = Wc::new(&dir);
        w.set_project("0123456789abcdef0123456789abcdef");
        w.pair(uri.trim()).unwrap();
        let mut props = vec![];
        for _ in 0..100 {
            props = w.proposals();
            if !props.is_empty() { break; }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert_eq!(props.len(), 1);
        let p = &props[0];
        assert!(p.unsupported.is_none(), "{:?}", p.unsupported);
        let mut names: Vec<&str> = p.namespaces.iter().map(|n| n.ns.as_str()).collect();
        names.sort();
        assert_eq!(names, vec!["cip34", "eip155", "hedera", "stellar", "xrpl"]);
        let accs = vec![
            "stellar:pubnet:GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6".to_string(),
            "xrpl:0:rGm7WCVp9gb4jZHWTEtGUr4dd74z2XuWhE".to_string(),
            "hedera:mainnet:0.0.4242424".to_string(),
            "eip155:50:0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed".to_string(),
            "cip34:1-764824073:stake1uyqyxekktw8ddqx4pr7sc5v7s798zgf055pqnpzv4xyaydc2h74px-addr1q8z5mpx09p9xjsphdmlu2fyx29g7d6rdqpzpjemjnfu0k8sqgdndvkuw66qd2z8ap3geapu2wysjlfgzpxzye2vf6gmsmu39qn".to_string(),
        ];
        w.approve(&p.id, &accs, &json!({"name":"Bastion","description":"t","url":"https://x","icons":[]})).unwrap();
        let mut seen = vec![];
        for _ in 0..200 {
            for r in w.take_auto() {
                println!("auto {} {}", r.chain, r.method);
                assert_eq!(r.method, "cardano_getBalance");
                seen.push(r.id.clone());
                w.reply(&r, Ok(json!("1a00989680")));
            }
            for r in w.requests() {
                if seen.contains(&r.id) { continue; }
                seen.push(r.id.clone());
                println!("żądanie {} {} {}", r.chain, r.method, r.params);
                match r.method.as_str() {
                    "stellar_signXDR" => { assert_eq!(r.chain, "stellar:pubnet"); w.answer(&r.id, Ok(json!({"signedXDR": "U0lHTkVE", "signerAddress": accs[0]}))); }
                    "xrpl_signTransaction" => { assert_eq!(r.chain, "xrpl:0"); w.answer(&r.id, Ok(json!({"tx_json": {"hash": "AB"}}))); }
                    "personal_sign" => { assert_eq!(r.chain, "eip155:50"); w.answer(&r.id, Ok(json!("0xabcd"))); }
                    "cardano_signTx" => { assert_eq!(r.chain, "cip34:1-764824073"); w.answer(&r.id, Ok(json!("a0"))); }
                    m => panic!("nieoczekiwane żądanie {m}"),
                }
            }
            if seen.len() >= 5 { break; }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert_eq!(seen.len(), 5, "nie dotarły wszystkie żądania");
        tokio::time::sleep(Duration::from_secs(4)).await;
        let topic = w.sessions()[0].topic.clone();
        w.disconnect(&topic);
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

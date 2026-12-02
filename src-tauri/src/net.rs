//! Klient algod/indexer.
//! * rustls + aws-lc-rs: wymiana kluczy hybrydowa X25519MLKEM768 (ML-KEM / FIPS 203)
//!   jako preferowana – ochrona prywatności przed „zbieraj teraz, odszyfruj później”.
//! * Wbudowane korzenie Mozilla (webpki-roots) zamiast magazynu systemowego:
//!   certyfikat CA dodany do systemu (MDM, malware, „user CA” na Androidzie)
//!   NIE pozwala podsłuchać ani podmienić odpowiedzi węzła.
//! * Bez przekierowań, wyłącznie HTTPS (HTTP tylko dla węzła w sieci lokalnej).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;

pub const DEFAULT_ALGOD: &[&str] = &["https://mainnet-api.4160.nodely.dev", "https://mainnet-api.algonode.xyz"];
pub const DEFAULT_INDEXER: &[&str] = &["https://mainnet-idx.4160.nodely.dev", "https://mainnet-idx.algonode.xyz"];

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct NodeSettings {
    #[serde(default)]
    pub algod_url: String,
    #[serde(default)]
    pub algod_token: String,
    #[serde(default)]
    pub indexer_url: String,
    /// WalletConnect (Reown Cloud) Project ID
    #[serde(default)]
    pub wc_project_id: String,
    /// klucz API routera swapów Haystack (pusty = darmowy klucz publiczny)
    #[serde(default)]
    pub swap_api_key: String,
    /// własny serwer Horizon (Stellar) – puste = domyślne publiczne
    #[serde(default)]
    pub horizon_url: String,
    /// własny węzeł rippled JSON-RPC (XRPL)
    #[serde(default)]
    pub xrpl_url: String,
    /// własny Mirror Node (Hedera)
    #[serde(default)]
    pub hedera_mirror_url: String,
    /// własny węzeł JSON-RPC XDC
    #[serde(default)]
    pub xdc_rpc_url: String,
    /// klucz API Etherscan (V2, chainid 50 = XDCScan) – historia XDC; opcjonalny
    #[serde(default)]
    pub xdc_api_key: String,
    /// własny węzeł JSON-RPC IOTA
    #[serde(default)]
    pub iota_rpc_url: String,
    /// własna instancja Koios (Cardano)
    #[serde(default)]
    pub koios_url: String,
    /// klucz API Koios (opcjonalny – wyższe limity)
    #[serde(default)]
    pub koios_api_key: String,
    /// własny węzeł Stellar RPC (Soroban) – mosty CCTP i USDT0
    #[serde(default)]
    pub soroban_rpc_url: String,
}

pub fn validate_url(u: &str) -> Result<(), String> {
    use std::net::IpAddr;
    if u.is_empty() {
        return Ok(());
    }
    // Pełne parsowanie URL zamiast porównywania prefiksów: wcześniej
    // `http://10.0.0.1@evil.example/` (userinfo) albo `http://127.evil.example/`
    // przechodziły jako „sieć lokalna”, czyli ruch bez TLS do dowolnego hosta.
    let url = reqwest::Url::parse(u.trim()).map_err(|_| "Niepoprawny adres węzła".to_string())?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("Adres węzła nie może zawierać nazwy użytkownika ani hasła".into());
    }
    let host = url.host().ok_or("Adres węzła bez hosta")?;
    match url.scheme() {
        "https" => Ok(()),
        "http" => {
            let private = match host {
                url::Host::Domain(d) => d.eq_ignore_ascii_case("localhost"),
                url::Host::Ipv4(ip) => {
                    let ip = IpAddr::V4(ip);
                    ip.is_loopback() || matches!(ip, IpAddr::V4(v) if v.is_private() || v.is_link_local())
                }
                url::Host::Ipv6(ip) => ip.is_loopback() || (ip.segments()[0] & 0xfe00) == 0xfc00,
            };
            if private {
                Ok(())
            } else {
                Err("HTTP dozwolone tylko dla węzła w sieci lokalnej – użyj https://".into())
            }
        }
        _ => Err("Adres węzła musi zaczynać się od https://".into()),
    }
}

pub struct Net {
    client: reqwest::Client,
    pub settings: NodeSettings,
}

pub fn tls_config() -> rustls::ClientConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

/// Lista grup wymiany kluczy w kolejności preferencji (do raportu bezpieczeństwa).
pub fn kx_groups() -> Vec<String> {
    rustls::crypto::aws_lc_rs::default_provider()
        .kx_groups
        .iter()
        .map(|g| format!("{:?}", g.name()))
        .collect()
}

impl Net {
    pub fn new(settings: NodeSettings) -> Self {
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(tls_config())
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(20))
            .connect_timeout(Duration::from_secs(10))
            .user_agent("bastion-wallet")
            .build()
            .expect("http client");
        Net { client, settings }
    }

    fn algod_bases(&self) -> Vec<String> {
        if !self.settings.algod_url.is_empty() {
            vec![self.settings.algod_url.trim_end_matches('/').to_string()]
        } else {
            DEFAULT_ALGOD.iter().map(|s| s.to_string()).collect()
        }
    }
    fn indexer_bases(&self) -> Vec<String> {
        if !self.settings.indexer_url.is_empty() {
            vec![self.settings.indexer_url.trim_end_matches('/').to_string()]
        } else {
            DEFAULT_INDEXER.iter().map(|s| s.to_string()).collect()
        }
    }

    async fn get_json(&self, bases: Vec<String>, path: &str, token: bool) -> Result<Value, String> {
        let mut last = String::from("Brak połączenia z siecią Algorand");
        for b in bases {
            let mut rq = self.client.get(format!("{b}{path}"));
            if token && !self.settings.algod_token.is_empty() {
                rq = rq.header("X-Algo-API-Token", &self.settings.algod_token);
            }
            match rq.send().await {
                Ok(r) => {
                    let st = r.status();
                    let body: Value = r.json().await.unwrap_or(Value::Null);
                    if st.is_success() {
                        return Ok(body);
                    }
                    if st.as_u16() == 404 {
                        return Err(format!("404:{}", body["message"].as_str().unwrap_or("")));
                    }
                    last = format!("Węzeł zwrócił {st}: {}", body["message"].as_str().unwrap_or(""));
                }
                Err(e) => last = describe(e),
            }
        }
        Err(last)
    }

    pub async fn algod(&self, path: &str) -> Result<Value, String> {
        self.get_json(self.algod_bases(), path, true).await
    }
    pub async fn indexer(&self, path: &str) -> Result<Value, String> {
        self.get_json(self.indexer_bases(), path, false).await
    }

    /// POST do algod (np. simulate) – odpowiedź JSON.
    pub async fn algod_post(&self, path: &str, body: Vec<u8>, ctype: &str) -> Result<Value, String> {
        let mut last = String::from("Brak połączenia z siecią Algorand");
        for b in self.algod_bases() {
            let mut rq = self.client.post(format!("{b}{path}")).header("Content-Type", ctype).body(body.clone());
            if !self.settings.algod_token.is_empty() {
                rq = rq.header("X-Algo-API-Token", &self.settings.algod_token);
            }
            match rq.send().await {
                Ok(r) => {
                    let st = r.status();
                    let v: Value = r.json().await.unwrap_or(Value::Null);
                    if st.is_success() {
                        return Ok(v);
                    }
                    return Err(format!("Węzeł zwrócił {st}: {}", v["message"].as_str().unwrap_or("")));
                }
                Err(e) => last = describe(e),
            }
        }
        Err(last)
    }

    /// Zapytanie do zewnętrznego API (router swapów) – wyłącznie HTTPS.
    pub async fn api(&self, method: &str, url: &str, headers: &[(&str, &str)], body: Option<Value>) -> Result<Value, String> {
        if !url.starts_with("https://") {
            return Err("Tylko HTTPS".into());
        }
        let mut rq = if method == "POST" { self.client.post(url) } else { self.client.get(url) };
        for (k, v) in headers {
            rq = rq.header(*k, *v);
        }
        if let Some(b) = body {
            rq = rq.json(&b);
        }
        let r = rq.send().await.map_err(describe)?;
        let st = r.status();
        let text = r.text().await.map_err(describe)?;
        if !st.is_success() {
            let msg = serde_json::from_str::<Value>(&text)
                .ok()
                .and_then(|v| v["error"].as_str().or(v["message"].as_str()).map(|s| s.to_string()))
                .unwrap_or_else(|| text.chars().take(160).collect());
            return Err(format!("Usługa zwróciła {st}: {msg}"));
        }
        serde_json::from_str(&text).map_err(|_| "Niepoprawna odpowiedź usługi".to_string())
    }

    pub async fn submit(&self, raw: Vec<u8>) -> Result<String, String> {
        let mut last = String::new();
        for b in self.algod_bases() {
            let mut rq = self
                .client
                .post(format!("{b}/v2/transactions"))
                .header("Content-Type", "application/x-binary")
                .body(raw.clone());
            if !self.settings.algod_token.is_empty() {
                rq = rq.header("X-Algo-API-Token", &self.settings.algod_token);
            }
            match rq.send().await {
                Ok(r) => {
                    let st = r.status();
                    let body: Value = r.json().await.unwrap_or(Value::Null);
                    if st.is_success() {
                        return Ok(body["txId"].as_str().unwrap_or("").to_string());
                    }
                    // błąd walidacji transakcji – nie ponawiaj na innym węźle
                    return Err(format!("Sieć odrzuciła transakcję: {}", body["message"].as_str().unwrap_or("")));
                }
                Err(e) => last = describe(e),
            }
        }
        Err(last)
    }
}

impl Net {
    /// Surowe zapytanie HTTP do węzła innej sieci (Horizon, rippled, Mirror Node, gRPC-web).
    /// Wyłącznie HTTPS (HTTP tylko dla adresów w sieci lokalnej – walidowane w ustawieniach).
    pub async fn http(&self, method: &str, url: &str, headers: &[(&str, &str)], body: Option<Vec<u8>>) -> Result<(u16, Vec<u8>), String> {
        let (s, b, _) = self.http_full(method, url, headers, body).await?;
        Ok((s, b))
    }

    /// Jak `http`, ale zwraca też nagłówki (potrzebne dla gRPC-web: grpc-status).
    pub async fn http_full(&self, method: &str, url: &str, headers: &[(&str, &str)], body: Option<Vec<u8>>) -> Result<(u16, Vec<u8>, Vec<(String, String)>), String> {
        if !(url.starts_with("https://") || (url.starts_with("http://") && validate_url(url).is_ok())) {
            return Err("Tylko HTTPS".into());
        }
        let mut rq = match method {
            "POST" => self.client.post(url),
            _ => self.client.get(url),
        };
        for (k, v) in headers {
            rq = rq.header(*k, *v);
        }
        if let Some(b) = body {
            rq = rq.body(b);
        }
        let r = rq.send().await.map_err(describe_any)?;
        let st = r.status().as_u16();
        let hdr: Vec<(String, String)> = r
            .headers()
            .iter()
            .filter(|(k, _)| k.as_str().starts_with("grpc-"))
            .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
            .collect();
        if r.content_length().unwrap_or(0) > 8 * 1024 * 1024 {
            return Err("Zbyt duża odpowiedź węzła".into());
        }
        let b = r.bytes().await.map_err(describe_any)?;
        if b.len() > 8 * 1024 * 1024 {
            return Err("Zbyt duża odpowiedź węzła".into());
        }
        Ok((st, b.to_vec(), hdr))
    }
}

fn describe_any(e: reqwest::Error) -> String {
    if e.is_timeout() {
        "Węzeł sieci nie odpowiada (przekroczony czas)".into()
    } else if e.is_connect() {
        "Brak połączenia z węzłem sieci – sprawdź internet".into()
    } else {
        let s = e.without_url().to_string();
        format!("Błąd sieci: {}", s.chars().take(120).collect::<String>())
    }
}

fn describe(e: reqwest::Error) -> String {
    if e.is_timeout() {
        "Węzeł Algorand nie odpowiada (przekroczony czas)".into()
    } else if e.is_connect() {
        "Brak połączenia z węzłem Algorand – sprawdź internet".into()
    } else {
        // bez URL-a (zawiera adres konta) w komunikacie
        let s = e.without_url().to_string();
        format!("Błąd sieci: {}", s.chars().take(120).collect::<String>())
    }
}

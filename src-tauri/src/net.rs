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
}

pub fn validate_url(u: &str) -> Result<(), String> {
    if u.is_empty() {
        return Ok(());
    }
    let lower = u.to_ascii_lowercase();
    if lower.starts_with("https://") {
        return Ok(());
    }
    if let Some(rest) = lower.strip_prefix("http://") {
        let host = rest.split(['/', ':']).next().unwrap_or("");
        let private = host == "localhost"
            || host.starts_with("127.")
            || host.starts_with("10.")
            || host.starts_with("192.168.")
            || (host.starts_with("172.")
                && host.split('.').nth(1).and_then(|o| o.parse::<u8>().ok()).map(|o| (16..=31).contains(&o)).unwrap_or(false));
        if private {
            return Ok(());
        }
        return Err("HTTP dozwolone tylko dla węzła w sieci lokalnej – użyj https://".into());
    }
    Err("Adres węzła musi zaczynać się od https://".into())
}

pub struct Net {
    client: reqwest::Client,
    pub settings: NodeSettings,
}

fn tls_config() -> rustls::ClientConfig {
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

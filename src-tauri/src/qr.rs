//! Skanowanie kodów QR aparatem.
//!
//! * Obraz z kamery pokazuje WebView (getUserMedia), ale dostęp do kamery jest
//!   przyznawany TYLKO przez krótką chwilę po kliknięciu „Skanuj” (`qr_arm`) –
//!   obsługę uprawnień ustawia `run()` (on_permission_request). Mikrofon,
//!   lokalizacja, powiadomienia i przechwytywanie ekranu są zawsze odrzucane.
//! * Klatki (skala szarości) dekoduje rdzeń – `rqrr`, czysty Rust, bez usług
//!   Google i bez wysyłania obrazu gdziekolwiek.
//! * Treść kodu klasyfikuje i weryfikuje rdzeń: link WalletConnect albo adres
//!   (z URI płatności: ARC-26, SEP-7, EIP-681, CIP-13, XRPL `dt`). Kwota z kodu
//!   jest tylko podpowiedzią – użytkownik zawsze widzi i zatwierdza transakcję.

use serde::Serialize;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Jak długo po kliknięciu „Skanuj” WebView może uzyskać dostęp do kamery.
const ARM_WINDOW: Duration = Duration::from_secs(90);
const MAX_SIDE: usize = 1920;
const MAX_TEXT: usize = 4096;

static ARMED_UNTIL: Mutex<Option<Instant>> = Mutex::new(None);

pub fn arm() {
    *ARMED_UNTIL.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now() + ARM_WINDOW);
}

pub fn disarm() {
    *ARMED_UNTIL.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// Czy kamera może być teraz udostępniona WebView.
pub fn camera_allowed() -> bool {
    ARMED_UNTIL.lock().unwrap_or_else(|e| e.into_inner()).map(|t| Instant::now() < t).unwrap_or(false)
}

/// Decyzja dla prośby WebView o uprawnienie.
pub fn permission(kind: &tauri::webview::PermissionKind) -> tauri::webview::PermissionResponse {
    use tauri::webview::{PermissionKind as K, PermissionResponse as P};
    match kind {
        K::Camera if camera_allowed() => P::Allow,
        K::Camera | K::Microphone | K::DisplayCapture | K::Geolocation | K::Notifications => P::Deny,
        // pozostałe (np. schowek) – zachowanie domyślne, jak dotąd
        _ => P::Default,
    }
}

/// Bajty klatki z ciała wywołania IPC. Interfejs wysyła base64 (JSON string), bo na Androidzie
/// IPC Tauri idzie przez postMessage – WebView nie udostępnia treści zapytań POST własnego
/// protokołu – a Uint8Array zamieniłby się w tablicę liczb. Surowe bajty też są przyjmowane.
pub fn frame_bytes(body: &tauri::ipc::InvokeBody) -> Result<std::borrow::Cow<'_, [u8]>, String> {
    use std::borrow::Cow;
    let bad = || "Nieprawidłowa klatka obrazu".to_string();
    match body {
        tauri::ipc::InvokeBody::Raw(px) => Ok(Cow::Borrowed(px)),
        tauri::ipc::InvokeBody::Json(serde_json::Value::String(b64)) if b64.len() <= MAX_SIDE * MAX_SIDE / 3 * 4 + 4 => {
            data_encoding::BASE64.decode(b64.as_bytes()).map(Cow::Owned).map_err(|_| bad())
        }
        _ => Err(bad()),
    }
}

/// Dekoduje kod QR z klatki w skali szarości (1 bajt na piksel, wiersz po wierszu).
pub fn decode_gray(w: usize, h: usize, px: &[u8]) -> Result<Option<String>, String> {
    if w < 32 || h < 32 || w > MAX_SIDE || h > MAX_SIDE || w.checked_mul(h) != Some(px.len()) {
        return Err("Nieprawidłowa klatka obrazu".into());
    }
    let mut img = rqrr::PreparedImage::prepare_from_greyscale(w, h, |x, y| px[y * w + x]);
    for g in img.detect_grids() {
        if let Ok((_, text)) = g.decode() {
            if !text.is_empty() && text.len() <= MAX_TEXT {
                return Ok(Some(text));
            }
        }
    }
    Ok(None)
}

#[derive(Serialize, Debug, PartialEq, Default)]
pub struct Scanned {
    /// "wc" | "address"
    pub kind: String,
    /// link WalletConnect (kind = "wc")
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    /// sieć adresu: algo | xlm | xrp | hbar | xdc | iota | ada
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// kwota w jednostkach wyświetlanych (np. "12.5"), tylko gdy jednoznaczna
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amount: Option<String>,
    /// memo / tag docelowy
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memo: Option<String>,
    /// uwagi dla użytkownika (np. pominięta kwota tokena)
    pub notes: Vec<String>,
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                let hx = |c: u8| (c as char).to_digit(16);
                match (hx(b[i + 1]), hx(b[i + 2])) {
                    (Some(a), Some(c)) => {
                        out.push((a * 16 + c) as u8);
                        i += 3;
                        continue;
                    }
                    _ => out.push(b'%'),
                }
            }
            b'+' => out.push(b' '),
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `a?b=c&d=e` -> ("a", [(b,c),(d,e)])
fn split_query(s: &str) -> (&str, Vec<(String, String)>) {
    match s.split_once('?') {
        None => (s, vec![]),
        Some((p, q)) => (
            p,
            q.split('&')
                .filter(|kv| !kv.is_empty())
                .map(|kv| {
                    let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
                    (pct_decode(k).to_ascii_lowercase(), pct_decode(v))
                })
                .collect(),
        ),
    }
}

fn param<'a>(q: &'a [(String, String)], k: &str) -> Option<&'a str> {
    q.iter().find(|(kk, _)| kk == k).map(|(_, v)| v.as_str()).filter(|v| !v.is_empty())
}

fn is_decimal(s: &str) -> bool {
    let (i, f) = s.split_once('.').unwrap_or((s, ""));
    !s.is_empty() && s.len() <= 40 && i.chars().all(|c| c.is_ascii_digit()) && f.chars().all(|c| c.is_ascii_digit()) && !(i.is_empty() && f.is_empty())
}

/// Jednostki bazowe (liczba całkowita) -> tekst dziesiętny.
fn base_units(v: &str, dec: u32) -> Option<String> {
    if v.is_empty() || v.len() > 39 || !v.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let n: u128 = v.parse().ok()?;
    Some(crate::chains::fmt_units(n, dec))
}

/// Wartość EIP-681 (`1e18`, `2.5e18` albo liczba całkowita) -> jednostki bazowe.
fn eip681_number(v: &str) -> Option<u128> {
    let v = v.trim();
    if let Some((m, e)) = v.split_once(['e', 'E']) {
        let e: u32 = e.parse().ok().filter(|e| *e <= 38)?;
        let (i, f) = m.split_once('.').unwrap_or((m, ""));
        if !is_decimal(m) || f.len() as u32 > e {
            return None;
        }
        let digits = format!("{i}{f}{}", "0".repeat((e - f.len() as u32) as usize));
        digits.trim_start_matches('0').parse::<u128>().ok().or(Some(0))
    } else {
        v.parse().ok()
    }
}

fn validate(chain: &str, addr: &str) -> Result<String, String> {
    if chain == "algo" {
        crate::algo::address::decode(addr.trim()).map(|a| crate::algo::address::encode(&a))
    } else {
        crate::multichain::chain_validate(chain.into(), addr.into())
    }
}

const CHAINS: [&str; 7] = ["algo", "xlm", "xrp", "hbar", "xdc", "iota", "ada"];

fn net_name(c: &str) -> &'static str {
    match c {
        "algo" => "Algorand",
        "xlm" => "Stellar",
        "xrp" => "XRP Ledger",
        "hbar" => "Hedera",
        "xdc" => "XDC",
        "iota" => "IOTA",
        "ada" => "Cardano",
        _ => "?",
    }
}

/// Rozpoznaje treść zeskanowanego kodu. `want` – sieć formularza wysyłki
/// (None: ekran dAppów, oczekiwany link WalletConnect).
pub fn classify(raw: &str, want: Option<&str>) -> Result<Scanned, String> {
    let t = raw.trim();
    if t.is_empty() || t.len() > MAX_TEXT || t.chars().any(|c| c.is_control()) {
        return Err("Kod QR nie zawiera poprawnych danych".into());
    }
    // --- WalletConnect: wc:… albo link z parametrem uri=wc:…
    let wc = if t.starts_with("wc:") {
        Some(t.to_string())
    } else if t.contains("uri=wc") || t.contains("uri=wc%3A") || t.contains("uri=wc%3a") {
        split_query(t).1.into_iter().find(|(k, v)| k == "uri" && v.starts_with("wc:")).map(|(_, v)| v)
    } else {
        None
    };
    if let Some(u) = wc {
        if want.is_some() {
            return Err("To kod WalletConnect – zeskanuj go w zakładce dAppy".into());
        }
        if !u.contains("@2?") || !u.contains("symKey=") {
            return Err("Obsługiwany jest tylko WalletConnect v2".into());
        }
        return Ok(Scanned { kind: "wc".into(), uri: Some(u), ..Default::default() });
    }
    let Some(want) = want else {
        return Err("To nie jest kod WalletConnect (wc:…)".into());
    };
    if !CHAINS.contains(&want) {
        return Err("Nieznana sieć".into());
    }
    let mut s = Scanned { kind: "address".into(), ..Default::default() };
    let lower = t.to_ascii_lowercase();
    // --- schematy URI płatności: (sieć, adres, kwota)
    let (chain_hint, addr): (Option<&str>, String) = if let Some(r) = strip_ci(t, &["algorand://", "algorand:"]) {
        // ARC-26: kwota w jednostkach bazowych; dla tokenów (asset) nie znamy miejsc po przecinku
        let (a, q) = split_query(r);
        match param(&q, "asset") {
            Some(_) => s.notes.push("Kod wskazuje token Algorand – wybierz go ręcznie i wpisz kwotę".into()),
            None => s.amount = param(&q, "amount").and_then(|v| base_units(v, 6)),
        }
        if param(&q, "note").or(param(&q, "xnote")).is_some() {
            s.notes.push("Kod zawierał notatkę – Bastion jej nie dołącza".into());
        }
        (Some("algo"), a.trim_end_matches('/').to_string())
    } else if lower.starts_with("web+stellar:") {
        let r = &t["web+stellar:".len()..];
        let (op, q) = split_query(r);
        if !op.eq_ignore_ascii_case("pay") {
            return Err("Kod Stellar zawiera transakcję do podpisu (SEP-7 tx) – Bastion przyjmuje tylko płatności".into());
        }
        s.amount = param(&q, "amount").filter(|v| is_decimal(v)).map(|v| v.to_string());
        if let Some(code) = param(&q, "asset_code") {
            s.notes.push(format!("Kod dotyczy tokenu {code} – wybierz go ręcznie"));
            s.amount = None;
        }
        if let Some(m) = param(&q, "memo") {
            match param(&q, "memo_type").map(|x| x.to_ascii_uppercase()).as_deref() {
                None | Some("MEMO_TEXT") | Some("MEMO_ID") => s.memo = Some(m.chars().take(28).collect()),
                _ => s.notes.push("Kod zawiera memo typu hash – wpisz je ręcznie, jeśli jest wymagane".into()),
            }
        }
        (Some("xlm"), param(&q, "destination").unwrap_or("").to_string())
    } else if let Some(r) = strip_ci(t, &["ethereum:", "xdc:"]) {
        // EIP-681: ethereum:<adres>[@chainId][/funkcja]?…
        let (head, q) = split_query(r);
        let head = head.strip_prefix("pay-").unwrap_or(head);
        let (target, func) = head.split_once('/').unwrap_or((head, ""));
        let (target, chain_id) = target.split_once('@').unwrap_or((target, "50"));
        if chain_id != "50" && chain_id != "0x32" {
            return Err(format!("Kod dotyczy innej sieci EVM (chainId {chain_id}) – Bastion obsługuje tylko XDC (50)"));
        }
        if func.eq_ignore_ascii_case("transfer") {
            s.notes.push("Kod dotyczy przelewu tokenu XRC-20 – wybierz token ręcznie i wpisz kwotę".into());
            (Some("xdc"), param(&q, "address").unwrap_or("").to_string())
        } else if !func.is_empty() {
            return Err("Kod zawiera wywołanie kontraktu – Bastion przyjmuje tylko płatności".into());
        } else {
            s.amount = param(&q, "value").and_then(eip681_number).map(|v| crate::chains::fmt_units(v, 18));
            (Some("xdc"), target.to_string())
        }
    } else if lower.starts_with("web+cardano:") {
        let (a, q) = split_query(&t["web+cardano:".len()..]);
        s.amount = param(&q, "amount").filter(|v| is_decimal(v)).map(|v| v.to_string());
        (Some("ada"), a.trim_start_matches("//").to_string())
    } else if let Some(r) = strip_ci(t, &["iota:"]) {
        (Some("iota"), split_query(r).0.to_string())
    } else if let Some(r) = strip_ci(t, &["hedera:", "hbar:"]) {
        let (a, q) = split_query(r);
        s.amount = param(&q, "amount").filter(|v| is_decimal(v)).map(|v| v.to_string());
        s.memo = param(&q, "memo").map(|m| m.chars().take(100).collect());
        (Some("hbar"), a.to_string())
    } else if let Some(r) = strip_ci(t, &["xrpl:", "ripple:"]).or_else(|| if t.starts_with('r') && t.contains("?dt=") { Some(t) } else { None }) {
        let (a, q) = split_query(r);
        s.amount = param(&q, "amount").filter(|v| is_decimal(v)).map(|v| v.to_string());
        if let Some(dt) = param(&q, "dt").or(param(&q, "tag")) {
            if dt.chars().all(|c| c.is_ascii_digit()) && dt.parse::<u32>().is_ok() {
                s.memo = Some(dt.to_string());
            } else {
                return Err("Kod zawiera niepoprawny tag docelowy".into());
            }
        }
        (Some("xrp"), a.to_string())
    } else if t.contains("://") || (t.contains(':') && !t.starts_with("0.0.")) {
        return Err("Nieobsługiwany rodzaj kodu QR (to nie jest adres ani link WalletConnect)".into());
    } else {
        (None, t.to_string())
    };
    let addr = addr.trim().to_string();
    if addr.is_empty() {
        return Err("Kod nie zawiera adresu odbiorcy".into());
    }
    if let Some(c) = chain_hint {
        if c != want {
            return Err(format!("To adres sieci {} – otwórz wysyłkę w tej sieci", net_name(c)));
        }
    }
    match validate(want, &addr) {
        Ok(norm) => {
            s.chain = Some(want.into());
            s.address = Some(if want == "xlm" || want == "xrp" { addr } else { norm });
            Ok(s)
        }
        Err(e) => {
            // podpowiedź: adres innej sieci
            if chain_hint.is_none() {
                if let Some(other) = CHAINS.iter().find(|c| **c != want && validate(c, &addr).is_ok()) {
                    return Err(format!("To adres sieci {} – otwórz wysyłkę w tej sieci", net_name(other)));
                }
            }
            Err(e)
        }
    }
}

fn strip_ci<'a>(t: &'a str, prefixes: &[&str]) -> Option<&'a str> {
    prefixes.iter().find(|p| t.len() >= p.len() && t[..p.len()].eq_ignore_ascii_case(p)).map(|p| &t[p.len()..])
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALGO: &str = "U4VQCVV4N47N6UUTYTODGC53XHTEITF32VE6M7W3PXP5U2RQ37YSTHGLZY";
    const XLM: &str = "GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6";
    const XRP: &str = "rHsMGQEkVNJmpGWs8XUBoTBiAAbwxZN5v3";
    const XDC0X: &str = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";

    #[test]
    fn walletconnect() {
        let u = "wc:7f6e504bfad60b485450578e05678ed3e8e8c4751d3c6160be17160d63ec90f9@2?relay-protocol=irn&symKey=587d5484ce2a2a6ee3ba1962fdd7e8588e06200c46823bd18fbd67def96ad303";
        assert_eq!(classify(u, None).unwrap().uri.as_deref(), Some(u));
        let deep = format!("https://example.app/wc?uri={}", u.replace(':', "%3A").replace('@', "%40").replace('?', "%3F").replace('=', "%3D").replace('&', "%26"));
        assert_eq!(classify(&deep, None).unwrap().uri.as_deref(), Some(u));
        assert!(classify(u, Some("algo")).is_err());
        assert!(classify(ALGO, None).is_err());
        assert!(classify("wc:abc@1?bridge=x&key=y", None).is_err());
    }

    #[test]
    fn algorand_arc26() {
        let s = classify(&format!("algorand://{ALGO}?amount=1500000"), Some("algo")).unwrap();
        assert_eq!((s.address.as_deref(), s.amount.as_deref()), (Some(ALGO), Some("1.5")));
        let s = classify(&format!("algorand://{ALGO}?amount=10&asset=31566704"), Some("algo")).unwrap();
        assert_eq!(s.amount, None);
        assert_eq!(classify(ALGO, Some("algo")).unwrap().address.as_deref(), Some(ALGO));
        // adres innej sieci w formularzu Algorand
        assert!(classify(XLM, Some("algo")).unwrap_err().contains("Stellar"));
        assert!(classify(&format!("algorand://{ALGO}"), Some("xlm")).unwrap_err().contains("Algorand"));
    }

    #[test]
    fn stellar_sep7() {
        let s = classify(&format!("web+stellar:pay?destination={XLM}&amount=12.5&memo=hello%20x&memo_type=MEMO_TEXT"), Some("xlm")).unwrap();
        assert_eq!((s.amount.as_deref(), s.memo.as_deref()), (Some("12.5"), Some("hello x")));
        assert!(classify("web+stellar:tx?xdr=AAAA", Some("xlm")).is_err());
        let s = classify(&format!("web+stellar:pay?destination={XLM}&amount=3&asset_code=USDC&asset_issuer=GA5Z"), Some("xlm")).unwrap();
        assert_eq!(s.amount, None);
    }

    #[test]
    fn xrpl_tag_and_xdc_eip681() {
        let s = classify(&format!("{XRP}?dt=123456"), Some("xrp")).unwrap();
        assert_eq!(s.memo.as_deref(), Some("123456"));
        assert!(classify(&format!("{XRP}?dt=12x"), Some("xrp")).is_err());
        let s = classify(&format!("ethereum:{XDC0X}@50?value=2.5e18"), Some("xdc")).unwrap();
        assert_eq!(s.amount.as_deref(), Some("2.5"));
        assert!(s.address.unwrap().starts_with("xdc"));
        assert!(classify(&format!("ethereum:{XDC0X}@1?value=1"), Some("xdc")).unwrap_err().contains("chainId 1"));
        assert!(classify(&format!("ethereum:{XDC0X}@50/approve?address={XDC0X}"), Some("xdc")).is_err());
    }

    #[test]
    fn junk_is_rejected() {
        assert!(classify("https://evil.example/login", Some("algo")).is_err());
        assert!(classify("hello\u{7}", Some("algo")).is_err());
        assert!(classify(&"A".repeat(5000), None).is_err());
    }

    /// Klatka z prawdziwej ścieżki WebView (getUserMedia -> canvas -> skala szarości),
    /// zapisana jako PGM przez test przeglądarkowy: BASTION_QR_PGM=/ścieżka cargo test -- --ignored
    #[test]
    #[ignore]
    fn decode_pgm_from_webview() {
        let path = std::env::var("BASTION_QR_PGM").expect("BASTION_QR_PGM");
        let raw = std::fs::read(path).unwrap();
        let hdr: Vec<&[u8]> = raw.splitn(4, |b| *b == b'\n').collect();
        let wh: Vec<usize> = std::str::from_utf8(hdr[1]).unwrap().split(' ').map(|x| x.parse().unwrap()).collect();
        let text = decode_gray(wh[0], wh[1], hdr[3]).unwrap().expect("brak kodu QR w klatce");
        println!("ZDEKODOWANO: {text}");
        if let Ok(want) = std::env::var("BASTION_QR_EXPECT") {
            assert_eq!(text, want);
            assert_eq!(classify(&text, None).unwrap().uri.as_deref(), Some(want.as_str()));
            return;
        }
        let r = classify(&text, Some("xlm")).unwrap();
        println!("ROZPOZNANO: {:?}", r);
        assert_eq!(r.amount.as_deref(), Some("7.25"));
    }

    #[test]
    fn eip681_numbers() {
        assert_eq!(eip681_number("1e18"), Some(1_000_000_000_000_000_000));
        assert_eq!(eip681_number("0.5e3"), Some(500));
        assert_eq!(eip681_number("1.234e2"), None);
        assert_eq!(eip681_number("1e99"), None);
    }

    #[test]
    fn decode_frame_roundtrip() {
        // kod wygenerowany przez crate qrcode (ten sam, którym Bastion rysuje QR adresu)
        let code = qrcode::QrCode::new(ALGO.as_bytes()).unwrap();
        let w = code.width();
        let scale = 6;
        let side = (w + 8) * scale;
        let mut px = vec![255u8; side * side];
        for y in 0..w {
            for x in 0..w {
                if code[(x, y)] == qrcode::Color::Dark {
                    for dy in 0..scale {
                        for dx in 0..scale {
                            px[((y + 4) * scale + dy) * side + (x + 4) * scale + dx] = 0;
                        }
                    }
                }
            }
        }
        assert_eq!(decode_gray(side, side, &px).unwrap().as_deref(), Some(ALGO));
        assert!(decode_gray(side, side, &px[1..]).is_err());
        assert_eq!(decode_gray(64, 64, &[255u8; 64 * 64]).unwrap(), None);

        // klatka tak, jak wysyła ją interfejs (base64 w JSON) – ścieżka Androida
        use tauri::ipc::InvokeBody;
        let b64 = InvokeBody::Json(serde_json::Value::String(data_encoding::BASE64.encode(&px)));
        let got = frame_bytes(&b64).unwrap();
        assert_eq!(decode_gray(side, side, &got).unwrap().as_deref(), Some(ALGO));
        assert_eq!(&*frame_bytes(&InvokeBody::Raw(px.clone())).unwrap(), &px[..]);
        // tablica liczb (domyślna serializacja Uint8Array na Androidzie) i śmieci – odrzucone
        assert!(frame_bytes(&InvokeBody::Json(serde_json::json!([0, 255, 0]))).is_err());
        assert!(frame_bytes(&InvokeBody::Json(serde_json::Value::String("@@@".into()))).is_err());
        let huge = "A".repeat(MAX_SIDE * MAX_SIDE / 3 * 4 + 8);
        assert!(frame_bytes(&InvokeBody::Json(serde_json::Value::String(huge))).is_err());
    }
}

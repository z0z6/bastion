//! XRP Ledger: klucze (BIP-39/BIP-44, ziarno rodzinne, liczby tajne Xaman), podpis,
//! przegląd transakcji od dAppów, klient JSON-RPC rippled.

use super::keys::{self, bip32_secp256k1, bip39_seed, ed25519_public, ed25519_sign, secp_public, secp_sign_prehash, sha512_half, slip10_ed25519, H};
use super::xrp_codec::{self, currency_label, encode_account};
use super::{Line, Review};
use crate::net::Net;
use crate::secure::SecretBuf;
use serde_json::{json, Value};

pub const CAIP2: &str = "xrpl:0";
pub const RPC: &[&str] = &["https://xrplcluster.com", "https://s1.ripple.com:51234", "https://s2.ripple.com:51234"];
pub const DECIMALS: u32 = 6;
/// m/44'/144'/0'/0/0 (Xaman „mnemonic”, Ledger, Trust Wallet)
pub const PATH_MAIN: &[u32] = &[44 | H, 144 | H, H, 0, 0];
/// klucz zwykły (Regular Key) Ed25519: m/44'/144'/0'/1'/0'
pub const PATH_ROT: &[u32] = &[44, 144, 0, 1, 0];

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Alg {
    Secp,
    Ed,
}

pub struct XKey {
    pub alg: Alg,
    secret: SecretBuf,
    pub public: [u8; 33],
}

pub fn account_id_of(public: &[u8]) -> [u8; 20] {
    use sha2::Digest;
    let h = ripemd::Ripemd160::digest(sha2::Sha256::digest(public));
    h.into()
}

impl XKey {
    pub fn secp(secret: SecretBuf) -> Result<XKey, String> {
        let public = secp_public(secret.as_slice())?;
        Ok(XKey { alg: Alg::Secp, secret, public })
    }
    pub fn ed(seed32: SecretBuf) -> XKey {
        let mut public = [0u8; 33];
        public[0] = 0xED;
        public[1..].copy_from_slice(&ed25519_public(seed32.as_slice()));
        XKey { alg: Alg::Ed, secret: seed32, public }
    }
    pub fn address(&self) -> String {
        encode_account(&account_id_of(&self.public))
    }
    pub fn public_hex(&self) -> String {
        keys::hex(&self.public).to_uppercase()
    }
    /// Podpis bloba do podpisu (z prefiksem STX\0).
    pub fn sign(&self, blob: &[u8]) -> Result<Vec<u8>, String> {
        match self.alg {
            Alg::Ed => Ok(ed25519_sign(self.secret.as_slice(), blob).to_vec()),
            Alg::Secp => {
                let h = sha512_half(&[blob]);
                Ok(secp_sign_prehash(self.secret.as_slice(), &h)?.to_der().as_bytes().to_vec())
            }
        }
    }
}

// ---------------- wyprowadzanie kluczy ----------------

pub fn main_from_bip39(entropy: &[u8], pass: &str) -> Result<XKey, String> {
    let seed = bip39_seed(entropy, pass);
    XKey::secp(bip32_secp256k1(seed.as_slice(), PATH_MAIN)?)
}

pub fn rot_from_bip39(entropy: &[u8], pass: &str) -> XKey {
    let seed = bip39_seed(entropy, pass);
    XKey::ed(slip10_ed25519(seed.as_slice(), PATH_ROT))
}

/// Klucz zwykły dla kont z ziarnem rodzinnym (brak BIP-39): deterministycznie z ziarna.
pub fn rot_from_family(entropy16: &[u8]) -> XKey {
    let h = sha512_half(&[b"Bastion XRPL regular key v1", entropy16]);
    XKey::ed(SecretBuf::from_slice(&h))
}

fn secp_scalar_from(parts: &[&[u8]]) -> SecretBuf {
    use k256::elliptic_curve::PrimeField;
    for seq in 0u32.. {
        let mut all: Vec<&[u8]> = parts.to_vec();
        let sb = seq.to_be_bytes();
        all.push(&sb);
        let h = sha512_half(&all);
        if let Some(s) = Option::<k256::Scalar>::from(k256::Scalar::from_repr(h.into())) {
            if !bool::from(s.is_zero()) {
                return SecretBuf::from_slice(&h);
            }
        }
    }
    unreachable!()
}

/// Ziarno rodzinne (16 B) -> klucz (algorytm ripple-keypairs).
pub fn from_family(entropy16: &[u8], alg: Alg) -> Result<XKey, String> {
    match alg {
        Alg::Ed => {
            let h = sha512_half(&[entropy16]);
            Ok(XKey::ed(SecretBuf::from_slice(&h)))
        }
        Alg::Secp => {
            use k256::elliptic_curve::PrimeField;
            let root = secp_scalar_from(&[entropy16]);
            let root_pub = secp_public(root.as_slice())?;
            let add = secp_scalar_from(&[&root_pub, &0u32.to_be_bytes()]);
            let mut a = [0u8; 32];
            a.copy_from_slice(root.as_slice());
            let mut b = [0u8; 32];
            b.copy_from_slice(add.as_slice());
            let s = Option::<k256::Scalar>::from(k256::Scalar::from_repr(a.into())).ok_or("xrpl")?
                + Option::<k256::Scalar>::from(k256::Scalar::from_repr(b.into())).ok_or("xrpl")?;
            zeroize::Zeroize::zeroize(&mut a);
            zeroize::Zeroize::zeroize(&mut b);
            let mut r = s.to_repr();
            let out = SecretBuf::from_slice(&r);
            zeroize::Zeroize::zeroize(r.as_mut_slice());
            XKey::secp(out)
        }
    }
}

/// Ziarno rodzinne w zapisie tekstowym (s… / sEd…).
pub fn parse_family_seed(s: &str) -> Result<(SecretBuf, Alg), String> {
    let mut p = xrp_codec::b58check_decode(s).map_err(|_| "Niepoprawne ziarno XRPL (s…)".to_string())?;
    let r = if p.len() == 17 && p[0] == 0x21 {
        Ok((SecretBuf::from_slice(&p[1..]), Alg::Secp))
    } else if p.len() == 19 && p[..3] == [0x01, 0xE1, 0x4B] {
        Ok((SecretBuf::from_slice(&p[3..]), Alg::Ed))
    } else {
        Err("Niepoprawne ziarno XRPL (s…)".to_string())
    };
    zeroize::Zeroize::zeroize(&mut p);
    r
}

pub fn family_seed_string(entropy16: &[u8], alg: Alg) -> String {
    let mut p = match alg {
        Alg::Secp => vec![0x21],
        Alg::Ed => vec![0x01, 0xE1, 0x4B],
    };
    p.extend_from_slice(entropy16);
    let s = xrp_codec::b58check_encode(&p);
    zeroize::Zeroize::zeroize(&mut p);
    s
}

/// Liczby tajne Xaman: 8 grup po 6 cyfr (5 cyfr wartości + cyfra kontrolna).
pub fn parse_secret_numbers(s: &str) -> Result<SecretBuf, String> {
    let digits: String = s.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() != 48 {
        return Err("Liczby tajne Xaman: 8 grup po 6 cyfr".into());
    }
    let mut ent = SecretBuf::zeroed(16);
    for i in 0..8 {
        let g = &digits[i * 6..i * 6 + 6];
        let v: u32 = g[..5].parse().map_err(|_| "liczby")?;
        let c: u32 = g[5..].parse().map_err(|_| "liczby")?;
        if v > 65535 || (v * (i as u32 * 2 + 1)) % 9 != c {
            return Err(format!("Błędna cyfra kontrolna w grupie {} (wiersz {})", i + 1, (b'A' + i as u8) as char));
        }
        ent.as_mut_slice()[i * 2..i * 2 + 2].copy_from_slice(&(v as u16).to_be_bytes());
    }
    Ok(ent)
}

pub fn secret_numbers(entropy16: &[u8]) -> Vec<String> {
    (0..8)
        .map(|i| {
            let v = u16::from_be_bytes([entropy16[i * 2], entropy16[i * 2 + 1]]) as u32;
            format!("{v:05}{}", (v * (i as u32 * 2 + 1)) % 9)
        })
        .collect()
}

// ---------------- podpis transakcji ----------------

#[allow(dead_code)]
pub struct Signed {
    pub blob: Vec<u8>,
    pub hash: String,
    pub tx_json: Value,
}

pub fn sign_tx(mut tx: Value, key: &XKey) -> Result<Signed, String> {
    let o = tx.as_object_mut().ok_or("XRPL: zła transakcja")?;
    o.remove("TxnSignature");
    o.remove("hash");
    o.insert("SigningPubKey".into(), json!(key.public_hex()));
    let blob = xrp_codec::encode_for_signing(&tx)?;
    let sig = key.sign(&blob)?;
    tx["TxnSignature"] = json!(keys::hex(&sig).to_uppercase());
    let full = xrp_codec::encode(&tx)?;
    let hash = keys::hex(&sha512_half(&[&[0x54, 0x58, 0x4E, 0x00], &full])).to_uppercase();
    tx["hash"] = json!(hash);
    Ok(Signed { blob: full, hash, tx_json: tx })
}

// ---------------- przegląd ----------------

pub fn drops_to_xrp(d: u128) -> String {
    super::fmt_units(d, DECIMALS)
}

fn short(a: &str) -> String {
    if a.len() > 12 {
        format!("{}…{}", &a[..6], &a[a.len() - 4..])
    } else {
        a.to_string()
    }
}

pub fn amount_text(v: &Value) -> String {
    match v {
        Value::String(s) => format!("{} XRP", drops_to_xrp(s.parse::<u128>().unwrap_or(0))),
        Value::Object(o) if o.contains_key("mpt_issuance_id") => format!("{} MPT {}", o["value"].as_str().unwrap_or("?"), short(o["mpt_issuance_id"].as_str().unwrap_or(""))),
        Value::Object(o) => format!(
            "{} {} ({})",
            o.get("value").and_then(|x| x.as_str()).unwrap_or("?"),
            currency_label(o.get("currency").and_then(|x| x.as_str()).unwrap_or("?")),
            short(o.get("issuer").and_then(|x| x.as_str()).unwrap_or(""))
        ),
        _ => "?".into(),
    }
}

fn out_amount(rv: &mut Review, v: &Value) {
    match v {
        Value::String(s) => rv.add_out("XRP", s.parse().unwrap_or(0), DECIMALS),
        Value::Object(o) if !o.contains_key("mpt_issuance_id") => {
            let name = format!("{} ({})", currency_label(o.get("currency").and_then(|x| x.as_str()).unwrap_or("?")), short(o.get("issuer").and_then(|x| x.as_str()).unwrap_or("")));
            rv.out.push((name, o.get("value").and_then(|x| x.as_str()).unwrap_or("?").to_string()));
        }
        _ => rv.out.push(("MPT".into(), amount_text(v))),
    }
}

/// Przegląd transakcji od dAppa. Zwraca też uzupełniony `tx_json` (gotowy do podpisu
/// po autouzupełnieniu Fee/Sequence/LastLedgerSequence).
fn push_main(rv: &mut Review, t: String) {
    rv.lines.push(Line::op(1, &t));
}

pub fn review(tx: &Value, me: &str) -> Review {
    let mut rv = Review::default();
    let Some(o) = tx.as_object() else {
        rv.blockers.push("Transakcja nie jest obiektem JSON".into());
        return rv;
    };
    let tt = o.get("TransactionType").and_then(|x| x.as_str()).unwrap_or("");
    if o.get("Account").and_then(|x| x.as_str()) != Some(me) {
        rv.blockers.push("Pole Account nie wskazuje Twojego konta".into());
    }
    if let Some(n) = o.get("NetworkID") {
        if n.as_u64() != Some(0) {
            rv.blockers.push("Transakcja dla innej sieci niż XRPL MainNet".into());
        }
    }
    if o.contains_key("Signers") {
        rv.blockers.push("Transakcje wielopodpisowe nie są obsługiwane".into());
    }
    if o.contains_key("Delegate") {
        rv.blockers.push("Transakcje delegowane nie są obsługiwane".into());
    }
    let flags = o.get("Flags").and_then(|x| x.as_u64()).unwrap_or(0);
    rv.lines.push(Line::kv("Sieć", "XRP Ledger MainNet"));
    match tt {
        "Payment" => {
            let amt = o.get("Amount").or(o.get("DeliverMax")).cloned().unwrap_or(Value::Null);
            let dest = o.get("Destination").and_then(|x| x.as_str()).unwrap_or("?").to_string();
            let tag = o.get("DestinationTag").and_then(|x| x.as_u64()).map(|t| format!(" (tag {t})")).unwrap_or_default();
            push_main(&mut rv, format!("Płatność {} → {dest}{tag}", amount_text(&amt)));
            if dest != me {
                out_amount(&mut rv, o.get("SendMax").unwrap_or(&amt));
            } else if let Some(sm) = o.get("SendMax") {
                rv.lines.push(Line::kv("Wymiana – maks. koszt", &amount_text(sm)));
                out_amount(&mut rv, sm);
            }
            if flags & 0x0002_0000 != 0 {
                rv.warnings.push("Płatność częściowa: odbiorca może dostać mniej niż podana kwota".into());
            }
        }
        "OfferCreate" => {
            let gets = o.get("TakerGets").cloned().unwrap_or(Value::Null);
            let pays = o.get("TakerPays").cloned().unwrap_or(Value::Null);
            push_main(&mut rv, format!("Zlecenie: sprzedajesz {} za {}", amount_text(&gets), amount_text(&pays)));
            out_amount(&mut rv, &gets);
        }
        "OfferCancel" => push_main(&mut rv, "Anulowanie zlecenia".into()),
        "TrustSet" => {
            let l = o.get("LimitAmount").cloned().unwrap_or(Value::Null);
            let zero = l["value"].as_str().map(|v| v.trim_matches(['0', '.']).is_empty()).unwrap_or(false);
            push_main(&mut rv, if zero { format!("Usunięcie linii zaufania {}", amount_text(&l)) } else { format!("Linia zaufania: limit {}", amount_text(&l)) });
        }
        "AMMDeposit" | "AMMWithdraw" | "AMMCreate" | "AMMVote" | "AMMBid" => {
            push_main(&mut rv, format!("Pula AMM: {tt}"));
            for k in ["Amount", "Amount2", "EPrice", "LPTokenOut", "LPTokenIn", "BidMin", "BidMax"] {
                if let Some(a) = o.get(k) {
                    rv.lines.push(Line::kv(k, &amount_text(a)));
                    if matches!(tt, "AMMDeposit" | "AMMCreate") && (k == "Amount" || k == "Amount2") || tt == "AMMBid" && k == "BidMax" {
                        out_amount(&mut rv, a);
                    }
                }
            }
        }
        "NFTokenMint" | "NFTokenBurn" | "NFTokenCreateOffer" | "NFTokenCancelOffer" | "NFTokenAcceptOffer" | "NFTokenModify" => {
            push_main(&mut rv, format!("NFT: {tt}"));
            if let Some(a) = o.get("Amount") {
                rv.lines.push(Line::kv("Kwota", &amount_text(a)));
                if tt == "NFTokenCreateOffer" && flags & 1 == 0 {
                    out_amount(&mut rv, a);
                }
            }
        }
        "EscrowCreate" | "CheckCreate" | "PaymentChannelCreate" | "PaymentChannelFund" => {
            let a = o.get("Amount").or(o.get("SendMax")).cloned().unwrap_or(Value::Null);
            push_main(&mut rv, format!("{tt}: {} → {}", amount_text(&a), o.get("Destination").and_then(|x| x.as_str()).unwrap_or("?")));
            out_amount(&mut rv, &a);
        }
        "EscrowFinish" | "EscrowCancel" | "CheckCash" | "CheckCancel" | "PaymentChannelClaim" | "TicketCreate" | "DepositPreauth" | "CredentialAccept" | "CredentialCreate" | "CredentialDelete" | "DIDSet" | "DIDDelete" | "MPTokenAuthorize" | "OracleSet" | "OracleDelete" => {
            push_main(&mut rv, format!("Operacja {tt}"))
        }
        "AccountSet" => {
            push_main(&mut rv, "Zmiana ustawień konta".into());
            let sf = o.get("SetFlag").and_then(|x| x.as_u64());
            let cf = o.get("ClearFlag").and_then(|x| x.as_u64());
            if sf == Some(4) || cf == Some(4) {
                rv.blockers.push("dApp próbuje zmienić klucz główny konta – zablokowano".into());
            } else if sf.is_some() || cf.is_some() {
                rv.warnings.push("Zmiana flag konta – upewnij się, że rozumiesz skutki".into());
            }
            if o.contains_key("MessageKey") || o.contains_key("TransferRate") {
                rv.warnings.push("Zmiana klucza wiadomości lub prowizji transferu".into());
            }
        }
        "SetRegularKey" | "SignerListSet" | "AccountDelete" | "DelegateSet" | "Batch" | "Clawback" | "AMMClawback" => {
            push_main(&mut rv, format!("Operacja {tt}"));
            rv.blockers.push(format!("{tt} zmienia kontrolę nad kontem lub jest operacją emitenta – zablokowano"));
        }
        "" => rv.blockers.push("Brak TransactionType".into()),
        other => {
            push_main(&mut rv, format!("Operacja {other}"));
            rv.warnings.push(format!("Typ transakcji „{other}” jest rzadki – Bastion pokazuje tylko surowe pola"));
        }
    }
    // pozostałe pola (do wglądu)
    for (k, v) in o {
        if matches!(k.as_str(), "TransactionType" | "Account" | "Fee" | "Sequence" | "LastLedgerSequence" | "SigningPubKey" | "TxnSignature" | "hash" | "Flags" | "Memos" | "NetworkID") {
            continue;
        }
        if xrp_codec::defs().fields.get(k).map(|f| f.serialized).unwrap_or(false) {
            let t = match v {
                Value::String(s) => s.clone(),
                Value::Object(_) if k.contains("Amount") || k.starts_with("Taker") || k == "SendMax" || k == "DeliverMin" => amount_text(v),
                other => {
                    let s = other.to_string();
                    if s.len() > 80 { format!("{}…", &s[..80]) } else { s }
                }
            };
            rv.lines.push(Line::kv(k, &t));
        }
    }
    if flags != 0 {
        rv.lines.push(Line::kv("Flags", &format!("0x{flags:08X}")));
    }
    if let Some(m) = o.get("Memos").and_then(|x| x.as_array()) {
        for mm in m {
            if let Some(d) = mm["Memo"]["MemoData"].as_str() {
                let txt = keys::unhex(d).ok().and_then(|b| String::from_utf8(b).ok()).unwrap_or_else(|| d.to_string());
                rv.lines.push(Line::kv("Memo", &txt.chars().take(120).collect::<String>()));
            }
        }
    }
    if let Some(f) = o.get("Fee").and_then(|x| x.as_str()).and_then(|s| s.parse::<u128>().ok()) {
        rv.fees = format!("{} XRP", drops_to_xrp(f));
        if f > 2_000_000 {
            rv.blockers.push("Opłata przekracza 2 XRP – zablokowano".into());
        } else if f > 100_000 {
            rv.warnings.push("Wysoka opłata (ponad 0,1 XRP)".into());
        }
    }
    if let Err(e) = xrp_codec::encode(tx) {
        rv.blockers.push(e);
    }
    rv.finalize();
    rv
}

// ---------------- JSON-RPC ----------------

fn bases(net: &Net) -> Vec<String> {
    if !net.settings.xrpl_url.is_empty() {
        vec![net.settings.xrpl_url.trim_end_matches('/').to_string()]
    } else {
        RPC.iter().map(|s| s.to_string()).collect()
    }
}

pub async fn rpc(net: &Net, method: &str, params: Value) -> Result<Value, String> {
    let body = serde_json::to_vec(&json!({"method": method, "params": [params]})).unwrap();
    let mut last = "Brak połączenia z XRP Ledger".to_string();
    for b in bases(net) {
        match net.http("POST", &format!("{b}/"), &[("Content-Type", "application/json")], Some(body.clone())).await {
            Ok((st, resp)) if (200..300).contains(&st) => {
                let v: Value = serde_json::from_slice(&resp).map_err(|_| "XRPL: zła odpowiedź węzła")?;
                let r = v["result"].clone();
                if r["status"].as_str() == Some("error") {
                    let code = r["error"].as_str().unwrap_or("error").to_string();
                    if code == "tooBusy" || code == "noNetwork" || code == "noCurrent" {
                        last = format!("Węzeł XRPL zajęty ({code})");
                        continue;
                    }
                    return Err(format!("XRPL:{code}"));
                }
                return Ok(r);
            }
            Ok((st, _)) => last = format!("Węzeł XRPL zwrócił {st}"),
            Err(e) => last = e,
        }
    }
    Err(last)
}

pub async fn account_info(net: &Net, addr: &str, ledger: &str) -> Result<Option<Value>, String> {
    match rpc(net, "account_info", json!({"account": addr, "ledger_index": ledger})).await {
        Ok(v) => Ok(Some(v["account_data"].clone())),
        Err(e) if e == "XRPL:actNotFound" => Ok(None),
        Err(e) => Err(e),
    }
}

pub async fn lines(net: &Net, addr: &str) -> Result<Vec<Value>, String> {
    match rpc(net, "account_lines", json!({"account": addr, "ledger_index": "validated", "limit": 200})).await {
        Ok(v) => Ok(v["lines"].as_array().cloned().unwrap_or_default()),
        Err(e) if e == "XRPL:actNotFound" => Ok(vec![]),
        Err(e) => Err(e),
    }
}

pub struct Reserve {
    pub base: u64,
    pub inc: u64,
}

pub async fn reserve(net: &Net) -> Reserve {
    match rpc(net, "server_state", json!({})).await {
        Ok(v) => {
            let l = &v["state"]["validated_ledger"];
            Reserve { base: l["reserve_base"].as_u64().unwrap_or(1_000_000), inc: l["reserve_inc"].as_u64().unwrap_or(200_000) }
        }
        Err(_) => Reserve { base: 1_000_000, inc: 200_000 },
    }
}

/// (opłata w dropach, bieżący numer ledgera)
pub async fn fee_and_ledger(net: &Net) -> Result<(u64, u64), String> {
    let v = rpc(net, "fee", json!({})).await?;
    let open: u64 = v["drops"]["open_ledger_fee"].as_str().and_then(|s| s.parse().ok()).unwrap_or(12);
    let base: u64 = v["drops"]["base_fee"].as_str().and_then(|s| s.parse().ok()).unwrap_or(10);
    let ledger = v["ledger_current_index"].as_u64().ok_or("XRPL: brak numeru ledgera")?;
    Ok(((open + open / 5).clamp(base.max(12), 5_000), ledger))
}

pub async fn submit(net: &Net, blob: &[u8]) -> Result<String, String> {
    let v = rpc(net, "submit", json!({"tx_blob": keys::hex(blob).to_uppercase()})).await?;
    let er = v["engine_result"].as_str().unwrap_or("");
    let hash = v["tx_json"]["hash"].as_str().unwrap_or("").to_string();
    if er == "tesSUCCESS" || er == "terQUEUED" {
        return Ok(hash);
    }
    let msg = match er {
        "tecUNFUNDED_PAYMENT" | "tecUNFUNDED_OFFER" | "terINSUF_FEE_B" => "za mało środków",
        "tecNO_DST" => "konto odbiorcy nie istnieje",
        "tecNO_DST_INSUF_XRP" => "konto odbiorcy nie istnieje – pierwsza wpłata musi pokryć rezerwę (1 XRP)",
        "tecDST_TAG_NEEDED" => "odbiorca wymaga tagu docelowego",
        "tecPATH_DRY" | "tecPATH_PARTIAL" => "brak ścieżki / linii zaufania u odbiorcy",
        "tecNO_LINE" | "tecNO_LINE_INSUF_RESERVE" => "brak linii zaufania",
        "tecINSUFFICIENT_RESERVE" | "tecINSUF_RESERVE_LINE" => "za mało XRP na rezerwę",
        "tefPAST_SEQ" | "terPRE_SEQ" => "nieaktualny numer sekwencji – spróbuj ponownie",
        "tefMASTER_DISABLED" => "klucz główny jest wyłączony",
        "tefBAD_AUTH" | "tefBAD_AUTH_MASTER" => "zły klucz podpisu",
        "telINSUF_FEE_P" => "za niska opłata (sieć przeciążona)",
        _ => "",
    };
    Err(format!("XRPL odrzucił transakcję: {}{}", if msg.is_empty() { er } else { msg }, if msg.is_empty() { format!(" {}", v["engine_result_message"].as_str().unwrap_or("")) } else { String::new() }))
}

/// Czeka na zatwierdzenie (do ~16 s). Zwraca wynik transakcji.
pub async fn wait(net: &Net, hash: &str) -> Result<String, String> {
    for _ in 0..8 {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        if let Ok(v) = rpc(net, "tx", json!({"transaction": hash})).await {
            if v["validated"].as_bool() == Some(true) {
                let r = v["meta"]["TransactionResult"].as_str().unwrap_or("").to_string();
                return if r == "tesSUCCESS" { Ok(r) } else { Err(format!("Transakcja zapisana z błędem: {r}")) };
            }
        }
    }
    Ok("pending".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_numbers_roundtrip() {
        let e = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        let s = secret_numbers(&e).join(" ");
        assert_eq!(parse_secret_numbers(&s).unwrap().as_slice(), &e);
    }

    #[test]
    fn family_seed_roundtrip() {
        let e = [9u8; 16];
        for alg in [Alg::Secp, Alg::Ed] {
            let s = family_seed_string(&e, alg);
            let (b, a) = parse_family_seed(&s).unwrap();
            assert_eq!(b.as_slice(), &e);
            assert_eq!(a, alg);
        }
    }
}

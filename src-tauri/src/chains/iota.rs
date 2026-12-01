//! IOTA (Rebased, Move): klucze Ed25519 SLIP-10 m/44'/4218'/0'/0'/0', adresy BLAKE2b-256,
//! transakcje programowalne (BCS), podpis z intencją, klient JSON-RPC.

use super::keys::{self, bip39_seed, ed25519_public, ed25519_sign, slip10_ed25519};
use crate::net::Net;
use crate::secure::SecretBuf;
use blake2::digest::{Update, VariableOutput};
use serde_json::{json, Value};

pub const RPC: &[&str] = &["https://api.mainnet.iota.cafe"];
pub const DECIMALS: u32 = 9;
pub const IOTA_TYPE: &str = "0x2::iota::IOTA";
/// m/44'/4218'/0'/0'/0' (IOTA Wallet, Firefly, Nightfly, SDK)
pub const PATH: &[u32] = &[44, 4218, 0, 0, 0];

pub fn blake2b(len: usize, parts: &[&[u8]]) -> Vec<u8> {
    let mut h = blake2::Blake2bVar::new(len).expect("blake2b");
    for p in parts {
        h.update(p);
    }
    let mut out = vec![0u8; len];
    h.finalize_variable(&mut out).expect("blake2b");
    out
}

/// Adres Ed25519 = BLAKE2b-256(klucz publiczny) – w IOTA bez bajtu flagi schematu (inaczej niż w Sui).
pub fn address_of(pk: &[u8; 32]) -> [u8; 32] {
    blake2b(32, &[pk]).try_into().unwrap()
}

pub fn to_str(a: &[u8; 32]) -> String {
    format!("0x{}", keys::hex(a))
}

pub fn parse_address(s: &str) -> Result<[u8; 32], String> {
    let h = s.trim().strip_prefix("0x").ok_or("Adres IOTA zaczyna się od 0x (64 znaki szesnastkowe)")?;
    if h.len() != 64 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("Adres IOTA ma 0x + 64 znaki szesnastkowe".into());
    }
    Ok(keys::unhex(h)?.try_into().unwrap())
}

pub struct IKey {
    seed: SecretBuf,
    pub public: [u8; 32],
    pub address: [u8; 32],
}

impl IKey {
    pub fn new(seed: SecretBuf) -> IKey {
        let public = ed25519_public(seed.as_slice());
        IKey { address: address_of(&public), seed, public }
    }
    /// Podpis z intencją: Ed25519(BLAKE2b-256(intent ‖ dane)); wynik w formacie IOTA (flaga ‖ podpis ‖ klucz).
    fn sign_intent(&self, intent: [u8; 3], data: &[u8]) -> String {
        let d = blake2b(32, &[&intent, data]);
        let sig = ed25519_sign(self.seed.as_slice(), &d);
        let mut o = vec![0x00];
        o.extend_from_slice(&sig);
        o.extend_from_slice(&self.public);
        data_encoding::BASE64.encode(&o)
    }
    pub fn sign_tx(&self, tx_bytes: &[u8]) -> String {
        self.sign_intent([0, 0, 0], tx_bytes)
    }
    /// Wiadomość osobista (intent scope 3): BCS(vector<u8>).
    #[allow(dead_code)]
    pub fn sign_personal(&self, msg: &[u8]) -> String {
        let mut w = Bcs::default();
        w.bytes(msg);
        self.sign_intent([3, 0, 0], &w.0)
    }
}

pub fn from_bip39(entropy: &[u8], pass: &str) -> IKey {
    let seed = bip39_seed(entropy, pass);
    IKey::new(slip10_ed25519(seed.as_slice(), PATH))
}

// ---------------- BCS ----------------

#[derive(Default)]
pub struct Bcs(pub Vec<u8>);
impl Bcs {
    fn uleb(&mut self, mut v: u64) {
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                self.0.push(b);
                break;
            }
            self.0.push(b | 0x80);
        }
    }
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn bytes(&mut self, b: &[u8]) {
        self.uleb(b.len() as u64);
        self.0.extend_from_slice(b);
    }
    fn addr(&mut self, a: &[u8; 32]) {
        self.0.extend_from_slice(a);
    }
}

#[derive(Clone, Debug)]
pub struct ObjRef {
    pub id: [u8; 32],
    pub version: u64,
    pub digest: [u8; 32],
}

impl ObjRef {
    fn write(&self, w: &mut Bcs) {
        w.addr(&self.id);
        w.u64(self.version);
        w.bytes(&self.digest);
    }
    /// Z odpowiedzi iotax_getCoins.
    pub fn from_coin(c: &Value) -> Result<ObjRef, String> {
        let id = parse_address(c["coinObjectId"].as_str().ok_or("IOTA: brak coinObjectId")?)?;
        let version: u64 = c["version"].as_str().and_then(|s| s.parse().ok()).or(c["version"].as_u64()).ok_or("IOTA: zła wersja obiektu")?;
        let d = bs58::decode(c["digest"].as_str().ok_or("IOTA: brak digest")?).into_vec().map_err(|_| "IOTA: zły digest")?;
        Ok(ObjRef { id, version, digest: d.try_into().map_err(|_| "IOTA: zły digest")? })
    }
}

#[derive(Clone, Debug)]
pub struct Gas {
    pub payment: Vec<ObjRef>,
    pub price: u64,
    pub budget: u64,
}

/// Przelew: IOTA (z monety gazowej) albo innej monety (scalenie + podział).
#[derive(Clone, Debug)]
pub enum Transfer {
    Iota { amount: u64, all: bool },
    Coin { coins: Vec<ObjRef>, amount: u64 },
}

pub fn build_transfer(sender: &[u8; 32], to: &[u8; 32], t: &Transfer, gas: &Gas) -> Vec<u8> {
    let mut w = Bcs::default();
    w.u8(0); // TransactionData::V1
    w.u8(0); // TransactionKind::ProgrammableTransaction
    let pure_u64 = |v: u64| v.to_le_bytes().to_vec();
    match t {
        Transfer::Iota { amount, all } => {
            if *all {
                // inputs: [Pure(adres)]; TransferObjects([GasCoin], Input(0))
                w.uleb(1);
                w.u8(0);
                w.bytes(to);
                w.uleb(1);
                w.u8(1);
                w.uleb(1);
                w.u8(0); // GasCoin
                w.u8(1);
                w.u16(0);
            } else {
                // inputs: [Pure(kwota), Pure(adres)]
                w.uleb(2);
                w.u8(0);
                w.bytes(&pure_u64(*amount));
                w.u8(0);
                w.bytes(to);
                w.uleb(2);
                // SplitCoins(GasCoin, [Input(0)])
                w.u8(2);
                w.u8(0);
                w.uleb(1);
                w.u8(1);
                w.u16(0);
                // TransferObjects([NestedResult(0,0)], Input(1))
                w.u8(1);
                w.uleb(1);
                w.u8(3);
                w.u16(0);
                w.u16(0);
                w.u8(1);
                w.u16(1);
            }
        }
        Transfer::Coin { coins, amount } => {
            // inputs: [Object(coin0), ..., Object(coinN), Pure(kwota), Pure(adres)]
            let n = coins.len() as u16;
            w.uleb(coins.len() as u64 + 2);
            for c in coins {
                w.u8(1); // CallArg::Object
                w.u8(0); // ImmOrOwnedObject
                c.write(&mut w);
            }
            w.u8(0);
            w.bytes(&pure_u64(*amount));
            w.u8(0);
            w.bytes(to);
            let merge = coins.len() > 1;
            w.uleb(if merge { 3 } else { 2 });
            if merge {
                // MergeCoins(Input(0), [Input(1..n)])
                w.u8(3);
                w.u8(1);
                w.u16(0);
                w.uleb(coins.len() as u64 - 1);
                for i in 1..n {
                    w.u8(1);
                    w.u16(i);
                }
            }
            // SplitCoins(Input(0), [Input(n)])
            w.u8(2);
            w.u8(1);
            w.u16(0);
            w.uleb(1);
            w.u8(1);
            w.u16(n);
            // TransferObjects([NestedResult(k,0)], Input(n+1))
            w.u8(1);
            w.uleb(1);
            w.u8(3);
            w.u16(if merge { 1 } else { 0 });
            w.u16(0);
            w.u8(1);
            w.u16(n + 1);
        }
    }
    w.addr(sender);
    w.uleb(gas.payment.len() as u64);
    for p in &gas.payment {
        p.write(&mut w);
    }
    w.addr(sender);
    w.u64(gas.price);
    w.u64(gas.budget);
    w.u8(0); // TransactionExpiration::None
    w.0
}

/// Skrót transakcji (identyfikator) w base58: BLAKE2b-256("TransactionData::" ‖ bajty).
pub fn tx_digest(tx: &[u8]) -> String {
    bs58::encode(blake2b(32, &[b"TransactionData::", tx])).into_string()
}

// ---------------- JSON-RPC ----------------

fn bases(net: &Net) -> Vec<String> {
    if !net.settings.iota_rpc_url.is_empty() {
        vec![net.settings.iota_rpc_url.trim_end_matches('/').to_string()]
    } else {
        RPC.iter().map(|s| s.to_string()).collect()
    }
}

pub async fn rpc(net: &Net, method: &str, params: Value) -> Result<Value, String> {
    let body = serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})).unwrap();
    let mut last = "Brak połączenia z siecią IOTA".to_string();
    for b in bases(net) {
        match net.http("POST", &b, &[("Content-Type", "application/json")], Some(body.clone())).await {
            Ok((st, resp)) if (200..300).contains(&st) => {
                let v: Value = serde_json::from_slice(&resp).map_err(|_| "IOTA: zła odpowiedź węzła")?;
                if let Some(e) = v.get("error") {
                    return Err(format!("IOTA: {}", e["message"].as_str().unwrap_or("błąd")));
                }
                return Ok(v["result"].clone());
            }
            Ok((st, _)) => last = format!("Węzeł IOTA zwrócił {st}"),
            Err(e) => last = e,
        }
    }
    Err(last)
}

pub fn num(v: &Value) -> u64 {
    v.as_str().and_then(|s| s.parse().ok()).or(v.as_u64()).unwrap_or(0)
}

/// Wszystkie monety danego typu (do 200).
pub async fn coins(net: &Net, owner: &[u8; 32], coin_type: &str) -> Result<Vec<(ObjRef, u64)>, String> {
    let mut out = vec![];
    let mut cursor = Value::Null;
    for _ in 0..4 {
        let r = rpc(net, "iotax_getCoins", json!([to_str(owner), coin_type, cursor, 50])).await?;
        for c in r["data"].as_array().into_iter().flatten() {
            out.push((ObjRef::from_coin(c)?, num(&c["balance"])));
        }
        if r["hasNextPage"].as_bool() != Some(true) {
            break;
        }
        cursor = r["nextCursor"].clone();
    }
    Ok(out)
}

pub async fn gas_price(net: &Net) -> Result<u64, String> {
    Ok(num(&rpc(net, "iotax_getReferenceGasPrice", json!([])).await?))
}

/// Symulacja: zwraca (koszt netto w nanos, budżet zalecany) albo błąd wykonania.
pub async fn dry_run(net: &Net, tx: &[u8]) -> Result<(i64, u64), String> {
    let r = rpc(net, "iota_dryRunTransactionBlock", json!([data_encoding::BASE64.encode(tx)])).await?;
    let st = &r["effects"]["status"];
    if st["status"].as_str() != Some("success") {
        return Err(format!("Symulacja: {}", st["error"].as_str().unwrap_or("transakcja nie powiedzie się")));
    }
    let g = &r["effects"]["gasUsed"];
    let comp = num(&g["computationCost"]);
    let stor = num(&g["storageCost"]);
    let reb = num(&g["storageRebate"]);
    let budget = (comp + stor) + (comp + stor) / 5 + 1_000_000;
    Ok((comp as i64 + stor as i64 - reb as i64, budget))
}

pub async fn execute(net: &Net, tx: &[u8], sig: &str) -> Result<(String, String), String> {
    let r = rpc(net, "iota_executeTransactionBlock", json!([data_encoding::BASE64.encode(tx), [sig], {"showEffects": true}, "WaitForLocalExecution"])).await?;
    let st = r["effects"]["status"]["status"].as_str().unwrap_or("").to_string();
    let digest = r["digest"].as_str().map(|s| s.to_string()).unwrap_or_else(|| tx_digest(tx));
    if st != "success" && !st.is_empty() {
        return Err(format!("IOTA: transakcja zapisana z błędem: {}", r["effects"]["status"]["error"].as_str().unwrap_or("?")));
    }
    Ok((digest, if st.is_empty() { "pending".into() } else { "ok".into() }))
}

pub async fn coin_meta(net: &Net, coin_type: &str) -> Result<(String, u32, String), String> {
    let r = rpc(net, "iotax_getCoinMetadata", json!([coin_type])).await?;
    if r.is_null() {
        return Err("Brak metadanych monety – to nie jest token IOTA".into());
    }
    Ok((r["symbol"].as_str().unwrap_or("?").chars().take(16).collect(), r["decimals"].as_u64().unwrap_or(0).min(18) as u32, r["name"].as_str().unwrap_or("").chars().take(40).collect()))
}

/// Typ monety Move: 0xADRES::moduł::Nazwa (adres normalizowany do 64 znaków).
pub fn normalize_coin_type(s: &str) -> Result<String, String> {
    let parts: Vec<&str> = s.trim().split("::").collect();
    if parts.len() != 3 || parts[1].is_empty() || parts[2].is_empty() || !parts[1].chars().chain(parts[2].chars()).all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err("Typ monety IOTA ma postać 0x…::moduł::NAZWA".into());
    }
    let h = parts[0].strip_prefix("0x").ok_or("Typ monety zaczyna się od 0x")?;
    if h.is_empty() || h.len() > 64 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("Zły adres pakietu w typie monety".into());
    }
    let norm = format!("{:0>64}", h.to_ascii_lowercase());
    let addr = if norm.trim_start_matches('0').len() <= 1 && norm.ends_with('2') { "0x2".to_string() } else { format!("0x{norm}") };
    Ok(format!("{addr}::{}::{}", parts[1], parts[2]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coin_type_norm() {
        assert_eq!(normalize_coin_type("0x2::iota::IOTA").unwrap(), IOTA_TYPE);
        assert_eq!(
            normalize_coin_type("0x25afeacdd3b0e757ae40aa4b9852261003e1dffeeb37d2c4f2904bb809807ac9::usdt0::USDT0").unwrap(),
            "0x25afeacdd3b0e757ae40aa4b9852261003e1dffeeb37d2c4f2904bb809807ac9::usdt0::USDT0"
        );
        assert!(normalize_coin_type("0x2::iota").is_err());
    }
}

//! Soroban (kontrakty Stellar): wartości SCVal, transakcja InvokeHostFunction,
//! klient Stellar RPC (symulacja, wysyłka) i ŚCISŁA weryfikacja autoryzacji.
//!
//! Zasada bezpieczeństwa: symulację liczy zewnętrzny węzeł RPC, więc jego odpowiedź
//! (wpisy autoryzacji, dane zasobów, opłata) jest sprawdzana, zanim cokolwiek trafi
//! do podpisu:
//! * każdy wpis autoryzacji musi używać poświadczenia konta źródłowego, a jego
//!   wywołanie główne musi być BAJT W BAJT tym, które zbudował portfel,
//! * pod-wywołania sprawdza polityka podana przez wywołującego (np. „tylko burn
//!   USDT0 z mojego konta w zadeklarowanej kwocie i opłata XLM równa wycenie”),
//! * opłata za zasoby ma górny limit.

use super::xlm::{self, W};
use crate::net::Net;
use data_encoding::BASE64;
use serde_json::{json, Value};

pub const RPC: &[&str] = &["https://soroban-rpc.mainnet.stellar.gateway.fm", "https://mainnet.sorobanrpc.com"];
/// Górny limit opłaty za zasoby jednej transakcji (5 XLM; typowo < 0,3 XLM).
pub const MAX_RESOURCE_FEE: i64 = 50_000_000;

type R<T> = Result<T, String>;

#[derive(Clone, Debug, PartialEq)]
pub enum V {
    Bool(bool),
    Void,
    U32(u32),
    I32(i32),
    U64(u64),
    I64(i64),
    U128(u128),
    I128(i128),
    Bytes(Vec<u8>),
    Str(Vec<u8>),
    Sym(String),
    Vec(Vec<V>),
    Map(Vec<(V, V)>),
    Account([u8; 32]),
    Contract([u8; 32]),
}

impl V {
    pub fn i128(&self) -> Option<i128> {
        match self {
            V::I128(x) => Some(*x),
            _ => None,
        }
    }
    /// Pole struktury (mapa z kluczami-symbolami).
    pub fn field(&self, name: &str) -> Option<&V> {
        match self {
            V::Map(m) => m.iter().find(|(k, _)| matches!(k, V::Sym(s) if s == name)).map(|(_, v)| v),
            _ => None,
        }
    }
}

/// Struktura `#[contracttype]`: mapa symbol -> wartość, klucze posortowane (wymóg hosta).
pub fn strukt(mut fields: Vec<(&str, V)>) -> V {
    fields.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    V::Map(fields.into_iter().map(|(k, v)| (V::Sym(k.to_string()), v)).collect())
}

fn enc(w: &mut W, v: &V) {
    match v {
        V::Bool(b) => {
            w.i32(0);
            w.u32(*b as u32);
        }
        V::Void => w.i32(1),
        V::U32(x) => {
            w.i32(3);
            w.u32(*x);
        }
        V::I32(x) => {
            w.i32(4);
            w.i32(*x);
        }
        V::U64(x) => {
            w.i32(5);
            w.u64(*x);
        }
        V::I64(x) => {
            w.i32(6);
            w.i64(*x);
        }
        V::U128(x) => {
            w.i32(9);
            w.u64((*x >> 64) as u64);
            w.u64(*x as u64);
        }
        V::I128(x) => {
            w.i32(10);
            w.i64((*x >> 64) as i64);
            w.u64(*x as u64);
        }
        V::Bytes(b) => {
            w.i32(13);
            w.var(b);
        }
        V::Str(b) => {
            w.i32(14);
            w.var(b);
        }
        V::Sym(s) => {
            w.i32(15);
            w.var(s.as_bytes());
        }
        V::Vec(items) => {
            w.i32(16);
            w.u32(1); // SCVec* (obecny)
            w.u32(items.len() as u32);
            for x in items {
                enc(w, x);
            }
        }
        V::Map(items) => {
            w.i32(17);
            w.u32(1);
            w.u32(items.len() as u32);
            for (k, x) in items {
                enc(w, k);
                enc(w, x);
            }
        }
        V::Account(pk) => {
            w.i32(18);
            w.i32(0); // SC_ADDRESS_TYPE_ACCOUNT
            w.account(pk);
        }
        V::Contract(h) => {
            w.i32(18);
            w.i32(1); // SC_ADDRESS_TYPE_CONTRACT
            w.fixed(h);
        }
    }
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn encode_val(v: &V) -> Vec<u8> {
    let mut w = W::default();
    enc(&mut w, v);
    w.0
}

/// InvokeContractArgs { contractAddress, functionName, args }.
pub fn invoke_args(contract: &[u8; 32], func: &str, args: &[V]) -> Vec<u8> {
    let mut w = W::default();
    w.i32(1);
    w.fixed(contract);
    w.var(func.as_bytes());
    w.u32(args.len() as u32);
    for a in args {
        enc(&mut w, a);
    }
    w.0
}

/// Transakcja z jedną operacją InvokeHostFunction (wywołanie kontraktu).
pub fn encode_invoke_tx(source: &[u8; 32], fee: u32, seq: i64, max_time: u64, args_xdr: &[u8], auth: &[Vec<u8>], soroban_data: Option<&[u8]>) -> Vec<u8> {
    let mut w = W::default();
    w.muxed(source, None);
    w.u32(fee);
    w.i64(seq);
    w.i32(1); // PRECOND_TIME
    w.u64(0);
    w.u64(max_time);
    w.i32(0); // MEMO_NONE
    w.u32(1);
    w.u32(0); // operacja bez własnego źródła
    w.i32(24); // INVOKE_HOST_FUNCTION
    w.i32(0); // HOST_FUNCTION_TYPE_INVOKE_CONTRACT
    w.0.extend_from_slice(args_xdr);
    w.u32(auth.len() as u32);
    for a in auth {
        w.0.extend_from_slice(a);
    }
    match soroban_data {
        None => w.i32(0),
        Some(d) => {
            w.i32(1);
            w.0.extend_from_slice(d);
        }
    }
    w.0
}

/// Koperta bez podpisów (do symulacji).
pub fn unsigned_envelope(tx: &[u8]) -> Vec<u8> {
    let mut e = 2u32.to_be_bytes().to_vec();
    e.extend_from_slice(tx);
    e.extend_from_slice(&0u32.to_be_bytes());
    e
}

// ---------------- dekoder ----------------

const MAX_DEPTH: u32 = 32;

struct Rd<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> R<&'a [u8]> {
        let end = self.p.checked_add(n).filter(|e| *e <= self.b.len()).ok_or("XDR: koniec danych")?;
        let s = &self.b[self.p..end];
        self.p = end;
        Ok(s)
    }
    fn u32(&mut self) -> R<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn i32(&mut self) -> R<i32> {
        Ok(self.u32()? as i32)
    }
    fn u64(&mut self) -> R<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn fixed(&mut self, n: usize) -> R<&'a [u8]> {
        let s = self.take(n)?;
        self.take((4 - n % 4) % 4)?;
        Ok(s)
    }
    fn var(&mut self, max: usize) -> R<&'a [u8]> {
        let n = self.u32()? as usize;
        if n > max {
            return Err("XDR: za długie pole".into());
        }
        self.fixed(n)
    }
    fn k32(&mut self) -> R<[u8; 32]> {
        Ok(self.fixed(32)?.try_into().unwrap())
    }
    fn count(&mut self, max: u32) -> R<u32> {
        let n = self.u32()?;
        if n > max {
            return Err("XDR: za dużo elementów".into());
        }
        Ok(n)
    }
    fn address(&mut self) -> R<V> {
        match self.i32()? {
            0 => {
                if self.i32()? != 0 {
                    return Err("XDR: nieznany typ klucza".into());
                }
                Ok(V::Account(self.k32()?))
            }
            1 => Ok(V::Contract(self.k32()?)),
            t => Err(format!("XDR: nieobsługiwany typ adresu {t}")),
        }
    }
    fn val(&mut self, depth: u32) -> R<V> {
        if depth > MAX_DEPTH {
            return Err("XDR: zbyt głębokie zagnieżdżenie".into());
        }
        Ok(match self.i32()? {
            0 => V::Bool(self.u32()? != 0),
            1 => V::Void,
            3 => V::U32(self.u32()?),
            4 => V::I32(self.i32()?),
            5 => V::U64(self.u64()?),
            6 => V::I64(self.u64()? as i64),
            7 | 8 => V::U64(self.u64()?),
            9 => {
                let hi = self.u64()? as u128;
                V::U128((hi << 64) | self.u64()? as u128)
            }
            10 => {
                let hi = self.u64()? as i64 as i128;
                V::I128((hi << 64) | self.u64()? as i128)
            }
            13 => V::Bytes(self.var(256 * 1024)?.to_vec()),
            14 => V::Str(self.var(256 * 1024)?.to_vec()),
            15 => V::Sym(String::from_utf8(self.var(32)?.to_vec()).map_err(|_| "XDR: symbol")?),
            16 => {
                if self.u32()? == 0 {
                    V::Vec(vec![])
                } else {
                    let n = self.count(1024)?;
                    V::Vec((0..n).map(|_| self.val(depth + 1)).collect::<R<_>>()?)
                }
            }
            17 => {
                if self.u32()? == 0 {
                    V::Map(vec![])
                } else {
                    let n = self.count(1024)?;
                    V::Map((0..n).map(|_| Ok((self.val(depth + 1)?, self.val(depth + 1)?))).collect::<R<_>>()?)
                }
            }
            18 => self.address()?,
            t => return Err(format!("XDR: nieobsługiwany typ wartości {t}")),
        })
    }
}

pub fn decode_val(b: &[u8]) -> R<V> {
    let mut r = Rd { b, p: 0 };
    let v = r.val(0)?;
    if r.p != b.len() {
        return Err("XDR: nadmiarowe dane".into());
    }
    Ok(v)
}

/// Wywołanie w drzewie autoryzacji.
#[derive(Debug, Clone)]
pub struct Invocation {
    pub contract: [u8; 32],
    pub func: String,
    pub args: Vec<V>,
    /// surowe bajty InvokeContractArgs (do porównania z tym, co zbudował portfel)
    pub raw: Vec<u8>,
    pub subs: Vec<Invocation>,
}

fn invocation(r: &mut Rd, depth: u32) -> R<Invocation> {
    if depth > 8 {
        return Err("Autoryzacja: zbyt głębokie drzewo wywołań".into());
    }
    if r.i32()? != 0 {
        return Err("Autoryzacja obejmuje tworzenie kontraktu – odrzucono".into());
    }
    let start = r.p;
    let contract = match r.address()? {
        V::Contract(h) => h,
        _ => return Err("Autoryzacja: wywołanie nie dotyczy kontraktu".into()),
    };
    let func = String::from_utf8(r.var(32)?.to_vec()).map_err(|_| "XDR: symbol")?;
    let n = r.count(64)?;
    let args = (0..n).map(|_| r.val(1)).collect::<R<Vec<_>>>()?;
    let raw = r.b[start..r.p].to_vec();
    let ns = r.count(16)?;
    let subs = (0..ns).map(|_| invocation(r, depth + 1)).collect::<R<Vec<_>>>()?;
    Ok(Invocation { contract, func, args, raw, subs })
}

/// SorobanAuthorizationEntry -> wywołanie główne. Akceptowane jest WYŁĄCZNIE
/// poświadczenie konta źródłowego (podpis całej transakcji).
pub fn parse_auth(entry: &[u8]) -> R<Invocation> {
    let mut r = Rd { b: entry, p: 0 };
    if r.i32()? != 0 {
        return Err("Węzeł RPC zwrócił autoryzację dla innego adresu niż Twoje konto – odrzucono".into());
    }
    let inv = invocation(&mut r, 0)?;
    if r.p != entry.len() {
        return Err("Autoryzacja: nadmiarowe dane".into());
    }
    Ok(inv)
}

/// Opłata za zasoby z SorobanTransactionData (ostatnie pole: int64 resourceFee).
pub fn resource_fee(data: &[u8]) -> R<i64> {
    if data.len() < 8 + 4 + 8 || data.len() % 4 != 0 {
        return Err("Niepoprawne dane zasobów Soroban".into());
    }
    Ok(i64::from_be_bytes(data[data.len() - 8..].try_into().unwrap()))
}

// ---------------- Stellar RPC ----------------

fn bases(net: &Net) -> Vec<String> {
    if !net.settings.soroban_rpc_url.is_empty() {
        vec![net.settings.soroban_rpc_url.trim_end_matches('/').to_string()]
    } else {
        RPC.iter().map(|s| s.to_string()).collect()
    }
}

pub async fn rpc(net: &Net, method: &str, params: Value) -> R<Value> {
    let body = serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})).unwrap();
    let mut last = "Brak połączenia z węzłem Stellar RPC".to_string();
    for b in bases(net) {
        match net.http("POST", &b, &[("Content-Type", "application/json")], Some(body.clone())).await {
            Ok((st, resp)) if (200..300).contains(&st) => {
                let v: Value = serde_json::from_slice(&resp).map_err(|_| "Stellar RPC: zła odpowiedź")?;
                if let Some(e) = v.get("error") {
                    return Err(format!("Stellar RPC: {}", e["message"].as_str().unwrap_or("błąd")));
                }
                return Ok(v["result"].clone());
            }
            Ok((st, _)) => last = format!("Stellar RPC zwrócił {st}"),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Sprawdza, że węzeł RPC należy do Stellar MainNet.
pub async fn check_network(net: &Net) -> R<()> {
    let v = rpc(net, "getNetwork", json!({})).await?;
    if v["passphrase"].as_str() != Some(xlm::PASSPHRASE) {
        return Err("Węzeł Stellar RPC nie należy do sieci głównej".into());
    }
    Ok(())
}

pub struct Sim {
    pub auth: Vec<Vec<u8>>,
    pub data: Vec<u8>,
    pub resource_fee: i64,
    pub ret: V,
}

pub async fn simulate(net: &Net, tx: &[u8]) -> R<Sim> {
    let v = rpc(net, "simulateTransaction", json!({"transaction": BASE64.encode(&unsigned_envelope(tx))})).await?;
    if let Some(e) = v["error"].as_str() {
        return Err(format!("Symulacja kontraktu nie powiodła się: {}", e.chars().take(200).collect::<String>()));
    }
    if !v["restorePreamble"].is_null() {
        return Err("Dane kontraktu wymagają przywrócenia (archiwum) – spróbuj później".into());
    }
    let res = &v["results"][0];
    let auth = res["auth"].as_array().cloned().unwrap_or_default().iter().map(|a| BASE64.decode(a.as_str().unwrap_or("").as_bytes()).map_err(|_| "Stellar RPC: auth".to_string())).collect::<R<Vec<_>>>()?;
    let data = BASE64.decode(v["transactionData"].as_str().ok_or("Stellar RPC: brak transactionData")?.as_bytes()).map_err(|_| "Stellar RPC: transactionData")?;
    let fee = resource_fee(&data)?;
    let min: i64 = v["minResourceFee"].as_str().and_then(|s| s.parse().ok()).ok_or("Stellar RPC: brak minResourceFee")?;
    if fee < min || fee < 0 {
        return Err("Stellar RPC: niespójna opłata za zasoby".into());
    }
    let ret = match res["xdr"].as_str() {
        Some(x) => decode_val(&BASE64.decode(x.as_bytes()).map_err(|_| "Stellar RPC: wynik")?)?,
        None => V::Void,
    };
    Ok(Sim { auth, data, resource_fee: fee, ret })
}

/// Wywołanie tylko do odczytu (bez podpisu) – wynik z symulacji.
pub async fn view(net: &Net, source: &[u8; 32], contract: &[u8; 32], func: &str, args: &[V]) -> R<V> {
    let tx = encode_invoke_tx(source, 100, 1, 0, &invoke_args(contract, func, args), &[], None);
    Ok(simulate(net, &tx).await?.ret)
}

/// Transakcja gotowa do podpisu.
pub struct Prepared {
    pub tx: Vec<u8>,
    pub ret: V,
}

/// Buduje wywołanie, symuluje je i weryfikuje odpowiedź węzła.
/// `subs_ok` dostaje pod-wywołania wywołania głównego i decyduje, czy są dozwolone.
pub async fn prepare(net: &Net, source: &[u8; 32], seq: i64, inclusion_fee: u32, contract: &[u8; 32], func: &str, args: &[V], subs_ok: &(dyn Fn(&[Invocation]) -> R<()> + Sync)) -> R<Prepared> {
    let args_xdr = invoke_args(contract, func, args);
    let max_time = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) + 300;
    let tx0 = encode_invoke_tx(source, inclusion_fee, seq, max_time, &args_xdr, &[], None);
    let sim = simulate(net, &tx0).await?;
    for a in &sim.auth {
        let inv = parse_auth(a)?;
        if inv.raw != args_xdr {
            return Err("Węzeł RPC zwrócił autoryzację innego wywołania niż przygotowane – odrzucono".into());
        }
        subs_ok(&inv.subs)?;
    }
    if sim.resource_fee > MAX_RESOURCE_FEE {
        return Err(format!("Opłata za zasoby kontraktu jest podejrzanie wysoka ({} XLM) – przerwano", super::fmt_units(sim.resource_fee as u128, 7)));
    }
    let fee = u32::try_from(inclusion_fee as i64 + sim.resource_fee).map_err(|_| "opłata")?;
    let tx = encode_invoke_tx(source, fee, seq, max_time, &args_xdr, &sim.auth, Some(&sim.data));
    Ok(Prepared { tx, ret: sim.ret })
}

/// Wysyła podpisaną kopertę i czeka na wynik (do ~45 s). Zwraca hash.
pub async fn send(net: &Net, env: &[u8]) -> R<String> {
    let v = rpc(net, "sendTransaction", json!({"transaction": BASE64.encode(env)})).await?;
    let hash = v["hash"].as_str().unwrap_or("").to_string();
    match v["status"].as_str() {
        Some("PENDING") | Some("DUPLICATE") => {}
        Some("TRY_AGAIN_LATER") => return Err("Sieć Stellar jest przeciążona – spróbuj za chwilę".into()),
        _ => return Err(format!("Sieć Stellar odrzuciła transakcję ({})", v["errorResultXdr"].as_str().map(|_| "błąd wykonania").unwrap_or("błąd"))),
    }
    for _ in 0..30 {
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        let r = rpc(net, "getTransaction", json!({"hash": hash})).await?;
        match r["status"].as_str() {
            Some("SUCCESS") => return Ok(hash),
            Some("FAILED") => return Err("Transakcja kontraktu nie powiodła się w sieci Stellar".into()),
            _ => continue,
        }
    }
    Err(format!("Brak potwierdzenia transakcji Stellar w czasie – sprawdź {hash}"))
}

/// Bieżący numer ledgera (do terminu ważności przyzwolenia).
pub async fn latest_ledger(net: &Net) -> R<u32> {
    let v = rpc(net, "getLatestLedger", json!({})).await?;
    v["sequence"].as_u64().map(|x| x as u32).ok_or_else(|| "Stellar RPC: brak numeru ledgera".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_values() {
        let v = strukt(vec![("zro_fee", V::I128(0)), ("native_fee", V::I128(-5)), ("to", V::Bytes(vec![1; 32])), ("dst_eid", V::U32(30316))]);
        let b = encode_val(&v);
        assert_eq!(decode_val(&b).unwrap(), v);
        // klucze posortowane
        if let V::Map(m) = &v {
            let k: Vec<_> = m.iter().map(|(k, _)| format!("{k:?}")).collect();
            assert!(k[0].contains("dst_eid") && k[3].contains("zro_fee"));
        }
        assert_eq!(v.field("native_fee").and_then(|x| x.i128()), Some(-5));
        for x in [V::I128(i128::MIN), V::I128(i128::MAX), V::U128(u128::MAX), V::Account([7; 32]), V::Contract([9; 32]), V::Vec(vec![V::Void, V::Bool(true)])] {
            assert_eq!(decode_val(&encode_val(&x)).unwrap(), x);
        }
    }

    #[test]
    fn auth_policy() {
        let c = [3u8; 32];
        let args = invoke_args(&c, "send", &[V::Account([1; 32]), V::U32(5)]);
        // wpis: SOURCE_ACCOUNT + CONTRACT_FN + args + 1 pod-wywołanie
        let sub = invoke_args(&[4; 32], "burn", &[V::Account([1; 32]), V::I128(10)]);
        let mut e = vec![0, 0, 0, 0, 0, 0, 0, 0];
        e.extend_from_slice(&args);
        e.extend_from_slice(&1u32.to_be_bytes());
        e.extend_from_slice(&[0, 0, 0, 0]);
        e.extend_from_slice(&sub);
        e.extend_from_slice(&0u32.to_be_bytes());
        let inv = parse_auth(&e).unwrap();
        assert_eq!(inv.raw, args);
        assert_eq!(inv.subs.len(), 1);
        assert_eq!(inv.subs[0].func, "burn");
        assert_eq!(inv.subs[0].args[1], V::I128(10));
        // poświadczenie adresu (podpis innego konta) – odrzucone
        let mut e2 = e.clone();
        e2[3] = 1;
        assert!(parse_auth(&e2).is_err());
    }
}

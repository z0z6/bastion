//! Hedera (HBAR): klucze, identyfikatory kont (HIP-15), transakcje protobuf,
//! wysyłka gRPC-web do węzłów, przegląd transakcji od dAppów, Mirror Node.

use super::keys::{self, bip32_secp256k1, bip39_seed, ed25519_public, ed25519_sign, secp_public, secp_sign_prehash, slip10_ed25519, H};
use super::proto::{self, all_b, get_b, get_s, get_u, has, Fields, PW};
use super::{Line, Review};
use crate::net::Net;
use crate::secure::SecretBuf;
use serde_json::Value;

pub const CAIP2: &str = "hedera:mainnet";
pub const MIRROR: &str = "https://mainnet-public.mirrornode.hedera.com";
pub const DECIMALS: u32 = 8;
/// HashPack / Blade / SDK `toStandardEd25519PrivateKey`: m/44'/3030'/0'/0'/0'
pub const PATH_MAIN: &[u32] = &[44, 3030, 0, 0, 0];
/// klucz ECDSA (konta zgodne z EVM; SDK `toStandardECDSAsecp256k1PrivateKey`, HashPack): m/44'/3030'/0'/0/0
pub const PATH_ECDSA: &[u32] = &[44 | H, 3030 | H, H, 0, 0];
/// nowy klucz konta po rotacji: m/44'/3030'/0'/1'/0'
pub const PATH_ROT: &[u32] = &[44, 3030, 0, 1, 0];

/// Węzły główne z bramkami gRPC-web (wg @hiero-ledger/sdk ClientConstants, MAINNET).
pub const NODES: &[(&str, u64)] = &[
    ("node00.swirldslabs.com", 3),
    ("node01-00-grpc.swirlds.com", 4),
    ("node03.swirldslabs.com", 6),
    ("node04.swirldslabs.com", 7),
    ("node05.swirldslabs.com", 8),
    ("node06.swirldslabs.com", 9),
    ("node07.swirldslabs.com", 10),
    ("node09.swirldslabs.com", 12),
    ("node10.swirldslabs.com", 13),
    ("node11.swirldslabs.com", 14),
    ("node12.swirldslabs.com", 15),
    ("node14.swirldslabs.com", 17),
    ("node15.swirldslabs.com", 18),
    ("node16.swirldslabs.com", 19),
    ("node17.swirldslabs.com", 20),
    ("node18.swirldslabs.com", 21),
    ("node19.swirldslabs.com", 22),
    ("node20.swirldslabs.com", 23),
    ("node21.swirldslabs.com", 24),
    ("node22.swirldslabs.com", 25),
    ("node24.swirldslabs.com", 27),
    ("node25.swirldslabs.com", 28),
    ("node26.swirldslabs.com", 29),
    ("node27.swirldslabs.com", 30),
    ("node28.swirldslabs.com", 31),
    ("node29.swirldslabs.com", 32),
    ("node30.swirldslabs.com", 33),
    ("node31.swirldslabs.com", 34),
    ("node32.swirldslabs.com", 35),
    ("node33.swirldslabs.com", 36),
    ("node34.swirldslabs.com", 37),
];

// ---------------- identyfikatory ----------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Id {
    pub shard: u64,
    pub realm: u64,
    pub num: u64,
}

impl std::fmt::Display for Id {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.shard, self.realm, self.num)
    }
}

/// Suma kontrolna HIP-15 dla MainNet (identyfikator sieci = 0x00).
pub fn checksum(addr: &str) -> String {
    let ledger: [u8; 1] = [0];
    let p3: u64 = 26 * 26 * 26;
    let p5: u64 = 26 * 26 * 26 * 26 * 26;
    let d: Vec<u64> = addr.chars().map(|c| if c == '.' { 10 } else { c.to_digit(10).unwrap_or(0) as u64 }).collect();
    let (mut sd0, mut sd1, mut sd) = (0u64, 0u64, 0u64);
    for (i, x) in d.iter().enumerate() {
        sd = (31 * sd + x) % p3;
        if i % 2 == 0 {
            sd0 = (sd0 + x) % 11;
        } else {
            sd1 = (sd1 + x) % 11;
        }
    }
    let mut sh = 0u64;
    for x in ledger.iter().chain([0u8; 6].iter()) {
        sh = (31 * sh + *x as u64) % p5;
    }
    let mut c = (((addr.len() as u64 % 5) * 11 + sd0) * 11 + sd1) * p3 + sd + sh;
    c %= p5;
    c = (c * 1_000_003) % p5;
    let mut out = [0u8; 5];
    for i in (0..5).rev() {
        out[i] = b'a' + (c % 26) as u8;
        c /= 26;
    }
    String::from_utf8(out.to_vec()).unwrap()
}

impl Id {
    pub fn parse(s: &str) -> Result<Id, String> {
        let s = s.trim();
        let (core, cs) = match s.split_once('-') {
            Some((a, b)) => (a, Some(b)),
            None => (s, None),
        };
        let parts: Vec<&str> = core.split('.').collect();
        if parts.len() != 3 || parts.iter().any(|p| p.is_empty() || p.len() > 19 || !p.chars().all(|c| c.is_ascii_digit())) {
            return Err("Identyfikator konta Hedera ma postać 0.0.12345".into());
        }
        let id = Id { shard: parts[0].parse().map_err(|_| "id")?, realm: parts[1].parse().map_err(|_| "id")?, num: parts[2].parse().map_err(|_| "id")? };
        if let Some(c) = cs {
            if c != checksum(&id.to_string()) {
                return Err("Błędna suma kontrolna identyfikatora Hedera (to może być adres z innej sieci)".into());
            }
        }
        if id.shard != 0 || id.realm != 0 {
            return Err("Obsługiwany jest tylko shard 0 / realm 0".into());
        }
        Ok(id)
    }
    pub fn with_checksum(&self) -> String {
        let s = self.to_string();
        format!("{s}-{}", checksum(&s))
    }
    fn enc(&self) -> PW {
        let mut w = PW::default();
        w.uint(1, self.shard);
        w.uint(2, self.realm);
        w.uint(3, self.num);
        w
    }
    fn from_fields(m: &Fields) -> Option<Id> {
        if has(m, 4) {
            return None;
        }
        Some(Id { shard: get_u(m, 1), realm: get_u(m, 2), num: get_u(m, 3) })
    }
}

/// Odbiorca: konto 0.0.x albo adres EVM 0x… (alias).
#[derive(Clone, Debug, PartialEq)]
pub enum Dest {
    Id(Id),
    Evm([u8; 20]),
}

impl Dest {
    pub fn parse(s: &str) -> Result<Dest, String> {
        let s = s.trim();
        if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            let b = keys::unhex(h)?;
            if b.len() != 20 {
                return Err("Adres EVM ma 20 bajtów (0x + 40 znaków)".into());
            }
            if b[..12].iter().all(|x| *x == 0) {
                // adres „long-zero” = zwykłe konto 0.0.N
                return Ok(Dest::Id(Id { shard: 0, realm: 0, num: u64::from_be_bytes(b[12..].try_into().unwrap()) }));
            }
            return Ok(Dest::Evm(b.try_into().unwrap()));
        }
        Ok(Dest::Id(Id::parse(s)?))
    }
    fn enc(&self) -> PW {
        match self {
            Dest::Id(i) => i.enc(),
            Dest::Evm(a) => {
                let mut w = PW::default();
                w.bytes(4, a);
                w
            }
        }
    }
    pub fn text(&self) -> String {
        match self {
            Dest::Id(i) => i.to_string(),
            Dest::Evm(a) => format!("0x{}", keys::hex(a)),
        }
    }
}

// ---------------- klucze ----------------

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Alg {
    Ed,
    Ecdsa,
}

pub struct HKey {
    pub alg: Alg,
    secret: SecretBuf,
    pub public: Vec<u8>,
}

impl HKey {
    pub fn ed(seed: SecretBuf) -> HKey {
        let public = ed25519_public(seed.as_slice()).to_vec();
        HKey { alg: Alg::Ed, secret: seed, public }
    }
    pub fn ecdsa(sk: SecretBuf) -> Result<HKey, String> {
        let public = secp_public(sk.as_slice())?.to_vec();
        Ok(HKey { alg: Alg::Ecdsa, secret: sk, public })
    }
    pub fn public_hex(&self) -> String {
        keys::hex(&self.public)
    }
    /// Klucz w zapisie protobuf (`Key`).
    #[allow(dead_code)]
    pub fn key_proto(&self) -> PW {
        key_proto(self.alg, &self.public)
    }
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, String> {
        match self.alg {
            Alg::Ed => Ok(ed25519_sign(self.secret.as_slice(), msg).to_vec()),
            Alg::Ecdsa => {
                use sha3::Digest;
                let h: [u8; 32] = sha3::Keccak256::digest(msg).into();
                Ok(secp_sign_prehash(self.secret.as_slice(), &h)?.to_bytes().to_vec())
            }
        }
    }
    pub fn sig_pair(&self, msg: &[u8]) -> Result<PW, String> {
        let sig = self.sign(msg)?;
        let mut p = PW::default();
        p.bytes(1, &self.public);
        p.bytes(if self.alg == Alg::Ed { 3 } else { 6 }, &sig);
        Ok(p)
    }
    /// Alias klucza (auto-utworzenie konta przy pierwszym przelewie HBAR).
    pub fn alias_string(&self) -> String {
        match self.alg {
            Alg::Ed => format!("0.0.302a300506032b6570032100{}", self.public_hex()),
            Alg::Ecdsa => format!("0.0.302d300706052b8104000a032200{}", self.public_hex()),
        }
    }
    /// Adres EVM (tylko ECDSA).
    #[allow(dead_code)]
    pub fn evm_address(&self) -> Option<String> {
        use k256::elliptic_curve::sec1::ToSec1Point;
        use sha3::Digest;
        if self.alg != Alg::Ecdsa {
            return None;
        }
        let pk = k256::PublicKey::from_sec1_bytes(&self.public).ok()?;
        let un = pk.to_sec1_point(false);
        let h = sha3::Keccak256::digest(&un.as_bytes()[1..]);
        Some(format!("0x{}", keys::hex(&h[12..])))
    }
}

pub fn key_proto(alg: Alg, public: &[u8]) -> PW {
    let mut k = PW::default();
    k.bytes(if alg == Alg::Ed { 2 } else { 7 }, public);
    k
}

pub fn main_from_bip39(entropy: &[u8], pass: &str, alg: Alg) -> Result<HKey, String> {
    let seed = bip39_seed(entropy, pass);
    match alg {
        Alg::Ed => Ok(HKey::ed(slip10_ed25519(seed.as_slice(), PATH_MAIN))),
        Alg::Ecdsa => HKey::ecdsa(bip32_secp256k1(seed.as_slice(), PATH_ECDSA)?),
    }
}

pub fn rot_from_bip39(entropy: &[u8], pass: &str) -> HKey {
    let seed = bip39_seed(entropy, pass);
    HKey::ed(slip10_ed25519(seed.as_slice(), PATH_ROT))
}

/// Klucz zastępczy dla kont importowanych z klucza prywatnego (bez frazy).
pub fn rot_from_raw(secret: &[u8]) -> HKey {
    let h = keys::sha512_half(&[b"Bastion Hedera rotation key v1", secret]);
    HKey::ed(SecretBuf::from_slice(&h))
}

/// Klucz prywatny: 64 znaki hex (Ed25519 domyślnie) albo DER (Ed25519/ECDSA).
pub fn parse_private(s: &str) -> Result<(SecretBuf, Alg), String> {
    let mut b = keys::unhex(s.trim().trim_start_matches("0x")).map_err(|_| "Klucz prywatny Hedera: zapis hex lub DER".to_string())?;
    const ED_DER: &str = "302e020100300506032b657004220420";
    const EC_DER: &str = "3030020100300706052b8104000a04220420";
    let h = keys::hex(&b);
    let r = if b.len() == 32 {
        Ok((SecretBuf::from_slice(&b), Alg::Ed))
    } else if h.starts_with(ED_DER) && b.len() == 48 {
        Ok((SecretBuf::from_slice(&b[16..]), Alg::Ed))
    } else if h.starts_with(EC_DER) && b.len() == 50 {
        Ok((SecretBuf::from_slice(&b[18..]), Alg::Ecdsa))
    } else {
        Err("Nieobsługiwany format klucza prywatnego Hedera".to_string())
    };
    zeroize::Zeroize::zeroize(&mut b);
    r
}

// ---------------- transakcje ----------------

pub enum Data {
    Transfer { hbar: Vec<(Dest, i64)>, tokens: Vec<(Id, u32, Vec<(Dest, i64)>)> },
    Associate { account: Id, tokens: Vec<Id> },
    UpdateKey { account: Id, key: PW },
    /// wywołanie kontraktu (adres EVM 20 B; „long-zero” = 0.0.x), `amount` w tinybarach
    ContractCall { contract: [u8; 20], gas: u64, amount: i64, params: Vec<u8> },
}

pub struct Body {
    pub payer: Id,
    pub valid_start: (i64, i32),
    pub node: Id,
    pub fee: u64,
    pub memo: String,
    pub data: Data,
}

pub fn encode_body(b: &Body) -> Vec<u8> {
    let mut w = PW::default();
    let mut tid = PW::default();
    let mut ts = PW::default();
    ts.int(1, b.valid_start.0);
    ts.int(2, b.valid_start.1 as i64);
    tid.msg(1, &ts);
    tid.msg(2, &b.payer.enc());
    w.msg(1, &tid);
    w.msg(2, &b.node.enc());
    w.uint(3, b.fee);
    let mut d = PW::default();
    d.int(1, 120);
    w.msg(4, &d);
    if !b.memo.is_empty() {
        w.bytes(6, b.memo.as_bytes());
    }
    match &b.data {
        Data::Transfer { hbar, tokens } => {
            let mut ct = PW::default();
            if !hbar.is_empty() {
                let mut tl = PW::default();
                for (a, amt) in hbar {
                    let mut aa = PW::default();
                    aa.msg(1, &a.enc());
                    aa.sint(2, *amt);
                    tl.msg(1, &aa);
                }
                ct.msg(1, &tl);
            }
            for (tok, dec, list) in tokens {
                let mut ttl = PW::default();
                ttl.msg(1, &tok.enc());
                for (a, amt) in list {
                    let mut aa = PW::default();
                    aa.msg(1, &a.enc());
                    aa.sint(2, *amt);
                    ttl.msg(2, &aa);
                }
                let mut dv = PW::default();
                dv.uint(1, *dec as u64);
                ttl.msg(4, &dv);
                ct.msg(2, &ttl);
            }
            w.msg(14, &ct);
        }
        Data::Associate { account, tokens } => {
            let mut ta = PW::default();
            ta.msg(1, &account.enc());
            for t in tokens {
                ta.msg(2, &t.enc());
            }
            w.msg(40, &ta);
        }
        Data::ContractCall { contract, gas, amount, params } => {
            let mut cid = PW::default();
            if contract[..12].iter().all(|b| *b == 0) {
                cid.uint(1, u32::from_be_bytes(contract[0..4].try_into().unwrap()) as u64);
                cid.uint(2, u64::from_be_bytes(contract[4..12].try_into().unwrap()));
                cid.uint(3, u64::from_be_bytes(contract[12..20].try_into().unwrap()));
            } else {
                // jak w oficjalnym SDK (ContractId.fromEvmAddress): jawne contractNum = 0, potem evm_address
                cid.varint_raw(3 << 3);
                cid.varint_raw(0);
                cid.bytes(4, contract);
            }
            let mut cc = PW::default();
            cc.msg(1, &cid);
            cc.int(2, *gas as i64);
            if *amount != 0 {
                cc.int(3, *amount);
            }
            cc.bytes(4, params);
            w.msg(7, &cc);
        }
        Data::UpdateKey { account, key } => {
            let mut cu = PW::default();
            cu.msg(2, &account.enc());
            cu.msg(3, key);
            w.msg(15, &cu);
        }
    }
    w.0
}

/// `Transaction{signedTransactionBytes}` z podpisami (sigPair wg kluczy).
pub fn signed_transaction(body: &[u8], sig_pairs: &[PW]) -> Vec<u8> {
    let mut sm = PW::default();
    for p in sig_pairs {
        sm.msg(1, p);
    }
    let mut st = PW::default();
    st.bytes(1, body);
    st.msg(2, &sm);
    let mut t = PW::default();
    t.bytes(5, &st.0);
    t.0
}

pub fn tx_hash(transaction: &[u8]) -> Result<Vec<u8>, String> {
    use sha2::Digest;
    let m = proto::parse(transaction)?;
    let stb = get_b(&m, 5).ok_or("Hedera: brak signedTransactionBytes")?;
    Ok(sha2::Sha384::digest(stb).to_vec())
}

pub fn tx_id_string(payer: &Id, start: (i64, i32)) -> String {
    format!("{payer}@{}.{:09}", start.0, start.1)
}

pub fn mirror_tx_id(payer: &Id, start: (i64, i32)) -> String {
    format!("{payer}-{}-{:09}", start.0, start.1)
}

pub fn valid_start_now() -> (i64, i32) {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap();
    let mut r = [0u8; 4];
    crate::secure::random_bytes(&mut r);
    let back = 5 + (u32::from_le_bytes(r) % 5) as i64; // zegar węzłów może się spieszyć
    (now.as_secs() as i64 - back, (now.subsec_nanos() % 1_000_000_000) as i32)
}

pub fn random_node() -> (&'static str, u64) {
    let mut r = [0u8; 4];
    crate::secure::random_bytes(&mut r);
    NODES[(u32::from_le_bytes(r) as usize) % NODES.len()]
}

pub fn node_host(num: u64) -> Option<&'static str> {
    NODES.iter().find(|(_, n)| *n == num).map(|(h, _)| *h)
}

/// Metoda gRPC dla danego typu ciała transakcji.
pub fn grpc_method(body: &[u8]) -> Result<&'static str, String> {
    let m = proto::parse(body)?;
    for (f, _) in &m {
        let r = match f {
            14 => "CryptoService/cryptoTransfer",
            15 => "CryptoService/updateAccount",
            11 => "CryptoService/createAccount",
            48 => "CryptoService/approveAllowances",
            49 => "CryptoService/deleteAllowances",
            40 => "TokenService/associateTokens",
            41 => "TokenService/dissociateTokens",
            58 => "TokenService/airdropTokens",
            59 => "TokenService/cancelAirdrop",
            60 => "TokenService/claimAirdrop",
            57 => "TokenService/rejectToken",
            7 => "SmartContractService/contractCallMethod",
            27 => "ConsensusService/submitMessage",
            44 => "ScheduleService/signSchedule",
            52 => "UtilService/prng",
            _ => continue,
        };
        return Ok(r);
    }
    Err("Nieobsługiwany typ transakcji Hedera".into())
}

fn precheck_text(code: u64) -> String {
    match code {
        1 => "niepoprawna transakcja".into(),
        2 => "konto płacące nie istnieje".into(),
        3 => "zły węzeł".into(),
        4 => "transakcja wygasła".into(),
        5 => "zły czas startu (zegar urządzenia?)".into(),
        7 => "nieprawidłowy podpis".into(),
        9 => "za niska maksymalna opłata".into(),
        10 => "za mało HBAR na opłatę".into(),
        11 => "duplikat transakcji".into(),
        12 => "węzeł zajęty".into(),
        15 => "zły identyfikator konta".into(),
        28 => "za mało HBAR".into(),
        51 => "typ podpisu nie pasuje do klucza konta".into(),
        64 => "transakcja zbyt duża".into(),
        c => format!("kod {c}"),
    }
}

/// Wysyłka przez gRPC-web. Zwraca kod precheck (0 = OK).
pub async fn submit(net: &Net, node: u64, method: &str, transaction: &[u8]) -> Result<(), String> {
    let host = node_host(node).ok_or("Węzeł Hedera spoza listy zaufanych bramek gRPC-web")?;
    let mut frame = vec![0u8];
    frame.extend_from_slice(&(transaction.len() as u32).to_be_bytes());
    frame.extend_from_slice(transaction);
    let url = format!("https://{host}:443/proto.{method}");
    let (st, body, hdr) = net
        .http_full("POST", &url, &[("Content-Type", "application/grpc-web+proto"), ("X-Grpc-Web", "1"), ("X-User-Agent", "bastion-wallet")], Some(frame))
        .await?;
    if !(200..300).contains(&st) {
        return Err(format!("Węzeł Hedera zwrócił {st}"));
    }
    if let Some(gs) = hdr.iter().find(|(k, _)| k == "grpc-status").map(|(_, v)| v.clone()) {
        if gs != "0" {
            let m = hdr.iter().find(|(k, _)| k == "grpc-message").map(|(_, v)| v.clone()).unwrap_or_default();
            return Err(format!("Węzeł Hedera: błąd gRPC {gs} {m}"));
        }
    }
    // ramki: [flaga][długość][dane]
    let mut p = 0;
    while p + 5 <= body.len() {
        let flag = body[p];
        let n = u32::from_be_bytes(body[p + 1..p + 5].try_into().unwrap()) as usize;
        let data = body.get(p + 5..p + 5 + n).ok_or("Hedera: urwana odpowiedź")?;
        p += 5 + n;
        if flag & 0x80 != 0 {
            let t = String::from_utf8_lossy(data);
            if let Some(l) = t.lines().find(|l| l.to_ascii_lowercase().starts_with("grpc-status:")) {
                if l[12..].trim() != "0" {
                    return Err(format!("Węzeł Hedera: błąd gRPC {}", t.replace("\r\n", " ")));
                }
            }
            continue;
        }
        let m = proto::parse(data)?;
        let code = get_u(&m, 1);
        if code == 0 {
            return Ok(());
        }
        return Err(format!("Hedera odrzuciła transakcję: {}", precheck_text(code)));
    }
    Err("Hedera: brak odpowiedzi węzła".into())
}

// ---------------- przegląd transakcji od dAppa ----------------

pub struct BodyInfo {
    pub payer: Option<Id>,
    pub node: Option<Id>,
    pub valid_start: (i64, i32),
    pub fee: u64,
}

fn acct_text(b: &[u8]) -> String {
    match proto::parse(b) {
        Ok(m) => match Id::from_fields(&m) {
            Some(i) => i.to_string(),
            None => get_b(&m, 4).map(|a| if a.len() == 20 { format!("0x{}", keys::hex(a)) } else { "alias".into() }).unwrap_or_else(|| "?".into()),
        },
        Err(_) => "?".into(),
    }
}

fn acct_is(b: &[u8], me: &Id) -> bool {
    proto::parse(b).ok().and_then(|m| Id::from_fields(&m)).map(|i| i == *me).unwrap_or(false)
}

pub fn hbar_text(t: i64) -> String {
    let s = super::fmt_units(t.unsigned_abs() as u128, DECIMALS);
    if t < 0 {
        format!("-{s}")
    } else {
        s
    }
}

pub fn body_info(body: &[u8]) -> Result<BodyInfo, String> {
    let m = proto::parse(body)?;
    let (payer, vs) = match get_b(&m, 1) {
        Some(t) => {
            let tm = proto::parse(t)?;
            let ts = get_b(&tm, 1).map(proto::parse).transpose()?.unwrap_or_default();
            (get_b(&tm, 2).and_then(|a| proto::parse(a).ok()).and_then(|a| Id::from_fields(&a)), (get_u(&ts, 1) as i64, get_u(&ts, 2) as i32))
        }
        None => (None, (0, 0)),
    };
    let node = get_b(&m, 2).and_then(|a| proto::parse(a).ok()).and_then(|a| Id::from_fields(&a));
    Ok(BodyInfo { payer, node, valid_start: vs, fee: get_u(&m, 3) })
}

/// `token_meta(id) -> (symbol, decimals)` – z pamięci podręcznej (opcjonalnie).
pub fn review_body(body: &[u8], me: &Id, token_meta: &dyn Fn(&Id) -> Option<(String, u32)>) -> Review {
    let mut rv = Review::default();
    let m = match proto::parse(body) {
        Ok(m) => m,
        Err(e) => {
            rv.blockers.push(e);
            return rv;
        }
    };
    rv.lines.push(Line::kv("Sieć", "Hedera MainNet"));
    match body_info(body) {
        Ok(bi) => {
            if bi.payer.as_ref() != Some(me) {
                rv.warnings.push(format!("Opłatę płaci inne konto ({})", bi.payer.map(|p| p.to_string()).unwrap_or("?".into())));
            }
            if let Some(n) = bi.node {
                if node_host(n.num).is_none() {
                    rv.warnings.push(format!("Węzeł {n} spoza listy znanych węzłów"));
                }
            }
            rv.fees = format!("{} HBAR (maks.)", hbar_text(bi.fee as i64));
            if bi.fee > 20 * 100_000_000 {
                rv.blockers.push("Maksymalna opłata przekracza 20 HBAR – zablokowano".into());
            } else if bi.fee > 5 * 100_000_000 {
                rv.warnings.push("Wysoka maksymalna opłata (ponad 5 HBAR)".into());
            }
        }
        Err(e) => rv.blockers.push(e),
    }
    if let Some(memo) = get_b(&m, 6) {
        rv.lines.push(Line::kv("Memo", &String::from_utf8_lossy(memo).chars().take(100).collect::<String>()));
    }
    if has(&m, 73) {
        rv.blockers.push("Transakcje wsadowe (batch) nie są obsługiwane".into());
    }
    let tok_name = |t: &[u8]| -> (String, u32, Option<Id>) {
        let id = proto::parse(t).ok().map(|f| Id { shard: get_u(&f, 1), realm: get_u(&f, 2), num: get_u(&f, 3) });
        match id.and_then(|i| token_meta(&i)) {
            Some((s, d)) => (format!("{s} ({})", id.unwrap()), d, id),
            None => (format!("token {}", id.map(|i| i.to_string()).unwrap_or("?".into())), 0, id),
        }
    };
    let mut known = false;
    for (f, v) in &m {
        let proto::WV::B(b) = v else { continue };
        if matches!(f, 1 | 2 | 4 | 6 | 1001) {
            continue;
        }
        let inner = match proto::parse(b) {
            Ok(x) => x,
            Err(e) => {
                rv.blockers.push(e);
                continue;
            }
        };
        match f {
            14 => {
                known = true;
                if let Some(tl) = get_b(&inner, 1) {
                    let tl = proto::parse(tl).unwrap_or_default();
                    for aa in all_b(&tl, 1) {
                        let a = proto::parse(aa).unwrap_or_default();
                        let who = get_b(&a, 1).unwrap_or(&[]);
                        let amt = get_s(&a, 2);
                        let mine = acct_is(who, me);
                        let appr = get_u(&a, 3) != 0;
                        rv.lines.push(Line::op(1, &format!("HBAR {} {}{}", if amt < 0 { "z" } else { "do" }, if mine { "Twojego konta".to_string() } else { acct_text(who) }, format!(": {} HBAR{}", hbar_text(amt.abs()), if appr { " (z przyzwolenia)" } else { "" }))));
                        if mine && amt < 0 {
                            rv.add_out("HBAR", amt.unsigned_abs() as u128, DECIMALS);
                        }
                    }
                }
                for ttl in all_b(&inner, 2) {
                    let t = proto::parse(ttl).unwrap_or_default();
                    let (name, dec, _) = tok_name(get_b(&t, 1).unwrap_or(&[]));
                    for aa in all_b(&t, 2) {
                        let a = proto::parse(aa).unwrap_or_default();
                        let who = get_b(&a, 1).unwrap_or(&[]);
                        let amt = get_s(&a, 2);
                        let mine = acct_is(who, me);
                        rv.lines.push(Line::op(1, &format!("{name} {} {}: {}", if amt < 0 { "z" } else { "do" }, if mine { "Twojego konta".to_string() } else { acct_text(who) }, super::fmt_units(amt.unsigned_abs() as u128, dec))));
                        if mine && amt < 0 {
                            rv.add_out(&name, amt.unsigned_abs() as u128, dec);
                        }
                    }
                    for nt in all_b(&t, 3) {
                        let n = proto::parse(nt).unwrap_or_default();
                        let from = get_b(&n, 1).unwrap_or(&[]);
                        let to = get_b(&n, 2).unwrap_or(&[]);
                        rv.lines.push(Line::op(1, &format!("NFT {name} #{}: {} → {}", get_u(&n, 3), acct_text(from), acct_text(to))));
                        if acct_is(from, me) {
                            rv.out.push((format!("NFT {name}"), format!("#{}", get_u(&n, 3))));
                        }
                    }
                }
            }
            40 | 41 => {
                known = true;
                let names: Vec<String> = all_b(&inner, 2).iter().map(|t| tok_name(t).0).collect();
                rv.lines.push(Line::op(1, &format!("{} tokenów: {}", if *f == 40 { "Powiązanie" } else { "Odłączenie" }, names.join(", "))));
            }
            7 => {
                known = true;
                let c = get_b(&inner, 1).and_then(|c| proto::parse(c).ok()).unwrap_or_default();
                let cid = if has(&c, 4) { format!("0x{}", keys::hex(get_b(&c, 4).unwrap_or(&[]))) } else { format!("{}.{}.{}", get_u(&c, 1), get_u(&c, 2), get_u(&c, 3)) };
                let gas = get_u(&inner, 2);
                let amount = get_u(&inner, 3) as i64;
                let params = get_b(&inner, 4).unwrap_or(&[]);
                let sel = if params.len() >= 4 { format!("0x{}", keys::hex(&params[..4])) } else { "—".into() };
                rv.lines.push(Line::op(1, &format!("Wywołanie kontraktu {cid}, funkcja {sel}")));
                rv.lines.push(Line::kv("Limit gazu", &gas.to_string()));
                if amount > 0 {
                    rv.lines.push(Line::kv("Wysyłasz do kontraktu", &format!("{} HBAR", hbar_text(amount))));
                    rv.add_out("HBAR", amount as u128, DECIMALS);
                }
                rv.warnings.push("Kontrakt może przenieść tokeny, na które wcześniej dałeś przyzwolenie".into());
            }
            48 => {
                known = true;
                for ca in all_b(&inner, 1) {
                    let a = proto::parse(ca).unwrap_or_default();
                    rv.lines.push(Line::op(1, &format!("Przyzwolenie HBAR dla {}: {} HBAR", acct_text(get_b(&a, 2).unwrap_or(&[])), hbar_text(get_u(&a, 3) as i64))));
                }
                for ta in all_b(&inner, 3) {
                    let a = proto::parse(ta).unwrap_or_default();
                    let (name, dec, _) = tok_name(get_b(&a, 1).unwrap_or(&[]));
                    let amt = get_u(&a, 4);
                    rv.lines.push(Line::op(1, &format!("Przyzwolenie {name} dla {}: {}", acct_text(get_b(&a, 3).unwrap_or(&[])), super::fmt_units(amt as u128, dec))));
                    if amt >= i64::MAX as u64 / 2 {
                        rv.warnings.push(format!("Nieograniczone przyzwolenie na {name}"));
                    }
                }
                for na in all_b(&inner, 2) {
                    let a = proto::parse(na).unwrap_or_default();
                    let (name, _, _) = tok_name(get_b(&a, 1).unwrap_or(&[]));
                    let all = get_b(&a, 5).and_then(|x| proto::parse(x).ok()).map(|x| get_u(&x, 1) != 0).unwrap_or(false);
                    rv.lines.push(Line::op(1, &format!("Przyzwolenie NFT {name} dla {}{}", acct_text(get_b(&a, 3).unwrap_or(&[])), if all { " – WSZYSTKIE egzemplarze" } else { "" })));
                    if all {
                        rv.warnings.push(format!("Przyzwolenie na wszystkie NFT kolekcji {name}"));
                    }
                }
                rv.warnings.push("Przyzwolenie pozwala innemu kontu/kontraktowi wydawać Twoje środki do podanej kwoty".into());
            }
            49 => {
                known = true;
                rv.lines.push(Line::op(1, "Cofnięcie przyzwoleń NFT"));
            }
            58 | 59 | 60 | 57 => {
                known = true;
                rv.lines.push(Line::op(1, match f {
                    58 => "Airdrop tokenów",
                    59 => "Anulowanie airdropu",
                    60 => "Odebranie airdropu",
                    _ => "Odrzucenie tokenów",
                }));
                if *f == 58 {
                    rv.warnings.push("Airdrop wysyła Twoje tokeny do innych kont".into());
                }
            }
            27 => {
                known = true;
                rv.lines.push(Line::op(1, "Wiadomość w temacie konsensusu (HCS)"));
            }
            44 => {
                known = true;
                rv.lines.push(Line::op(1, "Podpis zaplanowanej transakcji (treść niewidoczna)"));
                // ScheduleSign dokłada nasz podpis do transakcji, której treści nie
                // sprawdzamy – mogłaby to być zmiana klucza konta (CryptoUpdate) albo
                // przelew całego salda, czyli dokładnie to, co blokujemy wprost.
                rv.blockers.push("Podpis zaplanowanej transakcji (ScheduleSign) – Bastion nie widzi jej treści, więc jej nie podpisze".into());
            }
            52 => {
                known = true;
                rv.lines.push(Line::op(1, "Generowanie liczby losowej"));
            }
            15 => {
                known = true;
                let target = get_b(&inner, 2).map(acct_text).unwrap_or("?".into());
                rv.lines.push(Line::op(1, &format!("Zmiana ustawień konta {target}")));
                if has(&inner, 3) {
                    rv.blockers.push("dApp próbuje zmienić klucz konta – zablokowano".into());
                }
                if has(&inner, 4) || has(&inner, 13) {
                    rv.blockers.push("Zmiana pośrednika lub wymogu podpisu odbiorcy – zablokowano".into());
                }
            }
            12 => {
                known = true;
                rv.lines.push(Line::op(1, "Usunięcie konta"));
                rv.blockers.push("dApp próbuje usunąć Twoje konto i przenieść saldo – zablokowano".into());
            }
            50 => {
                known = true;
                rv.lines.push(Line::op(1, "Transakcja Ethereum (EVM)"));
                rv.blockers.push("Transakcje EVM nie są obsługiwane".into());
            }
            11 => {
                known = true;
                rv.lines.push(Line::op(1, "Utworzenie nowego konta (płacisz Ty)"));
                if let Some(bal) = Some(get_u(&inner, 2)).filter(|x| *x > 0) {
                    rv.add_out("HBAR", bal as u128, DECIMALS);
                }
            }
            _ if *f >= 7 => {
                known = true;
                rv.blockers.push(format!("Typ transakcji Hedera (pole {f}) nie jest obsługiwany ze względów bezpieczeństwa"));
            }
            _ => {}
        }
    }
    if !known {
        rv.blockers.push("Pusta transakcja Hedera".into());
    }
    rv.finalize();
    rv
}

/// Prefiks wiadomości (hedera_signMessage). Długość liczona w jednostkach UTF-16 – jak w JS.
pub fn message_prefixed(msg: &str) -> Vec<u8> {
    let n = msg.encode_utf16().count();
    format!("\x19Hedera Signed Message:\n{n}{msg}").into_bytes()
}

pub fn signature_map_b64(pairs: &[PW]) -> String {
    let mut sm = PW::default();
    for p in pairs {
        sm.msg(1, p);
    }
    data_encoding::BASE64.encode(&sm.0)
}

/// Rozbiór `Transaction` / `TransactionList` (base64 od dAppa) na listę ciał z podpisami.
pub struct ExtTx {
    pub body: Vec<u8>,
    pub sig_pairs: Vec<Vec<u8>>,
}

pub fn parse_transaction_list(bytes: &[u8]) -> Result<Vec<ExtTx>, String> {
    let m = proto::parse(bytes)?;
    // TransactionList: pole 1 (powtarzane Transaction). Transaction: pole 5 albo 4/3.
    let items: Vec<&[u8]> = if m.iter().all(|(f, _)| *f == 1) && !m.is_empty() { all_b(&m, 1) } else { vec![bytes] };
    let mut out = vec![];
    for t in items {
        let tm = proto::parse(t)?;
        let (body, sm) = if let Some(stb) = get_b(&tm, 5) {
            let s = proto::parse(stb)?;
            (get_b(&s, 1).ok_or("Hedera: brak bodyBytes")?.to_vec(), get_b(&s, 2).map(|x| x.to_vec()))
        } else {
            (get_b(&tm, 4).ok_or("Hedera: brak ciała transakcji")?.to_vec(), get_b(&tm, 3).map(|x| x.to_vec()))
        };
        let sig_pairs = match sm {
            Some(s) => all_b(&proto::parse(&s)?, 1).iter().map(|x| x.to_vec()).collect(),
            None => vec![],
        };
        out.push(ExtTx { body, sig_pairs });
    }
    if out.is_empty() || out.len() > 40 {
        return Err("Hedera: zła lista transakcji".into());
    }
    Ok(out)
}

// ---------------- Mirror Node ----------------

fn mirror_base(net: &Net) -> String {
    if !net.settings.hedera_mirror_url.is_empty() {
        net.settings.hedera_mirror_url.trim_end_matches('/').to_string()
    } else {
        MIRROR.to_string()
    }
}

/// Adres EVM „long-zero” konta 0.0.x.
pub fn long_zero(id: &Id) -> [u8; 20] {
    let mut a = [0u8; 20];
    a[0..4].copy_from_slice(&(id.shard as u32).to_be_bytes());
    a[4..12].copy_from_slice(&id.realm.to_be_bytes());
    a[12..20].copy_from_slice(&id.num.to_be_bytes());
    a
}

/// eth_call / estimateGas przez Mirror Node (`/api/v1/contracts/call`).
/// `value` w tinybarach. Zwraca bajty wyniku (przy estimate – słowo z limitem gazu).
pub async fn evm_call(net: &Net, from: &[u8; 20], to: &[u8; 20], value: u64, data: &[u8], estimate: bool) -> Result<Vec<u8>, String> {
    let body = serde_json::to_vec(&serde_json::json!({
        "block": "latest", "estimate": estimate, "from": format!("0x{}", keys::hex(from)),
        "to": format!("0x{}", keys::hex(to)), "data": format!("0x{}", keys::hex(data)), "value": value,
    }))
    .unwrap();
    let (st, resp) = net.http("POST", &format!("{}/api/v1/contracts/call", mirror_base(net)), &[("Content-Type", "application/json"), ("Accept", "application/json")], Some(body)).await?;
    let v: Value = serde_json::from_slice(&resp).unwrap_or(Value::Null);
    if !(200..300).contains(&st) {
        let m = v["_status"]["messages"][0]["detail"].as_str().or(v["_status"]["messages"][0]["message"].as_str()).unwrap_or("błąd wykonania");
        return Err(format!("Hedera (symulacja kontraktu): {}", m.chars().take(160).collect::<String>()));
    }
    let r = v["result"].as_str().ok_or("Mirror Node: brak wyniku")?;
    keys::unhex(r.trim_start_matches("0x"))
}

pub async fn mirror(net: &Net, path: &str) -> Result<Option<Value>, String> {
    let (st, body) = net.http("GET", &format!("{}{path}", mirror_base(net)), &[("Accept", "application/json")], None).await?;
    match st {
        404 => Ok(None),
        200..=299 => serde_json::from_slice(&body).map(Some).map_err(|_| "Mirror Node: zła odpowiedź".into()),
        _ => Err(format!("Mirror Node zwrócił {st}")),
    }
}

/// Konta przypisane do klucza publicznego.
pub async fn accounts_for_key(net: &Net, pk_hex: &str) -> Result<Vec<Id>, String> {
    let v = mirror(net, &format!("/api/v1/accounts?account.publickey={pk_hex}&balance=false&limit=10")).await?.unwrap_or(Value::Null);
    Ok(v["accounts"].as_array().into_iter().flatten().filter(|a| a["deleted"].as_bool() != Some(true)).filter_map(|a| a["account"].as_str().and_then(|s| Id::parse(s).ok())).collect())
}

/// Wynik transakcji z Mirror Node (czeka do ~20 s).
pub async fn wait(net: &Net, mirror_id: &str) -> Result<String, String> {
    for _ in 0..10 {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        if let Ok(Some(v)) = mirror(net, &format!("/api/v1/transactions/{mirror_id}")).await {
            if let Some(r) = v["transactions"][0]["result"].as_str() {
                return if r == "SUCCESS" { Ok(r.to_string()) } else { Err(format!("Transakcja zapisana z błędem: {r}")) };
            }
        }
    }
    Ok("pending".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hip15() {
        assert_eq!(checksum("0.0.123"), "vfmkw");
        assert_eq!(checksum("0.0.456858"), "ojdqc");
        assert_eq!(checksum("0.0.1"), "dfkxr");
        assert!(Id::parse("0.0.123-vfmkw").is_ok());
        assert!(Id::parse("0.0.123-vfmkx").is_err());
    }

    #[test]
    fn zigzag() {
        let mut w = PW::default();
        w.sint(2, -1);
        assert_eq!(w.0, vec![0x10, 0x01]);
    }

    /// Transakcje zamrożone przez @hiero-ledger/sdk (tests/data/hbar_dapp_txs.json).
    #[test]
    fn dapp_txs_from_sdk() {
        let v: serde_json::Value = serde_json::from_str(include_str!("../../tests/data/hbar_dapp_txs.json")).unwrap();
        let me = Id::parse(v["me"].as_str().unwrap()).unwrap();
        let get = |k: &str| parse_transaction_list(&data_encoding::BASE64.decode(v[k].as_str().unwrap().as_bytes()).unwrap()).unwrap();
        let meta = |i: &Id| -> Option<(String, u32)> { if i.num == 456858 { Some(("USDC".into(), 6)) } else { None } };
        let t = get("transfer");
        assert_eq!(t.len(), 3, "po jednym wariancie na węzeł");
        let nodes: Vec<u64> = t.iter().map(|x| body_info(&x.body).unwrap().node.unwrap().num).collect();
        assert_eq!(nodes, vec![3, 4, 5]);
        let bi = body_info(&t[0].body).unwrap();
        assert_eq!(bi.payer, Some(me));
        assert_eq!(bi.valid_start, (1_800_000_000, 42));
        let r = review_body(&t[0].body, &me, &meta);
        assert!(r.blockers.is_empty(), "{:?}", r.blockers);
        assert!(r.out.iter().any(|(n, a)| n == "HBAR" && a == "2.5"), "{:?}", r.out);
        assert!(r.out.iter().any(|(n, a)| n.starts_with("USDC") && a == "1.5"), "{:?}", r.out);
        assert_eq!(grpc_method(&t[0].body).unwrap(), "CryptoService/cryptoTransfer");
        let c = review_body(&get("contract")[0].body, &me, &meta);
        assert!(c.blockers.is_empty());
        assert!(c.lines.iter().any(|l| l.title.contains("0.0.3949434") && l.title.contains("0x5ae401dc")));
        assert!(c.out.iter().any(|(n, a)| n == "HBAR" && a == "250"));
        let a = review_body(&get("allowance")[0].body, &me, &meta);
        assert!(a.blockers.is_empty());
        assert!(a.warnings.iter().any(|w| w.contains("wszystkie NFT")));
        assert_eq!(grpc_method(&get("associate")[0].body).unwrap(), "TokenService/associateTokens");
        for k in ["update_key", "delete", "eth"] {
            assert!(!review_body(&get(k)[0].body, &me, &meta).blockers.is_empty(), "{k} powinno być zablokowane");
        }
    }
}

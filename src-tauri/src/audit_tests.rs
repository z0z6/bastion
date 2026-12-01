//! Testy regresji z audytu bezpieczeństwa (grudzień 2026).
//! Każdy test odtwarza konkretny scenariusz ataku – na kodzie sprzed poprawek
//! część z nich kończy się paniką (w buildzie release: `panic = "abort"` =>
//! zamknięcie całej aplikacji) albo brakiem blokady.

use crate::algo::msgpack::D;
use crate::chains;
use crate::extgroup;
use serde_json::json;
use std::panic::catch_unwind;

fn gh() -> Vec<u8> {
    extgroup::mainnet_gh()
}

fn pay(snd: [u8; 32], rcv: [u8; 32], amt: u64, fee: u64) -> D {
    D::Map(vec![
        ("amt".into(), D::U(amt)),
        ("fee".into(), D::U(fee)),
        ("gh".into(), D::Bin(gh())),
        ("rcv".into(), D::Bin(rcv.to_vec())),
        ("snd".into(), D::Bin(snd.to_vec())),
        ("type".into(), D::Str("pay".into())),
    ])
}

/// dApp (WalletConnect algo_signTxn) wysyła grupę z kwotami/opłatami bliskimi u64::MAX.
/// Przed poprawką: przepełnienie `eff.fees +=` / `out +=` => panic => abort procesu.
#[test]
fn algo_review_overflow_does_not_crash() {
    let me = [1u8; 32];
    let other = [2u8; 32];
    let txns = vec![pay(me, other, u64::MAX, u64::MAX), pay(me, other, u64::MAX, u64::MAX)];
    let r = catch_unwind(|| extgroup::review(&txns, &[true, true], &|a| *a == me, &|_| ("X".into(), 0)));
    assert!(r.is_ok(), "przegląd grupy od dAppa nie może kończyć się paniką");
}

/// Review::add_out – Stellar rzutuje kwoty i64 na u128 (ujemna kwota => ~2^128).
#[test]
fn review_add_out_overflow_does_not_crash() {
    let r = catch_unwind(|| {
        let mut rv = chains::Review::default();
        rv.add_out("XLM", (-1i64) as u128, 7);
        rv.add_out("XLM", (-1i64) as u128, 7);
        rv.finalize();
    });
    assert!(r.is_ok());
}

/// Cardano: wyjścia z dAppa z coin = u64::MAX sumowane w Val::add.
#[test]
fn ada_val_add_overflow_does_not_crash() {
    let r = catch_unwind(|| {
        let mut a = chains::ada::Val::default();
        let b = chains::ada::Val { coin: u64::MAX, ..Default::default() };
        a.add(&b);
        a.add(&b);
    });
    assert!(r.is_ok());
}

/// Hedera: ScheduleSign (pole 44) dokłada nasz podpis do zaplanowanej transakcji,
/// której treści portfel nie widzi (może to być np. zmiana klucza konta albo
/// przelew całego salda). Musi być zablokowane.
#[test]
fn hedera_schedule_sign_is_blocked() {
    // TransactionBody { 1: TransactionID{1: Timestamp{1:1}, 2: AccountID{3:7}}, 3: fee=1000, 44: ScheduleSign{1: ScheduleID{3:5}} }
    let body: Vec<u8> = vec![
        0x0a, 0x08, 0x0a, 0x02, 0x08, 0x01, 0x12, 0x02, 0x18, 0x07, // transactionID
        0x18, 0xe8, 0x07, // transactionFee = 1000
        0xe2, 0x02, 0x04, 0x0a, 0x02, 0x18, 0x05, // scheduleSign { scheduleID 0.0.5 }
    ];
    let me = chains::hbar::Id { shard: 0, realm: 0, num: 7 };
    let rv = chains::hbar::review_body(&body, &me, &|_| None);
    assert!(!rv.blockers.is_empty(), "ScheduleSign musi być blokowane: {:?}", rv.warnings);
}

/// HTTP (bez TLS) dozwolone tylko dla hostów w sieci lokalnej – sprawdzane po prefiksie,
/// więc `10.0.0.1@evil.example` (userinfo) albo `127.evil.example` przechodziły.
#[test]
fn validate_url_rejects_public_hosts_over_http() {
    for u in [
        "http://10.0.0.1@evil.example/",
        "http://127.evil.example/",
        "http://192.168.1.1.nip.io.evil.example/",
        "http://172.16.0.1:80@evil.example/",
    ] {
        assert!(crate::net::validate_url(u).is_err(), "powinno być odrzucone: {u}");
    }
    for u in ["http://127.0.0.1:4001", "http://localhost:8980", "http://192.168.1.10/", "http://[::1]:4001", "https://mainnet-api.algonode.cloud"] {
        assert!(crate::net::validate_url(u).is_ok(), "powinno być dozwolone: {u}");
    }
}

/// EIP-712: domena z chainId=50 w obiekcie `domain`, ale BEZ chainId w typie
/// EIP712Domain – chainId nie wchodzi do skrótu, więc podpis nie jest związany
/// z siecią XDC (a przegląd pokazywał „XDC”).
#[test]
fn eip712_chain_id_must_be_hashed() {
    let td = json!({
        "types": {
            "EIP712Domain": [{"name": "name", "type": "string"}, {"name": "verifyingContract", "type": "address"}],
            "Permit": [{"name": "owner", "type": "address"}, {"name": "value", "type": "uint256"}]
        },
        "primaryType": "Permit",
        "domain": {"name": "Token", "verifyingContract": "0x000000000000000000000000000000000000dEaD", "chainId": 50},
        "message": {"owner": "0x000000000000000000000000000000000000dEaD", "value": "1"}
    });
    let t = chains::evm::typed_data(&td).unwrap();
    let rv = chains::evm::review_typed(&t);
    assert!(!rv.blockers.is_empty(), "chainId spoza typu EIP712Domain nie może wyglądać na podpis dla XDC");
}

/// Cardano: `cardano_submitTx` jest obsługiwane AUTOMATYCZNIE (bez okna) – każdy
/// połączony dApp mógł zamknąć portfel transakcją z nagłówkiem długości 2^64-1.
#[test]
fn ada_cbor_huge_length_is_error_not_panic() {
    let mut tx = vec![0x84, 0x5b];
    tx.extend_from_slice(&[0xff; 8]);
    let r = catch_unwind(|| chains::ada::parse_tx(&tx).is_err());
    assert_eq!(r.ok(), Some(true));
}

/// Cardano: głęboko zagnieżdżone tablice – rekurencja `skip` bez limitu przepełniała stos
/// (SIGSEGV – nie da się tego złapać, ginie cały proces).
#[test]
fn ada_cbor_deep_nesting_is_rejected() {
    let mut tx = vec![0x84];
    tx.extend(std::iter::repeat(0x81).take(200_000));
    tx.push(0x00);
    let h = std::thread::Builder::new().stack_size(256 * 1024).spawn(move || chains::ada::parse_tx(&tx).is_err()).unwrap();
    assert!(h.join().unwrap());
}

fn axfer(snd: [u8; 32], rcv: [u8; 32], xaid: u64, amt: u64) -> D {
    D::Map(vec![
        ("aamt".into(), D::U(amt)),
        ("arcv".into(), D::Bin(rcv.to_vec())),
        ("fee".into(), D::U(1000)),
        ("gh".into(), D::Bin(gh())),
        ("snd".into(), D::Bin(snd.to_vec())),
        ("type".into(), D::Str("axfer".into())),
        ("xaid".into(), D::U(xaid)),
    ])
}

/// Swap ASA -> X: router (API strony trzeciej) dokłada przelew ALGO albo innego
/// tokenu do własnego adresu. Wcześniej wypływ ALGO przy sprzedaży tokena nie
/// był w ogóle liczony, a inne tokeny i `aclose` dawały tylko ostrzeżenie.
#[test]
fn swap_policy_blocks_side_drains() {
    let me = [1u8; 32];
    let thief = [9u8; 32];
    let usdc = crate::algo::USDC_ASSET_ID;
    // poprawny swap: 10 USDC do aplikacji routera
    let ok = vec![axfer(me, thief, usdc, 10_000_000)];
    assert!(crate::swap::policy(&ok, &[true], &me, usdc, 10_000_000).is_empty());
    // + 50 ALGO do złodzieja
    let g = vec![axfer(me, thief, usdc, 10_000_000), pay(me, thief, 50_000_000, 1000)];
    assert!(!crate::swap::policy(&g, &[true, true], &me, usdc, 10_000_000).is_empty());
    // + inny token
    let g = vec![axfer(me, thief, usdc, 10_000_000), axfer(me, thief, 386192725, 1)];
    assert!(!crate::swap::policy(&g, &[true, true], &me, usdc, 10_000_000).is_empty());
    // zamknięcie pozycji tokena (aclose) na adres złodzieja
    let mut t = axfer(me, thief, usdc, 10_000_000);
    t.set("aclose", D::Bin(thief.to_vec()));
    assert!(!crate::swap::policy(&[t], &[true], &me, usdc, 10_000_000).is_empty());
    // ALGO -> X: dopuszczalna tylko niewielka nadwyżka (rezerwy), nie 2 ALGO
    let g = vec![pay(me, thief, 10_000_000 + 1_900_000, 1000)];
    assert!(!crate::swap::policy(&g, &[true], &me, 0, 10_000_000).is_empty());
    // opłata ustawiona przez router na całe saldo
    let g = vec![pay(me, thief, 1, 50_000_000)];
    assert!(!crate::swap::policy(&g, &[true], &me, 0, 10).is_empty());
}

/// msgpack: zduplikowane klucze (przegląd czyta pierwszy, inne dekodery ostatni).
#[test]
fn msgpack_duplicate_keys_rejected() {
    // {"a":1,"a":2}
    let raw = [0x82, 0xa1, b'a', 0x01, 0xa1, b'a', 0x02];
    assert!(crate::algo::msgpack::decode(&raw).is_err());
}

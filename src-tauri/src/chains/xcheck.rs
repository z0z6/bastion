//! Eksport wektorów do weryfikacji krzyżowej z oficjalnymi SDK
//! (tests/xcheck_js/chains.mjs: @stellar/stellar-sdk, xrpl/ripple-*, @hiero-ledger/sdk).

use super::*;
use serde_json::{json, Value};

const M12: &str = "illness spike retreat truth genius clock brain pass fit cave bargain toe";
const M24: &str = "void come effort suffer camp survey warrior heavy shoot primary clutch crush open amazing screen patrol group space point ten exist slush involve unfold";

fn ent(m: &str) -> SecretBuf {
    keys::words_to_entropy(&crate::algo::mnemonic::normalize_words(m)).unwrap()
}

fn xlm_vectors() -> Value {
    let e = ent(M12);
    let seed = keys::bip39_seed(e.as_slice(), "");
    let main = keys::slip10_ed25519(seed.as_slice(), xlm::PATH_MAIN);
    let rot = keys::slip10_ed25519(seed.as_slice(), xlm::PATH_ROT);
    let pk = keys::ed25519_public(main.as_slice());
    let rpk = keys::ed25519_public(rot.as_slice());
    let dest = xlm::parse_account("GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN").unwrap();
    let usdc = xlm::Asset::parse("USDC", "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN").unwrap();
    let velo = xlm::Asset::parse("VELOTOKEN12", "GDM4RQUQQUVSKQA7S6EM7XBZP3FCGH4Q7CL6TABQ7B2BEJ5ERARM2M5M").unwrap();
    let txs = vec![
        xlm::TxSpec { source: pk, fee: 100, seq: 123456789012, max_time: 1_900_000_000, memo: xlm::Memo::Text("bastion".into()), ops: vec![xlm::Op::Payment { dest, mux: None, asset: xlm::Asset::Native, amount: 12_345_678 }] },
        xlm::TxSpec { source: pk, fee: 200, seq: 7, max_time: 1_900_000_000, memo: xlm::Memo::Id(42), ops: vec![xlm::Op::ChangeTrust { asset: usdc.clone(), limit: i64::MAX }, xlm::Op::Payment { dest, mux: Some(99), asset: usdc, amount: 5 }] },
        xlm::TxSpec { source: pk, fee: 300, seq: 8, max_time: 1_900_000_000, memo: xlm::Memo::None, ops: vec![xlm::Op::CreateAccount { dest, amount: 10_000_000 }, xlm::Op::ChangeTrust { asset: velo, limit: 1000 }] },
        xlm::TxSpec { source: pk, fee: 100, seq: 9, max_time: 1_900_000_000, memo: xlm::Memo::None, ops: vec![xlm::Op::Rotate { signer: rpk, master_weight: 0 }] },
    ];
    let mut out = vec![];
    for t in &txs {
        let x = xlm::encode_tx(t);
        let env = xlm::envelope(&x, &[], main.as_slice());
        let b64 = data_encoding::BASE64.encode(&env);
        let parsed = xlm::parse_envelope(&b64, &pk).unwrap();
        assert_eq!(parsed.tx, x);
        out.push(json!({"envelope": b64, "hash": xlm::tx_hash_hex(&x), "review": parsed.review}));
    }
    // rotacja musi zostać zablokowana, gdy przychodzi od dAppa
    let rot_review = xlm::parse_envelope(out[3]["envelope"].as_str().unwrap(), &pk).unwrap().review;
    assert!(!rot_review.blockers.is_empty());
    json!({
        "mnemonic": M12,
        "address": xlm::account_id(&pk),
        "rot_address": xlm::account_id(&rpk),
        "secret": xlm::seed_strkey(main.as_slice()),
        "message_sig": data_encoding::BASE64.encode(&xlm::sign_message(main.as_slice(), b"Hello, World!")),
        "txs": out,
    })
}

fn xrp_vectors() -> Value {
    let e = ent(M24);
    let main = xrp::main_from_bip39(e.as_slice(), "").unwrap();
    let rot = xrp::rot_from_bip39(e.as_slice(), "");
    let fam = [0x11u8; 16];
    let fs = xrp::from_family(&fam, xrp::Alg::Secp).unwrap();
    let fe = xrp::from_family(&fam, xrp::Alg::Ed).unwrap();
    let me = main.address();
    let txs = vec![
        json!({"TransactionType": "Payment", "Account": me, "Destination": "rGm7WCVp9gb4jZHWTEtGUr4dd74z2XuWhE", "Amount": "1234567", "Fee": "12", "Sequence": 5, "LastLedgerSequence": 100000, "DestinationTag": 7, "Flags": 0}),
        json!({"TransactionType": "Payment", "Account": me, "Destination": "rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De", "Amount": {"currency": "524C555344000000000000000000000000000000", "issuer": "rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De", "value": "12.5"}, "SendMax": {"currency": "USD", "issuer": "rGm7WCVp9gb4jZHWTEtGUr4dd74z2XuWhE", "value": "0.000123"}, "Fee": "15", "Sequence": 6, "Memos": [{"Memo": {"MemoData": "626173746F696E", "MemoType": "74657874"}}]}),
        json!({"TransactionType": "TrustSet", "Account": me, "LimitAmount": {"currency": "USD", "issuer": "rGm7WCVp9gb4jZHWTEtGUr4dd74z2XuWhE", "value": "1000000000"}, "Flags": 131072, "Fee": "12", "Sequence": 7}),
        json!({"TransactionType": "OfferCreate", "Account": me, "TakerGets": "15000000000", "TakerPays": {"currency": "USD", "issuer": "rGm7WCVp9gb4jZHWTEtGUr4dd74z2XuWhE", "value": "7072.8"}, "Fee": "12", "Sequence": 8, "Expiration": 595640108, "OfferSequence": 1752791}),
        json!({"TransactionType": "SetRegularKey", "Account": me, "RegularKey": rot.address(), "Fee": "12", "Sequence": 9}),
        json!({"TransactionType": "AccountSet", "Account": me, "SetFlag": 4, "Fee": "12", "Sequence": 10}),
        json!({"TransactionType": "AMMDeposit", "Account": me, "Asset": {"currency": "XRP"}, "Asset2": {"currency": "USD", "issuer": "rGm7WCVp9gb4jZHWTEtGUr4dd74z2XuWhE"}, "Amount": "1000000", "Flags": 524288, "Fee": "12", "Sequence": 11}),
        json!({"TransactionType": "Payment", "Account": me, "Destination": "rGm7WCVp9gb4jZHWTEtGUr4dd74z2XuWhE", "Amount": {"currency": "USD", "issuer": "rGm7WCVp9gb4jZHWTEtGUr4dd74z2XuWhE", "value": "-0.5e-3"}, "Paths": [[{"currency": "XRP"}, {"account": "rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De", "currency": "USD", "issuer": "rGm7WCVp9gb4jZHWTEtGUr4dd74z2XuWhE"}], [{"account": "rGm7WCVp9gb4jZHWTEtGUr4dd74z2XuWhE"}]], "Fee": "12", "Sequence": 12}),
    ];
    let mut out = vec![];
    for (i, t) in txs.iter().enumerate() {
        let key = if i == 5 { &rot } else { &main };
        let s = xrp::sign_tx(t.clone(), key).unwrap();
        let r = xrp::review(t, &me);
        out.push(json!({"tx": t, "encoded": keys::hex(&xrp_codec::encode(t).unwrap()).to_uppercase(), "signed": s.tx_json, "blob": keys::hex(&s.blob).to_uppercase(), "hash": s.hash, "blocked": !r.blockers.is_empty()}));
    }
    json!({
        "mnemonic": M24,
        "address": me,
        "public": main.public_hex(),
        "rot_address": rot.address(),
        "rot_public": rot.public_hex(),
        "family_entropy": keys::hex(&fam),
        "family_secp": {"seed": xrp::family_seed_string(&fam, xrp::Alg::Secp), "address": fs.address(), "public": fs.public_hex()},
        "family_ed": {"seed": xrp::family_seed_string(&fam, xrp::Alg::Ed), "address": fe.address(), "public": fe.public_hex()},
        "secret_numbers": xrp::secret_numbers(&fam),
        "txs": out,
    })
}

fn hbar_vectors() -> Value {
    let e = ent(M24);
    let ed = hbar::main_from_bip39(e.as_slice(), "", hbar::Alg::Ed).unwrap();
    let ec = hbar::main_from_bip39(e.as_slice(), "", hbar::Alg::Ecdsa).unwrap();
    let rot = hbar::rot_from_bip39(e.as_slice(), "");
    let me = hbar::Id { shard: 0, realm: 0, num: 4_242_424 };
    let dst = hbar::Dest::parse("0.0.800").unwrap();
    let evm = hbar::Dest::parse("0x00000000000000000000000000000000000004d2").unwrap();
    let evm2 = hbar::Dest::parse("0x7ab2c3f1d9e8a4b5c6d7e8f9a0b1c2d3e4f5a6b7").unwrap();
    let node = hbar::Id { shard: 0, realm: 0, num: 3 };
    let bodies = vec![
        hbar::Body { payer: me, valid_start: (1_800_000_000, 123_456_789), node, fee: 200_000_000, memo: "bastion".into(), data: hbar::Data::Transfer { hbar: vec![(hbar::Dest::Id(me), -150_000_000), (dst.clone(), 150_000_000)], tokens: vec![] } },
        hbar::Body { payer: me, valid_start: (1_800_000_001, 0), node, fee: 200_000_000, memo: String::new(), data: hbar::Data::Transfer { hbar: vec![], tokens: vec![(hbar::Id { shard: 0, realm: 0, num: 456_858 }, 6, vec![(hbar::Dest::Id(me), -2_500_000), (evm2.clone(), 2_500_000)])] } },
        hbar::Body { payer: me, valid_start: (1_800_000_002, 5), node, fee: 500_000_000, memo: String::new(), data: hbar::Data::Associate { account: me, tokens: vec![hbar::Id { shard: 0, realm: 0, num: 834_116 }, hbar::Id { shard: 0, realm: 0, num: 731_861 }] } },
        hbar::Body { payer: me, valid_start: (1_800_000_003, 0), node, fee: 200_000_000, memo: String::new(), data: hbar::Data::UpdateKey { account: me, key: rot.key_proto() } },
        hbar::Body { payer: me, valid_start: (1_800_000_004, 0), node, fee: 100_000_000, memo: String::new(), data: hbar::Data::Transfer { hbar: vec![(hbar::Dest::Id(me), -1), (evm, 1)], tokens: vec![] } },
    ];
    let mut out = vec![];
    for (i, b) in bodies.iter().enumerate() {
        let body = hbar::encode_body(b);
        let mut pairs = vec![ed.sig_pair(&body).unwrap()];
        if i == 3 {
            pairs.push(rot.sig_pair(&body).unwrap());
        }
        if i == 4 {
            pairs = vec![ec.sig_pair(&body).unwrap()];
        }
        let tx = hbar::signed_transaction(&body, &pairs);
        let r = hbar::review_body(&body, &me, &|_| None);
        out.push(json!({
            "body": keys::hex(&body), "tx": keys::hex(&tx), "hash": keys::hex(&hbar::tx_hash(&tx).unwrap()),
            "txid": hbar::tx_id_string(&b.payer, b.valid_start), "method": hbar::grpc_method(&body).unwrap(),
            "blocked": !r.blockers.is_empty(), "lines": r.lines.iter().map(|l| l.title.clone()).collect::<Vec<_>>(),
        }));
    }
    let msg = "Zaloguj się do dAppa ✓";
    let pair = ed.sig_pair(&hbar::message_prefixed(msg)).unwrap();
    json!({
        "mnemonic": M24,
        "ed_public": ed.public_hex(), "ed_alias": ed.alias_string(),
        "ecdsa_public": ec.public_hex(), "ecdsa_evm": ec.evm_address(), "ecdsa_alias": ec.alias_string(),
        "rot_public": rot.public_hex(),
        "txs": out,
        "message": msg, "message_sigmap": hbar::signature_map_b64(&[pair]),
    })
}

#[test]
fn export_chain_vectors() {
    let v = json!({"xlm": xlm_vectors(), "xrp": xrp_vectors(), "hbar": hbar_vectors()});
    std::fs::write("/tmp/bastion_chain_vectors.json", serde_json::to_string_pretty(&v).unwrap()).unwrap();
}

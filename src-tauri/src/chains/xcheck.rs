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

fn xdc_vectors() -> Value {
    let e = ent(M24);
    let k = evm::from_bip39(e.as_slice(), "", false).unwrap();
    let ke = evm::from_bip39(e.as_slice(), "", true).unwrap();
    let usdc = evm::parse_address("0xfA2958CB79b0491CC627c1557F441eF849Ca8eb1").unwrap();
    let dst = evm::parse_address("xdc5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed").unwrap();
    let txs = vec![
        evm::Tx { nonce: 0, gas: 21_000, to: Some(dst), value: 1_500_000_000_000_000_000, data: vec![], fee: evm::Fee::Legacy { gas_price: 12_500_000_000 } },
        evm::Tx { nonce: 7, gas: 65_000, to: Some(usdc), value: 0, data: evm::call_transfer(&dst, &evm::u256_from_u128(2_500_000)), fee: evm::Fee::Eip1559 { max_fee: 25_000_000_000, max_priority: 1_000_000_000 } },
        evm::Tx { nonce: 300, gas: 250_000, to: Some(dst), value: 12345, data: vec![0xde, 0xad, 0xbe, 0xef], fee: evm::Fee::Eip1559 { max_fee: 30_000_000_000, max_priority: 0 } },
    ];
    let out: Vec<Value> = txs
        .iter()
        .map(|t| {
            let (raw, h) = t.sign(&k).unwrap();
            json!({"raw": format!("0x{}", keys::hex(&raw)), "hash": format!("0x{}", keys::hex(&h))})
        })
        .collect();
    let msg = "Zaloguj się do XSwap ✓";
    let typed = json!({
        "types": {
            "EIP712Domain": [{"name": "name", "type": "string"}, {"name": "version", "type": "string"}, {"name": "chainId", "type": "uint256"}, {"name": "verifyingContract", "type": "address"}],
            "Person": [{"name": "name", "type": "string"}, {"name": "wallets", "type": "address[]"}],
            "Mail": [{"name": "from", "type": "Person"}, {"name": "to", "type": "Person[]"}, {"name": "contents", "type": "string"}, {"name": "amount", "type": "uint256"}, {"name": "delta", "type": "int64"}, {"name": "tag", "type": "bytes4"}, {"name": "ok", "type": "bool"}, {"name": "blob", "type": "bytes"}]
        },
        "primaryType": "Mail",
        "domain": {"name": "Ether Mail", "version": "1", "chainId": 50, "verifyingContract": "0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC"},
        "message": {
            "from": {"name": "Cow", "wallets": ["0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826", "0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF"]},
            "to": [{"name": "Bob", "wallets": ["0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB"]}],
            "contents": "Hello, Bob!", "amount": "115792089237316195423570985008687907853269984665640564039457584007913129639935",
            "delta": -42, "tag": "0xdeadbeef", "ok": true, "blob": "0x0102"
        }
    });
    let td = evm::typed_data(&typed).unwrap();
    let me = k.address;
    let appr = evm::DappTx { to: Some(usdc), value: 0, data: { let mut d = evm::SEL_APPROVE.to_vec(); d.extend_from_slice(&[0u8; 12]); d.extend_from_slice(&dst); d.extend_from_slice(&[0xff; 32]); d }, gas: None };
    let rv = evm::review_tx(&appr, &me, &|_| Some(("USDC".into(), 6)));
    assert!(rv.warnings.iter().any(|w| w.contains("Nieograniczone")));
    let deploy = evm::DappTx { to: None, value: 0, data: vec![0x60], gas: None };
    assert!(!evm::review_tx(&deploy, &me, &|_| None).blockers.is_empty());
    assert!(evm::parse_dapp_tx(&json!({"from": evm::to_0x(&me), "to": evm::to_0x(&dst), "authorizationList": []}), &me).is_err());
    assert!(evm::parse_dapp_tx(&json!({"from": evm::to_0x(&me), "to": evm::to_0x(&dst), "chainId": "0x1"}), &me).is_err());
    json!({
        "mnemonic": M24,
        "address_xdc_path": evm::to_0x(&k.address), "address_xdc_prefixed": evm::to_xdc(&k.address),
        "address_eth_path": evm::to_0x(&ke.address),
        "txs": out,
        "message": msg, "message_sig": format!("0x{}", keys::hex(&k.personal_sign(msg.as_bytes()).unwrap())),
        "typed": typed, "typed_hash": format!("0x{}", keys::hex(&td.hash)), "typed_sig": format!("0x{}", keys::hex(&k.sig65(&td.hash).unwrap())),
    })
}

fn iota_vectors() -> Value {
    let e = ent(M24);
    let k = iota::from_bip39(e.as_slice(), "");
    let me = k.address;
    let to = iota::parse_address("0x25afeacdd3b0e757ae40aa4b9852261003e1dffeeb37d2c4f2904bb809807ac9").unwrap();
    let coin = |n: u8| iota::ObjRef { id: [n; 32], version: 1000 + n as u64, digest: [n.wrapping_mul(7); 32] };
    let gas = iota::Gas { payment: vec![coin(1), coin(2)], price: 1000, budget: 5_000_000 };
    let specs = vec![
        iota::Transfer::Iota { amount: 1_234_567_890, all: false },
        iota::Transfer::Iota { amount: 0, all: true },
        iota::Transfer::Coin { coins: vec![coin(3)], amount: 42 },
        iota::Transfer::Coin { coins: vec![coin(4), coin(5), coin(6)], amount: 1_000_000 },
    ];
    let txs: Vec<Value> = specs
        .iter()
        .map(|t| {
            let b = iota::build_transfer(&me, &to, t, &gas);
            json!({"bytes": data_encoding::BASE64.encode(&b), "digest": iota::tx_digest(&b), "sig": k.sign_tx(&b)})
        })
        .collect();
    let coins: Vec<Value> = (1u8..=6)
        .map(|n| {
            let c = coin(n);
            json!({"objectId": iota::to_str(&c.id), "version": c.version, "digest": bs58::encode(c.digest).into_string()})
        })
        .collect();
    json!({
        "mnemonic": M24, "address": iota::to_str(&me), "to": iota::to_str(&to),
        "coins": coins,
        "txs": txs,
        "personal_sig": k.sign_personal(b"Bastion"),
    })
}

fn ada_vectors() -> Value {
    let mut out = vec![];
    for (m, pass) in [(M12, ""), (M24, ""), (M24, "tajne")] {
        let e = ent(m);
        let a = ada::account_from_bip39(e.as_slice(), pass);
        let x = a.xpub();
        let w = ada::Wallet::from_xpub(&x).unwrap();
        out.push(json!({"mnemonic": m, "pass": pass, "xpub": x.hex(), "base0": ada::addr_text(&w.base0), "stake": ada::addr_text(&w.stake_addr()),
            "pay1_5": keys::hex(&a.derive(1).derive(5).public())}));
    }
    // transakcja: 2 wejścia (ADA i token), wysyłka tokenu + reszta
    let e = ent(M24);
    let acct = ada::Acct { xprv: ada::account_from_bip39(e.as_slice(), "") };
    let w = ada::Wallet::from_xpub(&acct.xprv.xpub()).unwrap();
    let k1 = acct.key(0, 1).public();
    let addr1 = ada::base_address(&ada::key_hash(&k1), &w.stake);
    let pol: [u8; 28] = keys::unhex("279c909f348e533da5808898f87f9a14bb2c3dfbbacccd631d927a3f").unwrap().try_into().unwrap();
    let mut tv = ada::Val::ada(1_400_000);
    tv.assets.entry(pol).or_default().insert(b"SNEK".to_vec(), 5000);
    let u = vec![
        ada::Utxo { tx: [0x11; 32], ix: 0, addr: w.base0.clone(), val: ada::Val::ada(25_000_000) },
        ada::Utxo { tx: [0x22; 32], ix: 3, addr: addr1.clone(), val: tv },
    ];
    let p = ada::Params { a: 44, b: 155381, per_byte: 4310, max_size: 16384 };
    let to = ada::parse_address(out[0]["base0"].as_str().unwrap()).unwrap();
    let mut sv = ada::Val::ada(0);
    sv.assets.entry(pol).or_default().insert(b"SNEK".to_vec(), 1234);
    let pl = ada::plan_send(&u, &to, &sv, false, &w.base0, &p, 150_000_000).unwrap();
    let body = pl.body();
    let h = ada::tx_id(&body);
    let wits: Vec<([u8; 32], [u8; 64])> = pl.signers.iter().map(|kh| { let k = acct.find(kh).unwrap(); (k.public(), k.sign(&h)) }).collect();
    let tx = ada::tx_bytes(&body, &wits);
    assert_eq!(pl.fee, p.a * tx.len() as u64 + p.b);
    // przegląd tej samej transakcji jako „od dAppa”
    let d = ada::parse_tx(&tx).unwrap();
    assert_eq!(d.body_hash, h);
    let mut owned = std::collections::BTreeMap::new();
    for x in &u {
        owned.insert((x.tx, x.ix), (x.addr.clone(), x.val.clone()));
    }
    let (rv, signers) = ada::review(&d, &w, &owned, &Default::default());
    assert!(rv.blockers.is_empty());
    assert_eq!(signers.len(), 2);
    let sk = acct.key(0, 0);
    let (cose, key) = ada::sign_data(&sk, &w.base0, b"Bastion login 42");
    json!({
        "accounts": out,
        "tx": keys::hex(&tx), "tx_id": keys::hex(&h), "fee": pl.fee, "min_ada_token": pl.outputs[0].1.coin,
        "review_out": rv.out,
        "sign_data": {"cose": cose, "key": key, "address": keys::hex(&w.base0), "payload": keys::hex(b"Bastion login 42")},
    })
}

#[test]
fn export_chain_vectors() {
    let v = json!({"xlm": xlm_vectors(), "xrp": xrp_vectors(), "hbar": hbar_vectors(), "xdc": xdc_vectors(), "iota": iota_vectors(), "ada": ada_vectors()});
    std::fs::write("/tmp/bastion_chain_vectors.json", serde_json::to_string_pretty(&v).unwrap()).unwrap();
}

/// Transakcje „od dAppa” zbudowane przez CSL (tests/xcheck_js/ada_dapp_gen.mjs).
#[test]
fn ada_dapp_txs_from_csl() {
    let d: Value = serde_json::from_str(include_str!("../../tests/data/ada_dapp_txs.json")).unwrap();
    let e = ent(M24);
    let acct = ada::account_from_bip39(e.as_slice(), "");
    let w = ada::Wallet::from_xpub(&acct.xpub()).unwrap();
    assert_eq!(ada::addr_text(&w.base0), d["me"].as_str().unwrap());
    let mut owned = std::collections::BTreeMap::new();
    for (k, v) in d["owned"].as_object().unwrap() {
        let (h, i) = k.split_once('#').unwrap();
        let h: [u8; 32] = keys::unhex(h).unwrap().try_into().unwrap();
        owned.insert((h, i.parse::<u32>().unwrap()), (ada::parse_address(v[0].as_str().unwrap()).unwrap(), ada::Val::ada(v[1].as_u64().unwrap())));
    }
    let pay0 = *w.pay.iter().find(|(_, x)| **x == (0, 0)).unwrap().0;
    let txs = d["txs"].as_array().unwrap();
    let parse = |i: usize| {
        let t = ada::parse_tx(&keys::unhex(txs[i]["tx"].as_str().unwrap()).unwrap()).unwrap();
        assert_eq!(keys::hex(&t.body_hash), txs[i]["hash"].as_str().unwrap());
        t
    };
    // 1: swap ze skryptem
    let t = parse(0);
    let (rv, signers) = ada::review(&t, &w, &owned, &Default::default());
    assert!(rv.blockers.is_empty(), "{:?}", rv.blockers);
    assert_eq!(signers, vec![pay0]);
    assert_eq!(rv.out[0], ("ADA".to_string(), "52.7".to_string()));
    assert!(rv.lines.iter().any(|l| l.flags.iter().any(|f| f == "kontrakt")));
    assert!(rv.lines.iter().any(|l| l.detail.contains("Spalenie")));
    assert!(rv.lines.iter().any(|l| l.detail.contains("collateral")));
    // 2: staking – potrzebny klucz stake
    let t = parse(1);
    let (rv, signers) = ada::review(&t, &w, &owned, &Default::default());
    assert!(rv.blockers.is_empty());
    assert!(signers.contains(&w.stake) && signers.contains(&pay0));
    assert!(rv.lines.iter().any(|l| l.title.starts_with("Delegowanie do puli pool1")));
    assert!(rv.lines.iter().any(|l| l.detail.contains("nagród")));
    // 3: sieć testowa, nic naszego
    let t = parse(2);
    let (rv, signers) = ada::review(&t, &w, &owned, &Default::default());
    assert!(!rv.blockers.is_empty());
    assert!(signers.is_empty());
}

/// Rekordy sejfu IOTA/Cardano: utworzenie, klucze, kopia zapasowa, ponowny import.
#[test]
fn iota_ada_records_roundtrip() {
    let r = make_record(Chain::Iota, "t", "bip39", ent(M24), "", None).unwrap();
    let v = iota_vectors();
    assert_eq!(r.address, v["address"].as_str().unwrap());
    let b = backup_of(&r).unwrap();
    assert_eq!(b["words"].as_array().unwrap().len(), 24);
    // klucz prywatny iotaprivkey1… → ten sam adres
    let Keys::Iota { main } = keys_of(&r).unwrap() else { panic!() };
    let mut raw = vec![0u8];
    raw.extend_from_slice(&keys::slip10_ed25519(keys::bip39_seed(ent(M24).as_slice(), "").as_slice(), iota::PATH).as_slice()[..32]);
    let priv_b32 = ada::bech32("iotaprivkey", &raw);
    let r2 = import_record(Chain::Iota, "t", &priv_b32, "", None).unwrap();
    assert_eq!(r2.address, iota::to_str(&main.address));
    assert_eq!(backup_of(&r2).unwrap()["text"].as_str().unwrap(), priv_b32);
    // Cardano: 15 słów (Yoroi) też działa
    let a = make_record(Chain::Ada, "t", "bip39", ent(M24), "", None).unwrap();
    assert!(a.address.starts_with("addr1"));
    assert_eq!(a.address, ada_vectors()["accounts"][1]["base0"].as_str().unwrap());
    let m15 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon address";
    let a15 = import_record(Chain::Ada, "t", m15, "", None).unwrap();
    assert!(a15.address.starts_with("addr1"));
    assert!(import_record(Chain::Ada, "t", "ed25519_sk1abc", "", None).is_err());
}

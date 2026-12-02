// Atrapa rdzenia – TYLKO do zrzutów ekranu interfejsu w przeglądarce (nie trafia do paczek).
(() => {
  const st = { has_vault: !!window.__MOCK_VAULT__, unlocked: !!window.__MOCK_UNLOCKED__, platform: 'android', hardware_key: true };
  const accts = [
    { id: 'a1', label: 'Konto główne', address: 'U4VQCVV4N47N6UUTYTODGC53XHTEITF32VE6M7W3PXP5U2RQ37YSTHGLZY', kind: 'falcon', falcon_address: 'U4VQCVV4N47N6UUTYTODGC53XHTEITF32VE6M7W3PXP5U2RQ37YSTHGLZY' },
    { id: 'a2', label: 'Stare konto Pera', address: 'UCNKL5D2M5MYAL7ZKX4NYLJKCSS4THJDX2L7QZASP74TQNCVUTYKTMWCMM', kind: 'ed25519', falcon_address: null },
    { id: 'x1', label: 'Stellar', address: 'GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6', kind: 'xlm', chain: 'xlm', alg: 'ed' },
    { id: 'r1', label: 'XRP', address: 'rHsMGQEkVNJmpGWs8XUBoTBiAAbwxZN5v3', kind: 'xrp', chain: 'xrp', alg: 'secp' },
    { id: 'h1', label: 'Hedera', address: '0.0.302a300506032b6570032100…', kind: 'hbar', chain: 'hbar', alg: 'ed' },
    { id: 'e1', label: 'XDC', address: 'xdc5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed', kind: 'xdc', chain: 'xdc', alg: 'xdc' },
    { id: 'i1', label: 'IOTA', address: '0xa983c3acfb2da7092683b0011b1d64e27d524d2cfa7a1f738e2caf2402c41a61', kind: 'iota', chain: 'iota', alg: 'ed' },
    { id: 'c1', label: 'Cardano', address: 'addr1q8z5mpx09p9xjsphdmlu2fyx29g7d6rdqpzpjemjnfu0k8sqgdndvkuw66qd2z8ap3geapu2wysjlfgzpxzye2vf6gmsmu39qn', kind: 'ada', chain: 'ada', alg: 'ed' },
  ];
  const T = (key, code, name, verified, held, balance, warn) => ({ key, code, name, decimals: 7, verified, held, custom: !verified, balance: held ? balance : null, warn: warn || null });
  const CI = {
    x1: { chain: 'xlm', exists: true, balance: '1 523.4410000', spendable: '1 520.9410000', reserve: '2.5', protection: { state: 'single', can_rotate: true },
      tokens: [T('USDC-GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN', 'USDC', 'USD Coin (Circle)', true, true, '310.25'), T('VELO-GDM4RQUQQUVSKQA7S6EM7XBZP3FCGH4Q7CL6TABQ7B2BEJ5ERARM2M5M', 'VELO', 'Velo', true, true, '12 000'),
        T('SHX-GDSTRSHXHGJ7ZIVRBXEYE5Q74XUVCUSEKEBR7UCHEUUEK72N7I7KJ6JH', 'SHX', 'Stronghold', true, false), T('AQUA-GBNZILSTVQZ4R7IKQDGHYGY2QXL5QOFJYQMXPKWRRM5PAV7Y4M67AQUA', 'AQUA', 'Aquarius', true, false)] },
    r1: { chain: 'xrp', exists: true, balance: '842.118', spendable: '840.718', reserve: '1.4', protection: { state: 'rotated', can_rotate: false },
      tokens: [T('524C555344000000000000000000000000000000.rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De', 'RLUSD', 'Ripple USD', true, true, '1250'), T('USD.rGm7WCVp9gb4jZHWTEtGUr4dd74z2XuWhE', 'USDC', 'USD Coin (Circle)', true, false)] },
    e1: { chain: 'xdc', exists: true, address: 'xdc5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed', receive: 'xdc5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed', evm: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed', balance: '48 210.75', spendable: '48 210.75', nonce: 12, path: "m/44'/550'/0'/0/0 (XDC)", protection: { state: 'eoa', can_rotate: false, key_exposed: true },
      tokens: [T('0xfA2958CB79b0491CC627c1557F441eF849Ca8eb1', 'USDC', 'USD Coin (Circle)', true, true, '1 820'), T('0x49d3f7543335cf38Fa10889CCFF10207e22110B5', 'FXD', 'Fathom Dollar', true, true, '300'), T('0x951857744785E80e2De051c32EE7b25f9c458C42', 'WXDC', 'Wrapped XDC', true, false), T('0x5D5f074837f5d4618B3916ba74De1Bf9662a3fEd', 'SRX', 'StorX', true, false)] },
    i1: { chain: 'iota', exists: true, receive: '0xa983c3acfb2da7092683b0011b1d64e27d524d2cfa7a1f738e2caf2402c41a61', balance: '3 120.5', spendable: '3 120.5', path: "m/44'/4218'/0'/0'/0' (IOTA Wallet, Firefly)", protection: { state: 'eoa', can_rotate: false, key_exposed: false },
      tokens: [T('0x25afeacdd3b0e757ae40aa4b9852261003e1dffeeb37d2c4f2904bb809807ac9::usdt0::USDT0', 'USDT0', 'USDT0 (Tether, LayerZero)', true, true, '412.8')] },
    c1: { chain: 'ada', exists: true, receive: 'addr1q8z5mpx09p9xjsphdmlu2fyx29g7d6rdqpzpjemjnfu0k8sqgdndvkuw66qd2z8ap3geapu2wysjlfgzpxzye2vf6gmsmu39qn', balance: '2 846.21', spendable: '2 844.71', reserve: '1.5', path: "m/1852'/1815'/0' (CIP-1852: Yoroi, Eternl, Lace)", protection: { state: 'eoa', can_rotate: false, key_exposed: false },
      staking: { registered: true, pool: 'pool1pu5jlj4q9w9jlxeu370a3c9myx47md5j5m2str0naunn2q3lkdy', drep: null, rewards: '18.4402' }, other_tokens: 2,
      tokens: [T('279c909f348e533da5808898f87f9a14bb2c3dfbbacccd631d927a3f.534e454b', 'SNEK', 'Snek', true, true, '150 000'), T('c48cbb3d5e57ed56e276bc45f99ab39abe94e6cd7ac39fb402da47ad.0014df105553444d', 'USDM', 'USDM (Moneta)', true, true, '240'),
        T('8db269c3ec630e06ae29f74bc39edd1f87c819f1056206e879a1cd61.446a65644d6963726f555344', 'DJED', 'Djed (COTI)', true, false), T('f66d78b4a3cb3d37afa0ec36461e51ecbde00f26c8f0a68f94b69880.69555344', 'iUSD', 'Indigo USD', true, false)] },
    h1: { chain: 'hbar', exists: true, hedera_id: '0.0.4242424', receive: '0.0.4242424-pwxqs', evm: '0x00000000000000000000000000000000040bbaf8', balance: '15 230.5', spendable: '15 230.49', protection: { state: 'single', can_rotate: true },
      tokens: [T('0.0.834116', 'HBARX', 'Stader HBARX', true, true, '4 000'), T('0.0.456858', 'USDC', 'USD Coin (Circle)', true, true, '95.5'), T('0.0.731861', 'SAUCE', 'SaucerSwap', true, false)] },
  };
  const words = 'abandon ability able about above absent absorb abstract absurd abuse access accident account accuse achieve acid acoustic acquire across act action actor actress actual'.split(' ');
  const R = {
    status: () => st,
    accounts: () => accts,
    unlock: () => (st.unlocked = true, accts),
    create_vault: () => ({ accounts: accts, words }),
    account_info: ({ id }) => id === 'a2'
      ? { algo: '12.5', algo_micro: 12500000, min_balance: '0.1', spendable: '12.4', usdc: null, usdc_micro: 0, usdc_opted_in: false, protection: 'classic', exists: true }
      : { algo: '1 284.37', algo_micro: 1284370000, min_balance: '0.2', spendable: '1 284.17', usdc: '2 450', usdc_micro: 2450000000, usdc_opted_in: true, protection: 'pq', exists: true },
    history: () => [
      { id: 'TXA', asset: 'USDC', amount: '250', direction: 'in', counterparty: 'GD64YIY3TWGDMCNPP553DZPPR6LDUSFQOIJVFDPPXWEG3FVOJCCDBBHU5A', time: 1764500000, kind: 'transfer' },
      { id: 'TXB', asset: 'ALGO', amount: '15.5', direction: 'out', counterparty: 'K6R2T5MOVQ7QEJHBJXAOZH3TWB6BAYE3ZRYSMQG7QMZXDGXSPWQNBNFUMY', time: 1764400000, kind: 'transfer' },
      { id: 'TXC', asset: 'USDC', amount: '0', direction: 'self', counterparty: '', time: 1764300000, kind: 'optin' },
      { id: 'TXD', asset: 'ALGO', amount: '1 300', direction: 'in', counterparty: 'VCMJKWOY5P5P7SKMZFFOCEROPJCZOTIJMNIYNUCKH7LRO45JMJP6UYBIJA', time: 1764200000, kind: 'transfer' },
    ],
    validate_address: ({ addr }) => addr,
    prepare_send: ({ to, amount, asset }) => ({ draft_id: 'd1', title: 'Wyślij ' + asset, from: accts[0].address, to, amount, asset, fee: '0.004', total_algo: '0.004', signature: 'Falcon-1024 (post-kwantowy, NIST)', warnings: [], txn_count: 4 }),
    security_report: () => ({ checks: [
      { name: 'Szyfrowanie sejfu', level: 'ok', detail: 'Argon2id → HKDF-SHA3-512 → AES-256-GCM-SIV + XChaCha20-Poly1305 (kaskada), commitment HMAC-SHA3-256' },
      { name: 'Połączenia z siecią', level: 'ok', detail: 'TLS z preferowaną wymianą kluczy X25519MLKEM768 (hybryda ML-KEM), wbudowane korzenie CA' },
      { name: 'Klucz sprzętowy', level: 'ok', detail: 'Android StrongBox (osobny chip bezpieczeństwa)' },
      { name: 'Zrzuty ekranu', level: 'ok', detail: 'Zablokowane (FLAG_SECURE)' },
      { name: 'Debugowanie USB', level: 'warn', detail: 'Włączone – wyłącz w opcjach programisty' },
      { name: 'Root', level: 'ok', detail: 'Nie wykryto roota' },
    ] }),
    receive_qr: () => '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 29 29"><rect width="29" height="29" fill="#fff"/><path d="M4 4h7v7H4zM18 4h7v7h-7zM4 18h7v7H4zM13 4h2v2h-2zM13 8h3v3h-3zM14 14h3v2h-3zM18 14h2v4h-2zM21 19h4v2h-4zM13 19h3v6h-3zM18 22h2v3h-2z" fill="#111112"/></svg>',
    get_settings: () => ({ algod_url: '', algod_token: '', indexer_url: '', wc_project_id: '3f1c9a0b5e7d4c2a8b6f0e1d2c3b4a59', swap_api_key: '' }),
    quick_status: () => ({ available: true, pin: !!window.__MOCK_PIN__, bio: !!window.__MOCK_PIN__, bio_hw: true, pin_left: 5 }),
    wc_poll: () => ({ status: 'połączony', proposals: window.__MOCK_PROP__ ? [{ id: 'p1', name: window.__MOCK_PROP__ === 2 ? 'SaucerSwap' : 'Tinyman', url: window.__MOCK_PROP__ === 2 ? 'https://www.saucerswap.finance' : 'https://app.tinyman.org', description: window.__MOCK_PROP__ === 2 ? 'DEX na Hedera' : 'Zdecentralizowana giełda AMM na Algorand', methods: ['algo_signTxn'], events: [], unsupported: null, namespaces: window.__MOCK_PROP__ === 2 ? [{ ns: 'hedera', chain: 'hedera:mainnet', methods: [], events: [] }, { ns: 'stellar', chain: 'stellar:pubnet', methods: [], events: [] }] : [{ ns: 'algorand', chain: 'algorand:wGHE2Pwdvd7S12BL5FaOP20EGYesN73k', methods: [], events: [] }] }] : [],
      requests: window.__MOCK_REQ__ ? [{ id: 'r1', peer_name: 'Tinyman', peer_url: 'https://app.tinyman.org', method: 'algo_signTxn' }] : [],
      sessions: [{ topic: 't1', peer_name: 'Folks Finance', peer_url: 'https://app.folks.finance', accounts: [accts[0].address], expiry: 0 }, { topic: 't2', peer_name: 'SaucerSwap', peer_url: 'https://www.saucerswap.finance', accounts: ['hedera:mainnet:0.0.4242424', 'stellar:pubnet:' + accts[2].address], expiry: 0 }, { topic: 't3', peer_name: 'Minswap', peer_url: 'https://minswap.org', accounts: ['cip34:1-764824073:stake1uyqyxekktw8ddqx4pr7sc5v7s798zgf055pqnpzv4xyaydc2h74px-' + accts[7].address], expiry: 0 }] }),
    wc_review: () => window.__MOCK_REQ__ === 4 ? ({ id: 'r1', peer: 'Minswap', url: 'https://minswap.org', chain: 'cip34:1-764824073', method: 'cardano_signTx', count: 2, sign_count: 1, account: 'Cardano', signature: 'Ed25519 · klucz adresu',
      lines: [{ title: 'Do addr1w8…q2x7: 500 ADA', detail: 'wyjście 1', sign: true, flags: ['dane (datum)', 'kontrakt'], info: false }, { title: '150 000 SNEK', detail: 'Otrzymasz', sign: false, flags: [], info: true },
        { title: 'do 5 ADA – tracone tylko, gdy skrypt zawiedzie', detail: 'Zabezpieczenie (collateral)', sign: false, flags: [], info: true }, { title: 'transakcja uruchamia skrypty Plutus', detail: 'Kontrakty', sign: false, flags: [], info: true }],
      out: [['ADA', '502.3']], fees: '0.32 ADA', warnings: [], blockers: [] }) : window.__MOCK_REQ__ === 3 ? ({ id: 'r1', peer: 'XSwap', url: 'https://app.xspswap.finance', chain: 'eip155:50', method: 'eth_sendTransaction', submit: true, count: 1, sign_count: 1, account: 'XDC', signature: 'secp256k1 · klucz adresu',
      lines: [{ title: 'XDC Network (chainId 50)', detail: 'Sieć', sign: false, flags: [], info: true }, { title: 'Przyzwolenie USDC dla xdc3F1c…9a2B: BEZ LIMITU', detail: 'operacja 1', sign: true, flags: [], info: false }],
      out: [], fees: 'maks. 0.0013 XDC', warnings: ['Nieograniczone przyzwolenie na USDC – kontrakt xdc3F1c…9a2B może w każdej chwili wydać całe saldo'], blockers: [], sim_failure: null }) : window.__MOCK_REQ__ === 2 ? ({ id: 'r1', peer: 'SaucerSwap', url: 'https://www.saucerswap.finance', chain: 'hedera:mainnet', method: 'hedera_signAndExecuteTransaction', submit: true, count: 1, sign_count: 1, account: 'Hedera', signature: 'Ed25519 · klucz adresu',
      lines: [{ title: 'Hedera MainNet', detail: 'Sieć', sign: false, flags: [], info: true }, { title: 'Wywołanie kontraktu 0.0.3949434, funkcja 0x5ae401dc', detail: 'operacja 1', sign: true, flags: [], info: false }, { title: '3000000', detail: 'Limit gazu', sign: false, flags: [], info: true }, { title: '250 HBAR', detail: 'Wysyłasz do kontraktu', sign: false, flags: [], info: true }],
      out: [['HBAR', '250']], fees: '2 HBAR (maks.)', warnings: ['Kontrakt może przenieść tokeny, na które wcześniej dałeś przyzwolenie'], blockers: [] }) : ({ id: 'r1', peer: 'Tinyman', url: 'https://app.tinyman.org', count: 2, sign_count: 2, falcon: true,
      lines: [{ index: 0, kind: 'axfer', title: 'Przelew 50 USDC', detail: 'U4VQCV…THGLZY → XSKED5…ZV2NBA', ours: true, sign: true, flags: [] },
              { index: 1, kind: 'appl', title: 'Aplikacja 1002541853: wywołanie', detail: 'od U4VQCV…THGLZY', ours: true, sign: true, flags: [] }],
      out: [['USDC', '50']], fees: '0.008', warnings: [], blockers: [], sim_failure: null, fee_short: null }),
    swap_quote: ({ from, to, amount }) => ({ quote_id: 'q1', from: { id: from, name: from === 0 ? 'ALGO' : 'USDC', amount }, to: { id: to, name: to === 0 ? 'ALGO' : 'USDC', amount: '24.183', min: '23.941' }, usd_in: 24.31, usd_out: 24.18, impact: 0.0012, route: ['Tinyman v2 70%', 'Pact 30%'], opt_in: false, signature: 'Falcon-1024 natywny (post-kwantowy)' }),
    swap_prepare: () => ({ draft_id: 'd1', ok: true, signature: 'Falcon-1024 natywny (post-kwantowy)', lines: [
      { index: 0, kind: 'pay', title: 'Płatność 100 ALGO', detail: 'U4VQCV…THGLZY → 2PIFZW…YQMBCA', ours: true, sign: true, flags: [] },
      { index: 1, kind: 'appl', title: 'Aplikacja 2614711455: wywołanie', detail: 'od 2PIFZW…YQMBCA', ours: false, sign: false, flags: [] },
      { index: 2, kind: 'appl', title: 'Aplikacja 1002541853: wywołanie', detail: 'od 2PIFZW…YQMBCA', ours: false, sign: false, flags: [] }],
      out: [['ALGO', '100']], fees: '0.006', warnings: [], blockers: [], sim_failure: null, fee_short: null }),
    import_preview: () => ({ kind: 'algorand25', ed: { address: accts[1].address, algo: '12.5', auth: null }, pq: { address: accts[0].address, algo: null } }),
    asset_info: ({ id }) => ({ id, name: 'GOLD', decimals: 6 }),
    app_info: () => ({ version: '1.4.0' }),
    chain_info: ({ id }) => CI[id],
    chain_history: ({ id }) => [
      { id: 'H1', dir: 'in', amount: id === 'h1' ? '500' : '120', asset: id === 'h1' ? 'HBAR' : id === 'r1' ? 'RLUSD' : id === 'i1' ? 'USDT0' : id === 'c1' ? 'SNEK' : 'USDC', peer: id === 'h1' ? '0.0.1234567' : accts[2].address, time: 1764500000, ok: true },
      { id: 'H2', dir: 'out', amount: '25', asset: CI[id].chain.toUpperCase(), peer: id === 'r1' ? 'rGm7WCVp9gb4jZHWTEtGUr4dd74z2XuWhE' : id === 'c1' ? 'addr1qxck39zd0u9rqegnwu9tm7z5h4v8z0dk9u5vksey9t6c3fql0q2pz' : id === 'i1' ? '0x25afeacdd3b0e757ae40aa4b9852261003e1dffeeb37d2c4f2904bb809807ac9' : '0.0.800', time: 1764400000, ok: true },
    ],
    chain_validate: ({ addr }) => addr,
    chain_prepare_send: ({ id, to, amount, token }) => ({ draft_id: 'c1', title: 'Wyślij ' + (token ? CI[id].tokens.find((t) => t.key === token).code : CI[id].chain.toUpperCase()), from: accts.find((a) => a.id === id).address, to, amount, asset: token ? CI[id].tokens.find((t) => t.key === token).code : CI[id].chain.toUpperCase(), fee: id === 'h1' ? '~0,001 HBAR (maks. 1)' : id === 'c1' ? '0.17 ADA' : '0.00001 XLM', signature: 'Ed25519 · klucz adresu', warnings: id === 'c1' ? ['Do tokenu dołączono 1.19 ADA – minimum wymagane przez sieć'] : [], txn_count: 1, memo: id === 'c1' ? undefined : '7781' }),
    chain_prepare_rotate: ({ id }) => ({ draft_id: 'c2', title: id === 'h1' ? 'Wymień klucz konta' : 'Oddziel klucz podpisu', from: id === 'h1' ? '0.0.4242424' : accts.find((a) => a.id === id).address, to: 'Ed25519 3c24da049451…', amount: '0', asset: 'HBAR', fee: '~0,001 HBAR (maks. 2)', signature: 'stary + nowy klucz', warnings: ['Identyfikator konta zostaje ten sam; nowy klucz Ed25519 pochodzi z tej samej frazy (ścieżka rotacji)'], txn_count: 1 }),
    tokens_list: ({ chain }) => chain === 'algo' ? [{ chain, key: '31566704', code: 'USDC', name: 'USD Coin (Circle)', decimals: 6, verified: true }, { chain, key: '3203964481', code: 'FOLKS', name: 'Folks Finance', decimals: 6, verified: true }, { chain, key: '1134696561', code: 'xALGO', name: 'Folks Finance Staked ALGO', decimals: 6, verified: true }, { chain, key: '312769', code: 'USDt', name: 'Tether USD', decimals: 6, verified: true }]
      : chain === 'hbar' ? [{ chain, key: '0.0.456858', code: 'USDC', name: 'USD Coin (Circle)', decimals: 6, verified: true }, { chain, key: '0.0.834116', code: 'HBARX', name: 'Stader HBARX', decimals: 8, verified: true }, { chain, key: '0.0.731861', code: 'SAUCE', name: 'SaucerSwap', decimals: 6, verified: true }, { chain, key: '0.0.1460200', code: 'XSAUCE', name: 'token HTS', decimals: 6, verified: false }]
      : CI[{ xlm: 'x1', xrp: 'r1', xdc: 'e1', iota: 'i1', ada: 'c1' }[chain] || 'r1'].tokens.map((t) => ({ chain, key: t.key, code: t.code, name: t.name, decimals: 7, verified: true })),
    qr_svg: () => R.receive_qr(),
    bridge_routes: () => [
      { id: 'usdc_xlm_xdc', from: 'xlm', to: 'xdc', token: 'USDC', protocol: 'Circle CCTP', eta: 'kilka minut + odbiór na XDC', steps: 3 },
      { id: 'usdc_xdc_xlm', from: 'xdc', to: 'xlm', token: 'USDC', protocol: 'Circle CCTP', eta: 'kilka–kilkanaście minut + odbiór na Stellar', steps: 3 },
      { id: 'usdt0_xlm_hbar', from: 'xlm', to: 'hbar', token: 'USDT0', protocol: 'LayerZero OFT (Tether)', eta: 'zwykle 1–5 minut, dostawa automatyczna', steps: 1 },
      { id: 'usdt0_hbar_xlm', from: 'hbar', to: 'xlm', token: 'USDT0', protocol: 'LayerZero OFT (Tether)', eta: 'zwykle 1–5 minut, dostawa automatyczna', steps: 1 },
    ],
    bridge_list: () => [
      { id: 'b1', route: 'usdc_xlm_xdc', created: 1764590000, amount: '250', status: 'ready', src_tx: 'ab12', dst_address: 'xdc5aAeb…' },
      { id: 'b2', route: 'usdt0_xlm_hbar', created: 1764580000, amount: '40', status: 'sent', src_tx: 'cd34', dst_address: '0.0.4242424' },
      { id: 'b3', route: 'usdc_xdc_xlm', created: 1764500000, amount: '12.5', status: 'done', src_tx: '0xef56', dst_address: 'GDRX…' },
    ],
    bridge_refresh: ({ id }) => ({ id, status: 'sent' }),
    bridge_quote: ({ route, amount }) => ({ draft_id: 'bq1', route, token: route.startsWith('usdc') ? 'USDC' : 'USDT0', send: amount + ' USDC', receive: amount + ' USDC',
      fees: 'opłata Circle 0 USDC (maks.) + opłaty sieci ~0,1–0,5 XLM i odbiór na XDC',
      steps: ['Przyzwolenie USDC dla kontraktu Circle (Stellar)', 'Spalenie USDC (Stellar)', 'Atestacja Circle', 'Odbiór USDC na XDC (osobny podpis)'],
      lines: [['Trasa', 'Stellar → XDC · Circle CCTP (natywny USDC)'], ['Z konta', 'Stellar · GDRXE2…SUJUJ6'], ['Na konto', 'XDC · xdc5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed']],
      warnings: [], eta: 'Atestacja Circle: zwykle kilka minut. Potem odbierasz środki w sieci docelowej (drugi podpis).' }),
  };
  window.__BASTION_MOCK__ = (cmd, args) => new Promise((res, rej) => setTimeout(() => { const f = R[cmd]; f ? res(f(args)) : rej('mock: ' + cmd); }, 30));
})();

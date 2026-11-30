// Atrapa rdzenia – TYLKO do zrzutów ekranu interfejsu w przeglądarce (nie trafia do paczek).
(() => {
  const st = { has_vault: !!window.__MOCK_VAULT__, unlocked: !!window.__MOCK_UNLOCKED__, platform: 'android', hardware_key: true };
  const accts = [
    { id: 'a1', label: 'Konto główne', address: 'U4VQCVV4N47N6UUTYTODGC53XHTEITF32VE6M7W3PXP5U2RQ37YSTHGLZY', kind: 'falcon', falcon_address: 'U4VQCVV4N47N6UUTYTODGC53XHTEITF32VE6M7W3PXP5U2RQ37YSTHGLZY' },
    { id: 'a2', label: 'Stare konto Pera', address: 'UCNKL5D2M5MYAL7ZKX4NYLJKCSS4THJDX2L7QZASP74TQNCVUTYKTMWCMM', kind: 'ed25519', falcon_address: null },
  ];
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
    wc_poll: () => ({ status: 'połączony', proposals: window.__MOCK_PROP__ ? [{ id: 'p1', name: 'Tinyman', url: 'https://app.tinyman.org', description: 'Zdecentralizowana giełda AMM na Algorand', methods: ['algo_signTxn'], events: [], unsupported: null }] : [],
      requests: window.__MOCK_REQ__ ? [{ id: 'r1', peer_name: 'Tinyman', peer_url: 'https://app.tinyman.org', method: 'algo_signTxn' }] : [],
      sessions: [{ topic: 't1', peer_name: 'Folks Finance', peer_url: 'https://app.folks.finance', accounts: [accts[0].address], expiry: 0 }] }),
    wc_review: () => ({ id: 'r1', peer: 'Tinyman', url: 'https://app.tinyman.org', count: 2, sign_count: 2, falcon: true,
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
    app_info: () => ({ version: '1.0.0' }),
  };
  window.__BASTION_MOCK__ = (cmd, args) => new Promise((res, rej) => setTimeout(() => { const f = R[cmd]; f ? res(f(args)) : rej('mock: ' + cmd); }, 30));
})();

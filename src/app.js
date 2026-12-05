'use strict';
/* Bastion – interfejs. Ten kod NIE ma dostępu do kluczy: podpisy i szyfrowanie
   wykonuje rdzeń w Rust. Wszystkie dane wstawiane są przez textContent. */
(() => {
  const app = document.getElementById('app');
  const T = window.__TAURI_INTERNALS__;
  const invoke = (cmd, args = {}) => (T ? T.invoke(cmd, args) : window.__BASTION_MOCK__(cmd, args));

  const S = { status: null, accounts: [], cur: null, info: null, hist: null, tab: 'wallet', busy: false, net: 'algo', curBy: {} };
  // sieci: każda ma własny kolor akcentu (zmienne --orange-* nadpisywane klasą body.net-*)
  const NETS = {
    algo: { name: 'Algorand', ticker: 'ALGO', caip: 'algorand' },
    xlm: { name: 'Stellar', ticker: 'XLM', caip: 'stellar' },
    xrp: { name: 'XRP Ledger', ticker: 'XRP', caip: 'xrpl' },
    hbar: { name: 'Hedera', ticker: 'HBAR', caip: 'hedera' },
    xdc: { name: 'XDC Network', ticker: 'XDC', caip: 'eip155' },
    iota: { name: 'IOTA', ticker: 'IOTA', caip: 'iota' },
    ada: { name: 'Cardano', ticker: 'ADA', caip: 'cip34' },
  };
  const netOf = (a) => (a && a.chain) || 'algo';
  const accountsOf = (n) => S.accounts.filter((a) => netOf(a) === n);
  function applyTheme() { document.body.className = 'net-' + S.net; }
  function setNet(n) {
    if (S.cur && S.accounts.find((a) => a.id === S.cur && netOf(a) === S.net)) S.curBy[S.net] = S.cur;
    S.net = n;
    const list = accountsOf(n);
    S.cur = (list.find((a) => a.id === S.curBy[n]) || list[0] || {}).id || null;
    S.info = null;
    applyTheme();
  }
  function selectAccount(id) {
    const a = S.accounts.find((x) => x.id === id);
    if (!a) return;
    S.net = netOf(a); S.cur = id; S.curBy[S.net] = id; S.info = null; applyTheme();
  }
  function fixCur() {
    const list = accountsOf(S.net);
    if (!list.find((a) => a.id === S.cur)) {
      if (list.length) S.cur = list[0].id;
      else if (S.accounts.length && S.net === 'algo') { S.net = netOf(S.accounts[0]); S.cur = S.accounts[0].id; }
      else S.cur = null;
    }
    applyTheme();
  }

  // ---------- DOM helpers ----------
  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    if (attrs) for (const [k, v] of Object.entries(attrs)) {
      if (v == null || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
      else if (k === 'text') el.textContent = v;
      else if (k === 'style') el.style.cssText = v; // CSSOM – zgodne z CSP bez 'unsafe-inline'
      else el.setAttribute(k, v === true ? '' : v);
    }
    for (const c of kids.flat(Infinity)) if (c != null && c !== false) el.append(c instanceof Node ? c : document.createTextNode(String(c)));
    return el;
  }
  const NS = 'http://www.w3.org/2000/svg';
  const ICONS = {
    shield: [['path', { d: 'M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z' }]],
    shieldCheck: [['path', { d: 'M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z' }], ['path', { d: 'm9 12 2 2 4-4' }]],
    send: [['path', { d: 'M7 17 17 7' }], ['path', { d: 'M7 7h10v10' }]],
    recv: [['path', { d: 'M17 7 7 17' }], ['path', { d: 'M17 17H7V7' }]],
    lock: [['rect', { x: 3, y: 11, width: 18, height: 11, rx: 2 }], ['path', { d: 'M7 11V7a5 5 0 0 1 10 0v4' }]],
    sliders: [['path', { d: 'M21 4h-7M10 4H3M21 12h-9M8 12H3M21 20h-5M12 20H3M14 2v4M8 10v4M16 18v4' }]],
    wallet: [['path', { d: 'M19 7V4a1 1 0 0 0-1-1H5a2 2 0 0 0 0 4h15a1 1 0 0 1 1 1v4h-3a2 2 0 0 0 0 4h3a1 1 0 0 0 1-1v-2a1 1 0 0 0-1-1' }], ['path', { d: 'M3 5v14a2 2 0 0 0 2 2h15a1 1 0 0 0 1-1v-4' }]],
    back: [['path', { d: 'm15 18-6-6 6-6' }]],
    copy: [['rect', { x: 8, y: 8, width: 14, height: 14, rx: 2 }], ['path', { d: 'M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2' }]],
    check: [['path', { d: 'M20 6 9 17l-5-5' }]],
    alert: [['path', { d: 'm21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3' }], ['path', { d: 'M12 9v4M12 17h.01' }]],
    info: [['circle', { cx: 12, cy: 12, r: 10 }], ['path', { d: 'M12 16v-4M12 8h.01' }]],
    plus: [['path', { d: 'M5 12h14M12 5v14' }]],
    refresh: [['path', { d: 'M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8' }], ['path', { d: 'M21 3v5h-5' }], ['path', { d: 'M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16' }], ['path', { d: 'M8 16H3v5' }]],
    down: [['path', { d: 'm6 9 6 6 6-6' }]],
    key: [['path', { d: 'm15.5 7.5 2.3 2.3a1 1 0 0 0 1.4 0l2.1-2.1a1 1 0 0 0 0-1.4L19 4' }], ['path', { d: 'm21 2-9.6 9.6' }], ['circle', { cx: 7.5, cy: 15.5, r: 5.5 }]],
    server: [['rect', { x: 2, y: 2, width: 20, height: 8, rx: 2 }], ['rect', { x: 2, y: 14, width: 20, height: 8, rx: 2 }], ['path', { d: 'M6 6h.01M6 18h.01' }]],
    eye: [['path', { d: 'M2.06 12.35a1 1 0 0 1 0-.7 10.75 10.75 0 0 1 19.88 0 1 1 0 0 1 0 .7 10.75 10.75 0 0 1-19.88 0' }], ['circle', { cx: 12, cy: 12, r: 3 }]],
    trash: [['path', { d: 'M3 6h18M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2' }]],
    x: [['path', { d: 'M18 6 6 18M6 6l12 12' }]],
    import: [['path', { d: 'M12 3v12M7 10l5 5 5-5' }], ['path', { d: 'M5 21h14' }]],
    cpu: [['rect', { x: 4, y: 4, width: 16, height: 16, rx: 2 }], ['rect', { x: 9, y: 9, width: 6, height: 6, rx: 1 }], ['path', { d: 'M15 2v2M15 20v2M2 15h2M2 9h2M20 15h2M20 9h2M9 2v2M9 20v2' }]],
    coins: [['circle', { cx: 8, cy: 8, r: 6 }], ['path', { d: 'M18.09 10.37A6 6 0 1 1 10.34 18' }], ['path', { d: 'M7 6h1v4' }], ['path', { d: 'm16.71 13.88.7.71-2.82 2.82' }]],
    swap: [['path', { d: 'M16 3l4 4-4 4' }], ['path', { d: 'M20 7H4' }], ['path', { d: 'M8 21l-4-4 4-4' }], ['path', { d: 'M4 17h16' }]],
    link: [['path', { d: 'M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71' }], ['path', { d: 'M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71' }]],
    finger: [['path', { d: 'M12 10a2 2 0 0 0-2 2c0 1.02-.1 2.51-.26 4' }], ['path', { d: 'M14 13.12c0 2.38 0 6.38-1 8.88' }], ['path', { d: 'M17.29 21.02c.12-.6.43-2.3.5-3.02' }], ['path', { d: 'M2 12a10 10 0 0 1 18-6' }], ['path', { d: 'M2 16h.01' }], ['path', { d: 'M21.8 16c.2-2 .131-5.354 0-6' }], ['path', { d: 'M5 19.5C5.5 18 6 15 6 12a6 6 0 0 1 .34-2' }], ['path', { d: 'M8.65 22c.21-.66.45-1.32.57-2' }], ['path', { d: 'M9 6.8a6 6 0 0 1 9 5.2v2' }]],
    del: [['path', { d: 'M21 4H8l-7 8 7 8h13a2 2 0 0 0 2-2V6a2 2 0 0 0-2-2Z' }], ['path', { d: 'm18 9-6 6M12 9l6 6' }]],
    scan: [['path', { d: 'M3 7V5a2 2 0 0 1 2-2h2M17 3h2a2 2 0 0 1 2 2v2M21 17v2a2 2 0 0 1-2 2h-2M7 21H5a2 2 0 0 1-2-2v-2' }], ['path', { d: 'M7 12h10' }]],
    atom: [['circle', { cx: 12, cy: 12, r: 1 }], ['path', { d: 'M20.2 20.2c2.04-2.03.02-7.36-4.5-11.9-4.54-4.52-9.87-6.54-11.9-4.5-2.04 2.03-.02 7.36 4.5 11.9 4.54 4.52 9.87 6.54 11.9 4.5Z' }], ['path', { d: 'M15.7 15.7c4.52-4.54 6.54-9.87 4.5-11.9-2.03-2.04-7.36-.02-11.9 4.5-4.52 4.54-6.54 9.87-4.5 11.9 2.03 2.04 7.36.02 11.9-4.5Z' }]],
  };
  function icon(name, cls = 'i') {
    const s = document.createElementNS(NS, 'svg');
    s.setAttribute('viewBox', '0 0 24 24');
    s.setAttribute('class', cls);
    for (const [t, a] of ICONS[name] || []) {
      const e = document.createElementNS(NS, t);
      for (const [k, v] of Object.entries(a)) e.setAttribute(k, v);
      s.append(e);
    }
    return s;
  }
  function sparkle() {
    const s = document.createElementNS(NS, 'svg');
    s.setAttribute('viewBox', '0 0 24 24');
    s.setAttribute('class', 'sparkle');
    const p = document.createElementNS(NS, 'path');
    p.setAttribute('d', 'M12 1.5 14.2 9.8 22.5 12 14.2 14.2 12 22.5 9.8 14.2 1.5 12 9.8 9.8Z');
    s.append(p);
    return s;
  }
  const short = (a) => (a && a.length > 16 ? a.slice(0, 6) + '…' + a.slice(-6) : a || '');
  const fmtTime = (t) => (t ? new Date(t * 1000).toLocaleString('pl-PL', { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' }) : '');
  const cur = () => S.accounts.find((a) => a.id === S.cur && netOf(a) === S.net) || accountsOf(S.net)[0];

  let toastT;
  function toast(msg, err = false) {
    document.querySelectorAll('.toast').forEach((t) => t.remove());
    const t = h('div', { class: 'toast' + (err ? ' err' : '') }, icon(err ? 'alert' : 'check'), String(msg));
    document.body.append(t);
    clearTimeout(toastT);
    toastT = setTimeout(() => t.remove(), err ? 4200 : 2200);
  }
  function errMsg(e) {
    const m = typeof e === 'string' ? e : (e && e.message) || String(e);
    return m;
  }
  async function call(cmd, args) {
    try {
      return await invoke(cmd, args);
    } catch (e) {
      const m = errMsg(e);
      if (m === 'LOCKED') {
        S.accounts = [];
        S.status && (S.status.unlocked = false);
        closeSheet();
        render();
        throw new Error('Portfel został zablokowany');
      }
      throw new Error(m);
    }
  }
  // Schowek widzą inne aplikacje. Po 60 s Bastion czyści go, ale tylko jeśli nadal
  // jest w nim to, co sam skopiował – nigdy nie kasuje cudzej zawartości na ślepo
  // (gdy system nie pozwala odczytać schowka, zostaje bez zmian).
  let clipTimer = null;
  async function copy(text, what = 'Skopiowano') {
    try {
      await navigator.clipboard.writeText(text);
    } catch (_) {
      const ta = h('textarea', {}, text);
      document.body.append(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
    }
    toast(what);
    clearTimeout(clipTimer);
    clipTimer = setTimeout(async () => {
      try {
        if ((await navigator.clipboard.readText()) === text) await navigator.clipboard.writeText('');
      } catch (_) { /* brak dostępu do schowka */ }
    }, 60000);
  }
  function busy(btn, on, label) {
    if (!btn) return;
    if (on) {
      btn.dataset.l = btn.dataset.l || btn.innerHTML;
      btn.disabled = true;
      btn.replaceChildren(h('span', { class: 'spin' + (btn.classList.contains('cta') || btn.classList.contains('dark') ? '' : ' dk') }), label || '');
    } else {
      btn.disabled = false;
      if (btn.dataset.l) btn.innerHTML = btn.dataset.l; // własny, wcześniej wygenerowany markup przycisku
    }
  }
  const add = (...k) => app.append(...k.flat(Infinity).filter((x) => x != null && x !== false));
  const wipe = (...inputs) => inputs.forEach((i) => i && (i.value = ''));

  // ---------- nawigacja ----------
  let stack = [];
  function go(fn, ...a) {
    stack.push([fn, a]);
    history.pushState({ d: stack.length }, '');
    show(fn, a);
  }
  function show(fn, a) {
    closeSheet();
    app.replaceChildren();
    app.classList.toggle('nonav', !fn.nav);
    window.scrollTo(0, 0);
    fn(...a);
    if (fn.nav) add(nav());
  }
  function back() {
    if (stack.length > 1) history.back();
    else home();
  }
  window.addEventListener('popstate', () => {
    if (sheetOpen()) return closeSheet();
    if (stack.length > 1) {
      stack.pop();
      const [fn, a] = stack[stack.length - 1];
      show(fn, a);
    }
  });
  function reset(fn, ...a) {
    stack = [[fn, a]];
    history.replaceState({ d: 1 }, '');
    show(fn, a);
  }
  function header(title, opts = {}) {
    return h('header', { class: 'hdr' },
      opts.noBack ? h('span', { class: 'icon-btn ghost' }) : h('button', { class: 'icon-btn', 'aria-label': 'Wstecz', onclick: opts.onBack || back }, icon('back')),
      h('h1', { text: title }),
      opts.right || h('span', { class: 'icon-btn ghost' }));
  }
  function nav() {
    const b = (id, ic, label, fn) => h('button', { class: S.tab === id ? 'on' : '', onclick: () => { S.tab = id; reset(fn); } }, icon(ic), label);
    return h('nav', { class: 'nav' }, b('wallet', 'wallet', 'Portfel', home), b('dapps', 'link', 'dAppy', dapps), b('security', 'shield', 'Ochrona', security), b('settings', 'sliders', 'Ustawienia', settings));
  }

  // ---------- arkusze ----------
  let sheetEl = null;
  const sheetOpen = () => !!sheetEl;
  function sheet(...content) {
    closeSheet();
    sheetEl = h('div', { class: 'scrim', onclick: (e) => e.target === sheetEl && closeSheet() }, h('div', { class: 'sheet' }, h('div', { class: 'grab' }), ...content));
    document.body.append(sheetEl);
    return sheetEl;
  }
  function closeSheet() {
    if (sheetEl) {
      if (sheetEl._onClose) { const f = sheetEl._onClose; sheetEl._onClose = null; f(); }
      sheetEl.querySelectorAll('input,textarea').forEach((i) => (i.value = ''));
      sheetEl.remove();
      sheetEl = null;
    }
  }
  function promptPassword(title, desc, cta = 'Potwierdź') {
    return new Promise((resolve) => {
      const inp = h('input', { class: 'inp', type: 'password', autocomplete: 'off', placeholder: 'Hasło portfela' });
      const btn = h('button', { class: 'pill cta' }, sparkle(), cta);
      const done = (v) => { resolve(v); };
      btn.onclick = () => { const v = inp.value; if (!v) return; done(v); closeSheet(); };
      inp.onkeydown = (e) => { if (e.key === 'Enter') btn.click(); };
      sheet(h('h2', { class: 'title', text: title }), desc ? h('p', { class: 'lead', text: desc }) : null, h('label', { class: 'f', text: 'Hasło' }), inp, btn,
        h('button', { class: 'pill line block', onclick: () => { closeSheet(); done(null); } }, 'Anuluj'));
      setTimeout(() => inp.focus(), 50);
    });
  }

  // ---------- skaner QR ----------
  /* Obraz z kamery widzi tylko ten arkusz; klatki (skala szarości) dekoduje rdzeń,
     który też rozpoznaje i sprawdza treść. Rdzeń udostępnia kamerę WebView wyłącznie
     przez chwilę po qr_arm. `chain` = sieć formularza wysyłki, null = link WalletConnect. */
  function scanQR(chain) {
    return new Promise((resolve) => {
      if (!T || !navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) { toast('Aparat jest niedostępny w tym środowisku', true); return resolve(null); }
      let stream = null, timer = null, done = false, busyFrame = false, frameErrs = 0;
      const video = h('video', { autoplay: true, playsinline: true, muted: true });
      const canvas = document.createElement('canvas');
      const hint = h('p', { class: 'lead c', text: chain ? 'Skieruj aparat na kod QR z adresem ' + NETS[chain].ticker : 'Skieruj aparat na kod QR WalletConnect z ekranu dAppa' });
      const stop = () => {
        if (timer) clearInterval(timer);
        timer = null;
        if (stream) stream.getTracks().forEach((t) => t.stop());
        stream = null;
        invoke('qr_disarm').catch(() => {});
      };
      const finish = (v) => { if (done) return; done = true; stop(); resolve(v); };
      const el = sheet(h('h2', { class: 'title', text: 'Skanuj kod QR' }), h('div', { class: 'scanbox' }, video, h('div', { class: 'scanframe' })), hint,
        h('button', { class: 'pill line block', onclick: () => closeSheet() }, 'Anuluj'));
      el._onClose = () => finish(null);
      const tick = async () => {
        if (busyFrame || !video.videoWidth) return;
        busyFrame = true;
        try {
          // środkowy kwadrat (to, co widać w ramce) bez zbędnego zmniejszania –
          // gęste kody (linki WalletConnect) potrzebują ≥ 3 pikseli na moduł
          const side = Math.min(video.videoWidth, video.videoHeight);
          const w = Math.max(32, Math.min(side, 800)), hh = w;
          canvas.width = w; canvas.height = hh;
          const cx = canvas.getContext('2d', { willReadFrequently: true });
          cx.drawImage(video, (video.videoWidth - side) / 2, (video.videoHeight - side) / 2, side, side, 0, 0, w, hh);
          const rgba = cx.getImageData(0, 0, w, hh).data;
          const g = new Uint8Array(w * hh);
          for (let i = 0, j = 0; j < g.length; i += 4, j++) g[j] = (rgba[i] * 77 + rgba[i + 1] * 150 + rgba[i + 2] * 29) >> 8;
          // base64 zamiast surowych bajtów: na Androidzie IPC Tauri idzie przez postMessage (JSON),
          // a Uint8Array zamieniałby się w tablicę liczb, której rdzeń nie przyjmie
          let bin = '';
          for (let i = 0; i < g.length; i += 0x8000) bin += String.fromCharCode.apply(null, g.subarray(i, i + 0x8000));
          const text = await T.invoke('qr_frame', btoa(bin), { headers: { 'x-w': String(w), 'x-h': String(hh) } });
          if (text && !done) {
            try {
              const r = await call('qr_parse', { text, chain: chain || null });
              done = true; stop(); closeSheet(); resolve(r);
            } catch (e) { hint.className = 'lead c accent'; hint.textContent = errMsg(e); }
          }
        } catch (e) {
          const m = errMsg(e);
          if (m === 'LOCKED' || /wygasło/.test(m)) { closeSheet(); toast(m === 'LOCKED' ? 'Portfel został zablokowany' : m, true); }
          else if (++frameErrs >= 5) { hint.className = 'lead c accent'; hint.textContent = 'Błąd skanera: ' + m; }
        }
        busyFrame = false;
      };
      call('qr_arm')
        .then(() => navigator.mediaDevices.getUserMedia({ audio: false, video: { facingMode: { ideal: 'environment' }, width: { ideal: 1280 }, height: { ideal: 720 } } }))
        .then((s) => {
          if (done) { s.getTracks().forEach((t) => t.stop()); return; }
          stream = s;
          video.srcObject = s;
          timer = setInterval(tick, 220);
        })
        .catch((e) => {
          const n = e && e.name;
          toast(n === 'NotAllowedError' ? 'Brak zgody na użycie aparatu' : n === 'NotFoundError' ? 'Nie znaleziono aparatu' : errMsg(e), true);
          closeSheet();
        });
    });
  }
  function scanNotes(r) { if (r && r.notes && r.notes.length) toast(r.notes.join(' · ')); }

  // ---------- siła hasła ----------
  function strength(pw) {
    let pool = 0;
    if (/[a-ząćęłńóśźż]/.test(pw)) pool += 33;
    if (/[A-ZĄĆĘŁŃÓŚŹŻ]/.test(pw)) pool += 33;
    if (/\d/.test(pw)) pool += 10;
    if (/[^\p{L}\d]/u.test(pw)) pool += 33;
    const bits = pw.length * Math.log2(Math.max(pool, 1));
    return Math.min(bits, 160);
  }
  function meter(bits) {
    const n = 40, on = Math.round((bits / 128) * n);
    return h('div', { class: 'meter' + (bits >= 80 ? ' ink' : '') }, Array.from({ length: n }, (_, i) => h('i', { class: i < on ? 'on' : '' })));
  }
  function pwCheck(pw) {
    const n = [...pw].length;
    if (n < 12) return 'Co najmniej 12 znaków (zalecane 4+ losowe słowa)';
    const cls = [/[\p{Ll}]/u, /[\p{Lu}]/u, /\d/, /[^\p{L}\d]/u].filter((r) => r.test(pw)).length;
    if (n < 16 && cls < 3) return 'Krótsze niż 16 znaków: połącz 3 rodzaje znaków';
    return '';
  }

  // ================= EKRANY =================

  function welcome() {
    const plat = S.status && S.status.platform;
    const feat = (ic, t, d) => h('div', { class: 'feature' }, h('div', { class: 'ic' }, icon(ic)), h('div', {}, h('b', { text: t }), h('small', { text: d })));
    add(h('div', { class: 'welcome' },
      h('div', {},
        h('div', { class: 'logo' }, logoSvg()),
        h('h2', { class: 'title', text: 'Bastion' }),
        h('p', { class: 'lead', text: 'Portfel ALGO i USDC na Algorand MainNet, odporny na komputery kwantowe.' }),
        h('section', { class: 'panel' },
          feat('atom', 'Falcon-1024', 'Natywne konta post-kwantowe Algorand v5 – podpis wybrany przez NIST, weryfikowany przez sieć. Działa z dAppami i swapami.'),
          feat('lock', 'Sejf kaskadowy', 'Argon2id → AES-256-GCM-SIV + XChaCha20-Poly1305. Klucze nie opuszczają rdzenia Rust.'),
          plat === 'android'
            ? feat('cpu', 'Klucz sprzętowy', 'Sejf powiązany z Android Keystore / StrongBox. Blokada zrzutów ekranu.')
            : feat('cpu', 'Izolacja procesu', 'Bez zrzutów pamięci i ptrace, klucze poza swapem. TLS z hybrydą ML-KEM.'))),
      h('div', {},
        h('button', { class: 'pill cta', onclick: () => go(createVault, 'create') }, sparkle(), 'Utwórz nowy portfel'),
        h('button', { class: 'pill line block', onclick: () => go(createVault, 'restore') }, 'Przywróć z frazy'),
        h('p', { class: 'note c', text: 'Oprogramowanie open source bez gwarancji. Trzymaj kopię frazy offline.' }))));
  }

  function logoSvg() {
    const s = document.createElementNS(NS, 'svg');
    s.setAttribute('viewBox', '0 0 1024 1024');
    s.setAttribute('width', '34');
    s.setAttribute('height', '34');
    const p1 = document.createElementNS(NS, 'path');
    p1.setAttribute('d', 'M512 196 L760 286 V500 C760 660 652 774 512 828 C372 774 264 660 264 500 V286 Z');
    p1.setAttribute('fill', 'none'); p1.setAttribute('stroke', '#fff'); p1.setAttribute('stroke-width', '56'); p1.setAttribute('stroke-linejoin', 'round');
    const p2 = document.createElementNS(NS, 'path');
    p2.setAttribute('d', 'M512 330 L548 470 L688 506 L548 542 L512 682 L476 542 L336 506 L476 470 Z');
    p2.setAttribute('fill', '#FF5B1F');
    s.append(p1, p2);
    return s;
  }

  function createVault(mode) {
    const restore = mode === 'restore';
    const phrase = restore ? h('textarea', { class: 'inp', placeholder: '25 słów (Algorand / Pera) albo 24 słowa (Falcon LogicSig)', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false' }) : null;
    const pass39 = h('input', { class: 'inp', type: 'password', autocomplete: 'off', placeholder: 'Zwykle puste' });
    const adv = h('div', { class: 'hidden' }, h('label', { class: 'f', text: 'Hasło BIP-39 do frazy Falcon (opcjonalne)' }), pass39);
    const pw = h('input', { class: 'inp', type: 'password', autocomplete: 'new-password', placeholder: 'Min. 12 znaków' });
    const pw2 = h('input', { class: 'inp', type: 'password', autocomplete: 'new-password', placeholder: 'Powtórz hasło' });
    const msg = h('div', { class: 'field-msg' });
    const mwrap = h('div', {}, meter(0));
    pw.oninput = () => { mwrap.replaceChildren(meter(strength(pw.value))); msg.textContent = pw.value ? pwCheck(pw.value) : ''; msg.className = 'field-msg bad'; };
    const btn = h('button', { class: 'pill cta' }, sparkle(), restore ? 'Przywróć portfel' : 'Utwórz portfel');
    btn.onclick = async () => {
      const e = pwCheck(pw.value);
      if (e) return (msg.textContent = e);
      if (pw.value !== pw2.value) return (msg.textContent = 'Hasła się różnią');
      busy(btn, true, 'Szyfrowanie sejfu…');
      try {
        if (restore) {
          const variant = await chooseVariant(phrase.value);
          if (variant === undefined) { busy(btn, false); return; }
          S.accounts = await call('restore_vault', { password: pw.value, phrase: phrase.value, passphrase: pass39.value || null, variant });
          wipe(pw, pw2, phrase, pass39);
          S.status.has_vault = S.status.unlocked = true;
          S.cur = S.accounts[0].id;
          toast('Portfel przywrócony');
          S.tab = 'wallet';
          reset(home);
        } else {
          const r = await call('create_vault', { password: pw.value });
          wipe(pw, pw2);
          S.accounts = r.accounts;
          S.cur = r.accounts[0].id;
          S.status.has_vault = S.status.unlocked = true;
          reset(showWords, r.words, () => { S.tab = 'wallet'; reset(home); }, 'Twoje konto Falcon jest gotowe');
        }
      } catch (err) {
        busy(btn, false);
        msg.className = 'field-msg bad';
        msg.textContent = errMsg(err);
      }
    };
    add(
      header(restore ? 'Przywróć portfel' : 'Nowy portfel'),
      restore ? h('section', {},
        h('h2', { class: 'title', text: 'Fraza odzyskiwania' }),
        h('p', { class: 'lead', text: '25 słów: fraza Algorand / Pera – wybierzesz konto klasyczne albo natywne Falcon. 24 słowa: starsze konto Falcon (LogicSig).' }),
        phrase,
        h('p', { class: 'note' }, h('a', { onclick: (ev) => { adv.classList.toggle('hidden'); ev.target.remove(); }, style: 'cursor:pointer;text-decoration:underline', text: 'Fraza ma dodatkowe hasło BIP-39?' })),
        adv) : null,
      h('h2', { class: 'title', style: 'margin-top:18px', text: 'Hasło portfela' }),
      h('p', { class: 'lead', text: 'Szyfruje sejf na tym urządzeniu (Argon2id, 128–256 MiB pamięci na próbę). Nie da się go odzyskać – w razie utraty przywrócisz portfel z frazy.' }),
      h('label', { class: 'f', text: 'Hasło' }), pw, mwrap,
      h('label', { class: 'f', text: 'Powtórz' }), pw2, msg, btn);
  }

  function showWords(words, onDone, title) {
    let w = words.slice();
    const grid = h('div', { class: 'words' }, w.map((x, i) => h('div', {}, h('i', { text: String(i + 1) }), x)));
    add(
      header('Fraza odzyskiwania', { noBack: true }),
      h('section', { class: 'hero' },
        h('div', { class: 'cap' }, icon('key'), title || 'Zapisz frazę'),
        h('div', { class: 'big' }, String(w.length), h('small', { text: S.net !== 'algo' ? 'słowa · ' + NETS[S.net].name : (w.length === 25 ? 'słów · Falcon-1024 natywny' : 'słowa · Falcon-1024') })),
        h('div', { class: 'sub', text: 'Zapisz ręcznie na papierze, w kolejności. Bez zdjęć, chmury i schowka. Kto zna frazę – ma środki.' })),
      h('section', { class: 'panel' }, grid),
      h('button', { class: 'pill cta', onclick: () => { grid.remove(); const ww = w; w = null; go(verifyWords, ww, onDone); } }, sparkle(), 'Zapisałem – sprawdź mnie'),
      h('p', { class: 'note c', text: S.net !== 'algo' ? { xlm: 'BIP-39, ścieżka SEP-0005 – działa też w Lobstr, Freighter, Solar i xBull.', xrp: 'BIP-39, m/44\'/144\'/0\'/0/0 – działa też w Xaman (import frazy), Ledger i Trust Wallet.', hbar: 'BIP-39, Ed25519 m/44\'/3030\'/0\'/0\'/0\' – działa też w HashPack, Blade i Kabila.', xdc: 'BIP-39, m/44\'/550\'/0\'/0/0 – działa też w XDCPay, XDC Web Wallet i Ledger (aplikacja XDC).', iota: 'BIP-39, Ed25519 m/44\'/4218\'/0\'/0\'/0\' – działa też w IOTA Wallet (Firefly) i Nightfly.', ada: 'BIP-39, Icarus CIP-1852 (m/1852\'/1815\'/0\') – działa też w Yoroi, Eternl, Lace i Typhon.' }[S.net] : w.length === 25 ? 'Standardowa fraza Algorand – działa też w Pera Wallet i algokey (klucz Falcon z tej samej frazy).' : 'Fraza zgodna z CLI algorandfoundation/falcon-signatures.' }));
  }

  function verifyWords(words, onDone) {
    const idx = [];
    const rnd = new Uint32Array(8);
    crypto.getRandomValues(rnd);
    for (const r of rnd) { const i = r % words.length; if (!idx.includes(i)) idx.push(i); if (idx.length === 3) break; }
    while (idx.length < 3) { const i = (idx[idx.length - 1] + 7) % words.length; if (!idx.includes(i)) idx.push(i); }
    idx.sort((a, b) => a - b);
    const inputs = idx.map(() => h('input', { class: 'inp', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false' }));
    const msg = h('div', { class: 'field-msg bad' });
    add(
      header('Sprawdzenie', { noBack: false }),
      h('h2', { class: 'title', text: 'Wpisz wskazane słowa' }),
      h('p', { class: 'lead', text: 'Upewniamy się, że fraza jest zapisana poprawnie.' }),
      idx.map((i, k) => [h('label', { class: 'f', text: `Słowo nr ${i + 1}` }), inputs[k]]),
      msg,
      h('button', { class: 'pill cta', onclick: () => {
        const ok = idx.every((i, k) => inputs[k].value.trim().toLowerCase() === words[i]);
        if (!ok) { msg.textContent = 'Słowa się nie zgadzają – wróć i sprawdź zapis.'; return; }
        words.fill('');
        wipe(...inputs);
        onDone();
      } }, sparkle(), 'Potwierdź'));
  }

  function unlockScreen() {
    if (!S.forcePassword && S.quick && (S.quick.pin || S.quick.bio)) return unlockQuick(S.quick);
    S.forcePassword = false;
    const pw = h('input', { class: 'inp', type: 'password', autocomplete: 'current-password', placeholder: 'Hasło portfela' });
    const msg = h('div', { class: 'field-msg bad' });
    const btn = h('button', { class: 'pill cta' }, sparkle(), 'Odblokuj');
    btn.onclick = async () => {
      if (!pw.value) return;
      busy(btn, true, 'Odszyfrowywanie…');
      try {
        S.accounts = await call('unlock', { password: pw.value });
        wipe(pw);
        S.status.unlocked = true;
        if (!S.accounts.find((a) => a.id === S.cur)) S.cur = S.accounts[0] && S.accounts[0].id;
        S.tab = 'wallet';
        reset(home);
      } catch (e) {
        busy(btn, false);
        msg.textContent = errMsg(e);
        pw.select();
      }
    };
    pw.onkeydown = (e) => { if (e.key === 'Enter') btn.click(); };
    add(h('div', { class: 'welcome' },
      h('div', {},
        h('div', { class: 'logo' }, logoSvg()),
        h('h2', { class: 'title', text: 'Odblokuj portfel' }),
        h('p', { class: 'lead', text: 'Klucze są zaszyfrowane. Odszyfrowujemy je tylko na czas podpisu.' }),
        h('label', { class: 'f', text: 'Hasło' }), pw, msg, btn),
      h('p', { class: 'note c', text: 'Zapomniane hasło? Usuń dane aplikacji i przywróć portfel z frazy.' })));
    setTimeout(() => pw.focus(), 50);
  }

  // ---------- portfel ----------
  function protChip(p, onDark) {
    if (p === 'pq') return h('span', { class: 'chip' + (onDark ? ' ink' : '') }, icon('shieldCheck'), 'Falcon-1024');
    if (p === 'pq-lsig') return h('span', { class: 'chip warn' }, icon('alert'), 'Falcon LogicSig');
    if (p === 'classic') return h('span', { class: 'chip warn' }, icon('alert'), 'Ed25519 – niechronione');
    if (p === 'foreign') return h('span', { class: 'chip warn' }, icon('alert'), 'Obcy klucz');
    return h('span', { class: 'chip' + (onDark ? ' ink' : '') }, '…');
  }

  function home() {
    if (!S.status || !S.status.unlocked) return reset(unlockScreen);
    if (S.net !== 'algo') return chainHome();
    const a = cur();
    if (!a) return netEmpty();
    const bigEl = h('div', { class: 'big' }, '—', h('small', { text: 'ALGO' }));
    const subEl = h('div', { class: 'sub' }, h('span', { class: 'spin', style: 'display:inline-block;width:10px;height:10px;vertical-align:middle' }));
    const chipBox = h('span', {}, protChip(a.kind === 'pq' ? 'pq' : a.kind === 'falcon' ? 'pq-lsig' : null, true));
    const assets = h('div', {}, h('div', { class: 'center' }, h('span', { class: 'spin dk' })));
    const hist = h('div', {}, h('div', { class: 'center' }, h('span', { class: 'spin dk' })));
    add(
      h('header', { class: 'hdr' },
        h('button', { class: 'acct-pill', onclick: accountSheet }, h('span', { class: 'dot' }, icon(a.kind === 'ed25519' ? 'key' : 'shieldCheck')), h('span', { text: a.label }), icon('down')),
        h('span', {}),
        h('button', { class: 'icon-btn', 'aria-label': 'Zablokuj', onclick: lockNow }, icon('lock'))),
      netBar(),
      h('section', { class: 'hero' },
        h('div', { class: 'cap', style: 'justify-content:space-between' }, h('span', { text: 'Saldo · Algorand MainNet' }), chipBox),
        bigEl, subEl,
        h('div', { class: 'addr', onclick: () => copy(a.address, 'Skopiowano adres') }, h('span', { text: short(a.address) }), icon('copy')),
        h('div', { class: ['xlm', 'xdc', 'hbar'].includes(S.net) ? 'row four' : 'row' },
          h('button', { class: 'pill light', onclick: () => go(sendScreen) }, icon('send'), 'Wyślij'),
          h('button', { class: 'pill light', onclick: () => go(receiveScreen) }, icon('recv'), 'Odbierz'),
          h('button', { class: 'pill light', onclick: () => go(swapScreen) }, icon('swap'), 'Wymień'))),
      h('section', { class: 'panel' }, h('h2', {}, 'Aktywa', h('span', {}, h('a', { onclick: () => go(tokensScreen) }, 'Tokeny'), ' · ', h('a', { onclick: () => reset(home) }, 'Odśwież'))), assets),
      h('section', { class: 'panel' }, h('h2', {}, 'Historia', h('span', { class: 'muted', style: 'font-size:11px;font-weight:500', text: 'ostatnie 40' })), hist));

    call('account_info', { id: a.id }).then((i) => {
      S.info = i;
      bigEl.replaceChildren(i.algo, h('small', { text: 'ALGO' }));
      subEl.replaceChildren(i.usdc_opted_in ? h('span', {}, h('b', { text: i.usdc }), ' USDC  ·  ') : '', 'dostępne ', h('b', { text: i.spendable }), ' ALGO');
      chipBox.replaceChildren(protChip(i.protection, true));
      assets.replaceChildren(
        h('div', { class: 'asset' }, h('div', { class: 'ic dark', text: 'A' }),
          h('div', { class: 'nm' }, h('b', { text: 'Algorand' }), h('small', { text: `Rezerwa minimalna ${i.min_balance} ALGO` })),
          h('div', { class: 'val tnum' }, i.algo, h('small', { text: 'ALGO' }))),
        i.usdc_opted_in
          ? h('div', { class: 'asset' }, h('div', { class: 'ic', text: '$' }),
              h('div', { class: 'nm' }, h('b', { text: 'USD Coin' }), h('small', { text: 'ASA 31566704 · Circle' })),
              h('div', { class: 'val tnum' }, i.usdc, h('small', { text: 'USDC' })))
          : h('div', { class: 'asset' }, h('div', { class: 'ic', text: '$' }),
              h('div', { class: 'nm' }, h('b', { text: 'USD Coin' }), h('small', { text: 'Wymaga włączenia (0.1 ALGO rezerwy)' })),
              h('button', { class: 'pill dark sm', onclick: (e) => optIn(e.currentTarget) }, 'Włącz USDC')));
      (i.others || []).forEach((o) => assets.append(h('div', { class: 'asset' }, h('div', { class: 'ic', text: (o.name || '?').slice(0, 2) }),
        h('div', { class: 'nm' }, h('b', { text: o.name }), h('small', { text: 'ASA ' + o.id })),
        h('div', { class: 'val tnum' }, o.amount, h('small', { text: o.name })))));
      call('tokens_list', { chain: 'algo' }).then((list) => {
        const held = new Set([31566704, ...(i.others || []).map((o) => o.id)].map(String));
        list.filter((t) => !held.has(t.key)).forEach((t) => assets.append(h('div', { class: 'asset' }, h('div', { class: 'ic', text: t.code.slice(0, 2) }),
          h('div', { class: 'nm' }, h('b', {}, t.code, ' ', t.verified ? h('span', { class: 'chip', text: 'zweryfikowany' }) : h('span', { class: 'chip warn', text: 'własny' })), h('small', { text: `${t.name} · ASA ${t.key}` })),
          h('button', { class: 'pill dark sm', onclick: (e) => optIn(e.currentTarget, Number(t.key)) }, 'Włącz'))));
      }).catch(() => {});
      if (i.protection === 'pq-lsig') {
        assets.append(h('div', { class: 'asset', style: 'margin-top:8px' }, h('div', { class: 'ic', style: 'background:var(--orange-50);color:var(--orange-500)' }, icon('alert')),
          h('div', { class: 'nm' }, h('b', { text: 'Starszy typ konta Falcon' }), h('small', { text: 'Przejdź na natywny Falcon – potrzebne do dAppów i swapów' })),
          h('button', { class: 'pill dark sm', onclick: () => { S.tab = 'security'; reset(security); } }, 'Przejdź')));
      }
      if (i.protection === 'classic') {
        assets.append(h('div', { class: 'asset', style: 'margin-top:8px' }, h('div', { class: 'ic', style: 'background:var(--orange-50);color:var(--orange-500)' }, icon('alert')),
          h('div', { class: 'nm' }, h('b', { text: 'Konto bez ochrony kwantowej' }), h('small', { text: 'Przeklucz je na Falcon-1024 – adres się nie zmieni' })),
          h('button', { class: 'pill dark sm', onclick: () => { S.tab = 'security'; reset(security); } }, 'Ochroń')));
      }
    }).catch((e) => {
      bigEl.replaceChildren('—', h('small', { text: 'ALGO' }));
      subEl.replaceChildren(h('span', { class: 'accent', text: errMsg(e) }));
      assets.replaceChildren(h('div', { class: 'empty', text: 'Brak połączenia z węzłem. Sprawdź internet lub ustawienia sieci.' }));
    });

    call('history', { id: a.id }).then((list) => {
      if (!list.length) return hist.replaceChildren(h('div', { class: 'empty', text: 'Brak transakcji ALGO/USDC' }));
      hist.replaceChildren(...list.map((t) => {
        const label = t.kind === 'optin' ? 'Włączenie USDC' : t.kind === 'rekey' ? 'Rekey (zmiana klucza)' : t.direction === 'in' ? 'Otrzymano' : t.direction === 'self' ? 'Do siebie' : 'Wysłano';
        return h('div', { class: 'row-item click', onclick: () => txSheet(t) },
          h('div', { class: 'ic' + (t.direction === 'in' ? ' dark' : '') }, icon(t.kind === 'rekey' ? 'key' : t.direction === 'in' ? 'recv' : 'send')),
          h('div', { class: 'tx' }, h('small', { text: fmtTime(t.time) }), h('b', { text: label + (t.direction !== 'self' && t.kind === 'transfer' ? ' · ' + short(t.counterparty) : '') })),
          h('div', { class: 'am tnum' + (t.direction === 'in' ? ' accent' : '') }, (t.direction === 'in' ? '+' : t.direction === 'out' && t.amount !== '0' ? '−' : '') + t.amount, h('small', { text: t.asset })));
      }));
    }).catch(() => hist.replaceChildren(h('div', { class: 'empty', text: 'Historia niedostępna (indexer)' })));
  }
  home.nav = true;

  function txSheet(t) {
    sheet(h('h2', { class: 'title', text: t.direction === 'in' ? 'Otrzymano' : 'Transakcja' }),
      h('div', { class: 'kv' }, h('span', { text: 'Kwota' }), h('b', { text: `${t.amount} ${t.asset}` })),
      h('div', { class: 'kv' }, h('span', { text: t.direction === 'in' ? 'Od' : 'Do' }), h('b', { class: 'mono', text: t.counterparty })),
      h('div', { class: 'kv' }, h('span', { text: 'Czas' }), h('b', { text: fmtTime(t.time) })),
      h('div', { class: 'kv' }, h('span', { text: 'ID' }), h('b', { class: 'mono', text: t.id })),
      h('button', { class: 'pill dark block', onclick: () => copy(t.id, 'Skopiowano ID transakcji') }, icon('copy'), 'Kopiuj ID'));
  }

  function accountSheet() {
    if (S.net !== 'algo') return chainAccountSheet();
    const rows = accountsOf('algo').map((a) => h('div', { class: 'row-item click', onclick: () => { selectAccount(a.id); closeSheet(); reset(home); } },
      h('div', { class: 'ic' + (a.id === S.cur ? ' dark' : '') }, icon(a.kind === 'ed25519' ? 'key' : 'shieldCheck')),
      h('div', { class: 'tx' }, h('b', { text: a.label }), h('small', { text: short(a.address) + (a.kind === 'pq' ? ' · Falcon-1024' : a.kind === 'falcon' ? ' · Falcon LogicSig' : ' · Ed25519') })),
      a.id === S.cur ? icon('check') : null));
    sheet(h('h2', { class: 'title', text: 'Konta' }), h('div', {}, rows),
      h('button', { class: 'pill dark block', onclick: () => { closeSheet(); addAccount(false); } }, icon('plus'), 'Nowe konto Falcon'),
      h('button', { class: 'pill line block', onclick: () => { closeSheet(); addAccount(true); } }, icon('import'), 'Importuj frazę'));
  }

  async function lockNow() {
    await invoke('lock').catch(() => {});
    S.accounts = [];
    S.status.unlocked = false;
    closeSheet();
    render();
  }

  async function optIn(btn, asset) {
    busy(btn, true, '');
    try {
      const d = await call('prepare_optin', { id: cur().id, asset: asset || null });
      busy(btn, false);
      go(review, d);
    } catch (e) {
      busy(btn, false);
      toast(errMsg(e), true);
    }
  }

  // ---------- wysyłanie ----------
  function sendScreen() {
    if (S.net !== 'algo') return chainSend();
    const a = cur();
    const i = S.info || {};
    let asset = 'ALGO';
    const opt = (id, name, sub, val) => h('div', { class: 'opt' + (asset === id ? ' sel' : ''), 'data-a': id, onclick: (e) => { asset = id; document.querySelectorAll('.opt').forEach((o) => o.classList.toggle('sel', o.dataset.a === id)); suffix.textContent = id; maxBtn.classList.toggle('hidden', id === 'ALGO'); if (id !== 'ALGO' && id !== 'USDC') suffix.textContent = ((i.others || []).find((o) => String(o.id) === id) || {}).name || id; } },
      h('span', { class: 'radio' }), h('div', { class: 'nm' }, h('b', { text: name }), h('small', { text: sub })), h('div', { class: 'val tnum', text: val }));
    const to = h('input', { class: 'inp mono', placeholder: 'Adres Algorand (58 znaków)', autocomplete: 'off', autocapitalize: 'characters', spellcheck: 'false' });
    const toMsg = h('div', { class: 'field-msg' });
    let vt;
    to.oninput = () => {
      clearTimeout(vt);
      to.classList.remove('err');
      toMsg.textContent = '';
      const v = to.value.trim();
      if (v.length < 58) return;
      vt = setTimeout(async () => {
        try {
          const norm = await call('validate_address', { addr: v });
          toMsg.className = 'field-msg';
          toMsg.replaceChildren(h('b', { text: norm.slice(0, 6) }), h('span', { class: 'muted', text: ' … ' }), h('b', { text: norm.slice(-6) }), h('span', { class: 'muted', text: ' · suma kontrolna poprawna' }));
        } catch (e) {
          to.classList.add('err');
          toMsg.className = 'field-msg bad';
          toMsg.textContent = errMsg(e);
        }
      }, 150);
    };
    const amount = h('input', { class: 'inp tnum', inputmode: 'decimal', placeholder: '0.00', autocomplete: 'off' });
    const suffix = h('span', { class: 'muted', style: 'position:absolute;right:18px;top:15px;font-weight:600', text: 'ALGO' });
    const maxBtn = h('button', { class: 'pill dark sm hidden', style: 'right:62px', onclick: () => { amount.value = (asset === 'USDC' ? i.usdc || '0' : ((i.others || []).find((o) => String(o.id) === asset) || {}).amount || '0').replace(/ /g, ''); } }, 'Max');
    const btn = h('button', { class: 'pill cta' }, sparkle(), 'Przejrzyj transakcję');
    btn.onclick = async () => {
      busy(btn, true, 'Sprawdzanie…');
      try {
        const d = await call('prepare_send', { id: a.id, to: to.value.trim(), amount: amount.value.trim(), asset });
        busy(btn, false);
        go(review, d);
      } catch (e) {
        busy(btn, false);
        toast(errMsg(e), true);
      }
    };
    add(header('Wyślij'),
      h('section', { class: 'panel', style: 'margin-top:0' }, h('h2', {}, 'Aktywo'),
        opt('ALGO', 'Algorand', 'dostępne do wysłania', i.spendable || '—'),
        opt('USDC', 'USD Coin', i.usdc_opted_in ? 'ASA 31566704' : 'niewłączone na tym koncie', i.usdc_opted_in ? i.usdc : '—'),
        ...(i.others || []).map((o) => opt(String(o.id), o.name, 'ASA ' + o.id, o.amount))),
      h('label', { class: 'f', text: 'Odbiorca' }), h('div', { class: 'inp-wrap' }, to, h('button', { class: 'pill dark sm', 'aria-label': 'Skanuj kod QR', onclick: async () => {
        const r = await scanQR('algo');
        if (!r) return;
        to.value = r.address; to.oninput();
        if (r.amount && asset === 'ALGO') amount.value = r.amount;
        scanNotes(r);
      } }, icon('scan'), 'Skanuj')), toMsg,
      h('label', { class: 'f', text: 'Kwota' }), h('div', { class: 'inp-wrap', style: 'position:relative' }, amount, maxBtn, suffix),
      h('p', { class: 'note', text: 'Zawsze porównaj pierwsze i ostatnie 6 znaków adresu z innym źródłem – złośliwe oprogramowanie potrafi podmieniać adresy w schowku.' }),
      btn);
  }

  function review(d) {
    const pw = h('input', { class: 'inp', type: 'password', autocomplete: 'off', placeholder: 'Hasło portfela' });
    const steps = h('div', { class: 'stepper' });
    const setStep = (n) => {
      const names = ['Przygotowana', 'Podpisana', 'Potwierdzona'];
      steps.replaceChildren(...names.flatMap((nm, k) => {
        const cls = k < n ? 'done' : k === n ? 'act' : '';
        const st = h('div', { class: 'st ' + cls }, h('div', { class: 'c' }, k < n ? icon('check') : ''), nm);
        return k < names.length - 1 ? [st, h('div', { class: 'ln' + (k < n ? ' done' : '') })] : [st];
      }));
    };
    setStep(1);
    const btn = h('button', { class: 'pill cta' }, sparkle(), 'Podpisz i wyślij');
    btn.onclick = async () => {
      if (!pw.value) return pw.focus();
      busy(btn, true, 'Podpisywanie…');
      const p = pw.value;
      wipe(pw);
      try {
        setTimeout(() => setStep(2), 2500);
        const r = d.chain ? await call('chain_confirm', { draftId: d.draft_id, password: p }) : await call('confirm', { draftId: d.draft_id, password: p });
        S.info = null;
        reset(sent, r, d);
      } catch (e) {
        busy(btn, false);
        setStep(1);
        toast(errMsg(e), true);
        if (/wygasła/.test(errMsg(e))) back();
      }
    };
    pw.onkeydown = (e) => { if (e.key === 'Enter') btn.click(); };
    const isTransfer = d.amount !== '0';
    add(header(d.title),
      h('section', { class: 'hero' },
        h('div', { class: 'cap', text: isTransfer ? 'Wysyłasz' : 'Operacja' }),
        h('div', { class: 'big tnum' }, isTransfer ? d.amount : d.title, isTransfer ? h('small', { text: d.asset }) : null),
        h('div', { class: 'sub' }, isTransfer ? 'do ' : 'konto ', h('b', { text: short(d.to) }))),
      steps,
      h('section', { class: 'panel' },
        h('div', { class: 'kv' }, h('span', { text: 'Od' }), h('b', { class: 'mono', text: d.from })),
        h('div', { class: 'kv' }, h('span', { text: isTransfer ? 'Do' : 'Cel' }), h('b', { class: 'mono', text: d.to })),
        d.memo ? h('div', { class: 'kv' }, h('span', { text: d.chain === 'xrp' ? 'Tag docelowy' : 'Memo' }), h('b', { text: d.memo })) : null,
        h('div', { class: 'kv' }, h('span', { text: 'Opłata sieci' }), h('b', { text: d.chain ? d.fee : d.fee + ' ALGO' })),
        d.chain ? null : h('div', { class: 'kv' }, h('span', { text: 'Łącznie ALGO' }), h('b', { text: d.total_algo + ' ALGO' })),
        h('div', { class: 'kv' }, h('span', { text: 'Podpis' }), h('b', { class: d.chain ? '' : /Falcon/.test(d.signature) && !/Ed25519/.test(d.signature) ? '' : 'accent', text: d.signature })),
        h('div', { class: 'kv' }, h('span', { text: d.chain ? 'Transakcji' : 'Transakcji w grupie' }), h('b', { text: String(d.txn_count) })),
        d.warnings.length ? h('div', { class: 'chips' }, d.warnings.map((w) => h('span', { class: 'chip warn', style: 'white-space:normal;line-height:1.4' }, icon('alert'), w))) : null),
      h('label', { class: 'f', text: 'Hasło (odszyfrowuje klucz tylko na czas podpisu)' }), pw, btn,
      h('p', { class: 'note c', text: 'Transakcja jest ważna ok. 3 minuty od przygotowania.' }));
    setTimeout(() => pw.focus(), 80);
  }

  function sent(r, d) {
    add(header('Gotowe', { noBack: true }),
      h('section', { class: 'hero', style: 'text-align:center;padding:28px 16px' },
        h('div', { style: 'width:56px;height:56px;border-radius:50%;background:#fff;color:#111112;display:grid;place-items:center;margin:0 auto 12px' }, icon('check')),
        h('div', { class: 'big' }, r.round || (r.status && r.status !== 'pending') ? 'Potwierdzona' : 'Wysłana'),
        h('div', { class: 'sub', text: r.round ? `w rundzie ${r.round}` : r.status && r.status !== 'pending' ? NETS[S.net].name + ' MainNet' : 'oczekuje na potwierdzenie w sieci' })),
      h('section', { class: 'panel' },
        d.amount !== '0' ? h('div', { class: 'kv' }, h('span', { text: 'Kwota' }), h('b', { class: 'accent', text: `${d.amount} ${d.asset}` })) : h('div', { class: 'kv' }, h('span', { text: 'Operacja' }), h('b', { text: d.title })),
        h('div', { class: 'kv' }, h('span', { text: 'ID transakcji' }), h('b', { class: 'mono', text: r.txid }))),
      h('button', { class: 'pill line block', onclick: () => copy(r.txid, 'Skopiowano ID') }, icon('copy'), 'Kopiuj ID'),
      h('button', { class: 'pill dark block', onclick: () => { S.tab = 'wallet'; reset(home); } }, 'Wróć do portfela'));
  }

  function receiveScreen() {
    if (S.net !== 'algo') return chainReceive();
    const a = cur();
    const qr = h('div', { class: 'qr' }, h('span', { class: 'spin dk' }));
    call('receive_qr', { id: a.id }).then((svg) => {
      const img = h('img', { alt: 'Kod QR adresu', src: 'data:image/svg+xml;base64,' + btoa(svg) });
      qr.replaceChildren(img);
    }).catch((e) => qr.replaceChildren(h('span', { class: 'accent', text: errMsg(e) })));
    const usdcOff = S.info && !S.info.usdc_opted_in;
    add(header('Odbierz'),
      qr,
      h('div', { class: 'addr-box', text: a.address }),
      h('button', { class: 'pill dark block', onclick: () => copy(a.address, 'Skopiowano adres') }, icon('copy'), 'Kopiuj adres'),
      h('section', { class: 'panel' },
        h('div', { class: 'kv' }, h('span', { text: 'Sieć' }), h('b', { text: 'Algorand MainNet' })),
        h('div', { class: 'kv' }, h('span', { text: 'Aktywa' }), h('b', { text: 'ALGO, USDC (ASA 31566704)' })),
        h('div', { class: 'kv' }, h('span', { text: 'USDC' }), usdcOff ? h('b', { class: 'accent', text: 'niewłączone – włącz przed odbiorem' }) : h('b', { text: 'gotowe do odbioru' }))),
      h('p', { class: 'note', text: 'Nie wysyłaj tu USDC z innych sieci (Ethereum, Solana…) – środki przepadną. Pierwszy przelew na nowe konto musi wynosić co najmniej 0.1 ALGO.' }));
  }

  // ---------- ochrona ----------
  function security() {
    if (S.net !== 'algo' && cur()) return chainSecurity();
    const a = cur();
    if (!a) return reset(home);
    const heroBox = h('div', {}, h('section', { class: 'hero' }, h('div', { class: 'center' }, h('span', { class: 'spin' }))));
    const checks = h('div', {}, h('div', { class: 'center' }, h('span', { class: 'spin dk' })));
    add(header('Ochrona', { noBack: true, right: h('button', { class: 'icon-btn', onclick: lockNow }, icon('lock')) }), heroBox,
      h('section', { class: 'panel' }, h('h2', {}, 'Środowisko', h('a', { onclick: () => reset(security) }, 'Sprawdź ponownie')), checks),
      h('section', { class: 'panel' }, h('h2', { text: 'Kryptografia' }),
        kv('Podpis kont', 'Falcon-1024 natywny (v5)'),
        kv('Bezpieczeństwo kwantowe', 'NIST poziom 5'),
        kv('KDF hasła', 'Argon2id 256 MiB / 128 MiB'),
        kv('Szyfrowanie sejfu', 'AES-256-GCM-SIV + XChaCha20'),
        kv('Integralność', 'HMAC-SHA3-256'),
        kv('Transport', 'TLS 1.3, X25519MLKEM768')),
      h('p', { class: 'note', text: 'Sieć Algorand weryfikuje podpis Falcon opcodem falcon_verify. Adres konta Falcon celowo nie jest punktem krzywej Ed25519 – nie istnieje klucz klasyczny, który mógłby je opróżnić.' }));

    const render = (p) => {
      if (p === 'classic') {
        heroBox.replaceChildren(h('section', { class: 'hero' },
          h('div', { class: 'cap' }, icon('alert'), a.label + ' · ' + short(a.address)),
          h('div', { class: 'big', text: 'Ed25519' }),
          h('div', { class: 'sub', text: 'Klasyczny podpis. Klucz publiczny jest jawny na łańcuchu – przyszły komputer kwantowy mógłby odtworzyć z niego klucz prywatny. Twoja fraza 25 słów zawiera już klucz Falcon – wystarczy go włączyć.' }),
          h('div', { class: 'row' }, h('button', { class: 'pill light', onclick: (e) => rekeyFlow(e.currentTarget) }, sparkle(), 'Ochroń kluczem Falcon'))));
      } else if (p === 'pq-lsig') {
        heroBox.replaceChildren(h('section', { class: 'hero' },
          h('div', { class: 'cap' }, icon('alert'), a.label + ' · ' + short(a.address)),
          h('div', { class: 'big', text: 'Falcon LogicSig' }),
          h('div', { class: 'sub', text: 'Konto jest odporne kwantowo, ale to starszy typ: podpis zajmuje ~3 KB i nie mieści się w transakcjach dAppów ani swapów. Przejdź na natywny Falcon (Algorand v5) – adres i środki zostają.' }),
          h('div', { class: 'row' }, h('button', { class: 'pill light', onclick: (e) => rekeyFlow(e.currentTarget) }, sparkle(), 'Przejdź na natywny Falcon'))));
      } else if (p === 'pq') {
        heroBox.replaceChildren(h('section', { class: 'hero' },
          h('div', { class: 'cap' }, icon('shieldCheck'), a.label + ' · ' + short(a.address)),
          h('div', { class: 'big', text: 'Falcon-1024' }),
          h('div', { class: 'sub', text: a.kind === 'pq' ? 'Natywne konto Falcon (Algorand v5). Adres nie odpowiada żadnemu kluczowi Ed25519 – tylko podpis Falcon może wydać środki.' : 'Konto przekluczone (rekey) na natywny klucz Falcon. Stary klucz nie ma już władzy nad środkami.' })));
      } else if (p === 'foreign') {
        heroBox.replaceChildren(h('section', { class: 'hero' }, h('div', { class: 'cap', text: a.label }), h('div', { class: 'big', text: 'Obcy klucz' }), h('div', { class: 'sub', text: 'Konto jest przekluczone na adres, do którego ten portfel nie ma klucza.' })));
      } else {
        heroBox.replaceChildren(h('section', { class: 'hero' }, h('div', { class: 'cap', text: a.label }), h('div', { class: 'big', text: a.kind === 'falcon' ? 'Falcon-1024' : 'Ed25519' }), h('div', { class: 'sub', text: 'Stan na łańcuchu niedostępny (brak sieci).' })));
      }
    };
    call('account_info', { id: a.id }).then((i) => { S.info = i; render(i.protection); }).catch(() => render(null));
    call('security_report').then((r) => {
      checks.replaceChildren(...r.checks.map((c) => h('div', { class: 'check' },
        h('div', { class: 's ' + c.level }, icon(c.level === 'ok' ? 'check' : c.level === 'warn' ? 'alert' : 'info')),
        h('div', {}, h('b', { text: c.name }), h('small', { text: c.detail })))));
    });
  }
  security.nav = true;
  const kv = (k, v, cls) => h('div', { class: 'kv' }, h('span', { text: k }), h('b', { class: cls || '', text: v }));

  /* Klucz docelowy dla konta Ed25519: z tej samej frazy (zgodnie z Pera) albo nowy,
     z własną frazą. Nowy chroni także przed wyciekiem starej frazy. */
  function chooseRekeyMode() {
    return new Promise((resolve) => {
      let picked = null;
      const pick = (v) => { picked = v; closeSheet(); };
      const el = sheet(h('h2', { class: 'title', text: 'Który klucz Falcon?' }),
        h('p', { class: 'lead', text: 'Oba warianty chronią konto przed komputerem kwantowym. Różnią się tym, co się stanie, jeśli Twoja obecna fraza kiedyś wycieknie.' }),
        h('button', { class: 'pill dark block', onclick: () => pick('fresh') }, sparkle(), 'Nowa fraza (bezpieczniej)'),
        h('p', { class: 'note', text: 'Nowy, losowy klucz z własną frazą 25 słów do zapisania. Po rekey stara fraza nie ma już władzy nad środkami – nawet jeśli leżała latami w innym portfelu.' }),
        h('button', { class: 'pill line block', onclick: () => pick('same') }, 'Ta sama fraza 25 słów'),
        h('p', { class: 'note', text: 'Wygodniej: kopia zapasowa się nie zmienia, zgodnie z Pera. Kto pozna tę frazę, nadal może wydać środki.' }),
        h('button', { class: 'pill line block', onclick: () => pick(null) }, 'Anuluj'));
      el._onClose = () => resolve(picked);
    });
  }

  async function rekeyFlow(btn) {
    const a = cur();
    let fresh = false;
    if (a.kind === 'ed25519' && (!S.info || S.info.protection === 'classic')) {
      const mode = await chooseRekeyMode();
      if (!mode) return;
      fresh = mode === 'fresh';
    }
    const p = await promptPassword('Przejdź na natywny Falcon', 'Klucz Falcon trafia do sejfu, zanim cokolwiek pójdzie do sieci. Potem jedna transakcja rekey. Adres konta i środki się nie zmieniają.', 'Dalej');
    if (!p) return;
    busy(btn, true, 'Przygotowanie…');
    const next = async () => {
      try {
        const d = await call('prepare_rekey', { id: a.id });
        reset(review, d);
      } catch (e) {
        toast(errMsg(e), true);
        S.tab = 'security';
        reset(security);
      }
    };
    try {
      const r = await call('rekey_begin', { password: p, id: a.id, fresh });
      S.accounts = await call('accounts');
      busy(btn, false);
      if (!r.words.length) return next();
      go(showWords, r.words, next, 'Nowa fraza Falcon dla ' + a.label);
    } catch (e) {
      busy(btn, false);
      toast(errMsg(e), true);
    }
  }

  // ---------- ustawienia ----------
  function settings() {
    const list = h('div', {}, S.accounts.map((a) => h('div', { class: 'row-item click', onclick: () => accountActions(a) },
      h('div', { class: 'ic net-dot n-' + netOf(a) }, icon(a.kind === 'ed25519' ? 'key' : 'shieldCheck')),
      h('div', { class: 'tx' }, h('b', { text: a.label }), h('small', { text: NETS[netOf(a)].name + ' · ' + short(a.address) })),
      h('span', { class: 'chip', text: a.chain ? NETS[a.chain].ticker : a.kind === 'pq' ? 'Falcon' : a.kind === 'falcon' ? 'Falcon LogicSig' : 'Ed25519' }))));
    const algod = h('input', { class: 'inp mono', placeholder: 'domyślnie: Nodely + AlgoNode (failover)', autocomplete: 'off', spellcheck: 'false' });
    const token = h('input', { class: 'inp mono', type: 'password', placeholder: 'token API (opcjonalnie)', autocomplete: 'off' });
    const idx = h('input', { class: 'inp mono', placeholder: 'domyślnie: Nodely indexer', autocomplete: 'off', spellcheck: 'false' });
    const wcId = h('input', { class: 'inp mono', placeholder: 'np. 3f1c…', autocomplete: 'off', spellcheck: 'false' });
    const swapKey = h('input', { class: 'inp mono', type: 'password', placeholder: 'domyślnie: klucz darmowy', autocomplete: 'off' });
    const horizon = h('input', { class: 'inp mono', placeholder: 'domyślnie: horizon.stellar.org + Lobstr', autocomplete: 'off', spellcheck: 'false' });
    const xrplUrl = h('input', { class: 'inp mono', placeholder: 'domyślnie: xrplcluster.com + s1/s2.ripple.com', autocomplete: 'off', spellcheck: 'false' });
    const mirror = h('input', { class: 'inp mono', placeholder: 'domyślnie: mainnet-public.mirrornode.hedera.com', autocomplete: 'off', spellcheck: 'false' });
    const xdcUrl = h('input', { class: 'inp mono', placeholder: 'domyślnie: rpc.xdc.org + erpc.xinfin.network', autocomplete: 'off', spellcheck: 'false' });
    const xdcKey = h('input', { class: 'inp mono', type: 'password', placeholder: 'klucz API Etherscan (historia XDC)', autocomplete: 'off' });
    const iotaUrl = h('input', { class: 'inp mono', placeholder: 'domyślnie: api.mainnet.iota.cafe', autocomplete: 'off', spellcheck: 'false' });
    const koiosUrl = h('input', { class: 'inp mono', placeholder: 'domyślnie: api.koios.rest', autocomplete: 'off', spellcheck: 'false' });
    const koiosKey = h('input', { class: 'inp mono', type: 'password', placeholder: 'klucz API Koios (opcjonalny)', autocomplete: 'off' });
    const sorobanUrl = h('input', { class: 'inp mono', placeholder: 'domyślnie: Gateway + sorobanrpc.com', autocomplete: 'off', spellcheck: 'false' });
    call('get_settings').then((s) => { algod.value = s.algod_url || ''; token.value = s.algod_token || ''; idx.value = s.indexer_url || ''; wcId.value = s.wc_project_id || ''; swapKey.value = s.swap_api_key || ''; horizon.value = s.horizon_url || ''; xrplUrl.value = s.xrpl_url || ''; mirror.value = s.hedera_mirror_url || ''; xdcUrl.value = s.xdc_rpc_url || ''; xdcKey.value = s.xdc_api_key || ''; iotaUrl.value = s.iota_rpc_url || ''; koiosUrl.value = s.koios_url || ''; koiosKey.value = s.koios_api_key || ''; sorobanUrl.value = s.soroban_rpc_url || ''; });
    const save = h('button', { class: 'pill dark block' }, 'Zapisz ustawienia sieci');
    save.onclick = async () => {
      busy(save, true, 'Sprawdzanie węzła…');
      try {
        await call('set_settings', { settings: { algod_url: algod.value.trim(), algod_token: token.value.trim(), indexer_url: idx.value.trim(), wc_project_id: wcId.value.trim(), swap_api_key: swapKey.value.trim(), horizon_url: horizon.value.trim(), xrpl_url: xrplUrl.value.trim(), hedera_mirror_url: mirror.value.trim(), xdc_rpc_url: xdcUrl.value.trim(), xdc_api_key: xdcKey.value.trim(), iota_rpc_url: iotaUrl.value.trim(), koios_url: koiosUrl.value.trim(), koios_api_key: koiosKey.value.trim(), soroban_rpc_url: sorobanUrl.value.trim() } });
        toast('Zapisano ustawienia');
      } catch (e) { toast(errMsg(e), true); }
      busy(save, false);
    };
    const ver = h('b', { text: '…' });
    call('app_info').then((i) => ver.textContent = i.version);
    add(header('Ustawienia', { noBack: true }),
      h('section', { class: 'panel', style: 'margin-top:0' }, h('h2', { text: 'Konta' }), list,
        h('div', { class: 'grid2', style: 'margin-top:10px' },
          h('button', { class: 'tile', style: 'background:#fff', onclick: () => netPicker(false) }, h('span', { class: 'ic', style: 'background:var(--gray-100)' }, icon('plus')), h('span', {}, 'Nowe konto', h('br'), h('small', { text: 'ALGO · XLM · XRP · HBAR · XDC · IOTA · ADA' }))),
          h('button', { class: 'tile', style: 'background:#fff', onclick: () => netPicker(true) }, h('span', { class: 'ic', style: 'background:var(--gray-100)' }, icon('import')), h('span', {}, 'Importuj', h('br'), h('small', { text: 'fraza lub klucz' }))))),
      h('section', { class: 'panel' }, h('h2', { text: 'Szybkie odblokowanie' }), quickPanel()),
      h('section', { class: 'panel' }, h('h2', { text: 'WalletConnect' }),
        h('label', { class: 'f', style: 'margin-top:0', text: 'Project ID z cloud.reown.com (32 znaki)' }), wcId,
        h('label', { class: 'f', text: 'Klucz API swapów Haystack (opcjonalny)' }), swapKey,
        h('button', { class: 'pill dark block', onclick: (e) => save.onclick(e) }, 'Zapisz'),
        h('p', { class: 'note', text: 'Project ID jest bezpłatny: załóż konto w Reown Cloud, utwórz projekt typu „Wallet” i skopiuj jego ID. Pusty klucz swapów = darmowy limit 60 zapytań/min.' })),
      h('section', { class: 'panel' }, h('h2', { text: 'Sejf' }),
        h('button', { class: 'pill line block', style: 'margin-top:0', onclick: changePassword }, icon('key'), 'Zmień hasło'),
        h('button', { class: 'pill dark block', onclick: lockNow }, icon('lock'), 'Zablokuj teraz'),
        h('p', { class: 'note', text: 'Portfel blokuje się sam po 5 minutach bezczynności.' })),
      h('section', { class: 'panel' }, h('h2', { text: 'Sieć Algorand' }),
        h('label', { class: 'f', style: 'margin-top:0', text: 'Własny węzeł algod (https://)' }), algod,
        h('label', { class: 'f', text: 'Token' }), token,
        h('label', { class: 'f', text: 'Indexer (historia)' }), idx, save,
        h('p', { class: 'note', text: 'Własny węzeł = pełna prywatność sald. Każdy węzeł jest sprawdzany: musi należeć do MainNet (genesis hash).' })),
      h('section', { class: 'panel' }, h('h2', { text: 'Sieci Stellar · XRPL · Hedera · XDC · IOTA · Cardano' }),
        h('label', { class: 'f', style: 'margin-top:0', text: 'Horizon (Stellar)' }), horizon,
        h('label', { class: 'f', text: 'Stellar RPC – kontrakty Soroban (mosty)' }), sorobanUrl,
        h('label', { class: 'f', text: 'Węzeł rippled JSON-RPC (XRPL)' }), xrplUrl,
        h('label', { class: 'f', text: 'Mirror Node (Hedera)' }), mirror,
        h('label', { class: 'f', text: 'Węzeł JSON-RPC (XDC)' }), xdcUrl,
        h('label', { class: 'f', text: 'Klucz API Etherscan – historia XDC (opcjonalny, darmowy)' }), xdcKey,
        h('label', { class: 'f', text: 'Węzeł JSON-RPC (IOTA)' }), iotaUrl,
        h('label', { class: 'f', text: 'Koios (Cardano)' }), koiosUrl,
        h('label', { class: 'f', text: 'Klucz API Koios – wyższe limity (opcjonalny)' }), koiosKey,
        h('button', { class: 'pill dark block', onclick: (e) => save.onclick(e) }, 'Zapisz'),
        h('p', { class: 'note', text: 'Każdy własny serwer jest sprawdzany: musi należeć do sieci głównej (MainNet). Transakcje Hedera trafiają bezpośrednio do węzłów konsensusu (gRPC-web).' })),
      h('section', { class: 'panel' }, h('h2', { text: 'O aplikacji' }),
        h('div', { class: 'kv' }, h('span', { text: 'Wersja' }), ver),
        kv('Sieci', 'ALGO · XLM · XRP · HBAR · XDC · IOTA · ADA'),
        kv('USDC', 'ASA 31566704'),
        kv('Licencja', 'MIT · Falcon C: MIT')));
  }
  settings.nav = true;

  function accountActions(a) {
    sheet(h('h2', { class: 'title', text: a.label }),
      h('div', { class: 'addr-box', style: 'padding:4px 0 10px;font-size:12px', text: a.address }),
      h('button', { class: 'pill dark block', onclick: () => { closeSheet(); revealPhrase(a); } }, icon('eye'), 'Pokaż frazę odzyskiwania'),
      h('button', { class: 'pill line block', onclick: () => { selectAccount(a.id); closeSheet(); S.tab = 'wallet'; reset(home); } }, 'Przełącz na to konto'),
      h('button', { class: 'pill line block', onclick: () => { closeSheet(); removeAccount(a); } }, icon('trash'), 'Usuń z tego urządzenia'));
  }

  async function revealPhrase(a) {
    const p = await promptPassword('Pokaż frazę', 'Upewnij się, że nikt nie patrzy na ekran.', 'Pokaż');
    if (!p) return;
    try {
      const r = await call('reveal_phrase', { password: p, id: a.id });
      if (r.chain) return chainBackupSheet(a, r);
      const blocks = [];
      if (r.falcon) blocks.push(h('h2', {}, 'Falcon-1024 · 24 słowa'), h('div', { class: 'words' }, r.falcon.map((x, i) => h('div', {}, h('i', { text: String(i + 1) }), x))),
        r.falcon_has_passphrase ? h('p', { class: 'note', text: 'Ta fraza używa dodatkowego hasła BIP-39.' }) : null);
      if (r.algorand) blocks.push(h('h2', { style: 'margin-top:14px' }, r.kind === 'pq' ? 'Falcon natywny · 25 słów' : 'Fraza Algorand · 25 słów'), h('div', { class: 'words' }, r.algorand.map((x, i) => h('div', {}, h('i', { text: String(i + 1) }), x))),
        h('p', { class: 'note', text: r.kind === 'ed25519' ? 'Ta sama fraza daje klucz Ed25519 i natywny klucz Falcon (jak w Pera).' : 'Działa w Pera Wallet i algokey.' }));
      if (r.pq) blocks.push(h('h2', { style: 'margin-top:14px' }, 'Nowy klucz Falcon natywny · 25 słów'), h('div', { class: 'words' }, r.pq.map((x, i) => h('div', {}, h('i', { text: String(i + 1) }), x))),
        h('p', { class: 'note accent', text: 'Po przejściu na natywny Falcon TO jest fraza, która wydaje środki z tego konta.' }));
      sheet(h('section', { class: 'panel', style: 'margin-top:0' }, ...blocks), h('button', { class: 'pill dark block', onclick: closeSheet }, 'Zamknij'));
    } catch (e) { toast(errMsg(e), true); }
  }

  async function removeAccount(a) {
    const p = await promptPassword('Usunąć konto?', `„${a.label}” zniknie z tego urządzenia. Środki zostają na łańcuchu – odzyskasz je tylko frazą.`, 'Usuń konto');
    if (!p) return;
    try {
      S.accounts = await call('remove_account', { password: p, id: a.id });
      fixCur();
      toast('Usunięto konto');
      reset(settings);
    } catch (e) { toast(errMsg(e), true); }
  }

  function addAccount(imp) {
    const label = h('input', { class: 'inp', placeholder: 'Nazwa konta', maxlength: '40' });
    const phrase = imp ? h('textarea', { class: 'inp', placeholder: '24 słowa (Falcon) lub 25 słów (Algorand)', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false' }) : null;
    const pw = h('input', { class: 'inp', type: 'password', placeholder: 'Hasło portfela', autocomplete: 'off' });
    const btn = h('button', { class: 'pill cta' }, sparkle(), imp ? 'Importuj' : 'Utwórz konto Falcon');
    btn.onclick = async () => {
      busy(btn, true, imp ? 'Importowanie…' : 'Generowanie klucza…');
      const pv = pw.value, lv = label.value, phv = imp ? phrase.value : null;
      try {
        const variant = imp ? await chooseVariant(phv) : null;
        if (variant === undefined) { busy(btn, false); return; }
        const r = await call('add_account', { password: pv, label: lv, phrase: phv, passphrase: null, variant });
        wipe(pw, phrase);
        S.accounts = r.accounts;
        selectAccount(r.accounts[r.accounts.length - 1].id);
        closeSheet();
        if (r.words.length) reset(showWords, r.words, () => { S.tab = 'wallet'; reset(home); }, 'Nowe konto Falcon');
        else { toast('Zaimportowano konto'); S.tab = 'wallet'; reset(home); }
      } catch (e) { busy(btn, false); toast(errMsg(e), true); }
    };
    sheet(h('h2', { class: 'title', text: imp ? 'Importuj konto' : 'Nowe konto Falcon' }),
      h('label', { class: 'f', text: 'Nazwa' }), label,
      imp ? [h('label', { class: 'f', text: 'Fraza' }), phrase] : h('p', { class: 'lead', style: 'margin-top:10px', text: 'Każde konto Falcon ma własną frazę 25 słów (zgodną z Pera) – zapiszesz ją w następnym kroku.' }),
      h('label', { class: 'f', text: 'Hasło' }), pw, btn);
  }

  function changePassword() {
    const o = h('input', { class: 'inp', type: 'password', placeholder: 'Obecne hasło', autocomplete: 'off' });
    const n1 = h('input', { class: 'inp', type: 'password', placeholder: 'Nowe hasło', autocomplete: 'new-password' });
    const n2 = h('input', { class: 'inp', type: 'password', placeholder: 'Powtórz nowe', autocomplete: 'new-password' });
    const msg = h('div', { class: 'field-msg bad' });
    const btn = h('button', { class: 'pill cta' }, sparkle(), 'Zmień hasło');
    btn.onclick = async () => {
      const e = pwCheck(n1.value);
      if (e) return (msg.textContent = e);
      if (n1.value !== n2.value) return (msg.textContent = 'Hasła się różnią');
      busy(btn, true, 'Szyfrowanie…');
      try {
        await call('change_password', { oldPassword: o.value, newPassword: n1.value });
        closeSheet();
        toast('Hasło zmienione');
      } catch (err) { busy(btn, false); msg.textContent = errMsg(err); }
    };
    sheet(h('h2', { class: 'title', text: 'Zmień hasło' }), h('label', { class: 'f', text: 'Obecne' }), o, h('label', { class: 'f', text: 'Nowe' }), n1, h('label', { class: 'f', text: 'Powtórz' }), n2, msg, btn);
  }

  // ---------- wymiana (swap) ----------
  function swapScreen() {
    const a = cur();
    const i = S.info || {};
    const tokens = [{ id: 0, name: 'ALGO', bal: i.spendable }, { id: 31566704, name: 'USDC', bal: i.usdc_opted_in ? i.usdc : null }]
      .concat((i.others || []).map((o) => ({ id: o.id, name: o.name, bal: o.amount })));
    let from = 0, to = 31566704, slip = 1;
    const sel = (cur, onPick, allowCustom) => {
      const box = h('div', { class: 'chips', style: 'margin-top:6px' });
      const draw = () => box.replaceChildren(...[...tokens.map((t) => h('button', { class: 'pill sm ' + (t.id === cur() ? 'dark' : 'line'), onclick: () => { onPick(t.id); draw(); upd(); } }, t.name)),
        allowCustom ? h('button', { class: 'pill sm line', onclick: () => {
          const inp = h('input', { class: 'inp tnum', inputmode: 'numeric', placeholder: 'np. 386192725' });
          sheet(h('h2', { class: 'title', text: 'Inny token' }), h('p', { class: 'lead', text: 'Podaj numer tokena (ASA ID) z eksploratora Algorand. Sprawdź go – istnieją fałszywe tokeny o tych samych nazwach.' }), inp,
            h('button', { class: 'pill cta', onclick: async () => {
              const v = inp.value.trim();
              if (!/^\d+$/.test(v)) return toast('Podaj sam numer', true);
              try { const m = await call('asset_info', { id: Number(v) }); tokens.push({ id: m.id, name: m.name + ' #' + m.id, bal: null }); closeSheet(); onPick(m.id); draw(); upd(); } catch (e) { toast(errMsg(e), true); }
            } }, sparkle(), 'Dodaj'));
        } }, icon('plus'), 'ASA') : null].filter(Boolean));
      draw();
      return box;
    };
    const amount = h('input', { class: 'inp tnum', inputmode: 'decimal', placeholder: '0.00', autocomplete: 'off' });
    const balNote = h('div', { class: 'field-msg muted' });
    const upd = () => { const t = tokens.find((x) => x.id === from); balNote.textContent = t && t.bal ? `Dostępne: ${t.bal} ${t.name}` : ''; quoteBox.replaceChildren(); cta.classList.add('hidden'); getBtn.classList.remove('hidden'); };
    const slipBox = h('div', { class: 'chips' });
    const drawSlip = () => slipBox.replaceChildren(...[0.5, 1, 2, 5].map((v) => h('button', { class: 'pill sm ' + (v === slip ? 'dark' : 'line'), onclick: () => { slip = v; drawSlip(); upd(); } }, v + '%')));
    drawSlip();
    const quoteBox = h('div', {});
    let q = null;
    const getBtn = h('button', { class: 'pill dark block' }, 'Pobierz wycenę');
    const cta = h('button', { class: 'pill cta hidden' }, sparkle(), 'Przejrzyj wymianę');
    getBtn.onclick = async () => {
      busy(getBtn, true, 'Szukam najlepszej trasy…');
      try {
        q = await call('swap_quote', { id: a.id, from, to, amount: amount.value, slippage: slip });
        busy(getBtn, false);
        getBtn.classList.add('hidden');
        quoteBox.replaceChildren(h('section', { class: 'hero', style: 'margin-top:12px' },
          h('div', { class: 'cap', text: 'Otrzymasz ok.' }),
          h('div', { class: 'big tnum' }, q.to.amount, h('small', { text: q.to.name })),
          h('div', { class: 'sub' }, 'za ', h('b', { text: `${q.from.amount} ${q.from.name}` }), ' · minimum ', h('b', { text: `${q.to.min} ${q.to.name}` }))),
          h('section', { class: 'panel' },
            kv('Wpływ na cenę', q.impact != null ? (Number(q.impact) * (Math.abs(q.impact) < 1 ? 100 : 1)).toFixed(2) + '%' : '—', q.impact != null && Math.abs(q.impact) > 0.05 ? 'accent' : ''),
            kv('Wartość', q.usd_in != null ? `$${Number(q.usd_in).toFixed(2)} → $${Number(q.usd_out).toFixed(2)}` : '—'),
            kv('Trasa', (q.route || []).join(', ') || '—'),
            kv('Podpis', q.signature),
            q.opt_in ? h('div', { class: 'chips' }, h('span', { class: 'chip warn' }, icon('alert'), `Włączenie ${q.to.name} (+0.1 ALGO rezerwy)`)) : null),
          h('p', { class: 'note', text: 'Wycena ważna ok. 60 s. Agregator: Haystack Router (Tinyman, Pact, Folks i in.).' }));
        cta.classList.remove('hidden');
      } catch (e) { busy(getBtn, false); toast(errMsg(e), true); }
    };
    cta.onclick = async () => {
      busy(cta, true, 'Buduję i symuluję transakcje…');
      try {
        const r = await call('swap_prepare', { quoteId: q.quote_id });
        busy(cta, false);
        go(extReview, { kind: 'swap', title: `Wymiana ${q.from.name} → ${q.to.name}`, headline: `${q.to.amount} ${q.to.name}`, sub: `za ${q.from.amount} ${q.from.name}`, review: r });
      } catch (e) { busy(cta, false); toast(errMsg(e), true); upd(); }
    };
    amount.oninput = upd;
    add(header('Wymień'),
      h('section', { class: 'panel', style: 'margin-top:0' }, h('h2', { text: 'Sprzedajesz' }), sel(() => from, (v) => { from = v; if (to === v) to = v === 0 ? 31566704 : 0; }, false),
        h('label', { class: 'f', text: 'Kwota' }), amount, balNote),
      h('section', { class: 'panel' }, h('h2', { text: 'Kupujesz' }), sel(() => to, (v) => { to = v; if (from === v) from = v === 0 ? 31566704 : 0; }, true)),
      h('section', { class: 'panel' }, h('h2', { text: 'Maksymalny poślizg ceny' }), slipBox),
      getBtn, quoteBox, cta);
    upd();
  }

  /** Przegląd grupy transakcji z zewnątrz (swap / dApp) – skutki liczone przez rdzeń. */
  function extReview(o) {
    const r = o.review;
    const pw = h('input', { class: 'inp', type: 'password', autocomplete: 'off', placeholder: 'Hasło portfela' });
    const blocked = (r.blockers || []).length > 0 || !!r.sim_failure;
    const btn = h('button', { class: 'pill cta', disabled: blocked || undefined }, sparkle(), o.kind === 'swap' ? 'Podpisz i wymień' : 'Podpisz');
    btn.onclick = async () => {
      if (!pw.value) return pw.focus();
      busy(btn, true, 'Podpisywanie…');
      const p = pw.value; wipe(pw);
      try {
        if (o.kind === 'swap') {
          const res = await call('swap_confirm', { draftId: r.draft_id, password: p });
          S.info = null;
          reset(sent, res, { amount: o.headline, asset: '', title: o.title });
        } else {
          await call('wc_sign', { id: r.id, password: p });
          closeSheet();
          if (o.onClose) o.onClose();
          toast('Podpisano i odesłano do ' + (r.peer || 'dAppa'));
          if (o.onDone) o.onDone();
        }
      } catch (e) { busy(btn, false); toast(errMsg(e), true); }
    };
    pw.onkeydown = (e) => { if (e.key === 'Enter') btn.click(); };
    const body = [
      h('section', { class: 'hero' },
        h('div', { class: 'cap', text: o.kind === 'swap' ? 'Wymiana' : `${r.peer || 'dApp'} · ${r.url || ''}` }),
        h('div', { class: 'big tnum', text: o.headline }),
        h('div', { class: 'sub', text: o.sub })),
      h('section', { class: 'panel' }, h('h2', { text: 'Wychodzi z Twojego konta' }),
        ...(r.out || []).map(([n, v]) => kv(n, v)),
        kv('Opłaty sieci', r.chain && r.chain.indexOf('algorand') !== 0 ? r.fees || '—' : (r.fees || '0') + ' ALGO'),
        r.account ? kv('Konto', r.account) : null,
        r.signature ? kv('Podpis', r.signature) : null),
      h('section', { class: 'panel' }, h('h2', {}, r.chain && r.chain.indexOf('algorand') !== 0 ? 'Szczegóły' : 'Transakcje', h('span', { class: 'muted', style: 'font-size:11px', text: String((r.lines || []).filter((l) => !l.info).length) })),
        ...(r.lines || []).map((l) => l.info ? h('div', { class: 'kv' }, h('span', { text: l.detail }), h('b', { text: l.title })) : h('div', { class: 'row-item' },
          h('div', { class: 'ic' + (l.sign ? ' dark' : '') }, icon(l.sign ? 'key' : 'link')),
          h('div', { class: 'tx' }, h('small', { text: (l.sign ? 'Podpisujesz · ' : 'Podpisuje ktoś inny · ') + l.detail }), h('b', { text: l.title, style: 'white-space:normal' })),
          l.flags.length ? h('span', { class: 'chip warn', text: l.flags.join(' ') }) : null))),
      (r.warnings || []).length || (r.blockers || []).length || r.sim_failure || r.fee_short ? h('div', { class: 'chips', style: 'margin-top:10px' },
        ...(r.blockers || []).map((w) => h('span', { class: 'chip warn', style: 'white-space:normal;line-height:1.4' }, icon('x'), w)),
        r.sim_failure ? h('span', { class: 'chip warn', style: 'white-space:normal;line-height:1.4' }, icon('alert'), 'Symulacja: ' + r.sim_failure) : null,
        r.fee_short ? h('span', { class: 'chip warn', style: 'white-space:normal;line-height:1.4' }, icon('alert'), `dApp ustawił za niską opłatę dla podpisu Falcon (brakuje ${r.fee_short} ALGO) – sieć odrzuci tę grupę`) : null,
        ...(r.warnings || []).map((w) => h('span', { class: 'chip warn', style: 'white-space:normal;line-height:1.4' }, icon('alert'), w))) : null,
      h('label', { class: 'f', text: 'Hasło (odszyfrowuje klucz tylko na czas podpisu)' }), pw, btn,
    ];
    if (o.kind === 'swap') {
      add(header(o.title), ...body, h('p', { class: 'note c', text: 'Skutki policzone z samych transakcji i sprawdzone symulacją na węźle.' }));
    } else {
      sheet(h('h2', { class: 'title', text: 'Prośba o podpis' }), ...body,
        h('button', { class: 'pill line block', onclick: async () => { await invoke('wc_decline', { id: r.id }).catch(() => {}); closeSheet(); if (o.onClose) o.onClose(); toast('Odrzucono'); if (o.onDone) o.onDone(); } }, 'Odrzuć'));
    }
  }

  // ---------- dAppy (WalletConnect) ----------
  function dapps() {
    const uri = h('input', { class: 'inp mono', placeholder: 'wc:…@2?relay-protocol=irn&symKey=…', autocomplete: 'off', spellcheck: 'false' });
    const status = h('span', { class: 'muted', style: 'font-size:11px', text: '' });
    const list = h('div', {}, h('div', { class: 'empty', text: '…' }));
    const btn = h('button', { class: 'pill cta' }, sparkle(), 'Połącz');
    btn.onclick = async () => {
      busy(btn, true, 'Łączenie z dAppem…');
      try { await call('wc_pair', { uri: uri.value }); wipe(uri); toast('Czekam na propozycję dAppa…'); } catch (e) { toast(errMsg(e), true); }
      busy(btn, false);
    };
    const paste = h('button', { class: 'pill dark sm' }, 'Wklej');
    paste.onclick = async () => { try { uri.value = (await navigator.clipboard.readText()).trim(); } catch (_) { toast('Wklej link ręcznie (Ctrl+V)', true); } };
    const refresh = async () => {
      try {
        const r = await call('wc_poll');
        status.textContent = r.status;
        list.replaceChildren(...(r.sessions.length ? r.sessions.map((x) => h('div', { class: 'row-item' },
          h('div', { class: 'ic dark' }, icon('link')),
          h('div', { class: 'tx' }, h('b', { text: x.peer_name }), h('small', { text: (x.peer_url || '') + ' · ' + x.accounts.map((c) => { const p = c.split(':'); const net = Object.keys(NETS).find((k) => NETS[k].caip === p[0]); return (p.length > 2 && net ? NETS[net].ticker + ' ' : '') + short(p[p.length - 1].split('-').pop()); }).join(', ') })),
          h('button', { class: 'pill line sm', onclick: async () => { await call('wc_disconnect', { topic: x.topic }); refresh(); } }, 'Rozłącz'))) : [h('div', { class: 'empty', text: 'Brak połączonych dAppów' })]));
      } catch (_) {}
    };
    add(header('dAppy', { noBack: true }),
      h('section', { class: 'hero' },
        h('div', { class: 'cap' }, icon('link'), 'WalletConnect v2 · ALGO · XLM · XRP · HBAR · XDC · ADA'),
        h('div', { class: 'big', text: 'Połącz z dAppem' }),
        h('div', { class: 'sub', text: 'Na stronie dAppa (Tinyman, Folks Finance, SaucerSwap, Aquarius, XSwap, Minswap…) wybierz WalletConnect i zeskanuj kod QR albo skopiuj link „wc:…” i wklej go poniżej. Każdy podpis zatwierdzasz hasłem.' })),
      h('label', { class: 'f', text: 'Link WalletConnect' }), h('div', { class: 'inp-wrap' }, uri, paste),
      h('button', { class: 'pill line block', onclick: async () => {
        const r = await scanQR(null);
        if (r && r.uri) { uri.value = r.uri; btn.click(); }
      } }, icon('scan'), 'Zeskanuj kod QR dAppa'), btn,
      h('section', { class: 'panel' }, h('h2', {}, 'Połączone', status), list),
      h('p', { class: 'note', text: 'Bastion dekoduje każdą transakcję dAppa i blokuje te, które zmieniają klucz lub sygnatariuszy konta (rekey, SetRegularKey, setOptions, zmiana klucza Hedera, delegowanie EIP-7702) albo je zamykają. Grupy Algorand i transakcje XDC dodatkowo symuluje na węźle. W Cardano pokazuje bilans portfela, kontrakty, zabezpieczenie (collateral) i zmiany stakingu.' }),
      h('p', { class: 'note', text: 'Cardano łączy się przez WalletConnect (CIP-34, np. Minswap). dAppy IOTA obsługują wyłącznie rozszerzenia przeglądarki (wallet-standard) – z IOTA korzystasz w Bastion przez wysyłkę i odbiór.' }));
    refresh();
    S._dappsRefresh = refresh;
  }
  dapps.nav = true;

  // globalny podgląd próśb dAppów
  let wcBusy = false;
  async function wcTick() {
    if (!S.status || !S.status.unlocked || sheetOpen() || wcBusy || !T && !window.__BASTION_MOCK__) return;
    wcBusy = true;
    try {
      const r = await invoke('wc_poll');
      if (r.proposals.length) proposalSheet(r.proposals[0]);
      else if (r.requests.length) await requestSheet(r.requests[0]);
    } catch (_) {}
    wcBusy = false;
  }
  setInterval(wcTick, 2000);

  function proposalSheet(p) {
    const wanted = (p.namespaces || []).map((n) => Object.keys(NETS).find((k) => NETS[k].caip === n.ns)).filter(Boolean);
    const eligible = S.accounts.filter((a) => wanted.includes(netOf(a)));
    const picked = new Set();
    wanted.forEach((n) => { const c = (S.curBy[n] && eligible.find((a) => a.id === S.curBy[n])) || eligible.find((a) => netOf(a) === n); if (c) picked.add(c.id); });
    if (S.cur && eligible.find((a) => a.id === S.cur)) { eligible.filter((a) => netOf(a) === S.net && a.id !== S.cur).forEach((a) => picked.delete(a.id)); picked.add(S.cur); }
    const rows = eligible.length ? eligible.map((a) => {
      const row = h('div', { class: 'opt' + (picked.has(a.id) ? ' sel' : ''), onclick: () => { picked.has(a.id) ? picked.delete(a.id) : picked.add(a.id); row.classList.toggle('sel'); } },
        h('span', { class: 'radio' }), h('div', { class: 'nm' }, h('b', { text: a.label }), h('small', { text: NETS[netOf(a)].name + ' · ' + short(a.address) })), h('span', { class: 'chip', text: NETS[netOf(a)].ticker }));
      return row;
    }) : [h('div', { class: 'empty', text: 'Nie masz konta w sieci, o którą prosi dApp (' + wanted.map((n) => NETS[n].name).join(', ') + ')' })];
    sheet(h('h2', { class: 'title', text: p.name }),
      h('p', { class: 'lead', text: p.url }),
      p.description ? h('p', { class: 'note', text: p.description }) : null,
      p.unsupported ? h('div', { class: 'chips' }, h('span', { class: 'chip warn', style: 'white-space:normal' }, icon('alert'), p.unsupported)) : h('section', { class: 'panel' }, h('h2', {}, 'Udostępnij konta', h('span', { class: 'muted', style: 'font-size:11px', text: wanted.map((n) => NETS[n].ticker).join(' · ') })), ...rows),
      h('p', { class: 'note', text: 'dApp zobaczy tylko adresy. Każdą transakcję zatwierdzasz osobno hasłem.' }),
      p.unsupported ? null : h('button', { class: 'pill cta', onclick: async (e) => {
        busy(e.currentTarget, true, 'Łączenie…');
        try { await call('wc_approve', { id: p.id, accountIds: [...picked] }); closeSheet(); toast('Połączono z ' + p.name); if (S._dappsRefresh) setTimeout(S._dappsRefresh, 800); } catch (err) { busy(e.currentTarget, false); toast(errMsg(err), true); }
      } }, sparkle(), 'Połącz'),
      h('button', { class: 'pill line block', onclick: async () => { await invoke('wc_reject', { id: p.id }).catch(() => {}); closeSheet(); } }, 'Odrzuć'));
  }

  async function requestSheet(q) {
    const r = await call('wc_review', { id: q.id });
    if (r.error) {
      sheet(h('h2', { class: 'title', text: 'Prośba od ' + r.peer }), h('div', { class: 'chips' }, h('span', { class: 'chip warn', style: 'white-space:normal;line-height:1.4' }, icon('x'), r.error)),
        h('button', { class: 'pill dark block', onclick: async () => { await invoke('wc_decline', { id: q.id }).catch(() => {}); closeSheet(); } }, 'Odrzuć prośbę'));
      return;
    }
    if (r.chain && r.chain.indexOf('algorand') !== 0) {
      const net = Object.keys(NETS).find((k) => r.chain.indexOf(NETS[k].caip) === 0);
      const theme = S.net;
      if (net) document.body.className = 'net-' + net;
      return extReview({ kind: 'wc', headline: r.message ? 'Wiadomość' : (r.count > 1 ? r.count + ' operacje' : '1 operacja'), sub: (net ? NETS[net].name : r.chain) + (r.message ? ' · podpis bez transakcji' : r.submit ? ' · podpis i wysłanie' : ' · tylko podpis'), review: r, onClose: () => { S.net = theme; applyTheme(); } });
    }
    extReview({ kind: 'wc', headline: `${r.sign_count} z ${r.count}`, sub: 'transakcji do podpisu' + (r.falcon ? ' · Falcon-1024' : ''), review: r });
  }

  // =====================================================================
  //  Sieci Stellar / XRPL / Hedera
  // =====================================================================
  /** Ikona sieci (src/icons/net-*.png); bez pliku – kolorowa kropka jak dotąd. */
  // Logo z CoinGecko może być PNG, JPEG lub WebP (zależnie od projektu) – próbujemy po kolei
  // i zapamiętujemy działające rozszerzenie; brak pliku = kolorowa kropka.
  const ICON_EXT = ['png', 'jpg', 'webp'], iconExt = {};
  function netIcon(n) {
    let k = iconExt[n] ?? 0;
    if (k >= ICON_EXT.length) return h('i');
    const img = h('img', { class: 'ni', alt: '', src: 'icons/net-' + n + '.' + ICON_EXT[k], draggable: 'false' });
    img.addEventListener('error', () => {
      iconExt[n] = ++k;
      if (k < ICON_EXT.length) img.src = 'icons/net-' + n + '.' + ICON_EXT[k];
      else img.replaceWith(h('i'));
    });
    return img;
  }
  function netBar() {
    const bar = h('div', { class: 'netbar' }, ...Object.keys(NETS).map((n) => h('button', {
      class: 'nb n-' + n + (S.net === n ? ' on' : ''),
      'aria-label': NETS[n].name,
      onclick: () => { if (S.net !== n) { setNet(n); reset(home); } },
    }, netIcon(n), NETS[n].ticker)));
    // na wąskich ekranach pasek się przewija – aktywna sieć zawsze widoczna
    setTimeout(() => { const on = bar.querySelector('.on'); if (on && bar.scrollWidth > bar.clientWidth) bar.scrollLeft = on.offsetLeft - (bar.clientWidth - on.offsetWidth) / 2; }, 0);
    return bar;
  }

  function acctHeader(a) {
    return h('header', { class: 'hdr' },
      h('button', { class: 'acct-pill', onclick: accountSheet }, h('span', { class: 'dot' }, icon('shieldCheck')), h('span', { text: a ? a.label : NETS[S.net].name }), icon('down')),
      h('span', {}),
      h('button', { class: 'icon-btn', 'aria-label': 'Zablokuj', onclick: lockNow }, icon('lock')));
  }

  function netEmpty() {
    const N = NETS[S.net];
    const create = () => (S.net === 'algo' ? addAccount(false) : chainAddSheet(S.net, false));
    const imp = () => (S.net === 'algo' ? addAccount(true) : chainAddSheet(S.net, true));
    add(acctHeader(null), netBar(),
      h('section', { class: 'hero' },
        h('div', { class: 'cap', text: N.name + ' MainNet' }),
        h('div', { class: 'big', text: 'Brak konta ' + N.ticker }),
        h('div', { class: 'sub', text: S.net === 'algo' ? 'Utwórz konto Falcon-1024 albo zaimportuj frazę.' : 'Każde konto tej sieci ma własną frazę 24 słów, zgodną z popularnymi portfelami ' + N.name + '. Klucz trafia wyłącznie do zaszyfrowanego sejfu Bastion.' }),
        h('div', { class: 'row' },
          h('button', { class: 'pill light', onclick: create }, icon('plus'), 'Nowe konto'),
          h('button', { class: 'pill light', onclick: imp }, icon('import'), 'Importuj'))),
      h('section', { class: 'panel' }, h('h2', { text: 'Co zyskujesz' }),
        kv('Sejf', 'Argon2id + AES-GCM-SIV + XChaCha20'),
        kv('Klucz podpisu', S.net === 'algo' ? 'Falcon-1024' : ['xdc', 'iota', 'ada'].includes(S.net) ? 'osobna fraza, przegląd transakcji' : 'oddzielany od adresu'),
        kv('dAppy', S.net === 'iota' ? 'brak (tylko rozszerzenia IOTA)' : S.net === 'ada' ? 'WalletConnect v2 (CIP-34)' : 'WalletConnect v2'),
        kv('Tokeny', 'lista zweryfikowana + własne')));
  }
  netEmpty.nav = true;

  function protChain(p, onDark) {
    if (!p) return h('span', { class: 'chip' + (onDark ? ' ink' : '') }, '…');
    if (p.state === 'rotated') return h('span', { class: 'chip' + (onDark ? ' ink' : '') }, icon('shieldCheck'), 'Klucz podpisu oddzielony');
    if (p.state === 'partial') return h('span', { class: 'chip warn' }, icon('alert'), 'Rotacja w toku');
    if (p.state === 'foreign') return h('span', { class: 'chip warn' }, icon('alert'), 'Obcy klucz');
    if (p.state === 'eoa') return h('span', { class: 'chip' + (onDark ? ' ink' : '') }, icon('key'), S.net === 'xdc' ? 'Konto EVM · klucz = adres' : 'Adres = skrót klucza');
    return h('span', { class: 'chip' + (onDark ? ' ink' : '') }, icon('key'), 'Klucz adresu');
  }

  function chainHome() {
    const a = cur();
    if (!a) return netEmpty();
    const N = NETS[S.net];
    const bigEl = h('div', { class: 'big' }, '—', h('small', { text: N.ticker }));
    const subEl = h('div', { class: 'sub' }, h('span', { class: 'spin', style: 'display:inline-block;width:10px;height:10px;vertical-align:middle' }));
    const chipBox = h('span', {}, protChain(null, true));
    const addrEl = h('div', { class: 'addr', onclick: () => copy(addrEl.dataset.v || a.address, 'Skopiowano adres') }, h('span', { text: short(a.address) }), icon('copy'));
    const assets = h('div', {}, h('div', { class: 'center' }, h('span', { class: 'spin dk' })));
    const hist = h('div', {}, h('div', { class: 'center' }, h('span', { class: 'spin dk' })));
    add(acctHeader(a), netBar(),
      h('section', { class: 'hero' },
        h('div', { class: 'cap', style: 'justify-content:space-between' }, h('span', { text: 'Saldo · ' + N.name + ' MainNet' }), chipBox),
        bigEl, subEl, addrEl,
        h('div', { class: ['xlm', 'xdc', 'hbar'].includes(S.net) ? 'row four' : 'row' },
          h('button', { class: 'pill light', onclick: () => go(sendScreen) }, icon('send'), 'Wyślij'),
          h('button', { class: 'pill light', onclick: () => go(receiveScreen) }, icon('recv'), 'Odbierz'),
          h('button', { class: 'pill light', onclick: () => go(tokensScreen) }, icon('coins'), 'Tokeny'),
          ['xlm', 'xdc', 'hbar'].includes(S.net) ? h('button', { class: 'pill light', onclick: () => go(bridgeScreen) }, icon('swap'), 'Most') : null)),
      h('section', { class: 'panel' }, h('h2', {}, 'Aktywa', h('a', { onclick: () => reset(home) }, 'Odśwież')), assets),
      h('section', { class: 'panel' }, h('h2', {}, 'Historia', h('span', { class: 'muted', style: 'font-size:11px;font-weight:500', text: 'ostatnie 25' })), hist));

    call('chain_info', { id: a.id }).then((i) => {
      S.info = i;
      bigEl.replaceChildren(i.balance, h('small', { text: N.ticker }));
      subEl.replaceChildren(i.exists ? h('span', {}, 'dostępne ', h('b', { text: i.spendable }), ' ' + N.ticker + (i.reserve ? '  ·  rezerwa ' + i.reserve : '')) : h('span', { text: 'Konto nieaktywne' }));
      chipBox.replaceChildren(protChain(i.protection, true));
      const shown = i.hedera_id || i.receive || a.address;
      addrEl.dataset.v = i.hedera_id || a.address;
      addrEl.replaceChildren(h('span', { text: i.hedera_id ? i.hedera_id + (i.evm ? '  ·  ' + short(i.evm) : '') : short(shown) }), icon('copy'));
      const rows = [h('div', { class: 'asset' }, h('div', { class: 'ic dark', text: N.ticker.slice(0, 1) }),
        h('div', { class: 'nm' }, h('b', { text: N.name }), h('small', { text: i.reserve ? 'Rezerwa sieci ' + i.reserve + ' ' + N.ticker : N.ticker })),
        h('div', { class: 'val tnum' }, i.balance, h('small', { text: N.ticker })))];
      const toks = (i.tokens || []).slice().sort((x, y) => (y.held - x.held) || (y.verified - x.verified));
      toks.forEach((t) => rows.push(h('div', { class: 'asset' }, h('div', { class: 'ic', text: t.code.slice(0, 2) }),
        h('div', { class: 'nm' }, h('b', {}, t.code, ' ', t.verified ? h('span', { class: 'chip', text: 'zweryfikowany' }) : h('span', { class: 'chip warn', text: t.custom ? 'własny' : 'nieznany' })),
          h('small', { text: t.warn ? t.warn : t.name })),
        t.held ? h('div', { class: 'val tnum' }, t.balance, h('small', { text: t.code }))
          : ['xdc', 'iota', 'ada'].includes(S.net) ? h('div', { class: 'val tnum muted' }, '0', h('small', { text: t.code }))
          : i.exists ? h('button', { class: 'pill dark sm', onclick: (e) => trust(e.currentTarget, t.key) }, S.net === 'hbar' ? 'Powiąż' : 'Dodaj') : null)));
      if (i.other_tokens) rows.push(h('p', { class: 'note', text: 'Na koncie jest jeszcze ' + i.other_tokens + ' token(ów) spoza listy zaufanych – dodaj je w „Tokeny”, jeśli znasz emitenta.' }));
      if (i.staking) {
        const st = i.staking;
        rows.push(h('div', { class: 'asset', style: 'margin-top:8px' }, h('div', { class: 'ic' }, icon('key')),
          h('div', { class: 'nm' }, h('b', { text: 'Staking' }), h('small', { text: st.pool ? 'pula ' + short(st.pool) + (st.drep ? ' · DRep ' + short(st.drep) : '') : st.registered ? 'klucz zarejestrowany, brak delegacji' : 'nie delegujesz – zrób to w dAppie (np. pool.pm, Minswap)' })),
          h('div', { class: 'val tnum' }, st.rewards, h('small', { text: 'nagrody ADA' }))));
      }
      if (i.note && (!i.exists || i.chain === 'ada')) rows.push(h('p', { class: 'note', text: i.note }));
      if (i.exists && i.protection && i.protection.can_rotate) {
        rows.push(h('div', { class: 'asset', style: 'margin-top:8px' }, h('div', { class: 'ic', style: 'background:var(--orange-50);color:var(--orange-500)' }, icon('key')),
          h('div', { class: 'nm' }, h('b', { text: 'Oddziel klucz podpisu' }), h('small', { text: 'Adres zostaje – klucz będzie można wymienić (np. na postkwantowy)' })),
          h('button', { class: 'pill dark sm', onclick: () => { S.tab = 'security'; reset(security); } }, 'Ochrona')));
      }
      assets.replaceChildren(...rows);
    }).catch((e) => {
      bigEl.replaceChildren('—', h('small', { text: N.ticker }));
      subEl.replaceChildren(h('span', { class: 'accent', text: errMsg(e) }));
      assets.replaceChildren(h('div', { class: 'empty', text: 'Brak połączenia z siecią ' + N.name + '. Sprawdź internet lub ustawienia.' }));
    });
    call('chain_history', { id: a.id }).then((list) => {
      if (!list.length) return hist.replaceChildren(h('div', { class: 'empty', text: 'Brak transakcji' }));
      hist.replaceChildren(...list.map((t) => h('div', { class: 'row-item click', onclick: () => txSheet({ direction: t.dir, amount: t.amount, asset: t.asset, counterparty: t.peer, time: t.time, id: t.id }) },
        h('div', { class: 'ic' + (t.dir === 'in' ? ' dark' : '') }, icon(t.dir === 'in' ? 'recv' : 'send')),
        h('div', { class: 'tx' }, h('small', { text: fmtTime(t.time) + (t.ok ? '' : ' · nieudana') }), h('b', { text: (t.dir === 'in' ? 'Otrzymano' : t.dir === 'self' ? 'Do siebie' : 'Wysłano') + (t.peer ? ' · ' + short(t.peer) : '') })),
        h('div', { class: 'am tnum' + (t.dir === 'in' ? ' accent' : '') }, (t.dir === 'in' ? '+' : t.dir === 'out' ? '−' : '') + t.amount, h('small', { text: t.asset })))));
    }).catch((e) => hist.replaceChildren(h('div', { class: 'empty', text: /HIST_KEY/.test(errMsg(e)) ? 'Historia XDC wymaga darmowego klucza API Etherscan (XDCScan) – wpisz go w Ustawieniach.' : 'Historia niedostępna' })));
  }

  async function trust(btn, key) {
    busy(btn, true, '');
    try {
      const d = await call('chain_prepare_trust', { id: cur().id, token: key });
      d.chain = S.net;
      busy(btn, false);
      go(review, d);
    } catch (e) { busy(btn, false); toast(errMsg(e), true); }
  }

  function chainAccountSheet() {
    const N = NETS[S.net];
    const rows = accountsOf(S.net).map((a) => h('div', { class: 'row-item click', onclick: () => { selectAccount(a.id); closeSheet(); reset(home); } },
      h('div', { class: 'ic' + (a.id === S.cur ? ' dark' : '') }, icon('shieldCheck')),
      h('div', { class: 'tx' }, h('b', { text: a.label }), h('small', { text: short(a.address) })),
      a.id === S.cur ? icon('check') : null));
    sheet(h('h2', { class: 'title', text: 'Konta ' + N.name }), h('div', {}, rows),
      h('button', { class: 'pill dark block', onclick: () => { closeSheet(); chainAddSheet(S.net, false); } }, icon('plus'), 'Nowe konto ' + N.ticker),
      h('button', { class: 'pill line block', onclick: () => { closeSheet(); chainAddSheet(S.net, true); } }, icon('import'), 'Importuj'));
  }

  function netPicker(imp) {
    const row = (n, sub) => h('div', { class: 'row-item click', onclick: () => { closeSheet(); setNet(n); n === 'algo' ? addAccount(imp) : chainAddSheet(n, imp); } },
      h('div', { class: 'ic net-dot n-' + n }, icon('shieldCheck')),
      h('div', { class: 'tx' }, h('b', { text: NETS[n].name + ' · ' + NETS[n].ticker }), h('small', { text: sub })), icon('down'));
    sheet(h('h2', { class: 'title', text: imp ? 'Importuj konto' : 'Nowe konto' }),
      row('algo', imp ? '24 słowa (Falcon) lub 25 słów (Pera)' : 'Falcon-1024 natywny · 25 słów'),
      row('xlm', imp ? 'fraza 12/24 słów (SEP-5) lub klucz S…' : '24 słowa · Lobstr, Freighter, xBull'),
      row('xrp', imp ? 'fraza, ziarno s… lub liczby tajne Xaman' : '24 słowa · Xaman, Ledger, Trust'),
      row('hbar', imp ? 'fraza 24 słów lub klucz prywatny' : '24 słowa · HashPack, Kabila'),
      row('xdc', imp ? 'fraza 12/24 słów (XDC lub MetaMask) lub klucz' : '24 słowa · XDCPay, Ledger (XDC)'),
      row('iota', imp ? 'fraza 12/24 słów lub klucz iotaprivkey1…' : '24 słowa · IOTA Wallet (Firefly), Nightfly'),
      row('ada', imp ? 'fraza 12/15/24 słów (Yoroi, Eternl, Lace)' : '24 słowa · Yoroi, Eternl, Lace'));
  }

  const IMPORT_HINT = {
    xlm: 'Fraza 12/24 słów (Lobstr, Freighter, Solar, xBull – ścieżka SEP-0005) albo klucz tajny S…',
    xrp: 'Fraza BIP-39 (Xaman, Ledger, Trust), ziarno rodzinne s…/sEd… albo 8 grup liczb tajnych Xaman',
    hbar: 'Fraza 24 słów (HashPack, Blade, Kabila) albo klucz prywatny (hex/DER)',
    xdc: 'Fraza 12/24 słów (XDCPay, Ledger – ścieżka 550; MetaMask – ścieżka 60, wykrywana automatycznie) albo klucz prywatny (64 znaki hex)',
    iota: 'Fraza 12/24 słów (IOTA Wallet/Firefly, Nightfly – m/44\'/4218\'/0\'/0\'/0\') albo klucz prywatny iotaprivkey1…',
    ada: 'Fraza 12, 15 lub 24 słów (Yoroi, Eternl, Lace, Typhon, Daedalus) – konto 0, adresy CIP-1852',
  };

  function chainAddSheet(net, imp) {
    const N = NETS[net];
    const label = h('input', { class: 'inp', placeholder: 'Nazwa konta', maxlength: '40' });
    const phrase = imp ? h('textarea', { class: 'inp', placeholder: IMPORT_HINT[net], autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false' }) : null;
    const pw = h('input', { class: 'inp', type: 'password', placeholder: 'Hasło portfela', autocomplete: 'off' });
    const btn = h('button', { class: 'pill cta' }, sparkle(), imp ? 'Importuj' : 'Utwórz konto ' + N.ticker);
    btn.onclick = async () => {
      const pv = pw.value, lv = label.value, phv = imp ? phrase.value.trim() : null;
      if (!pv) return pw.focus();
      busy(btn, true, imp ? 'Sprawdzanie…' : 'Generowanie klucza…');
      try {
        let alg = null;
        const words = phv ? phv.split(/\s+/).filter(Boolean) : [];
        if (imp && ((net === 'hbar' || net === 'xdc') && words.length >= 12 || net === 'xrp' && (phv.match(/\d/g) || []).length === 48)) {
          const pv2 = await call('chain_import_preview', { chain: net, phrase: phv, passphrase: null }).catch(() => []);
          const found = pv2.filter((x) => x.exists);
          alg = (found[0] || pv2[0] || {}).alg || null;
          if (found.length === 0 && pv2.length > 1) toast('Nie znaleziono konta w sieci – użyto domyślnego typu klucza');
        }
        const r = await call('chain_add', { password: pv, chain: net, label: lv, phrase: phv, passphrase: null, alg });
        wipe(pw, phrase);
        S.accounts = r.accounts;
        selectAccount(r.id);
        closeSheet();
        if (r.words.length) reset(showWords, r.words, () => { S.tab = 'wallet'; reset(home); }, 'Nowe konto ' + N.name);
        else { toast('Zaimportowano konto ' + N.ticker); S.tab = 'wallet'; reset(home); }
      } catch (e) { busy(btn, false); toast(errMsg(e), true); }
    };
    sheet(h('h2', { class: 'title', text: (imp ? 'Importuj · ' : 'Nowe konto · ') + N.name }),
      h('label', { class: 'f', text: 'Nazwa' }), label,
      imp ? [h('label', { class: 'f', text: 'Fraza lub klucz' }), phrase] : h('p', { class: 'lead', style: 'margin-top:10px', text: 'Osobna fraza 24 słów tylko dla tego konta ' + N.ticker + ' – zgodna z popularnymi portfelami tej sieci. Zapiszesz ją w następnym kroku.' }),
      h('label', { class: 'f', text: 'Hasło' }), pw, btn);
  }

  function chainBackupSheet(a, r) {
    const N = NETS[r.chain];
    const compat = { xlm: 'Lobstr, Freighter, Solar, xBull (SEP-0005, m/44\'/148\'/0\')', xrp: 'Xaman (import „mnemonic”), Ledger, Trust Wallet (m/44\'/144\'/0\'/0/0)', hbar: 'HashPack, Blade, Kabila (Ed25519, m/44\'/3030\'/0\'/0\'/0\')', xdc: a.alg === 'eth' ? 'MetaMask, Trust, OKX (m/44\'/60\'/0\'/0/0)' : 'XDCPay, XDC Web Wallet, Ledger – aplikacja XDC (m/44\'/550\'/0\'/0/0)', iota: 'IOTA Wallet (Firefly), Nightfly (m/44\'/4218\'/0\'/0\'/0\')', ada: 'Yoroi, Eternl, Lace, Typhon (Icarus, m/1852\'/1815\'/0\')' }[r.chain];
    const blocks = [];
    if (r.kind === 'bip39') {
      blocks.push(h('h2', {}, N.name + ' · ' + r.words.length + ' słów'), h('div', { class: 'words' }, r.words.map((x, i) => h('div', {}, h('i', { text: String(i + 1) }), x))),
        h('p', { class: 'note', text: 'Działa w: ' + compat + '.' }));
    } else {
      blocks.push(h('h2', {}, N.name + ' · klucz tajny'), h('div', { class: 'addr-box', text: r.text }));
      if (r.numbers) blocks.push(h('p', { class: 'note', text: 'Liczby tajne Xaman:' }), h('div', { class: 'words' }, r.numbers.map((x, i) => h('div', {}, h('i', { text: 'ABCDEFGH'[i] }), x))));
    }
    if (!['xdc', 'iota', 'ada'].includes(r.chain)) blocks.push(h('p', { class: 'note', text: 'Po oddzieleniu klucza podpisu ta sama kopia odtwarza konto w Bastion (klucz podpisu wynika z tej samej frazy). Inne portfele zobaczą saldo, ale nie podpiszą transakcji.' }));
    sheet(h('section', { class: 'panel', style: 'margin-top:0' }, ...blocks), h('button', { class: 'pill dark block', onclick: closeSheet }, 'Zamknij'));
  }

  function chainSend() {
    const a = cur();
    const N = NETS[S.net];
    const i = S.info || {};
    const held = (i.tokens || []).filter((t) => t.held);
    let token = '';
    const suffix = h('span', { class: 'muted', style: 'position:absolute;right:18px;top:15px;font-weight:600', text: N.ticker });
    const opt = (id, name, sub, val) => h('div', { class: 'opt' + (token === id ? ' sel' : ''), 'data-a': id, onclick: () => { token = id; document.querySelectorAll('.opt').forEach((o) => o.classList.toggle('sel', o.dataset.a === id)); suffix.textContent = id ? (held.find((t) => t.key === id) || {}).code : N.ticker; } },
      h('span', { class: 'radio' }), h('div', { class: 'nm' }, h('b', { text: name }), h('small', { text: sub })), h('div', { class: 'val tnum', text: val }));
    const ph = { xlm: 'Adres Stellar G… (lub M…)', xrp: 'Adres XRPL r…', hbar: 'Konto 0.0.12345 lub adres EVM 0x…', xdc: 'Adres xdc… lub 0x…', iota: 'Adres IOTA 0x… (64 znaki)', ada: 'Adres Cardano addr1…' }[S.net];
    const to = h('input', { class: 'inp mono', placeholder: ph, autocomplete: 'off', spellcheck: 'false' });
    const toMsg = h('div', { class: 'field-msg' });
    let vt;
    to.oninput = () => {
      clearTimeout(vt);
      to.classList.remove('err');
      toMsg.textContent = '';
      const v = to.value.trim();
      if (v.length < 7) return;
      vt = setTimeout(async () => {
        try {
          const norm = await call('chain_validate', { chain: S.net, addr: v });
          toMsg.className = 'field-msg';
          toMsg.replaceChildren(h('b', { text: norm.slice(0, 6) }), h('span', { class: 'muted', text: ' … ' }), h('b', { text: norm.slice(-6) }), h('span', { class: 'muted', text: ' · poprawny adres' }));
        } catch (e) { to.classList.add('err'); toMsg.className = 'field-msg bad'; toMsg.textContent = errMsg(e); }
      }, 200);
    };
    const amount = h('input', { class: 'inp tnum', inputmode: 'decimal', placeholder: '0.00', autocomplete: 'off' });
    const memoLabel = { xlm: 'Memo (wymagane przez giełdy)', xrp: 'Tag docelowy (Destination Tag)', hbar: 'Memo (wymagane przez giełdy)', xdc: '', iota: '', ada: '' }[S.net];
    const memo = h('input', { class: 'inp', placeholder: S.net === 'xrp' ? 'liczba, np. 123456' : 'opcjonalnie', autocomplete: 'off', inputmode: S.net === 'xrp' ? 'numeric' : 'text' });
    const btn = h('button', { class: 'pill cta' }, sparkle(), 'Przejrzyj transakcję');
    btn.onclick = async () => {
      busy(btn, true, 'Sprawdzanie…');
      try {
        const d = await call('chain_prepare_send', { id: a.id, to: to.value.trim(), amount: amount.value.trim(), token: token || null, memo: memo.value.trim() || null });
        d.chain = S.net;
        busy(btn, false);
        go(review, d);
      } catch (e) { busy(btn, false); toast(errMsg(e), true); }
    };
    add(header('Wyślij · ' + N.ticker),
      h('section', { class: 'panel', style: 'margin-top:0' }, h('h2', {}, 'Aktywo'),
        opt('', N.name, 'dostępne do wysłania', i.spendable || '—'),
        ...held.map((t) => opt(t.key, t.code, t.verified ? t.name : 'spoza listy zaufanych', t.balance))),
      h('label', { class: 'f', text: 'Odbiorca' }), h('div', { class: 'inp-wrap' }, to, h('button', { class: 'pill dark sm', 'aria-label': 'Skanuj kod QR', onclick: async () => {
        const net = S.net;
        const r = await scanQR(net);
        if (!r || net !== S.net) return;
        to.value = r.address; to.oninput();
        if (r.amount && !token) amount.value = r.amount;
        if (r.memo && memoLabel) memo.value = r.memo;
        scanNotes(r);
      } }, icon('scan'), 'Skanuj')), toMsg,
      h('label', { class: 'f', text: 'Kwota' }), h('div', { class: 'inp-wrap', style: 'position:relative' }, amount, suffix),
      memoLabel ? [h('label', { class: 'f', text: memoLabel }), memo] : null,
      h('p', { class: 'note', text: S.net === 'xdc' ? 'Adresy xdc… i 0x… to ten sam adres. Porównaj początek i koniec adresu z innym źródłem – złośliwe oprogramowanie podmienia adresy w schowku.' : S.net === 'ada' ? 'Tokeny Cardano zawsze podróżują z minimalną ilością ADA (ok. 1–1,5 ADA) – Bastion doliczy ją automatycznie. Porównaj początek i koniec adresu z innym źródłem.' : S.net === 'iota' ? 'Giełdy przyjmują IOTA na zwykły adres 0x… bez memo. Porównaj początek i koniec adresu z innym źródłem – złośliwe oprogramowanie podmienia adresy w schowku.' : 'Wysyłasz na giełdę? Sprawdź, czy wymaga ' + (S.net === 'xrp' ? 'tagu' : 'memo') + ' – bez niego środki mogą utknąć. Porównaj początek i koniec adresu z innym źródłem.' }),
      btn);
  }

  // ---------- mosty natywne (CCTP, USDT0/LayerZero) ----------
  const BR_STATUS = { sent: ['w drodze', ''], ready: ['do odbioru', 'warn'], done: ['zakończony', ''], failed: ['błąd', 'warn'] };
  function bridgeScreen() {
    const a = cur();
    let routes = [], route = null, dest = null;
    const routeBox = h('div', {}, h('div', { class: 'center' }, h('span', { class: 'spin dk' })));
    const destBox = h('div', {});
    const amount = h('input', { class: 'inp tnum', inputmode: 'decimal', placeholder: '0.00', autocomplete: 'off' });
    const suffix = h('span', { class: 'muted', style: 'position:absolute;right:18px;top:15px;font-weight:600', text: '' });
    const list = h('div', {}, h('div', { class: 'center' }, h('span', { class: 'spin dk' })));
    const btn = h('button', { class: 'pill cta' }, sparkle(), 'Wyceń przelew');
    const drawDest = () => {
      if (!route) return destBox.replaceChildren();
      const opts = S.accounts.filter((x) => netOf(x) === route.to);
      if (!opts.find((x) => x.id === dest)) dest = (opts[0] || {}).id || null;
      destBox.replaceChildren(h('label', { class: 'f', text: 'Konto docelowe · ' + NETS[route.to].name }),
        ...(opts.length ? opts.map((x) => h('div', { class: 'opt' + (x.id === dest ? ' sel' : ''), onclick: () => { dest = x.id; drawDest(); } },
          h('span', { class: 'radio' }), h('div', { class: 'nm' }, h('b', { text: x.label }), h('small', { text: short(x.address) })))) : [h('div', { class: 'empty', text: 'Nie masz konta ' + NETS[route.to].ticker + ' – dodaj je w Ustawieniach' })]));
      suffix.textContent = route.token;
    };
    const drawRoutes = () => {
      const mine = routes.filter((r) => r.from === S.net);
      if (!route || route.from !== S.net) route = mine[0] || null;
      routeBox.replaceChildren(...mine.map((r) => h('div', { class: 'opt' + (route && r.id === route.id ? ' sel' : ''), onclick: () => { route = r; drawRoutes(); } },
        h('span', { class: 'radio' }), h('div', { class: 'nm' }, h('b', { text: r.token + ' → ' + NETS[r.to].name }), h('small', { text: r.protocol + ' · ' + r.eta })))));
      drawDest();
    };
    const drawList = (items) => {
      list.replaceChildren(...(items.length ? items.map((r) => {
        const [from, to] = { usdc_xlm_xdc: ['xlm', 'xdc'], usdc_xdc_xlm: ['xdc', 'xlm'], usdt0_xlm_hbar: ['xlm', 'hbar'], usdt0_hbar_xlm: ['hbar', 'xlm'] }[r.route] || ['?', '?'];
        const [lbl, cls] = BR_STATUS[r.status] || [r.status, ''];
        const act = r.status === 'ready' ? h('button', { class: 'pill dark sm', onclick: (e) => claim(e.currentTarget, r) }, 'Odbierz')
          : r.status === 'sent' ? h('button', { class: 'pill line sm', onclick: (e) => refreshOne(e.currentTarget, r) }, 'Sprawdź') : h('span', { class: 'chip ' + cls, text: lbl });
        return h('div', { class: 'row-item' }, h('div', { class: 'ic dark' }, icon('swap')),
          h('div', { class: 'tx' }, h('small', { text: fmtTime(r.created) + ' · ' + lbl + (r.note ? ' · ' + r.note : '') }), h('b', { text: r.amount + ' ' + (r.route.startsWith('usdc') ? 'USDC' : 'USDT0') + ' · ' + NETS[from].ticker + ' → ' + NETS[to].ticker })), act);
      }) : [h('div', { class: 'empty', text: 'Brak przelewów przez mosty' })]));
    };
    const loadList = async (poll) => {
      try {
        let items = await call('bridge_list');
        drawList(items);
        if (poll) for (const r of items.filter((x) => x.status === 'sent').slice(0, 5)) { try { await call('bridge_refresh', { id: r.id }); } catch (_) {} }
        if (poll) drawList(await call('bridge_list'));
      } catch (e) { list.replaceChildren(h('div', { class: 'empty', text: errMsg(e) })); }
    };
    const refreshOne = async (b, r) => {
      busy(b, true, '');
      try { const x = await call('bridge_refresh', { id: r.id }); toast(x.status === 'ready' ? 'Atestacja gotowa – możesz odebrać środki' : x.status === 'done' ? 'Dostarczono' : 'Jeszcze w drodze'); } catch (e) { toast(errMsg(e), true); }
      loadList(false);
    };
    const claim = async (b, r) => {
      const to = { usdc_xlm_xdc: 'XDC', usdc_xdc_xlm: 'Stellar' }[r.route];
      const pw = await promptPassword('Odbierz ' + r.amount + ' USDC', 'Podpiszesz transakcję w sieci ' + to + ' (opłata sieci z konta docelowego). Portfel sprawdził wcześniej, że wiadomość Circle zgadza się z przelewem.', 'Odbierz');
      if (!pw) return;
      busy(b, true, '');
      try { await call('bridge_claim', { id: r.id, password: pw }); toast('Odebrano'); } catch (e) { toast(errMsg(e), true); }
      loadList(false);
    };
    btn.onclick = async () => {
      if (!route || !dest) return toast('Wybierz trasę i konto docelowe', true);
      busy(btn, true, 'Wycena…');
      try {
        const q = await call('bridge_quote', { route: route.id, fromId: a.id, toId: dest, amount: amount.value.trim() });
        busy(btn, false);
        bridgeReview(q, () => loadList(false));
      } catch (e) { busy(btn, false); toast(errMsg(e), true); }
    };
    add(header('Most · ' + NETS[S.net].ticker),
      h('section', { class: 'panel', style: 'margin-top:0' }, h('h2', {}, 'Trasa'), routeBox, destBox),
      h('label', { class: 'f', text: 'Kwota' }), h('div', { class: 'inp-wrap', style: 'position:relative' }, amount, suffix), btn,
      h('p', { class: 'note', text: 'Tylko mosty natywne: USDC przez Circle CCTP (spalenie i wybicie u emitenta) i USDT0 przez oficjalny OFT Tethera na LayerZero. Kwota przechodzi 1:1, bez poślizgu i bez pul płynności. Portfel weryfikuje kontrakty i każdą autoryzację przed podpisem.' }),
      h('section', { class: 'panel' }, h('h2', {}, 'Przelewy', h('a', { onclick: () => loadList(true) }, 'Odśwież')), list));
    call('bridge_routes').then((r) => { routes = r; drawRoutes(); if (!routes.some((x) => x.from === S.net)) routeBox.replaceChildren(h('div', { class: 'empty', text: 'Z sieci ' + NETS[S.net].name + ' nie ma mostu natywnego' })); }).catch((e) => routeBox.replaceChildren(h('div', { class: 'empty', text: errMsg(e) })));
    loadList(true);
  }

  function bridgeReview(q, onDone) {
    const pw = h('input', { class: 'inp', type: 'password', autocomplete: 'off', placeholder: 'Hasło portfela' });
    const btn = h('button', { class: 'pill cta' }, sparkle(), 'Wyślij przez most');
    btn.onclick = async () => {
      if (!pw.value) return pw.focus();
      busy(btn, true, 'Wysyłanie… (może potrwać do minuty)');
      const p = pw.value; wipe(pw);
      try {
        const r = await call('bridge_start', { draftId: q.draft_id, password: p });
        closeSheet();
        toast(r.route.startsWith('usdc') ? 'Wysłano – po atestacji Circle odbierz środki w „Przelewy”' : 'Wysłano – LayerZero dostarczy środki automatycznie');
        if (onDone) onDone();
      } catch (e) { busy(btn, false); toast(errMsg(e), true); }
    };
    pw.onkeydown = (e) => { if (e.key === 'Enter') btn.click(); };
    sheet(h('h2', { class: 'title', text: 'Przelew przez most' }),
      h('section', { class: 'hero' }, h('div', { class: 'cap', text: 'Wysyłasz' }), h('div', { class: 'big tnum', text: q.send }), h('div', { class: 'sub', text: 'Otrzymasz ' + q.receive })),
      h('section', { class: 'panel' }, ...q.lines.map(([k, v]) => kv(k, v, /^(0x|xdc|G[A-Z2-7]{20})/.test(v.split(' · ').pop()) ? '' : 'wrap')), kv('Opłaty', q.fees, 'wrap')),
      h('section', { class: 'panel' }, h('h2', { text: 'Kroki' }), ...q.steps.map((t, i) => h('div', { class: 'kv' }, h('span', { text: String(i + 1) }), h('b', { text: t, style: 'white-space:normal;text-align:left;flex:1;word-break:normal' })))),
      q.warnings.length ? h('div', { class: 'chips' }, ...q.warnings.map((w) => h('span', { class: 'chip warn', style: 'white-space:normal;line-height:1.4' }, icon('alert'), w))) : null,
      h('p', { class: 'note', text: q.eta }),
      h('label', { class: 'f', text: 'Hasło' }), pw, btn,
      h('button', { class: 'pill line block', onclick: closeSheet }, 'Anuluj'));
  }

  function chainReceive() {
    const a = cur();
    const N = NETS[S.net];
    const i = S.info || {};
    const text = i.receive || i.hedera_id || a.address;
    const qr = h('div', { class: 'qr' }, h('span', { class: 'spin dk' }));
    call('qr_svg', { text }).then((svg) => qr.replaceChildren(h('img', { alt: 'Kod QR adresu', src: 'data:image/svg+xml;base64,' + btoa(svg) })))
      .catch((e) => qr.replaceChildren(h('span', { class: 'accent', text: errMsg(e) })));
    const notes = {
      xlm: 'Pierwsza wpłata na nowe konto musi wynosić co najmniej 1 XLM. Tokeny (USDC, VELO, SHX…) wymagają linii zaufania – dodasz ją w „Tokeny”.',
      xrp: 'Pierwsza wpłata aktywuje konto i musi pokryć rezerwę (1 XRP). Tokeny (RLUSD, USDC) wymagają linii zaufania. Tag nie jest potrzebny – to Twoje własne konto.',
      xdc: 'Adres xdc… i 0x… to to samo konto – giełdy zwykle przyjmują xdc…, MetaMask i dAppy 0x…. Tokeny XRC-20 (USDC, FXD, SRX) trafiają na ten sam adres bez dodatkowej aktywacji.',
      iota: 'Adres IOTA (Rebased) zaczyna się od 0x. Monety Move (USDT0 i inne) trafiają na ten sam adres bez aktywacji. Nie wysyłaj tu IOTA z sieci IOTA EVM ani starych adresów iota1… bez migracji.',
      ada: 'To adres bazowy konta (indeks 0). Bastion widzi też środki na kolejnych adresach tej frazy (do 20, jak Yoroi/Eternl). Tokeny natywne trafiają na ten sam adres.',
      hbar: i.hedera_id ? 'Tokeny HTS (USDC, HBARX, SAUCE) wymagają powiązania z kontem – zrobisz to w „Tokeny”. Sufiks po myślniku to suma kontrolna HIP-15.' : 'Konto Hedera jeszcze nie istnieje. Wyślij HBAR na ten alias z portfela obsługującego auto-tworzenie kont (np. HashPack) – sieć utworzy konto 0.0.x.',
    }[S.net];
    add(header('Odbierz · ' + N.ticker), qr,
      h('div', { class: 'addr-box', text }),
      h('button', { class: 'pill dark block', onclick: () => copy(text, 'Skopiowano') }, icon('copy'), 'Kopiuj'),
      h('section', { class: 'panel' },
        kv('Sieć', N.name + ' MainNet'),
        i.evm ? h('div', { class: 'kv' }, h('span', { text: 'Adres 0x (EVM)' }), h('b', { class: 'mono', style: 'cursor:pointer', text: short(i.evm), onclick: () => copy(i.evm, 'Skopiowano adres 0x') })) : null,
        kv('Aktywo główne', N.ticker)),
      h('p', { class: 'note', text: notes }),
      h('p', { class: 'note', text: 'Nie wysyłaj tu środków z innych sieci – przepadną.' }));
  }

  function chainSecurity() {
    const a = cur();
    const N = NETS[S.net];
    const heroBox = h('div', {}, h('section', { class: 'hero' }, h('div', { class: 'center' }, h('span', { class: 'spin' }))));
    const checks = h('div', {}, h('div', { class: 'center' }, h('span', { class: 'spin dk' })));
    const how = {
      xlm: 'Stellar: klucz z frazy (ścieżka rotacji) zostaje dodany jako sygnatariusz, a waga klucza adresu spada do 0. Adres G… się nie zmienia.',
      xrp: 'XRPL: ustawiany jest Regular Key (Ed25519 z tej samej frazy), po czym klucz główny zostaje wyłączony. Adres r… się nie zmienia.',
      hbar: 'Hedera: klucz konta zostaje wymieniony na nowy (Ed25519 z tej samej frazy). Identyfikator 0.0.x się nie zmienia.',
      iota: 'IOTA (Rebased): adres to skrót BLAKE2b klucza Ed25519, więc klucza nie da się wymienić bez zmiany adresu. Gdy sieć doda podpisy postkwantowe, Bastion przeniesie środki na nowy adres. Do tego czasu chronią je sejf, osobna fraza i symulacja każdej transakcji przed wysłaniem.',
      ada: 'Cardano: adres zawiera skróty kluczy płatności i stakingu – wymiana klucza oznacza nowy adres. Gdy Cardano doda podpisy postkwantowe, Bastion przeniesie środki jedną transakcją. Do tego czasu chronią je sejf, osobna fraza i przegląd każdej transakcji dAppa (bilans, kontrakty, collateral, staking, blokada certyfikatów zarządzania).',
      xdc: 'XDC to sieć EVM: adres konta to skrót klucza publicznego, więc klucza nie da się wymienić bez zmiany adresu. Gdy XDC doda podpisy postkwantowe, Bastion przeniesie środki na nowy adres jedną transakcją. Do tego czasu chronią je sejf, osobna fraza i przegląd każdej transakcji dAppa (symulacja, wykrywanie nieograniczonych przyzwoleń, blokada EIP-7702).',
    }[S.net];
    add(header('Ochrona · ' + N.ticker, { noBack: true, right: h('button', { class: 'icon-btn', onclick: lockNow }, icon('lock')) }), netBar(), heroBox,
      h('section', { class: 'panel' }, h('h2', { text: 'Jak to działa' }), h('p', { class: 'note', style: 'margin-top:0', text: how }),
        ['xdc', 'iota', 'ada'].includes(S.net) ? null : h('p', { class: 'note', text: 'Żadna z tych sieci nie weryfikuje jeszcze podpisów postkwantowych. Oddzielenie klucza podpisu od adresu przygotowuje konto: gdy sieć doda taki podpis, wymienisz klucz bez przenoszenia środków i bez zmiany adresu.' })),
      h('section', { class: 'panel' }, h('h2', { text: 'Kryptografia' }),
        kv('Podpis', S.net === 'xdc' ? 'ECDSA secp256k1 (EIP-155/1559)' : S.net === 'ada' ? 'Ed25519 (BIP32-Ed25519, Icarus)' : S.net === 'iota' ? 'Ed25519 (intencja + BLAKE2b)' : a.alg === 'secp' ? (S.net === 'xrp' ? 'secp256k1 (ECDSA)' : 'ECDSA secp256k1') : 'Ed25519'),
        kv('Fraza', 'osobna dla konta, BIP-39'),
        kv('Szyfrowanie sejfu', 'AES-256-GCM-SIV + XChaCha20'),
        kv('KDF hasła', 'Argon2id'),
        kv('Transport', 'TLS 1.3, X25519MLKEM768')),
      h('section', { class: 'panel' }, h('h2', {}, 'Środowisko', h('a', { onclick: () => reset(security) }, 'Sprawdź ponownie')), checks));
    call('chain_info', { id: a.id }).then((i) => {
      S.info = i;
      const p = i.protection || {};
      const head = h('div', { class: 'cap' }, icon(p.state === 'rotated' ? 'shieldCheck' : 'key'), a.label + ' · ' + short(i.hedera_id || a.address));
      if (p.state === 'eoa') {
        heroBox.replaceChildren(h('section', { class: 'hero' }, head, h('div', { class: 'big', text: 'Klucz = adres' }),
          h('div', { class: 'sub', text: (S.net !== 'xdc' ? 'Klucz publiczny staje się jawny w sieci przy pierwszej wysłanej transakcji. ' : p.key_exposed ? 'Konto wysłało już transakcję, więc jego klucz publiczny jest jawny w sieci. ' : 'Konto nie wysłało jeszcze transakcji – klucz publiczny nie jest jawny w sieci. ') + (S.net === 'xdc' ? 'Rotacji klucza w EVM nie ma' : 'Adres to skrót klucza – rotacji nie ma') + '; ochrona = sejf, osobna fraza i kontrola transakcji. Ścieżka: ' + (i.path || '') }),
          h('div', { class: 'row' }, h('span', { class: 'chip ink' }, icon('shieldCheck'), S.net === 'xdc' ? 'Blokada EIP-7702 i wdrożeń' : S.net === 'ada' ? 'Blokada certyfikatów zarządzania' : 'Symulacja przed wysłaniem'))));
      } else if (!i.exists) {
        heroBox.replaceChildren(h('section', { class: 'hero' }, head, h('div', { class: 'big', text: 'Konto nieaktywne' }), h('div', { class: 'sub', text: 'Zasil konto, aby móc oddzielić klucz podpisu.' })));
      } else if (p.state === 'rotated') {
        heroBox.replaceChildren(h('section', { class: 'hero' }, head, h('div', { class: 'big', text: 'Klucz oddzielony' }),
          h('div', { class: 'sub', text: 'Transakcje podpisuje osobny klucz z sejfu Bastion. Adres jest gotowy na wymianę klucza na postkwantowy, gdy ' + N.name + ' go obsłuży.' })));
      } else if (p.state === 'foreign') {
        heroBox.replaceChildren(h('section', { class: 'hero' }, head, h('div', { class: 'big', text: 'Obcy klucz' }), h('div', { class: 'sub', text: 'Konto kontroluje klucz spoza tego portfela.' })));
      } else {
        const btn = h('button', { class: 'pill light', onclick: async (e) => {
          busy(e.currentTarget, true, 'Przygotowanie…');
          try { const d = await call('chain_prepare_rotate', { id: a.id }); d.chain = S.net; go(review, d); } catch (err) { busy(e.currentTarget, false); toast(errMsg(err), true); }
        } }, sparkle(), 'Oddziel klucz podpisu');
        heroBox.replaceChildren(h('section', { class: 'hero' }, head, h('div', { class: 'big', text: p.state === 'partial' ? 'Dokończ rotację' : 'Klucz = adres' }),
          h('div', { class: 'sub', text: 'Dziś transakcje podpisuje klucz, z którego wyliczono adres. Oddziel go – adres zostanie, a klucz podpisu będzie można w przyszłości wymienić.' }),
          p.can_rotate ? h('div', { class: 'row' }, btn) : h('div', { class: 'sub accent', text: p.foreign_signers ? 'Konto ma obcych sygnatariuszy – zmień to w portfelu, który ich dodał.' : '' })));
      }
    }).catch((e) => heroBox.replaceChildren(h('section', { class: 'hero' }, h('div', { class: 'cap', text: a.label }), h('div', { class: 'big', text: N.name }), h('div', { class: 'sub', text: errMsg(e) }))));
    call('security_report').then((r) => {
      checks.replaceChildren(...r.checks.map((c) => h('div', { class: 'check' },
        h('div', { class: 's ' + c.level }, icon(c.level === 'ok' ? 'check' : c.level === 'warn' ? 'alert' : 'info')),
        h('div', {}, h('b', { text: c.name }), h('small', { text: c.detail })))));
    }).catch(() => {});
  }
  chainSecurity.nav = true;

  // ---------- zaufane tokeny (wszystkie sieci) ----------
  function tokensScreen() {
    const net = S.net;
    const N = NETS[net];
    const list = h('div', {}, h('div', { class: 'center' }, h('span', { class: 'spin dk' })));
    const ph = { algo: 'numer ASA, np. 3203964481', xlm: 'KOD-EMITENT, np. VELO-GDM4…', xrp: 'WALUTA.EMITENT, np. USD.rGm7…', hbar: '0.0.N, np. 0.0.834116', xdc: 'adres kontraktu xdc… lub 0x…', iota: '0x…::moduł::NAZWA', ada: 'POLITYKA.NAZWA (hex), np. 279c…a3f.534e454b' }[net];
    const key = h('input', { class: 'inp mono', placeholder: ph, autocomplete: 'off', spellcheck: 'false' });
    const draw = (arr) => list.replaceChildren(...(arr.length ? arr.map((t) => h('div', { class: 'row-item' },
      h('div', { class: 'ic' + (t.verified ? ' dark' : ' or') }, t.verified ? icon('shieldCheck') : icon('alert')),
      h('div', { class: 'tx' }, h('b', { text: t.code + ' · ' + t.name }), h('small', { text: t.key })),
      t.verified ? h('span', { class: 'chip', text: 'zweryfikowany' }) : h('button', { class: 'pill line sm', onclick: async () => { try { draw(await call('token_remove', { chain: net, key: t.key })); } catch (e) { toast(errMsg(e), true); } } }, 'Usuń'))) : [h('div', { class: 'empty', text: 'Brak tokenów' })]));
    call('tokens_list', { chain: net }).then(draw).catch((e) => list.replaceChildren(h('div', { class: 'empty', text: errMsg(e) })));
    const btn = h('button', { class: 'pill dark block' }, 'Sprawdź token');
    btn.onclick = async () => {
      busy(btn, true, 'Sprawdzanie w sieci…');
      try {
        const t = await call('token_lookup', { chain: net, key: key.value.trim() });
        busy(btn, false);
        sheet(h('h2', { class: 'title', text: t.code }),
          kv('Nazwa / domena', t.name), kv('Identyfikator', short(t.key)), kv('Miejsca po przecinku', String(t.decimals)),
          t.verified ? h('div', { class: 'chips' }, h('span', { class: 'chip' }, icon('shieldCheck'), 'Na liście zweryfikowanej')) :
            h('div', { class: 'chips' }, h('span', { class: 'chip warn', style: 'white-space:normal;line-height:1.4' }, icon('alert'), 'Token spoza listy zweryfikowanej. Każdy może wyemitować token o dowolnej nazwie – sprawdź identyfikator u źródła (strona projektu).')),
          h('button', { class: 'pill cta', onclick: async () => { try { draw(await call('token_add', { chain: net, key: t.key })); wipe(key); closeSheet(); toast('Dodano ' + t.code + ' do zaufanych'); } catch (e) { toast(errMsg(e), true); } } }, sparkle(), 'Dodaj do zaufanych'),
          h('button', { class: 'pill line block', onclick: closeSheet }, 'Anuluj'));
      } catch (e) { busy(btn, false); toast(errMsg(e), true); }
    };
    add(header('Tokeny · ' + N.name),
      h('section', { class: 'hero' }, h('div', { class: 'cap' }, icon('coins'), 'Zaufane tokeny'), h('div', { class: 'big', text: N.ticker + ' + tokeny' }),
        h('div', { class: 'sub', text: net === 'algo' ? 'Lista zweryfikowana (USDC, FOLKS, xALGO, USDt) – nazwy są porównywane z danymi w sieci. Dodaj własne ASA po numerze.' : net === 'hbar' ? 'Lista zweryfikowana (USDC, HBARX, SAUCE). Tokeny HTS wymagają powiązania z kontem.' : net === 'xdc' ? 'Lista zweryfikowana (USDC, WXDC, FXD, SRX) – symbol i liczba miejsc są porównywane z kontraktem. Tokeny XRC-20 nie wymagają aktywacji.' : net === 'iota' ? 'Lista zweryfikowana (USDT0). Monety Move nie wymagają aktywacji; dodaj własne po pełnym typie monety.' : net === 'ada' ? 'Lista zweryfikowana (SNEK, DJED, iUSD, USDM). Tokeny natywne nie wymagają aktywacji; dodaj własne po polityce i nazwie (hex).' : 'Lista zweryfikowana (' + (net === 'xlm' ? 'USDC, VELO, SHX, AQUA' : 'RLUSD, USDC') + '). Tokeny wymagają linii zaufania do emitenta.' })),
      h('section', { class: 'panel' }, h('h2', { text: 'Lista' }), list),
      h('label', { class: 'f', text: 'Dodaj własny token' }), key, btn,
      h('p', { class: 'note', text: 'Token trafia na listę dopiero po sprawdzeniu, że istnieje w sieci ' + N.name + '. Własne tokeny zawsze mają oznaczenie „własny”.' }));
  }

  // ---------- szybkie odblokowanie ----------
  function pinPad(onDone, opts = {}) {
    let v = '';
    const dots = h('div', { style: 'display:flex;gap:14px;justify-content:center;margin:22px 0 18px' });
    const draw = () => dots.replaceChildren(...Array.from({ length: 6 }, (_, i) => h('i', { style: `width:14px;height:14px;border-radius:50%;display:block;${i < v.length ? 'background:var(--ink-900)' : 'border:1.5px solid var(--gray-400)'}` })));
    draw();
    const press = (k) => {
      if (k === 'del') v = v.slice(0, -1);
      else if (v.length < 6) v += k;
      draw();
      if (v.length === 6) { const x = v; v = ''; setTimeout(draw, 150); onDone(x); }
    };
    const key = (k, content) => h('button', { class: 'tile', style: 'height:56px;justify-content:center;align-items:center;font:600 20px var(--font);background:var(--gray-100)', onclick: () => (k === 'bio' ? opts.onBio && opts.onBio() : press(k)) }, content);
    const grid = h('div', { style: 'display:grid;grid-template-columns:repeat(3,1fr);gap:10px' },
      ...'123456789'.split('').map((d) => key(d, d)),
      opts.onBio ? key('bio', icon('finger')) : h('span', {}), key('0', '0'), key('del', icon('del')));
    return h('div', {}, dots, grid);
  }

  async function unlockQuick(q) {
    const msg = h('div', { class: 'field-msg bad', style: 'text-align:center' });
    const doBio = async () => {
      try { S.accounts = await call('unlock_bio'); afterUnlock(); } catch (e) { const m = errMsg(e); msg.textContent = m === 'Anulowano' ? '' : m; }
    };
    const pad = pinPad(async (pin) => {
      msg.textContent = 'Sprawdzanie…';
      msg.className = 'field-msg muted';
      try { S.accounts = await call('unlock_pin', { pin }); afterUnlock(); } catch (e) { msg.className = 'field-msg bad'; msg.textContent = errMsg(e); }
    }, { onBio: q.bio ? doBio : null });
    add(h('div', { class: 'welcome' },
      h('div', {},
        h('div', { class: 'logo' }, logoSvg()),
        h('h2', { class: 'title', text: 'Odblokuj portfel' }),
        h('p', { class: 'lead', text: q.pin ? 'Wpisz PIN' + (q.bio ? ' albo użyj odcisku palca' : '') + '. Do podpisu transakcji potrzebne będzie hasło.' : 'Użyj odcisku palca.' }),
        q.pin ? pad : h('button', { class: 'pill cta', onclick: doBio }, icon('finger'), 'Odcisk palca'), msg),
      h('button', { class: 'pill line block', onclick: () => { S.forcePassword = true; reset(unlockScreen); } }, 'Użyj hasła')));
    if (q.bio) setTimeout(doBio, 300);
  }
  function afterUnlock() {
    S.status.unlocked = true;
    fixCur();
    S.tab = 'wallet';
    reset(home);
  }

  function quickPanel() {
    const box = h('div', {}, h('div', { class: 'center' }, h('span', { class: 'spin dk' })));
    const draw = async () => {
      let q;
      try { q = await call('quick_status'); } catch (_) { return; }
      if (!q.available) { box.replaceChildren(h('p', { class: 'note', style: 'margin:0', text: 'PIN i odcisk palca działają na Androidzie (sprzętowy Keystore). Na Linuksie portfel odblokowujesz hasłem.' })); return; }
      box.replaceChildren(
        h('div', { class: 'row-item' }, h('div', { class: 'ic' + (q.pin ? ' dark' : '') }, icon('key')),
          h('div', { class: 'tx' }, h('b', { text: 'PIN 6 cyfr' }), h('small', { text: q.pin ? `Włączony · limit 5 prób` : 'Wyłączony' })),
          h('button', { class: 'pill sm ' + (q.pin ? 'line' : 'dark'), onclick: async () => {
            if (q.pin) { await call('quick_remove_pin'); draw(); return; }
            const p = await promptPassword('Włącz PIN', 'PIN odblokowuje portfel (widok kont). Podpis transakcji nadal wymaga hasła.', 'Dalej');
            if (!p) return;
            let first = null;
            const msg = h('div', { class: 'field-msg bad', style: 'text-align:center' });
            const title = h('p', { class: 'lead', style: 'text-align:center', text: 'Wpisz nowy PIN' });
            sheet(h('h2', { class: 'title', text: 'Nowy PIN' }), title, pinPad(async (pin) => {
              if (!first) { first = pin; title.textContent = 'Powtórz PIN'; msg.textContent = ''; return; }
              if (pin !== first) { first = null; title.textContent = 'Wpisz nowy PIN'; msg.textContent = 'PIN-y się różnią'; return; }
              msg.className = 'field-msg muted'; msg.textContent = 'Zapisywanie…';
              try { await call('quick_set_pin', { password: p, pin }); closeSheet(); toast('PIN włączony'); draw(); } catch (e) { first = null; title.textContent = 'Wpisz nowy PIN'; msg.className = 'field-msg bad'; msg.textContent = errMsg(e); }
            }), msg);
          } }, q.pin ? 'Wyłącz' : 'Włącz')),
        h('div', { class: 'row-item' }, h('div', { class: 'ic' + (q.bio ? ' dark' : '') }, icon('finger')),
          h('div', { class: 'tx' }, h('b', { text: 'Odcisk palca' }), h('small', { text: !q.bio_hw ? 'Brak biometrii klasy STRONG' : q.bio ? 'Włączony' : 'Wyłączony' })),
          q.bio_hw || q.bio ? h('button', { class: 'pill sm ' + (q.bio ? 'line' : 'dark'), onclick: async () => {
            if (q.bio) { await call('quick_remove_bio'); draw(); return; }
            const p = await promptPassword('Włącz odcisk palca', 'Odcisk odblokowuje portfel (widok kont). Podpis transakcji nadal wymaga hasła.', 'Dalej');
            if (!p) return;
            try { await call('quick_set_bio', { password: p }); toast('Odcisk palca włączony'); draw(); } catch (e) { toast(errMsg(e), true); }
          } }, q.bio ? 'Wyłącz' : 'Włącz') : null),
        h('p', { class: 'note', text: 'Po 5 błędnych PIN-ach PIN jest kasowany. Dodanie nowego odcisku w telefonie wyłącza odblokowanie odciskiem.' }));
    };
    draw();
    return box;
  }

  // ---------- import: wybór typu konta dla frazy 25 słów ----------
  async function chooseVariant(phrase) {
    const words = phrase.trim().split(/\s+/).filter(Boolean);
    if (words.length !== 25) return null;
    const pv = await call('import_preview', { phrase });
    return new Promise((resolve) => {
      const opt = (variant, title, a, note) => h('div', { class: 'opt', onclick: () => { closeSheet(); resolve(variant); } },
        h('span', { class: 'radio' }), h('div', { class: 'nm' }, h('b', { text: title }), h('small', { text: short(a.address) + (note ? ' · ' + note : '') })),
        h('div', { class: 'val tnum', text: a.algo != null ? a.algo + ' ALGO' : 'puste' }));
      sheet(h('h2', { class: 'title', text: 'Które konto?' }),
        h('p', { class: 'lead', text: 'Fraza 25 słów daje dwa adresy: klasyczny (Ed25519, jak w starszych portfelach) i natywny Falcon (Algorand v5, jak w Pera).' }),
        h('section', { class: 'panel' },
          opt('ed25519', 'Klasyczne konto', pv.ed, pv.ed.auth ? 'przekluczone' : ''),
          opt('pq', 'Natywne konto Falcon', pv.pq, '')),
        h('button', { class: 'pill line block', onclick: () => { closeSheet(); resolve(undefined); } }, 'Anuluj'));
    });
  }

  // ---------- start ----------
  function render() {
    if (!S.status.has_vault) return reset(welcome);
    if (!S.status.unlocked) {
      return invoke('quick_status').then((q) => { S.quick = q; reset(unlockScreen); }).catch(() => reset(unlockScreen));
    }
    S.tab = 'wallet';
    reset(home);
  }

  // auto-blokada po 60 s w tle (rdzeń dodatkowo blokuje po 5 min bezczynności)
  let hiddenAt = 0;
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) hiddenAt = Date.now();
    else if (hiddenAt && Date.now() - hiddenAt > 60000 && S.status && S.status.unlocked) lockNow();
  });
  document.addEventListener('contextmenu', (e) => { if (!e.target.closest('input,textarea')) e.preventDefault(); });
  document.addEventListener('dragover', (e) => e.preventDefault());
  document.addEventListener('drop', (e) => e.preventDefault());

  invoke('status').then((s) => {
    S.status = s;
    if (s.unlocked) return call('accounts').then((a) => { S.accounts = a; fixCur(); render(); });
    render();
  }).catch((e) => app.replaceChildren(h('div', { class: 'empty', text: 'Błąd startu: ' + errMsg(e) })));
})();

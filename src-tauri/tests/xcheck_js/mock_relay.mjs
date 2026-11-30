// Minimalny relay WalletConnect (irn_*) do testów integracyjnych – NIE do produkcji.
import { WebSocketServer } from 'ws'; // ws@8
const wss = new WebSocketServer({ port: 8787 });
const subs = new Map(); // topic -> Set<ws>
const store = new Map(); // topic -> [{message, tag, publishedAt}]
const sub = (ws, t) => { if (!subs.has(t)) subs.set(t, new Set()); subs.get(t).add(ws); };
const deliver = (topic, msg, except) => {
  for (const ws of subs.get(topic) || []) if (ws !== except && ws.readyState === 1)
    ws.send(JSON.stringify({ id: Date.now() * 1000 + Math.floor(Math.random() * 1000), jsonrpc: '2.0', method: 'irn_subscription',
      params: { id: 'sub-' + topic.slice(0, 8), data: { topic, message: msg.message, publishedAt: msg.publishedAt, tag: msg.tag } } }));
};
const put = (topic, message, tag, from) => {
  const m = { message, tag, publishedAt: Date.now() };
  if (!store.has(topic)) store.set(topic, []);
  store.get(topic).push(m);
  console.log('publish', tag, topic.slice(0, 8));
  deliver(topic, m, from);
};
wss.on('connection', (ws, req) => {
  console.log('connect', (req.url || '').slice(0, 60));
  ws.on('message', (raw) => {
    const r = JSON.parse(raw.toString());
    if (process.env.RELAY_DEBUG) console.log('<-', r.method || 'result', JSON.stringify(r.params || r.result || '').slice(0, 120));
    if (!r.method) return; // potwierdzenia
    const ok = (result) => ws.send(JSON.stringify({ id: r.id, jsonrpc: '2.0', result }));
    const p = r.params || {};
    switch (r.method) {
      case 'irn_subscribe':
        if (!subs.has(p.topic)) subs.set(p.topic, new Set());
        subs.get(p.topic).add(ws); ok('sub-' + p.topic.slice(0, 8));
        for (const m of store.get(p.topic) || []) deliver(p.topic, m);
        break;
      case 'irn_batchSubscribe':
        for (const s of p.topics || []) { if (!subs.has(s)) subs.set(s, new Set()); subs.get(s).add(ws); }
        ok((p.topics || []).map((t) => 'sub-' + t.slice(0, 8))); break;
      case 'irn_batchFetchMessages':
        ok({ messages: (p.topics || []).flatMap((t) => (store.get(t) || []).map((m) => ({ topic: t, ...m }))), hasMore: false }); break;
      case 'irn_publish': put(p.topic, p.message, p.tag, ws); ok(true); break;
      // nowy SDK: relay sam subskrybuje nadawcę na temat parowania
      case 'wc_proposeSession': sub(ws, p.pairingTopic); put(p.pairingTopic, p.sessionProposal, 1100, ws); ok(true); break;
      case 'wc_approveSession': sub(ws, p.sessionTopic);
        put(p.pairingTopic, p.sessionProposalResponse, 1101, ws); put(p.sessionTopic, p.sessionSettlementRequest, 1102, ws); ok(true); break;
      case 'irn_unsubscribe': case 'irn_batchUnsubscribe': ok(true); break;
      default: console.log('unknown', r.method); ok(true);
    }
  });
});
console.log('mock relay ws://127.0.0.1:8787');

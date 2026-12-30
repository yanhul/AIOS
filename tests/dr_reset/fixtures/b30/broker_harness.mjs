// B30 fixture bridge: runs the ACTUAL pinned B29 broker (startCloudflareBroker)
// with a fake UpstreamFetch. The fake counts every call at the wire boundary in
// an independent append-only file. The broker's B3 evidence gate calls back to
// the AIOS Kernel through stdin/stdout JSON lines. No network, no model.
import { register } from 'node:module';
import { appendFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { createInterface } from 'node:readline';
import http from 'node:http';
register(new URL('./ts_loader.mjs', import.meta.url));
const [brokerPath, wirePath] = process.argv.slice(2);
const { startCloudflareBroker } = await import(brokerPath);
const queue = []; let waiter = null;
createInterface({ input: process.stdin }).on('line', (l) => {
  const v = JSON.parse(l);
  if (waiter) { const w = waiter; waiter = null; w(v); } else queue.push(v);
});
const next = () => new Promise((r) => (queue.length ? r(queue.shift()) : (waiter = r)));
const out = (o) => process.stdout.write(JSON.stringify(o) + '\n');
const sha = (b) => createHash('sha256').update(b).digest('hex');
const scenario = await next();
let broker; let gates = 0; let wire = 0;
const gate = async () => {
  gates++;
  out({ gate: gates });
  const reply = await next();
  if (reply.latch) broker.latch(reply.latch); // STOP injected while the gate awaits
  if (!reply.ok) throw new Error(reply.reason || 'AIOS gate HOLD');
};
const fetchFake = async (url, init) => {
  wire++;
  appendFileSync(wirePath, JSON.stringify({ n: wire, url, method: init.method, redirect: init.redirect,
    auth_is_fixture_token: init.headers.authorization === `Bearer ${scenario.credential}`, sha256: sha(init.body) }) + '\n');
  const r = scenario.upstream[wire - 1] ?? { status: 500, body: '{}' };
  if (r.hang) return new Promise((_, reject) => init.signal.addEventListener('abort', () => reject(new Error('aborted'))));
  const enc = new TextEncoder();
  const chunks = (r.chunks ?? [r.body ?? '']).map((c) => enc.encode(c));
  const body = new ReadableStream({ start(c) { for (const x of chunks) c.enqueue(x); if (r.reset) c.error(new Error('reset')); else c.close(); } });
  return { status: r.status, headers: new Headers({ 'content-type': r.contentType ?? 'application/json' }), body, redirected: !!r.redirected, url: r.url ?? url };
};
broker = await startCloudflareBroker({ endpoint: scenario.endpoint, model: scenario.model, credential: scenario.credential,
  requestTimeoutMs: scenario.requestTimeoutMs, maxRequestBytes: 1 << 20, maxResponseBytes: 1 << 20, gate, fetch: fetchFake,
  onReceipt: (r) => out({ receipt: r }) }); // receipts as they happen (B29 B7)
out({ ready: true, url: broker.url, port: broker.port, capability: broker.capability });
await next(); // go, after the AIOS side checked the native environment
const post = (body) => new Promise((resolve) => {
  const req = http.request({ host: '127.0.0.1', port: broker.port, path: '/v1/chat/completions', method: 'POST',
    headers: { host: `127.0.0.1:${broker.port}`, authorization: `Bearer ${broker.capability}`, 'content-type': 'application/json' } }, (res) => {
    const parts = []; res.on('data', (d) => parts.push(d)); res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(parts).toString() }));
  });
  req.on('error', () => resolve({ status: 0, body: '' }));
  req.end(body);
});
for (const [i, r] of scenario.requests.entries()) {
  const res = await post(typeof r === 'string' ? r : JSON.stringify(r));
  out({ client: i, status: res.status });
}
out({ done: true, receipts: broker.receipts(), upstreamCalls: broker.upstreamCalls(), stopped: broker.stopped(), wire });
await broker.close();
process.exit(0);

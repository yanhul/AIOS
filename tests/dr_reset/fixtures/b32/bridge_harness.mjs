// B32 fixture: the ACTUAL pinned Timon B31 code (6df0fe0) — openProtectedLane + unixSocketTransport
// (cloudflare-bridge.ts) feeding startCloudflareBroker (cloudflare-workers-ai-broker.ts) — talks to the
// ACTUAL AIOS receiver over its Unix socket. Only UpstreamFetch is fake: every call at the wire boundary is
// appended to an independent file. No network, no model, no credential, no cost. Fixture clock only.
import { register } from 'node:module';
import { appendFileSync, readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import http from 'node:http';
register(new URL('./ts_loader.mjs', import.meta.url));
const cfg = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const src = `${cfg.timon}/orchestrator/src/`;
const bridge = await import(`${src}cloudflare-bridge.ts`);
const { startCloudflareBroker } = await import(`${src}cloudflare-workers-ai-broker.ts`);
const out = (o) => process.stdout.write(`${JSON.stringify(o)}\n`);
const sha = (b) => createHash('sha256').update(b).digest('hex');
const now = () => cfg.clock.base + (Date.now() - cfg.clock.epoch);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const recover = () => {
  try {
    return bridge.recoverLaneFromProfile({ profilePath: cfg.profile, uid: process.getuid(), trustedOwners: cfg.trustedOwners,
      vouchedAuthorities: cfg.vouched, journalDir: cfg.journalDir, fenceProfilePath: cfg.fenceProfile });
  } catch (e) { return { error: String(e.message) }; }
};
if (cfg.mode === 'recover') { out({ recovery: recover() }); process.exit(0); }
let wire = 0;
const fetchFake = async (url, init) => {
  wire++;
  appendFileSync(cfg.wire, `${JSON.stringify({ n: wire, url, method: init.method, redirect: init.redirect,
    auth_is_fixture_token: init.headers.authorization === `Bearer ${cfg.credential}`, sha256: sha(init.body), bytes: init.body.length })}\n`);
  const r = cfg.upstream[wire - 1] ?? { status: 500, body: '{}' };
  if (r.hang) return new Promise((_, reject) => init.signal.addEventListener('abort', () => reject(new Error('aborted'))));
  const enc = new TextEncoder();
  const chunks = (r.chunks ?? [r.body ?? '']).map((c) => enc.encode(c));
  const body = new ReadableStream({ start(c) { for (const x of chunks) c.enqueue(x); if (r.reset) c.error(new Error('reset')); else c.close(); } });
  return { status: r.status, headers: new Headers({ 'content-type': r.contentType ?? 'application/json' }), body, redirected: !!r.redirected, url: r.url ?? url };
};
const ac = new AbortController();
let lane;
try {
  lane = await bridge.openProtectedLane({ profilePath: cfg.profile, trustedOwners: cfg.trustedOwners, vouchedAuthorities: cfg.vouched,
    journalDir: cfg.journalDir, uid: process.getuid(), now, launch: { agent: cfg.agent, mission: cfg.mission, fenceProfileSha256: cfg.fenceSha },
    route: { model: cfg.model, bindingSha256: cfg.bindingSha }, signal: ac.signal, ...(cfg.sameUid ? { sameUidAuthority: 'TEST-ONLY-fixture' } : {}) });
} catch (e) {
  out({ done: true, lane_error: String(e.message), wire, upstreamCalls: 0, receipts: [], states: [], recovery: recover() });
  process.exit(0);
}
out({ lane: { session: lane.session, maxSends: lane.maxSends } });
const broker = await startCloudflareBroker({ endpoint: cfg.endpoint, model: cfg.model, credential: cfg.credential,
  requestTimeoutMs: cfg.requestTimeoutMs, maxRequestBytes: 1 << 20, maxResponseBytes: 1 << 20,
  // Timon's own B3 gate is not under test here; the AIOS receiver's evidence gate is (cf-send-admit v2).
  gate: async () => undefined, fetch: fetchFake, lane, onReceipt: (r) => out({ receipt: r }) });
out({ ready: true, port: broker.port });
const post = (body) => new Promise((resolve) => {
  const req = http.request({ host: '127.0.0.1', port: broker.port, path: '/v1/chat/completions', method: 'POST',
    headers: { host: `127.0.0.1:${broker.port}`, authorization: `Bearer ${broker.capability}`, 'content-type': 'application/json' } }, (res) => {
    const parts = []; res.on('data', (d) => parts.push(d)); res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(parts).toString() }));
  });
  req.on('error', () => resolve({ status: 0, body: '' }));
  req.end(body);
});
for (const [i, r] of cfg.requests.entries()) {
  const res = await post(typeof r === 'string' ? r : JSON.stringify(r));
  out({ client: i, status: res.status });
}
await broker.close();
// Records the broker fires without awaiting (not-dispatched / terminal) finish before the lane closes.
for (let i = 0; i < 40 && lane.states().some((s) => s.state === 'ADMITTED' || s.state === 'DISPATCHED' || s.state === 'ADMISSION_UNKNOWN'); i++) await sleep(25);
const states = lane.states(); const problem = lane.problem();
lane.close();
out({ done: true, receipts: broker.receipts(), upstreamCalls: broker.upstreamCalls(), stopped: broker.stopped(), wire, states, problem, recovery: recover() });
process.exit(0);

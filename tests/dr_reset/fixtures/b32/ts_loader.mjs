// Fixture-only resolve hook: the pinned B31 sources (Timon 6df0fe0) import siblings as `./x.js`
// (tsc convention). Map to the `.ts` source so Node 22 type transform can load
// the exact pinned bytes. No dependency is installed or fetched.
export async function resolve(spec, ctx, next) {
  if ((spec.startsWith('./') || spec.startsWith('../')) && spec.endsWith('.js')) {
    try { return await next(spec.slice(0, -3) + '.ts', ctx); } catch { /* fall through */ }
  }
  return next(spec, ctx);
}

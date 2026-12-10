// End-to-end check against a RUNNING backend, using the exact client code the React app ships.
// Usage: (backend running on :8080)  npm run e2e
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { createSecureClient, IntegrityError, KeyExchangeError } from '../src/security/secureClient.js';

const BASE = process.env.API_URL || 'http://localhost:8080';
const keyFile = resolve(process.env.BACKEND_DIR || '../b2b-secure-api', '.secrets/signing-public-key.txt');
const signingKey = readFileSync(keyFile, 'utf8').trim();

let failures = 0;
async function check(name, fn) {
  try {
    await fn();
    console.log(`  PASS  ${name}`);
  } catch (e) {
    failures++;
    console.log(`  FAIL  ${name}\n        ${e.stack?.split('\n').slice(0, 2).join('\n        ')}`);
  }
}
function assert(cond, msg) {
  if (!cond) throw new Error(msg);
}
async function expectStatus(promise, status) {
  try {
    await promise;
  } catch (e) {
    assert(e.response?.status === status, `expected ${status}, got ${e.response?.status ?? e.name}`);
    return e.response;
  }
  throw new Error(`expected ${status}, got success`);
}

function session(trustedSigningKeys = [signingKey]) {
  let token = null;
  const wire = [];
  const c = createSecureClient({ baseURL: BASE, trustedSigningKeys, getAccessToken: () => token, onTrace: (t) => wire.push(t) });
  return {
    ...c,
    wire,
    async login(username, password) {
      const { data } = await c.api.post('/auth/login', { username, password }, { skipEncryption: true });
      token = data.accessToken;
      return data;
    },
  };
}

console.log(`E2E against ${BASE}`);

const alice = session();
await check('login alice', async () => {
  const data = await alice.login('alice', 'alice-pass-1');
  assert(data.user.merchantId === 'M-100', 'merchant id');
});
await check('profile is encrypted on the wire and decrypts in the client', async () => {
  const { data } = await alice.api.get('/api/merchant/profile');
  assert(data.merchantId === 'M-100', 'merchant');
  assert(/^\*+7812$/.test(data.settlementAccount), 'masked account');
  const last = alice.wire.at(-1);
  assert(last.type === 'response' && !last.ciphertext.includes('Acme'), 'ciphertext on the wire');
  assert(alice.wire.some((w) => w.type === 'handshake'), 'handshake happened');
});
await check('transactions are scoped to the merchant', async () => {
  const { data } = await alice.api.get('/api/merchant/transactions');
  assert(data.length === 3 && data.every((t) => t.id.startsWith('T-1')), 'only T-1xxx');
});
await check('refund with idempotency key: retry returns the same refund', async () => {
  const key = crypto.randomUUID();
  const body = { amount: 1.5, reason: 'e2e' };
  const first = await alice.api.post('/api/merchant/transactions/T-1003/refunds', body, { headers: { 'Idempotency-Key': key } });
  const again = await alice.api.post('/api/merchant/transactions/T-1003/refunds', body, { headers: { 'Idempotency-Key': key } });
  assert(first.status === 201 && again.status === 200, `statuses ${first.status}/${again.status}`);
  assert(first.data.refundId === again.data.refundId, 'same refund id');
});
await check("cannot refund another merchant's transaction (404)", async () => {
  await expectStatus(alice.api.post('/api/merchant/transactions/T-2001/refunds', { amount: 1, reason: 'x' },
    { headers: { 'Idempotency-Key': crypto.randomUUID() } }), 404);
});
await check('merchant cannot call the admin API (403)', async () => {
  await expectStatus(alice.api.get('/api/admin/merchants'), 403);
});
await check('a flipped ciphertext bit is detected', async () => {
  try {
    await alice.api.get('/api/merchant/profile', { debugTamper: true });
    throw new Error('expected IntegrityError');
  } catch (e) {
    assert(e instanceof IntegrityError, `got ${e.name}`);
  }
});
await check('expired/unknown key: GET re-handshakes and retries transparently', async () => {
  const before = alice.wire.filter((w) => w.type === 'handshake').length;
  alice.clearSession();
  const { data } = await alice.api.get('/api/merchant/profile');
  assert(data.merchantId === 'M-100', 'data after re-handshake');
  assert(alice.wire.filter((w) => w.type === 'handshake').length === before + 1, 'one new handshake');
});

const admin = session();
await check('admin sees all merchants', async () => {
  await admin.login('admin', 'admin-pass-1');
  const { data } = await admin.api.get('/api/admin/merchants');
  assert(data.length === 2, 'two merchants');
});
await check('admin cannot call merchant self-service (403)', async () => {
  await expectStatus(admin.api.get('/api/merchant/profile'), 403);
});

await check('a server signing key that is not trusted is refused', async () => {
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const other = Buffer.from(await crypto.subtle.exportKey('spki', pair.publicKey)).toString('base64');
  const mallory = session([other]);
  await mallory.login('bob', 'bob-pass-1');
  try {
    await mallory.api.get('/api/merchant/profile');
    throw new Error('expected KeyExchangeError');
  } catch (e) {
    assert(e instanceof KeyExchangeError, `got ${e.name}`);
  }
});

await check('logout revokes the token', async () => {
  await alice.api.post('/auth/logout', null, { skipEncryption: true });
  await expectStatus(alice.api.get('/auth/me', { skipEncryption: true }), 401);
});

console.log(failures ? `\n${failures} check(s) failed` : '\nAll checks passed');
process.exit(failures ? 1 : 0);

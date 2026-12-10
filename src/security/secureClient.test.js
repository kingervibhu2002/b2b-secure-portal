import { beforeEach, describe, expect, it } from 'vitest';
import { b64decode, b64encode, createSecureClient, DowngradeError, IntegrityError, KeyExchangeError } from './secureClient';

// A fake server, written with WebCrypto, that follows the same protocol as the Spring Boot backend.
const enc = new TextEncoder();
const signingAlg = { name: 'ECDSA', namedCurve: 'P-256' };

async function newSigningKey() {
  const pair = await crypto.subtle.generateKey(signingAlg, true, ['sign', 'verify']);
  const spki = b64encode(new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey)));
  return { privateKey: pair.privateKey, spki };
}

function fakeServer({ signingKey, mode = 'ok' }) {
  const keys = new Map(); // "sid|kid" -> AES key
  const calls = [];
  let n = 0;

  const reply = (config, status, data, headers = {}) => {
    const res = { data, status, statusText: String(status), headers, config, request: {} };
    if (status >= 400) {
      const err = new Error(`Request failed with status ${status}`);
      err.config = config;
      err.response = res;
      return Promise.reject(err);
    }
    return Promise.resolve(res);
  };

  const adapter = async (config) => {
    calls.push({ method: config.method, url: config.url, kid: config.headers.get('X-Key-Id') });
    if (config.url === '/session/key') {
      const sid = 'sid-1';
      const kid = `kid-${++n}`;
      const clientPub = b64decode(JSON.parse(config.data).publicKey);
      const server = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
      const peer = await crypto.subtle.importKey('spki', clientPub, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
      const bits = await crypto.subtle.deriveBits({ name: 'ECDH', public: peer }, server.privateKey, 256);
      const label = enc.encode(`${sid}|${kid}`);
      const hkdf = await crypto.subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
      keys.set(`${sid}|${kid}`, await crypto.subtle.deriveKey(
        { name: 'HKDF', hash: 'SHA-256', salt: label, info: enc.encode('b2b-response-v1') },
        hkdf, { name: 'AES-GCM', length: 256 }, false, ['encrypt']));
      const serverPub = new Uint8Array(await crypto.subtle.exportKey('spki', server.publicKey));
      const signed = new Uint8Array([...clientPub, ...serverPub, ...label]);
      const sig = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, signingKey.privateKey, signed));
      return reply(config, 200, { sid, kid, publicKey: b64encode(serverPub), signature: b64encode(sig), expiresIn: 900 });
    }

    const kid = config.headers.get('X-Key-Id');
    const rid = config.headers.get('X-Request-Id');
    const key = keys.get(`sid-1|${kid}`);
    if (!key || mode === 'expire-once') {
      if (mode === 'expire-once') mode = 'ok';
      keys.delete(`sid-1|${kid}`);
      return reply(config, 401, { code: 'KEY_REQUIRED' });
    }
    const body = { path: config.url, secret: 'only-for-the-key-holder' };
    if (mode === 'plaintext') return reply(config, 200, body);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const aad = mode === 'wrong-aad' ? `sid-1|${kid}|other` : `sid-1|${kid}|${rid}`;
    const sealed = new Uint8Array(await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: enc.encode(aad) }, key, enc.encode(JSON.stringify(body))));
    return reply(config, 200, { data: b64encode(sealed) }, { 'enc-iv': b64encode(iv) });
  };

  return { adapter, calls, setMode: (m) => { mode = m; } };
}

describe('secureClient', () => {
  let signingKey;
  beforeEach(async () => {
    signingKey = await newSigningKey();
  });

  const client = (server, overrides = {}) =>
    createSecureClient({ trustedSigningKeys: [signingKey.spki], getAccessToken: () => 'token', adapter: server.adapter, ...overrides });

  it('handshakes once and decrypts responses', async () => {
    const server = fakeServer({ signingKey });
    const c = client(server);
    const [a, b] = await Promise.all([c.api.get('/api/a'), c.api.get('/api/b')]);
    expect(a.data).toEqual({ path: '/api/a', secret: 'only-for-the-key-holder' });
    expect(b.data.path).toBe('/api/b');
    expect(server.calls.filter((x) => x.url === '/session/key')).toHaveLength(1); // parallel calls share one handshake
  });

  it('rejects a handshake signed by an untrusted key (man in the middle)', async () => {
    const server = fakeServer({ signingKey: await newSigningKey() });
    await expect(client(server).api.get('/api/a')).rejects.toBeInstanceOf(KeyExchangeError);
  });

  it('accepts any key on the trusted list (rotation)', async () => {
    const next = await newSigningKey();
    const server = fakeServer({ signingKey: next });
    const c = client(server, { trustedSigningKeys: [signingKey.spki, next.spki] });
    expect((await c.api.get('/api/a')).data.path).toBe('/api/a');
  });

  it('refuses a plaintext answer on a protected route (downgrade)', async () => {
    const server = fakeServer({ signingKey, mode: 'plaintext' });
    await expect(client(server).api.get('/api/a')).rejects.toBeInstanceOf(DowngradeError);
  });

  it('detects a response bound to another request (AAD mismatch)', async () => {
    const server = fakeServer({ signingKey, mode: 'wrong-aad' });
    await expect(client(server).api.get('/api/a')).rejects.toBeInstanceOf(IntegrityError);
  });

  it('detects a flipped ciphertext bit', async () => {
    const server = fakeServer({ signingKey });
    await expect(client(server).api.get('/api/a', { debugTamper: true })).rejects.toBeInstanceOf(IntegrityError);
  });

  it('re-handshakes and retries a GET once when the key has expired', async () => {
    const server = fakeServer({ signingKey });
    const c = client(server);
    await c.api.get('/api/a');
    server.setMode('expire-once');
    const res = await c.api.get('/api/b');
    expect(res.data.path).toBe('/api/b');
    expect(server.calls.filter((x) => x.url === '/session/key')).toHaveLength(2);
  });

  it('does not retry a write when the key has expired, but the next attempt works', async () => {
    const server = fakeServer({ signingKey });
    const c = client(server);
    await c.api.get('/api/a');
    server.setMode('expire-once');
    await expect(c.api.post('/api/refund', {})).rejects.toMatchObject({ response: { status: 401 } });
    expect(server.calls.filter((x) => x.url === '/api/refund')).toHaveLength(1);
    expect((await c.api.post('/api/refund', {})).data.path).toBe('/api/refund');
  });

  it('refuses to start without trusted keys', () => {
    expect(() => createSecureClient({ trustedSigningKeys: [], getAccessToken: () => null })).toThrow();
  });
});

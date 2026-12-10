// Per-session encrypted API client.
//
// After login, the browser and the server run one ECDH handshake per tab. Both sides derive the same AES-256 key
// with HKDF; the key is never sent and never written in any file. The server signs the handshake with its long-term
// key, and we accept the exchange only if that signature checks out against a public key we ship (safe to ship).
//
// Every protected response is AES-GCM encrypted with a fresh IV, and authenticated with AAD = "sid|kid|requestId",
// so a captured response cannot be replayed onto another request.
//
// Plain JavaScript with WebCrypto and axios only, so the same file runs in the browser, in Vitest and in Node.

import axios from 'axios';

const enc = new TextEncoder();
const dec = new TextDecoder();
const HKDF_INFO = 'b2b-response-v1';
/** Start a new handshake a little before the server-side key expires, instead of waiting for a 401. */
const RENEW_BEFORE_MS = 30_000;

export class KeyExchangeError extends Error {
  name = 'KeyExchangeError';
}
export class DowngradeError extends Error {
  name = 'DowngradeError';
}
export class IntegrityError extends Error {
  name = 'IntegrityError';
}

export const b64decode = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
export function b64encode(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}
function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

/**
 * @param {object} options
 * @param {string}   [options.baseURL]            API origin; '' = same origin (Vite proxy in dev)
 * @param {string[]} options.trustedSigningKeys   base64 SPKI P-256 public keys; more than one allows key rotation
 * @param {() => string|null} options.getAccessToken  returns the in-memory JWT
 * @param {() => void} [options.onUnauthorized]   token rejected (expired or logged out elsewhere)
 * @param {(event: object) => void} [options.onTrace]  observability hook for the UI's wire inspector
 * @param {Function} [options.adapter]            axios adapter override, for tests
 */
export function createSecureClient({
  baseURL = '',
  trustedSigningKeys,
  getAccessToken,
  onUnauthorized = () => {},
  onTrace = () => {},
  adapter,
}) {
  if (!trustedSigningKeys?.length) {
    throw new Error('No trusted signing public keys configured');
  }

  const api = axios.create({ baseURL, ...(adapter ? { adapter } : {}) });

  let session = null; // { sid, kid, key, expiresAt } in memory only, never in any storage
  let pending = null; // parallel calls share one handshake
  let generation = 0; // bumped by clearSession, so a handshake racing a logout is discarded

  let verifyKeys = null;
  const trustedKeys = () =>
    (verifyKeys ??= Promise.all(
      trustedSigningKeys.map((k) =>
        crypto.subtle.importKey('spki', b64decode(k), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']),
      ),
    ));

  async function handshake() {
    const startedIn = generation;

    // 1. Fresh ECDH key pair. extractable=false: not even this page's own code can read the private key bytes.
    const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
    const mine = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));

    // 2. Send only the public half. The call carries the login token, so only a logged-in user can do this.
    const { data } = await api.post('/session/key', { publicKey: b64encode(mine) }, { skipEncryption: true });

    // 3. Trust nothing until the signature over (our key, their key, sid|kid) verifies. Stops a man in the middle.
    const theirs = b64decode(data.publicKey);
    const label = enc.encode(`${data.sid}|${data.kid}`);
    const signed = concat(mine, theirs, label);
    const signature = b64decode(data.signature);
    let verified = false;
    for (const key of await trustedKeys()) {
      if (await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, signature, signed)) {
        verified = true;
        break;
      }
    }
    if (!verified) throw new KeyExchangeError('Server key exchange could not be verified');

    // 4. ECDH, then HKDF, gives the same AES key the server derived.
    const peer = await crypto.subtle.importKey('spki', theirs, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const bits = await crypto.subtle.deriveBits({ name: 'ECDH', public: peer }, pair.privateKey, 256);
    const hkdf = await crypto.subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt: label, info: enc.encode(HKDF_INFO) },
      hkdf,
      { name: 'AES-GCM', length: 256 },
      false, // non-extractable
      ['decrypt'],
    );

    if (startedIn !== generation) throw new KeyExchangeError('Session was cleared during the handshake');
    session = { sid: data.sid, kid: data.kid, key, expiresAt: Date.now() + data.expiresIn * 1000 };
    onTrace({ type: 'handshake', sid: data.sid, kid: data.kid, expiresAt: session.expiresAt });
    return session;
  }

  function ensureSession() {
    if (session && Date.now() < session.expiresAt - RENEW_BEFORE_MS) return Promise.resolve(session);
    session = null;
    pending ??= handshake().finally(() => {
      pending = null;
    });
    return pending;
  }

  /** Forget the session key (logout, or to force a new handshake). */
  function clearSession() {
    session = null;
    pending = null;
    generation++;
  }

  api.interceptors.request.use(async (config) => {
    const token = getAccessToken();
    if (token) config.headers.set('Authorization', `Bearer ${token}`);
    config.headers.set('X-Request-Id', crypto.randomUUID());
    if (!config.skipEncryption) {
      const s = await ensureSession();
      config.headers.set('X-Key-Id', s.kid);
      config.keyRef = s; // decrypt with the key this call was sent with, even if a new handshake happens meanwhile
    }
    return config;
  });

  api.interceptors.response.use(
    async (res) => {
      const { config } = res;
      if (config.skipEncryption) return res;

      const iv = res.headers['enc-iv'];
      const sealed = res.data?.data;
      // A protected route answering in plaintext is an attack or a misconfiguration: never accept it.
      if (!iv || typeof sealed !== 'string') {
        throw new DowngradeError(`Unencrypted response on protected route ${config.url}`);
      }

      const { sid, kid, key } = config.keyRef;
      const rid = config.headers.get('X-Request-Id');
      const ciphertext = b64decode(sealed);
      if (config.debugTamper) ciphertext[0] ^= 0x01; // demo only: flip one bit to show GCM catching it

      let plain;
      try {
        plain = await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: b64decode(iv), additionalData: enc.encode(`${sid}|${kid}|${rid}`) },
          key,
          ciphertext,
        );
      } catch {
        onTrace({ type: 'integrity-failure', method: config.method, url: config.url, iv, kid });
        throw new IntegrityError(`Response to ${config.url} failed its integrity check`);
      }

      res.data = JSON.parse(dec.decode(plain));
      onTrace({
        type: 'response',
        method: config.method,
        url: config.url,
        status: res.status,
        requestId: rid,
        kid,
        iv,
        ciphertext: sealed,
        plaintextBytes: plain.byteLength,
      });
      return res;
    },
    async (err) => {
      const config = err.config;
      const status = err.response?.status;
      const code = err.response?.data?.code;

      if (status === 401 && code === 'KEY_REQUIRED' && config && !config.skipEncryption) {
        // The server-side key expired or was deleted. Drop ours so the next call handshakes again.
        if (session && session === config.keyRef) session = null;
        // Retry automatically only for safe reads. A write is never repeated blindly; the user retries it,
        // with the same Idempotency-Key, so a refund can never happen twice.
        if (config.method === 'get' && !config._retried) {
          config._retried = true;
          return api(config);
        }
      } else if (status === 401 && config?.headers?.get('Authorization')) {
        // The token itself was rejected (expired, or the session was logged out). A failed login is not this case.
        clearSession();
        onUnauthorized();
      }
      throw err;
    },
  );

  return {
    api,
    ensureSession,
    clearSession,
    currentSession: () => (session ? { sid: session.sid, kid: session.kid, expiresAt: session.expiresAt } : null),
  };
}

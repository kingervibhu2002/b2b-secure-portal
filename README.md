# b2b-secure-portal

React (Vite) frontend for the B2B portal. It signs in with a JWT, runs a signed **ECDH** handshake after login, and
decrypts **AES-GCM** API responses in the browser with WebCrypto. The UI components never see encryption: two Axios
interceptors in [`src/security/secureClient.js`](src/security/secureClient.js) do all of it.

Backend: [`b2b-secure-api`](../b2b-secure-api) (Spring Boot).

## Run

```bash
# 1. start the backend once so it creates its dev keys (../b2b-secure-api: mvn spring-boot:run)
npm install
npm run sync-key        # copies the backend's signing PUBLIC key into .env.local
npm run dev             # http://localhost:5173 (proxies /auth, /session, /api to :8080)
```

Backend somewhere else? Use `BACKEND_URL=http://localhost:8091 npm run dev`. Demo users are listed on the login page.

```bash
npm test                # 9 unit tests against a WebCrypto fake server
npm run e2e             # 12 checks against the RUNNING backend with the real client code (API_URL to override)
npm run build
```

## What the client guarantees

| Rule from the guide | Where |
|---|---|
| No key, IV or salt in the bundle; only the signing **public** key (safe to ship) | `VITE_SIGNING_PUBLIC_KEYS` |
| ECDH private key and AES key are **non-extractable**, in memory only | `handshake()` |
| Accept the exchange only if the server's signature verifies (blocks a man in the middle) | `KeyExchangeError` |
| Several trusted signing keys, so the server key can rotate without a breaking release | `trustedSigningKeys[]` |
| Parallel calls share one handshake; each tab has its own `kid` | `ensureSession()` |
| Plaintext on a protected route is refused (no downgrade) | `DowngradeError` |
| Tampered ciphertext, or a response replayed onto another request (AAD), is refused | `IntegrityError` |
| Expired key: GETs re-handshake and retry once; writes are **never** retried automatically | response interceptor |
| Writes carry an `Idempotency-Key` that is reused when the user retries | `RefundForm` |
| JWT and session live only in memory (not localStorage, sessionStorage or cookies); a reload means logging in again | `security/portal.js` |

The **Security inspector** panel shows the ciphertext and IV of each call as it crossed the network. It also has
buttons to force a new handshake, flip a ciphertext bit (shows `IntegrityError`) and call the other role's API (403).

## Dev proxy note

The dev server proxies to Spring Boot so the browser sees a single origin. The proxy drops the browser's `Origin`
header; otherwise Spring would treat the forwarded call as a cross-origin request from an unlisted origin. In
production, serve the app and the API behind one gateway, or add the app's origin to `b2b.cors.allowed-origins`.

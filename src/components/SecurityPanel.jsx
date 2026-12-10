import { useState } from 'react';
import { describe } from './useApi';

/** Shows what actually crosses the network, and lets you poke at the protections. */
export default function SecurityPanel({ portal, traces, isAdmin }) {
  const [result, setResult] = useState(null);
  const session = portal.currentSession();
  const probeUrl = isAdmin ? '/api/admin/merchants' : '/api/merchant/profile';
  const forbiddenUrl = isAdmin ? '/api/merchant/profile' : '/api/admin/merchants';

  async function run(label, fn) {
    try {
      await fn();
      setResult({ ok: true, text: `${label}: OK` });
    } catch (err) {
      setResult({ ok: false, text: `${label}: ${describe(err)}` });
    }
  }

  return (
    <div className="card security">
      <h2>Security inspector</h2>
      <dl className="grid small">
        <dt>Session</dt>
        <dd>{session ? <code>{session.sid.slice(0, 10)}…</code> : 'no key yet'}</dd>
        <dt>Key id (tab)</dt>
        <dd>{session ? <code>{session.kid.slice(0, 10)}…</code> : '–'}</dd>
        <dt>Key expires</dt>
        <dd>{session ? new Date(session.expiresAt).toLocaleTimeString() : '–'}</dd>
        <dt>Key material</dt>
        <dd>non-extractable, memory only</dd>
      </dl>

      <div className="actions">
        <button className="secondary" onClick={() => run('New handshake', async () => {
          portal.clearSession();
          await portal.ensureSession();
        })}>
          New handshake
        </button>
        <button className="secondary" onClick={() => run('Tampered response', () => portal.api.get(probeUrl, { debugTamper: true }))}>
          Flip a ciphertext bit
        </button>
        <button className="secondary" onClick={() => run('Other role’s API', () => portal.api.get(forbiddenUrl))}>
          Call {isAdmin ? 'merchant' : 'admin'} API
        </button>
      </div>
      {result && <p className={result.ok ? 'ok' : 'error'}>{result.text}</p>}

      <h3>On the wire</h3>
      <ul className="traces">
        {traces.length === 0 && <li className="hint">No calls yet.</li>}
        {traces.map((t, i) => (
          <li key={i} className={t.type}>
            {t.type === 'handshake' && (
              <>
                <b>handshake</b> new key <code>{t.kid.slice(0, 8)}…</code> (signature verified)
              </>
            )}
            {t.type === 'response' && (
              <>
                <b>
                  {t.method.toUpperCase()} {t.url}
                </b>{' '}
                {t.status}
                <div>
                  iv <code>{t.iv}</code>
                </div>
                <div className="cipher">
                  data <code>{t.ciphertext.slice(0, 64)}…</code>
                </div>
                <div className="hint">decrypted {t.plaintextBytes} bytes, AAD sid|kid|{t.requestId.slice(0, 8)}…</div>
              </>
            )}
            {t.type === 'integrity-failure' && (
              <>
                <b>REJECTED</b> {t.method.toUpperCase()} {t.url}: AES-GCM tag check failed
              </>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}

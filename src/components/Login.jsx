import { useState } from 'react';

const DEMO_USERS = [
  ['alice', 'alice-pass-1', 'Merchant M-100'],
  ['bob', 'bob-pass-1', 'Merchant M-200'],
  ['admin', 'admin-pass-1', 'Admin'],
];

export default function Login({ onLogin, notice }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  async function submit(e) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await onLogin(username, password);
    } catch (err) {
      setError(err.response?.data?.code === 'BAD_CREDENTIALS' ? 'Wrong username or password.' : err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="centered">
      <form className="card login" onSubmit={submit}>
        <h1>B2B Secure Portal</h1>
        {notice && <p className="notice">{notice}</p>}
        <label>
          Username
          <input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" required />
        </label>
        <label>
          Password
          <input
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="current-password"
            required
          />
        </label>
        {error && <p className="error">{error}</p>}
        <button disabled={busy}>{busy ? 'Signing in and exchanging keys…' : 'Sign in'}</button>
        <div className="demo-users">
          <span>Demo users:</span>
          {DEMO_USERS.map(([u, p, label]) => (
            <button
              type="button"
              key={u}
              className="link"
              onClick={() => {
                setUsername(u);
                setPassword(p);
              }}
            >
              {u} <small>({label})</small>
            </button>
          ))}
        </div>
      </form>
    </main>
  );
}

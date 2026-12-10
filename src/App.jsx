import { useCallback, useMemo, useState } from 'react';
import { createPortal, readTrustedKeys } from './security/portal';
import Login from './components/Login.jsx';
import MerchantView from './components/MerchantView.jsx';
import AdminView from './components/AdminView.jsx';
import SecurityPanel from './components/SecurityPanel.jsx';

const MAX_TRACES = 12;

export default function App() {
  const [user, setUser] = useState(null);
  const [notice, setNotice] = useState(null);
  const [traces, setTraces] = useState([]);

  const onTrace = useCallback((event) => {
    setTraces((t) => [{ ...event, at: Date.now() }, ...t].slice(0, MAX_TRACES));
  }, []);

  const { portal, configError } = useMemo(() => {
    try {
      return {
        portal: createPortal({
          trustedSigningKeys: readTrustedKeys(),
          onTrace,
          onUnauthorized: () => {
            setUser(null);
            setNotice('Your session ended. Please sign in again.');
          },
        }),
      };
    } catch (e) {
      return { configError: e.message };
    }
  }, [onTrace]);

  if (configError) {
    return (
      <main className="centered">
        <div className="card error-card">
          <h2>Portal not configured</h2>
          <p>{configError}.</p>
          <p>
            Start the backend once, then run <code>npm run sync-key</code> and restart <code>npm run dev</code>.
          </p>
        </div>
      </main>
    );
  }

  async function handleLogout() {
    await portal.logout();
    setUser(null);
    setTraces([]);
    setNotice('Signed out. Token revoked and session keys deleted on the server.');
  }

  if (!user) {
    return (
      <Login
        notice={notice}
        onLogin={async (username, password) => {
          const u = await portal.login(username, password);
          setNotice(null);
          setUser(u);
        }}
      />
    );
  }

  const isAdmin = user.roles.includes('ADMIN');
  return (
    <div className="layout">
      <header className="topbar">
        <strong>B2B Secure Portal</strong>
        <span className="who">
          {user.username} · {user.roles.join(', ')}
          {user.merchantId && ` · ${user.merchantId}`}
        </span>
        <button className="secondary" onClick={handleLogout}>
          Sign out
        </button>
      </header>
      <main className="content">
        <section className="primary">{isAdmin ? <AdminView portal={portal} /> : <MerchantView portal={portal} />}</section>
        <aside className="side">
          <SecurityPanel portal={portal} traces={traces} isAdmin={isAdmin} />
        </aside>
      </main>
    </div>
  );
}

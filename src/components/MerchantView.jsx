import { useState } from 'react';
import { describe, money, useApi } from './useApi';

export default function MerchantView({ portal }) {
  const profile = useApi(portal, '/api/merchant/profile');
  const txns = useApi(portal, '/api/merchant/transactions');
  const [refunding, setRefunding] = useState(null);

  return (
    <>
      <div className="card">
        <h2>Merchant profile</h2>
        {profile.error && <p className="error">{profile.error}</p>}
        {profile.data && (
          <dl className="grid">
            <dt>Merchant</dt>
            <dd>
              {profile.data.legalName} ({profile.data.merchantId})
            </dd>
            <dt>Tax id</dt>
            <dd>{profile.data.taxId}</dd>
            <dt>Settlement account</dt>
            <dd>
              <code>{profile.data.settlementAccount}</code> · {profile.data.ifsc}
            </dd>
            <dt>Contact</dt>
            <dd>{profile.data.contactEmail}</dd>
            <dt>Status</dt>
            <dd>
              <span className="badge">{profile.data.status}</span>
            </dd>
          </dl>
        )}
      </div>

      <div className="card">
        <div className="card-head">
          <h2>Transactions</h2>
          <button className="secondary" onClick={txns.reload}>
            Refresh
          </button>
        </div>
        {txns.error && <p className="error">{txns.error}</p>}
        {txns.data && (
          <table>
            <thead>
              <tr>
                <th>Id</th>
                <th>Date</th>
                <th>Card</th>
                <th>Status</th>
                <th className="num">Amount</th>
                <th className="num">Refunded</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {txns.data.map((t) => (
                <tr key={t.id}>
                  <td>{t.id}</td>
                  <td>{new Date(t.createdAt).toLocaleDateString()}</td>
                  <td>
                    <code>{t.card}</code>
                  </td>
                  <td>
                    <span className={`badge ${t.status.toLowerCase()}`}>{t.status}</span>
                  </td>
                  <td className="num">{money(t.amount, t.currency)}</td>
                  <td className="num">{t.refunded > 0 ? money(t.refunded, t.currency) : '–'}</td>
                  <td>
                    {t.status !== 'FAILED' && (
                      <button className="link" onClick={() => setRefunding(t)}>
                        Refund
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {refunding && (
        <RefundForm
          key={refunding.id}
          portal={portal}
          txn={refunding}
          onClose={() => setRefunding(null)}
          onDone={() => {
            setRefunding(null);
            txns.reload();
          }}
        />
      )}
    </>
  );
}

function RefundForm({ portal, txn, onClose, onDone }) {
  const [amount, setAmount] = useState('');
  const [reason, setReason] = useState('');
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  // One key per refund attempt. If the user presses Submit again after an error, the SAME key is sent,
  // so the server can never execute the refund twice.
  const [idempotencyKey] = useState(() => crypto.randomUUID());

  async function submit(e) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await portal.api.post(
        `/api/merchant/transactions/${encodeURIComponent(txn.id)}/refunds`,
        { amount: Number(amount), reason },
        { headers: { 'Idempotency-Key': idempotencyKey } },
      );
      onDone();
    } catch (err) {
      setError(describe(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="card" onSubmit={submit}>
      <h2>
        Refund {txn.id} <small>(max {money(txn.amount - txn.refunded, txn.currency)})</small>
      </h2>
      <div className="row">
        <label>
          Amount
          <input type="number" min="0.01" step="0.01" value={amount} onChange={(e) => setAmount(e.target.value)} required />
        </label>
        <label className="grow">
          Reason
          <input value={reason} maxLength={140} onChange={(e) => setReason(e.target.value)} required />
        </label>
      </div>
      <p className="hint">
        Idempotency-Key <code>{idempotencyKey.slice(0, 8)}…</code>: retries of this form reuse it.
      </p>
      {error && <p className="error">{error}</p>}
      <div className="row">
        <button disabled={busy}>{busy ? 'Submitting…' : 'Submit refund'}</button>
        <button type="button" className="secondary" onClick={onClose}>
          Cancel
        </button>
      </div>
    </form>
  );
}

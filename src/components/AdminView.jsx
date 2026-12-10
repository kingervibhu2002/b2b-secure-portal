import { money, useApi } from './useApi';

export default function AdminView({ portal }) {
  const merchants = useApi(portal, '/api/admin/merchants');
  return (
    <div className="card">
      <div className="card-head">
        <h2>All merchants</h2>
        <button className="secondary" onClick={merchants.reload}>
          Refresh
        </button>
      </div>
      {merchants.error && <p className="error">{merchants.error}</p>}
      {merchants.data && (
        <table>
          <thead>
            <tr>
              <th>Id</th>
              <th>Legal name</th>
              <th>Settlement account</th>
              <th>Status</th>
              <th className="num">Transactions</th>
              <th className="num">Captured volume</th>
            </tr>
          </thead>
          <tbody>
            {merchants.data.map((m) => (
              <tr key={m.merchantId}>
                <td>{m.merchantId}</td>
                <td>{m.legalName}</td>
                <td>
                  <code>{m.settlementAccount}</code>
                </td>
                <td>
                  <span className="badge">{m.status}</span>
                </td>
                <td className="num">{m.transactionCount}</td>
                <td className="num">{money(m.capturedVolume)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

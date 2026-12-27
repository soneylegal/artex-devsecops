import { submitClaim } from '../actions';
import { getBrokers, getClaims, getUploadedFiles } from '../../lib/data';

export const dynamic = 'force-dynamic';

const usd = new Intl.NumberFormat('en-US', {
  style: 'currency',
  currency: 'USD',
  maximumFractionDigits: 0,
});

const errors = {
  'missing-file': 'Please attach a supporting document.',
  'missing-policy': 'Please enter the policy or quote number.',
  'file-too-large': 'The attachment exceeds the 2 MB portal limit.',
};

export default async function ClaimsPage({ searchParams }) {
  const params = await searchParams;
  const brokers = getBrokers();
  const claims = getClaims();
  const uploads = getUploadedFiles();
  const brokerName = (id) => brokers.find((broker) => broker.id === id)?.agency ?? 'Unassigned';
  const uploaded = typeof params?.uploaded === 'string' ? params.uploaded : '';
  const error = typeof params?.error === 'string' ? errors[params.error] : '';

  return (
    <>
      <div className="section-title">
        <h1>Claims</h1>
        <span className="muted">{claims.length} records</span>
      </div>

      {uploaded ? <div className="notice">Claim attachment received: {uploaded}</div> : null}
      {error ? <div className="error">{error}</div> : null}

      <div className="panel">
        <h2>File a claim</h2>
        <p className="muted">
          Attach loss notices, invoices or photos. Supported formats are accepted up to 2 MB.
        </p>
        <form action={submitClaim} className="form-card">
          <label>
            Broker
            <select name="broker_id" defaultValue={brokers[0]?.id ?? ''} required>
              {brokers.map((broker) => (
                <option key={broker.id} value={broker.id}>
                  {broker.agency} ({broker.id})
                </option>
              ))}
            </select>
          </label>
          <label>
            Policy or quote number
            <input name="policy_number" placeholder="Q-2026-0101" required />
          </label>
          <label>
            Description
            <textarea name="description" rows={4} placeholder="Describe the loss event" />
          </label>
          <label>
            Supporting document
            <input type="file" name="file" required />
          </label>
          <button type="submit">Submit claim</button>
        </form>
      </div>

      <div className="panel">
        <h2>Existing claims</h2>
        <table>
          <thead>
            <tr>
              <th>Claim</th>
              <th>Brokerage</th>
              <th>Customer</th>
              <th>Kind</th>
              <th>Amount</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {claims.map((claim) => (
              <tr key={claim.id}>
                <td>{claim.id}</td>
                <td>{brokerName(claim.broker_id)}</td>
                <td>{claim.customer ?? claim.policy_number ?? '-'}</td>
                <td>{claim.kind ?? claim.description ?? '-'}</td>
                <td>{typeof claim.amount === 'number' ? usd.format(claim.amount) : '-'}</td>
                <td>
                  <span className="badge">{claim.status}</span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="panel">
        <h2>Stored claim attachments</h2>
        {uploads.length === 0 ? (
          <p className="muted">No attachments have been submitted yet.</p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Stored file</th>
              </tr>
            </thead>
            <tbody>
              {uploads.map((name) => (
                <tr key={name}>
                  <td>{name}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </>
  );
}

import { cookies } from 'next/headers';
import { redirect } from 'next/navigation';
import { getBrokers } from '../../lib/data';
import { logout } from '../actions';

export const dynamic = 'force-dynamic';

export default async function AdminPage() {
  const store = await cookies();
  if (!store.get('portal_session')) {
    redirect('/login');
  }
  const brokers = getBrokers();

  return (
    <>
      <div className="section-title">
        <h1>Broker administration</h1>
        <form action={logout}>
          <button type="submit">Sign out</button>
        </form>
      </div>
      <div className="panel">
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>Brokerage</th>
              <th>Broker</th>
              <th>Username</th>
              <th>API token</th>
              <th>Commission</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {brokers.map((broker) => (
              <tr key={broker.id}>
                <td>{broker.id}</td>
                <td>{broker.agency}</td>
                <td>{broker.name}</td>
                <td>{broker.username}</td>
                <td>{broker.api_token}</td>
                <td>{Math.round(broker.commission_rate * 100)}%</td>
                <td>
                  <span className="badge">{broker.status}</span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="muted">Partner API tokens rotate every 90 days through partner operations.</p>
    </>
  );
}

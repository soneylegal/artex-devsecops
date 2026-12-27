import Link from 'next/link';
import { getBrokers, getClaims, getQuotes } from '../lib/data';

const usd = new Intl.NumberFormat('en-US', {
  style: 'currency',
  currency: 'USD',
  maximumFractionDigits: 0,
});

export default function HomePage() {
  const quotes = getQuotes();
  const claims = getClaims();
  const brokers = getBrokers();
  const openQuotes = quotes.filter((quote) => quote.status === 'pending').length;
  const openClaims = claims.filter((claim) => claim.status === 'open').length;

  return (
    <>
      <section className="hero">
        <h1>Partner Portal</h1>
        <p>
          Welcome to Harborline&apos;s broker workspace. Review quotes, file claims and track
          commissions in one place.
        </p>
      </section>

      <section className="stats">
        <div className="stat">
          <strong>{quotes.length}</strong>
          <span>Total quotes</span>
        </div>
        <div className="stat">
          <strong>{openQuotes}</strong>
          <span>Quotes pending decision</span>
        </div>
        <div className="stat">
          <strong>{openClaims}</strong>
          <span>Open claims</span>
        </div>
        <div className="stat">
          <strong>{brokers.length}</strong>
          <span>Active broker accounts</span>
        </div>
      </section>

      <section className="grid">
        <Link className="card" href="/quotes">
          <h2>Quotes</h2>
          <p>View submitted commercial risks, coverage details and premium indications.</p>
        </Link>
        <Link className="card" href="/claims">
          <h2>Claims</h2>
          <p>File a new claim and attach supporting documents for the claims desk.</p>
        </Link>
        <Link className="card" href="/commissions">
          <h2>Commissions</h2>
          <p>Estimated commission by broker based on current quoted premium.</p>
        </Link>
        <Link className="card" href="/documents">
          <h2>Documents</h2>
          <p>Statements, underwriting guidelines and partner operations material.</p>
        </Link>
      </section>

      <div className="section-title">
        <h2>Recent quotes</h2>
        <Link href="/quotes">View all</Link>
      </div>
      <div className="panel">
        <table>
          <thead>
            <tr>
              <th>Quote</th>
              <th>Customer</th>
              <th>Coverage</th>
              <th>Premium</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {quotes.slice(0, 4).map((quote) => (
              <tr key={quote.id}>
                <td>
                  <Link href={`/quotes/${quote.id}`}>{quote.id}</Link>
                </td>
                <td>{quote.customer}</td>
                <td>{quote.coverage}</td>
                <td>{usd.format(quote.premium)}</td>
                <td>
                  <span className="badge">{quote.status}</span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}

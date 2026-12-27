import Link from 'next/link';
import { getBrokers, getQuotes } from '../../lib/data';

const usd = new Intl.NumberFormat('en-US', {
  style: 'currency',
  currency: 'USD',
  maximumFractionDigits: 0,
});

export default function QuotesPage() {
  const quotes = getQuotes();
  const brokers = getBrokers();
  const brokerName = (id) => brokers.find((broker) => broker.id === id)?.agency ?? 'Unassigned';

  return (
    <>
      <div className="section-title">
        <h1>Quotes</h1>
        <span className="muted">{quotes.length} submissions</span>
      </div>
      <div className="panel">
        <table>
          <thead>
            <tr>
              <th>Quote</th>
              <th>Brokerage</th>
              <th>Customer</th>
              <th>Coverage</th>
              <th>Premium</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {quotes.map((quote) => (
              <tr key={quote.id}>
                <td>
                  <Link href={`/quotes/${quote.id}`}>{quote.id}</Link>
                </td>
                <td>{brokerName(quote.broker_id)}</td>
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

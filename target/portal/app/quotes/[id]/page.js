import Link from 'next/link';
import { notFound } from 'next/navigation';
import { getBrokers, getQuotes } from '../../../lib/data';

const usd = new Intl.NumberFormat('en-US', {
  style: 'currency',
  currency: 'USD',
  maximumFractionDigits: 0,
});

export default async function QuoteDetailPage({ params }) {
  const { id } = await params;
  const quote = getQuotes().find((item) => item.id === id);
  if (!quote) {
    notFound();
  }
  const broker = getBrokers().find((item) => item.id === quote.broker_id);

  return (
    <>
      <div className="section-title">
        <h1>{quote.id}</h1>
        <Link href="/quotes">Back to quotes</Link>
      </div>
      <div className="panel">
        <table>
          <tbody>
            <tr>
              <th>Customer</th>
              <td>{quote.customer}</td>
            </tr>
            <tr>
              <th>Brokerage</th>
              <td>{broker ? `${broker.agency} (${broker.id})` : quote.broker_id}</td>
            </tr>
            <tr>
              <th>Coverage</th>
              <td>{quote.coverage}</td>
            </tr>
            <tr>
              <th>Indicated premium</th>
              <td>{usd.format(quote.premium)}</td>
            </tr>
            <tr>
              <th>Status</th>
              <td>
                <span className="badge">{quote.status}</span>
              </td>
            </tr>
            <tr>
              <th>Created</th>
              <td>{quote.created_at}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </>
  );
}

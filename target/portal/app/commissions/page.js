import { getBrokers, getQuotes } from '../../lib/data';

const usd = new Intl.NumberFormat('en-US', {
  style: 'currency',
  currency: 'USD',
  maximumFractionDigits: 0,
});

export default function CommissionsPage() {
  const brokers = getBrokers();
  const quotes = getQuotes();
  const rows = brokers.map((broker) => {
    const brokerQuotes = quotes.filter((quote) => quote.broker_id === broker.id);
    const premium = brokerQuotes.reduce((total, quote) => total + quote.premium, 0);
    return {
      broker,
      quoteCount: brokerQuotes.length,
      premium,
      commission: premium * broker.commission_rate,
    };
  });

  return (
    <>
      <div className="section-title">
        <h1>Commissions</h1>
        <span className="muted">Estimate based on quoted premium</span>
      </div>
      <div className="panel">
        <table>
          <thead>
            <tr>
              <th>Brokerage</th>
              <th>Broker</th>
              <th>Quotes</th>
              <th>Quoted premium</th>
              <th>Rate</th>
              <th>Estimated commission</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {rows.map(({ broker, quoteCount, premium, commission }) => (
              <tr key={broker.id}>
                <td>{broker.agency}</td>
                <td>{broker.name}</td>
                <td>{quoteCount}</td>
                <td>{usd.format(premium)}</td>
                <td>{Math.round(broker.commission_rate * 100)}%</td>
                <td>{usd.format(commission)}</td>
                <td>
                  <span className="badge">{broker.status}</span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}

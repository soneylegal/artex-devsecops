import Link from 'next/link';

export default function NotFound() {
  return (
    <div className="panel">
      <h1>Page not found</h1>
      <p className="muted">The requested resource does not exist.</p>
      <Link href="/">Return to dashboard</Link>
    </div>
  );
}

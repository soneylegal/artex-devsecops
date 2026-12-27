import Link from 'next/link';
import './globals.css';

export const metadata = {
  title: 'Harborline Partner Portal',
  description: 'Quotes, claims, commissions and documents for Harborline partner brokers.',
};

export default function RootLayout({ children }) {
  return (
    <html lang="en">
      <body>
        <header className="topbar">
          <div className="topbar-inner">
            <Link href="/" className="brand">
              <span className="brand-mark">H</span>
              <span>
                <strong>Harborline</strong>
                <small>Partner Portal</small>
              </span>
            </Link>
            <nav className="nav">
              <Link href="/quotes">Quotes</Link>
              <Link href="/claims">Claims</Link>
              <Link href="/commissions">Commissions</Link>
              <Link href="/documents">Documents</Link>
              <Link href="/admin">Admin</Link>
            </nav>
          </div>
        </header>
        <main className="container">{children}</main>
        <footer className="footer">
          Harborline Insurance Group &middot; Partner Portal &middot; Internal use only
        </footer>
      </body>
    </html>
  );
}

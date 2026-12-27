import { login } from '../actions';

export default async function LoginPage({ searchParams }) {
  const params = await searchParams;
  const failed = params?.error === 'invalid-credentials';

  return (
    <>
      <div className="section-title">
        <h1>Broker sign in</h1>
      </div>
      <div className="panel">
        {failed ? <div className="error">Invalid username or password.</div> : null}
        <form action={login} className="form-card">
          <label>
            Username
            <input name="username" autoComplete="username" required />
          </label>
          <label>
            Password
            <input name="password" type="password" autoComplete="current-password" required />
          </label>
          <button type="submit">Sign in</button>
        </form>
      </div>
    </>
  );
}

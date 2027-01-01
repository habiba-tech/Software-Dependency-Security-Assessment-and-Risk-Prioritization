import { useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { AuthLayout } from "../components/forms/AuthLayout";
import { ApiStatusBanner } from "../components/ui/ApiStatusBanner";
import { FormMessage } from "../components/forms/FormMessage";
import { useAuth } from "../auth/useAuth";
import { ApiError } from "../api/errors";

export function LoginPage() {
  const { login } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const from = (location.state as { from?: string } | null)?.from ?? "/";

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setPending(true);
    try {
      await login({ email, password });
      navigate(from, { replace: true });
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Unable to sign in.");
    } finally {
      setPending(false);
    }
  }

  return (
    <AuthLayout
      title="Sign in"
      subtitle="Use your account to access the dashboard. Sessions are server-managed via secure cookie."
      footer={<span>New user? <Link className="text-accent-cyan hover:underline" to="/register">Create account</Link></span>}
    >
      <ApiStatusBanner />
      <form className="space-y-4" onSubmit={onSubmit}>
        {error ? <FormMessage tone="error" message={error} /> : null}
      <p className="text-xs text-text-muted">Live sign-in requires the approved backend API. No credentials are stored in browser storage.</p>
        <label className="block text-sm">
          <span className="mb-1 block text-text-secondary">Email</span>
          <input className="w-full rounded-md border border-border bg-bg px-3 py-2 text-text-primary" type="email" autoComplete="email" required value={email} onChange={(e) => setEmail(e.target.value)} />
        </label>
        <label className="block text-sm">
          <span className="mb-1 block text-text-secondary">Password</span>
          <input className="w-full rounded-md border border-border bg-bg px-3 py-2 text-text-primary" type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
        </label>
        <button type="submit" disabled={pending} className="w-full rounded-md bg-accent-blue px-4 py-2 text-sm font-medium text-white hover:bg-accent-blue/90 disabled:opacity-60">
          {pending ? "Signing in..." : "Sign in"}
        </button>
        <div className="text-right text-sm">
          <Link className="text-text-secondary hover:text-text-primary hover:underline" to="/forgot-password">Forgot password?</Link>
        </div>
      </form>
    </AuthLayout>
  );
}

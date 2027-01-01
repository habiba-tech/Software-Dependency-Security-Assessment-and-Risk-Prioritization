import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { AuthLayout } from "../components/forms/AuthLayout";
import { ApiStatusBanner } from "../components/ui/ApiStatusBanner";
import { FormMessage } from "../components/forms/FormMessage";
import { useAuth } from "../auth/useAuth";
import { ApiError } from "../api/errors";

export function RegisterPage() {
  const { register } = useAuth();
  const navigate = useNavigate();
  const [displayName, setDisplayName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSuccess(null);
    if (password.length < 12) {
      setError("Password must be at least 12 characters.");
      return;
    }
    setPending(true);
    try {
      await register({ email, password, display_name: displayName || undefined });
      setSuccess("Account created. Sign in to continue.");
      setTimeout(() => navigate("/login"), 800);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Unable to create account.");
    } finally {
      setPending(false);
    }
  }

  return (
    <AuthLayout
      title="Create account"
      subtitle="Register a developer account. Passwords must meet the approved minimum policy (12+ characters)."
      footer={<span>Already have an account? <Link className="text-accent-cyan hover:underline" to="/login">Sign in</Link></span>}
    >
      <ApiStatusBanner />
      <form className="space-y-4" onSubmit={onSubmit}>
        {error ? <FormMessage tone="error" message={error} /> : null}
        {success ? <FormMessage tone="success" message={success} /> : null}
        <label className="block text-sm">
          <span className="mb-1 block text-text-secondary">Display name (optional)</span>
          <input className="w-full rounded-md border border-border bg-bg px-3 py-2 text-text-primary" type="text" autoComplete="name" value={displayName} onChange={(e) => setDisplayName(e.target.value)} />
        </label>
        <label className="block text-sm">
          <span className="mb-1 block text-text-secondary">Email</span>
          <input className="w-full rounded-md border border-border bg-bg px-3 py-2 text-text-primary" type="email" autoComplete="email" required value={email} onChange={(e) => setEmail(e.target.value)} />
        </label>
        <label className="block text-sm">
          <span className="mb-1 block text-text-secondary">Password</span>
          <input className="w-full rounded-md border border-border bg-bg px-3 py-2 text-text-primary" type="password" autoComplete="new-password" minLength={12} required value={password} onChange={(e) => setPassword(e.target.value)} />
          <span className="mt-1 block text-xs text-text-muted">Minimum 12 characters. Never stored client-side beyond this form.</span>
        </label>
        <button type="submit" disabled={pending} className="w-full rounded-md bg-accent-blue px-4 py-2 text-sm font-medium text-white hover:bg-accent-blue/90 disabled:opacity-60">
          {pending ? "Creating account..." : "Create account"}
        </button>
      </form>
    </AuthLayout>
  );
}

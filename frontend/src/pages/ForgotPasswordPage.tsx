import { useState } from "react";
import { Link } from "react-router-dom";
import { AuthLayout } from "../components/forms/AuthLayout";
import { ApiStatusBanner } from "../components/ui/ApiStatusBanner";
import { FormMessage } from "../components/forms/FormMessage";
import { useAuth } from "../auth/useAuth";
import { ApiError } from "../api/errors";

export function ForgotPasswordPage() {
  const { requestPasswordReset } = useAuth();
  const [email, setEmail] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitted, setSubmitted] = useState(false);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setPending(true);
    try {
      await requestPasswordReset({ email });
      setSubmitted(true);
    } catch (err) {
      // Keep message generic; do not reveal account existence.
      if (err instanceof ApiError && err.status === 429) setError(err.message);
      else setSubmitted(true);
    } finally {
      setPending(false);
    }
  }

  return (
    <AuthLayout
      title="Reset password"
      subtitle="Request a password reset. If the account exists, a reset instruction will be processed by the approved server flow."
      footer={<Link className="text-accent-cyan hover:underline" to="/login">Back to sign in</Link>}
    >
      <ApiStatusBanner />
      <form className="space-y-4" onSubmit={onSubmit}>
        {error ? <FormMessage tone="error" message={error} /> : null}
        {submitted ? (
          <FormMessage tone="info" message="If the account exists, reset instructions will be provided through the approved delivery channel. The response is intentionally generic." />
        ) : null}
        <label className="block text-sm">
          <span className="mb-1 block text-text-secondary">Email</span>
          <input className="w-full rounded-md border border-border bg-bg px-3 py-2 text-text-primary" type="email" autoComplete="email" required value={email} onChange={(e) => setEmail(e.target.value)} />
        </label>
        <button type="submit" disabled={pending} className="w-full rounded-md bg-accent-blue px-4 py-2 text-sm font-medium text-white hover:bg-accent-blue/90 disabled:opacity-60">
          {pending ? "Submitting..." : "Request reset"}
        </button>
      </form>
    </AuthLayout>
  );
}

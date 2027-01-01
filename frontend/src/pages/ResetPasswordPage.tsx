import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { AuthLayout } from "../components/forms/AuthLayout";
import { ApiStatusBanner } from "../components/ui/ApiStatusBanner";
import { FormMessage } from "../components/forms/FormMessage";
import { useAuth } from "../auth/useAuth";
import { ApiError } from "../api/errors";

export function ResetPasswordPage() {
  const { confirmPasswordReset } = useAuth();
  const [params] = useSearchParams();
  const [token, setToken] = useState(params.get("token") ?? "");
  const [newPassword, setNewPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSuccess(null);
    if (newPassword.length < 12) {
      setError("Password must be at least 12 characters.");
      return;
    }
    if (newPassword !== confirm) {
      setError("Passwords do not match.");
      return;
    }
    setPending(true);
    try {
      await confirmPasswordReset({ token, new_password: newPassword });
      setSuccess("Password reset completed. Sign in with your new password.");
      setNewPassword("");
      setConfirm("");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Unable to reset password.");
    } finally {
      setPending(false);
    }
  }

  return (
    <AuthLayout
      title="Set new password"
      subtitle="Enter the reset token and a new password. Reset tokens are single-use and expire per approved policy."
      footer={<Link className="text-accent-cyan hover:underline" to="/login">Back to sign in</Link>}
    >
      <ApiStatusBanner />
      <form className="space-y-4" onSubmit={onSubmit}>
        {error ? <FormMessage tone="error" message={error} /> : null}
        {success ? <FormMessage tone="success" message={success} /> : null}
        <label className="block text-sm">
          <span className="mb-1 block text-text-secondary">Reset token</span>
          <input className="w-full rounded-md border border-border bg-bg px-3 py-2 font-mono text-sm text-text-primary" type="text" required value={token} onChange={(e) => setToken(e.target.value)} />
        </label>
        <label className="block text-sm">
          <span className="mb-1 block text-text-secondary">New password</span>
          <input className="w-full rounded-md border border-border bg-bg px-3 py-2 text-text-primary" type="password" autoComplete="new-password" minLength={12} required value={newPassword} onChange={(e) => setNewPassword(e.target.value)} />
        </label>
        <label className="block text-sm">
          <span className="mb-1 block text-text-secondary">Confirm new password</span>
          <input className="w-full rounded-md border border-border bg-bg px-3 py-2 text-text-primary" type="password" autoComplete="new-password" minLength={12} required value={confirm} onChange={(e) => setConfirm(e.target.value)} />
        </label>
        <button type="submit" disabled={pending} className="w-full rounded-md bg-accent-blue px-4 py-2 text-sm font-medium text-white hover:bg-accent-blue/90 disabled:opacity-60">
          {pending ? "Updating password..." : "Set new password"}
        </button>
      </form>
    </AuthLayout>
  );
}

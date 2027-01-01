import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { MockDataBanner } from "../components/ui/MockDataBanner";
import { Panel } from "../components/ui/Panel";
import { StatCard } from "../components/ui/StatCard";
import { StatusBadge } from "../components/ui/StatusBadge";

const tierDistribution = [
  { tier: "Critical", count: 3, color: "#EF4444" },
  { tier: "High", count: 8, color: "#F97316" },
  { tier: "Medium", count: 14, color: "#F59E0B" },
  { tier: "Low", count: 21, color: "#38BDF8" },
  { tier: "None", count: 6, color: "#10B981" },
];

const recentAssessments = [
  { id: "asm_01H...", project: "web-app (mock)", created: "2027-01-01 10:12 UTC", status: "completed", tier: "High" },
  { id: "asm_01G...", project: "api-service (mock)", created: "2027-01-01 09:40 UTC", status: "running", tier: "—" },
  { id: "asm_01F...", project: "web-app (mock)", created: "2026-12-31 18:05 UTC", status: "failed", tier: "—" },
];

function statusTone(status: string): "success" | "warn" | "danger" | "neutral" {
  if (status === "completed") return "success";
  if (status === "running" || status === "queued") return "warn";
  if (status === "failed") return "danger";
  return "neutral";
}

function tierTone(tier: string): "danger" | "warn" | "info" | "success" | "neutral" {
  if (tier === "Critical" || tier === "High") return "danger";
  if (tier === "Medium") return "warn";
  if (tier === "Low") return "info";
  if (tier === "None") return "success";
  return "neutral";
}

export function OverviewPage() {
  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="text-xs font-medium uppercase tracking-[0.18em] text-accent-cyan">Overview</p>
          <h2 className="mt-2 text-2xl font-semibold text-text-primary">Security posture snapshot</h2>
          <p className="mt-1 text-sm text-text-secondary">
            Dashboard shell for approved Phase 5 UI. No live API connected in Step 1.
          </p>
        </div>
        <label className="block text-sm">
          <span className="mb-1 block text-xs text-text-muted">Project selector (mock)</span>
          <select
            className="w-full rounded-md border border-border bg-surface px-3 py-2 text-sm text-text-primary sm:w-56"
            defaultValue="web-app"
            aria-label="Project selector"
          >
            <option value="web-app">web-app (mock)</option>
            <option value="api-service">api-service (mock)</option>
          </select>
        </label>
      </div>

      <MockDataBanner />

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard label="Assessments" value="12" detail="Total recorded (mock)" />
        <StatCard label="Findings (C)" value="148" detail="Approach C count (mock)" />
        <StatCard label="Critical / High" value="3 / 8" detail="Top-tier exposure (mock)" tone="danger" />
        <StatCard label="Engine" value="S0-S5" detail="Single engine source of truth" tone="success" />
      </div>

      <div className="grid gap-6 xl:grid-cols-3">
        <Panel
          title="Risk Tier Distribution"
          subtitle="Recharts visualization (mock values; runtime will use verbatim API projections)."
          className="xl:col-span-2"
          action={<StatusBadge label="MOCK DATA" tone="warn" />}
        >
          <div className="h-72 w-full" role="img" aria-label="Risk tier distribution chart (mock data): Critical 3, High 8, Medium 14, Low 21, None 6.">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={tierDistribution} margin={{ top: 10, right: 10, left: -10, bottom: 0 }}>
                <CartesianGrid stroke="#24344D" strokeDasharray="3 3" vertical={false} />
                <XAxis dataKey="tier" tick={{ fill: "#9AAEC9", fontSize: 12 }} axisLine={{ stroke: "#24344D" }} tickLine={false} />
                <YAxis tick={{ fill: "#9AAEC9", fontSize: 12 }} axisLine={false} tickLine={false} allowDecimals={false} />
                <Tooltip
                  cursor={{ fill: "#16243A" }}
                  contentStyle={{ background: "#111C2E", border: "1px solid #24344D", borderRadius: "8px", color: "#E6EDF7" }}
                  labelStyle={{ color: "#E6EDF7" }}
                />
                <Bar dataKey="count" radius={[4, 4, 0, 0]} name="Count (mock)">
                  {tierDistribution.map((entry) => (
                    <Cell key={entry.tier} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
          <div className="mt-4 flex flex-wrap gap-2" aria-label="Tier legend">
            {tierDistribution.map((entry) => (
              <span key={entry.tier} className="inline-flex items-center gap-2 rounded-md border border-border bg-elevated px-2.5 py-1 text-xs text-text-secondary">
                <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: entry.color }} />
                {entry.tier}
              </span>
            ))}
          </div>
        </Panel>

        <Panel title="Engine Provenance" subtitle="Displayed from assessment metadata in runtime (mock).">
          <dl className="space-y-3 text-sm">
            <div className="flex items-start justify-between gap-4 border-b border-border/60 pb-3">
              <dt className="text-text-muted">Assessment timestamp</dt>
              <dd className="font-mono text-text-secondary">2027-01-01T10:12:00Z</dd>
            </div>
            <div className="flex items-start justify-between gap-4 border-b border-border/60 pb-3">
              <dt className="text-text-muted">Snapshot ref</dt>
              <dd className="font-mono text-text-secondary">mock-snapshot</dd>
            </div>
            <div className="flex items-start justify-between gap-4 border-b border-border/60 pb-3">
              <dt className="text-text-muted">Cache policy</dt>
              <dd className="text-text-secondary">Server-controlled (mock)</dd>
            </div>
            <div className="flex items-start justify-between gap-4">
              <dt className="text-text-muted">Result source</dt>
              <dd className="text-text-secondary">Engine/API only (no client scoring)</dd>
            </div>
          </dl>
        </Panel>
      </div>

      <Panel
        title="Recent Assessments"
        subtitle="Table shell (mock rows). Actions will be wired to approved API in later steps."
        action={<span className="text-xs text-text-muted">Showing 3 mock rows</span>}
      >
        <div className="overflow-x-auto">
          <table className="min-w-full text-left text-sm">
              <caption className="sr-only">Recent assessments (mock data)</caption>
            <thead className="border-b border-border text-xs uppercase tracking-wide text-text-muted">
              <tr>
                <th scope="col" className="px-3 py-2 font-medium">ID</th>
                <th scope="col" className="px-3 py-2 font-medium">Project</th>
                <th scope="col" className="px-3 py-2 font-medium">Created</th>
                <th scope="col" className="px-3 py-2 font-medium">Status</th>
                <th scope="col" className="px-3 py-2 font-medium">Tier</th>
                <th scope="col" className="px-3 py-2 font-medium">Action</th>
              </tr>
            </thead>
            <tbody>
              {recentAssessments.map((row) => (
                <tr key={row.id} className="border-b border-border/50 text-text-secondary">
                  <td className="px-3 py-3 font-mono text-xs text-text-primary">{row.id}</td>
                  <td className="px-3 py-3">{row.project}</td>
                  <td className="px-3 py-3 font-mono text-xs">{row.created}</td>
                  <td className="px-3 py-3">
                    <StatusBadge label={row.status} tone={statusTone(row.status)} />
                  </td>
                  <td className="px-3 py-3">
                    <StatusBadge label={row.tier} tone={tierTone(row.tier)} />
                  </td>
                  <td className="px-3 py-3">
                    <button
                      type="button"
                      className="rounded border border-border px-2.5 py-1 text-xs text-text-secondary hover:border-accent-blue/40 hover:text-text-primary"
                      aria-label={`Open ${row.id} (not connected)`}
                    >
                      Open
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
}

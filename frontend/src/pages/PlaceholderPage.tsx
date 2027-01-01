import { Panel } from "../components/ui/Panel";

type PlaceholderPageProps = {
  title: string;
  description: string;
};

export function PlaceholderPage({ title, description }: PlaceholderPageProps) {
  return (
    <div className="space-y-6">
      <div>
        <p className="text-xs font-medium uppercase tracking-[0.18em] text-accent-cyan">Phase 6 shell</p>
        <h2 className="mt-2 text-2xl font-semibold text-text-primary">{title}</h2>
        <p className="mt-1 text-sm text-text-secondary">{description}</p>
      </div>
      <Panel title="Not implemented in Step 1" subtitle="This route exists to match the approved navigation shell.">
        <p className="text-sm text-text-secondary">
          Implementation is deferred to later authorized Phase 6 steps. No API calls, mock scoring, or backend
          integration are performed here.
        </p>
      </Panel>
    </div>
  );
}

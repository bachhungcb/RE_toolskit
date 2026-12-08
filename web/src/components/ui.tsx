import { useState, type ReactNode } from 'react';
import { SEVERITY_LABEL, scoreSeverity, type Severity } from '@/lib/format';

export function Panel({ title, actions, children, className }: {
  title?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`panel ${className ?? ''}`}>
      {title || actions ? (
        <header className="panel-head">
          {title ? <h2>{title}</h2> : null}
          <span className="grow" />
          {actions}
        </header>
      ) : null}
      {children}
    </section>
  );
}

/**
 * Severity pill. The text always carries the meaning; `plain` drops the icon and
 * colors the text instead (used in the dense sample list).
 */
export function SeverityBadge({ severity, plain, children }: { severity: Severity; plain?: boolean; children?: ReactNode }) {
  const label = children ?? SEVERITY_LABEL[severity];
  if (plain) return <span className={`badge plain ${severity}`}>{label}</span>;
  const icon = severity === 'bad' ? '●' : severity === 'warn' ? '▲' : severity === 'good' ? '✓' : '○';
  return (
    <span className={`badge ${severity}`}>
      <span aria-hidden>{icon}</span> {label}
    </span>
  );
}

export function ScoreBadge({ score, plain }: { score: number | null; plain?: boolean }) {
  if (score == null) return <span className="muted">—</span>;
  return <SeverityBadge severity={scoreSeverity(score)} plain={plain}>{score}/10</SeverityBadge>;
}

export function StatTile({ label, value, hint, tone }: {
  label: string;
  value: ReactNode;
  hint?: ReactNode;
  tone?: Severity;
}) {
  return (
    <div className="stat">
      <div className="stat-label">{label}</div>
      <div className={`stat-value ${tone ?? ''}`}>{value}</div>
      {hint ? <div className="stat-hint">{hint}</div> : null}
    </div>
  );
}

export function CopyButton({ text, label = 'Copy' }: { text: string; label?: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      className="btn-sm"
      onClick={async () => {
        await navigator.clipboard?.writeText(text);
        setDone(true);
        setTimeout(() => setDone(false), 1200);
      }}
    >
      {done ? 'Đã copy' : label}
    </button>
  );
}

export function ProgressBar({ value, label }: { value: number; label?: string }) {
  const pct = Math.max(0, Math.min(100, value * 100));
  return (
    <div className="progress" role="progressbar" aria-valuenow={Math.round(pct)} aria-valuemin={0} aria-valuemax={100} aria-label={label}>
      <div style={{ width: `${pct}%` }} />
    </div>
  );
}

export interface TabItem<K extends string> {
  key: K;
  label: ReactNode;
  disabled?: boolean;
}

export function Tabs<K extends string>({ items, value, onChange }: {
  items: TabItem<K>[];
  value: K;
  onChange: (k: K) => void;
}) {
  return (
    <div className="tabs" role="tablist">
      {items.map((t) => (
        <button
          key={t.key}
          type="button"
          role="tab"
          aria-selected={value === t.key}
          className={value === t.key ? 'on' : undefined}
          disabled={t.disabled}
          onClick={() => onChange(t.key)}
        >
          {t.label}
        </button>
      ))}
    </div>
  );
}

export function ErrorText({ error }: { error: unknown }) {
  if (!error) return null;
  return <div className="err" role="alert">{error instanceof Error ? error.message : String(error)}</div>;
}

export function Loading({ label = 'Đang tải…' }: { label?: string }) {
  return <div className="muted loading">{label}</div>;
}

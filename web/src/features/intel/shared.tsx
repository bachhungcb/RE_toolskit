import { Fragment } from 'react';
import { SeverityBadge } from '@/components/ui';
import type { Severity } from '@/lib/format';
import type { IntelJob, IntelLevel } from '@/lib/types';

export const LEVELS: IntelLevel[] = ['Độc hại', 'Nghi ngờ', 'Rủi ro thấp', 'An toàn'];

export const LEVEL_SEVERITY: Record<IntelLevel, Severity> = {
  'Độc hại': 'bad',
  'Nghi ngờ': 'warn',
  'Rủi ro thấp': 'muted',
  'An toàn': 'good',
};

export function LevelBadge({ level, plain }: { level: IntelLevel; plain?: boolean }) {
  return (
    <SeverityBadge severity={LEVEL_SEVERITY[level] ?? 'muted'} plain={plain}>
      {level}
    </SeverityBadge>
  );
}

export function JobStatus({ job }: { job: Pick<IntelJob, 'status' | 'summary'> }) {
  if (job.status === 'error') return <SeverityBadge plain severity="bad">lỗi</SeverityBadge>;
  if (job.status !== 'done') return <span className="badge pulse">{job.status === 'queued' ? 'đang chờ' : 'đang chạy'}</span>;
  const worst = LEVELS.find((l) => (job.summary?.[l] ?? 0) > 0);
  return worst ? <LevelBadge level={worst} plain /> : <span className="muted">xong</span>;
}

/** Short "2 độc hại · 1 nghi ngờ" line for a finished job. */
export function SummaryLine({ summary }: { summary: IntelJob['summary'] }) {
  if (!summary) return <span className="muted">—</span>;
  const parts = LEVELS.filter((l) => (summary[l] ?? 0) > 0);
  if (!parts.length) return <span className="muted">—</span>;
  return (
    <span className="small">
      {parts.map((l, i) => (
        <Fragment key={l}>
          {i ? ' · ' : ''}
          <span className={LEVEL_SEVERITY[l] === 'muted' ? 'muted' : LEVEL_SEVERITY[l]}>
            {summary[l]} {l.toLowerCase()}
          </span>
        </Fragment>
      ))}
    </span>
  );
}

const URL_RE = /(https?:\/\/[^\s|]+)/g;

/** Multi-line worker text with clickable links (opened in a new tab, no referrer). */
export function RichText({ text }: { text?: string }) {
  if (!text) return <span className="muted">—</span>;
  return (
    <div className="intel-text">
      {text.split('\n').map((line, i) => (
        <div key={i} className={line.startsWith('   ↳') ? 'muted small' : undefined}>
          {line.split(URL_RE).map((part, j) =>
            j % 2 ? (
              <a key={j} href={part} target="_blank" rel="noopener noreferrer" className="break">
                {part.length > 80 ? `${part.slice(0, 77)}…` : part}
              </a>
            ) : (
              <Fragment key={j}>{part}</Fragment>
            ),
          )}
        </div>
      ))}
    </div>
  );
}

/**
 * Light client-side preview of what the API will accept: split like the server
 * (whitespace , ; |), refang [.] (.) hxxp, dedupe. The server stays the judge.
 */
export function previewTargets(text: string): string[] {
  const seen = new Set<string>();
  for (const tok of text.split(/[\s,;|]+/)) {
    let s = tok.trim().replace(/^["'<>(){}]+|["'<>(){}]+$/g, '');
    if (!s) continue;
    s = s.replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)/gi, '.').replace(/^h[xt]{2}p(s?):/i, 'http$1:');
    s = s.replace(/^[a-z]+:\/\//i, '').split(/[/?#]/)[0].replace(/^.*@/, '').toLowerCase().replace(/\.$/, '');
    if (s) seen.add(s);
  }
  return [...seen];
}

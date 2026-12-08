// Small dependency-free SVG/HTML charts. Single series, one hue, thin marks,
// value labels in text color, per-mark tooltips; a table always sits nearby.
import { scoreSeverity, SEVERITY_LABEL } from '@/lib/format';

export interface BarDatum {
  label: string;
  value: number;
  /** Optional link or extra text shown in the tooltip. */
  hint?: string;
}

/** Horizontal bars (HTML/CSS: crisp text, wraps long labels, no layout math). */
export function HBarChart({ data, max, unit = '', ariaLabel }: {
  data: BarDatum[];
  max?: number;
  unit?: string;
  ariaLabel: string;
}) {
  if (!data.length) return null;
  let top = max ?? 0;
  if (max == null) for (const d of data) top = Math.max(top, d.value);
  return (
    <ul className="hbar" aria-label={ariaLabel}>
      {data.map((d) => (
        <li key={d.label} title={`${d.label}: ${d.value}${unit}${d.hint ? ` — ${d.hint}` : ''}`}>
          <span className="hbar-label">{d.label}</span>
          <span className="hbar-track">
            <span className="hbar-fill" style={{ width: `${top ? (d.value / top) * 100 : 0}%` }} />
          </span>
          <span className="hbar-value">
            {d.value.toLocaleString()}
            {unit}
          </span>
        </li>
      ))}
    </ul>
  );
}

/** Semicircle score gauge 0-10. The number and verdict text carry the meaning. */
export function ScoreGauge({ score, verdict }: { score: number; verdict?: string | null }) {
  const sev = scoreSeverity(score);
  const r = 52;
  const len = Math.PI * r;
  const frac = Math.max(0, Math.min(1, score / 10));
  return (
    <figure className="gauge" aria-label={`Điểm ${score}/10${verdict ? `, ${verdict}` : ''}`}>
      <svg viewBox="0 0 128 72" role="img">
        <path d="M12 66 A52 52 0 0 1 116 66" className="gauge-track" />
        <path
          d="M12 66 A52 52 0 0 1 116 66"
          className={`gauge-fill ${sev}`}
          strokeDasharray={`${len * frac} ${len}`}
        />
        <text x="64" y="60" textAnchor="middle" className="gauge-num">
          {score}
        </text>
      </svg>
      <figcaption>
        <strong className={sev}>{SEVERITY_LABEL[sev]}</strong>
        {verdict ? <span className="muted"> · {verdict}</span> : null}
      </figcaption>
    </figure>
  );
}

/** Distribution of samples per severity band as one segmented bar + legend. */
export function SeverityBar({ counts }: { counts: { good: number; warn: number; bad: number } }) {
  const total = counts.good + counts.warn + counts.bad;
  if (!total) return null;
  const parts = (['bad', 'warn', 'good'] as const).filter((k) => counts[k] > 0);
  return (
    <div className="sevbar">
      <div className="sevbar-track" role="img" aria-label="Phân bố mức độ">
        {parts.map((k) => (
          <span
            key={k}
            className={`sevbar-seg ${k}`}
            style={{ flexGrow: counts[k] }}
            title={`${SEVERITY_LABEL[k]}: ${counts[k]}`}
          />
        ))}
      </div>
      <ul className="legend">
        {parts.map((k) => (
          <li key={k}>
            <span className={`swatch ${k}`} aria-hidden /> {SEVERITY_LABEL[k]} <strong>{counts[k]}</strong>
          </li>
        ))}
      </ul>
    </div>
  );
}

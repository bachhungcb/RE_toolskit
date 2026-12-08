const UNITS = ['B', 'KB', 'MB', 'GB', 'TB'];

export function fmtSize(n: number | null | undefined): string {
  if (n == null) return '—';
  let i = 0;
  let v = n;
  while (v >= 1024 && i < UNITS.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(i ? 1 : 0)} ${UNITS[i]}`;
}

const timeFmt = new Intl.DateTimeFormat('vi-VN', { dateStyle: 'short', timeStyle: 'medium', hour12: false });

export function fmtTime(ts: number | null | undefined): string {
  return ts ? timeFmt.format(new Date(ts * 1000)) : '—';
}

export function fmtDuration(seconds: number | null | undefined): string {
  if (seconds == null || seconds < 0) return '—';
  const s = Math.round(seconds);
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m${String(s % 60).padStart(2, '0')}s`;
  return `${Math.floor(s / 3600)}h${String(Math.round((s % 3600) / 60)).padStart(2, '0')}m`;
}

export type Severity = 'good' | 'warn' | 'bad' | 'muted';

/** Same bands as the engines: 0-2 low, 3-6 suspicious, 7-10 malicious. */
export function scoreSeverity(score: number | null | undefined): Severity {
  if (score == null) return 'muted';
  if (score >= 7) return 'bad';
  if (score >= 3) return 'warn';
  return 'good';
}

export const SEVERITY_LABEL: Record<Severity, string> = {
  good: 'Thấp',
  warn: 'Đáng ngờ',
  bad: 'Nguy hiểm',
  muted: 'Chưa có',
};

export function mitreUrl(id: string): string {
  return `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`;
}

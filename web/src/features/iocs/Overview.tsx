import { useMemo } from 'react';
import { HBarChart, type BarDatum } from '@/components/charts';
import { Panel, SeverityBadge, StatTile } from '@/components/ui';
import { scoreSeverity } from '@/lib/format';
import type { Iocs } from '@/lib/types';
import { MitreLink } from './columns';

function countBy<T>(rows: T[] | undefined, key: (r: T) => string | undefined, limit = 10): BarDatum[] {
  const m = new Map<string, number>();
  for (const r of rows ?? []) {
    const k = key(r);
    if (k) m.set(k, (m.get(k) ?? 0) + 1);
  }
  return [...m]
    .map(([label, value]) => ({ label, value }))
    .sort((a, b) => b.value - a.value)
    .slice(0, limit);
}

/** Headline numbers + why the score is what it is. Every chart has a table in the IOC tab. */
export function Overview({ iocs }: { iocs: Iocs }) {
  const score = iocs.scoring?.total ?? iocs.suspicion_score ?? null;

  const charts = useMemo(() => {
    const breakdown: BarDatum[] = (iocs.scoring?.breakdown ?? [])
      .filter((b) => b.points > 0)
      .map((b) => ({ label: b.reason, value: b.points }))
      .sort((a, b) => b.value - a.value);
    return {
      breakdown,
      reductions: iocs.scoring?.trust_reductions ?? [],
      netTypes: countBy(iocs.network, (n) => n.type),
      procs: countBy(iocs.network, (n) => n.process, 8),
      tactics: countBy(iocs.alerts, (a) => a.tool),
    };
  }, [iocs]);

  const tiles: [string, number | undefined][] = [
    ['Mạng', iocs.network?.length],
    ['Tiến trình', iocs.processes?.length],
    ['Hash', iocs.hashes?.length],
    ['Service', iocs.services?.length],
    ['File', iocs.filesystem?.length],
    ['Registry', iocs.registry?.length],
    ['Mutex', iocs.mutexes?.length],
    ['MITRE', iocs.mitre_attck?.length],
    ['Cảnh báo tool', iocs.alerts?.length],
  ];

  return (
    <div className="stack">
      <div className="stats">
        <StatTile
          label="Điểm nghi ngờ"
          value={score != null ? `${score}/${iocs.scoring?.max ?? 10}` : '—'}
          tone={scoreSeverity(score)}
          hint={iocs.verdict ?? iocs.scoring?.verdict}
        />
        {tiles
          .filter(([, n]) => n)
          .map(([label, n]) => (
            <StatTile key={label} label={label} value={n!.toLocaleString()} />
          ))}
      </div>

      <div className="grid-2">
        <Panel title="Điểm đến từ đâu" className="flat">
          {charts.breakdown.length ? (
            <HBarChart data={charts.breakdown} unit=" đ" ariaLabel="Các yếu tố cộng điểm" />
          ) : (
            <div className="muted">Không có yếu tố cộng điểm.</div>
          )}
          {charts.reductions.length ? (
            <>
              <h3 className="small muted">Giảm trừ (tin cậy)</h3>
              <ul className="plain small">
                {charts.reductions.map((r) => (
                  <li key={r.reason}>
                    <SeverityBadge severity="good">{r.points}</SeverityBadge> {r.reason}
                  </li>
                ))}
              </ul>
            </>
          ) : null}
        </Panel>

        {iocs.mitre_attck?.length ? (
          <Panel title={`MITRE ATT&CK (${iocs.mitre_attck.length})`} className="flat">
            <ul className="mitre-list">
              {iocs.mitre_attck.map((t) => (
                <li key={t.technique_id}>
                  <MitreLink id={t.technique_id} /> <span>{t.technique_name}</span>
                </li>
              ))}
            </ul>
          </Panel>
        ) : null}

        {charts.netTypes.length ? (
          <Panel title="IOC mạng theo loại" className="flat">
            <HBarChart data={charts.netTypes} ariaLabel="Số IOC mạng theo loại" />
          </Panel>
        ) : null}

        {charts.procs.length ? (
          <Panel title="Tiến trình có kết nối" className="flat">
            <HBarChart data={charts.procs} ariaLabel="Số kết nối theo tiến trình" />
          </Panel>
        ) : null}

        {charts.tactics.length ? (
          <Panel title="Cảnh báo theo tool" className="flat">
            <HBarChart data={charts.tactics} ariaLabel="Số cảnh báo theo tool" />
          </Panel>
        ) : null}
      </div>
    </div>
  );
}

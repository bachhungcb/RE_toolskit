import { useDeferredValue, useMemo, useState } from 'react';
import { useNavigate } from 'react-router';
import { useSamples } from '@/hooks/queries';
import { scoreSeverity } from '@/lib/format';
import type { Sample } from '@/lib/types';
import { DataTable } from '@/components/DataTable';
import { SeverityBar } from '@/components/charts';
import { ErrorText, Panel, StatTile } from '@/components/ui';
import { UploadPanel } from './UploadPanel';
import { sampleColumns } from './sampleColumns';

export function HomePage({ vtEnabled }: { vtEnabled: boolean }) {
  const navigate = useNavigate();
  const [q, setQ] = useState('');
  // The server search runs on the deferred value: typing stays responsive.
  const deferredQ = useDeferredValue(q.trim());
  const samples = useSamples(deferredQ);
  const data = samples.data ?? EMPTY;

  const stats = useMemo(() => summarize(data), [data]);

  return (
    <div className="stack">
      <UploadPanel vtEnabled={vtEnabled} />

      <div className="stats">
        <StatTile label="Mẫu" value={stats.total} hint={`${stats.file} file · ${stats.memory} dump · ${stats.artifact} artifact`} />
        <StatTile label="Nguy hiểm (≥7)" value={stats.counts.bad} tone={stats.counts.bad ? 'bad' : undefined} />
        <StatTile label="Đáng ngờ (3–6)" value={stats.counts.warn} tone={stats.counts.warn ? 'warn' : undefined} />
        <StatTile label="Đang xử lý" value={stats.active} hint={stats.errors ? `${stats.errors} lỗi` : undefined} />
        <div className="stat stat-wide">
          <div className="stat-label">Phân bố mức độ</div>
          <SeverityBar counts={stats.counts} />
        </div>
      </div>

      <Panel
        title="Mẫu đã phân tích"
        actions={
          <input
            type="search"
            className="search"
            placeholder="Tìm theo SHA-256 / MD5 / SHA-1 / tên file"
            aria-label="Tìm mẫu"
            value={q}
            onChange={(e) => setQ(e.target.value)}
          />
        }
      >
        <ErrorText error={samples.error} />
        <DataTable
          data={data}
          columns={sampleColumns}
          getRowId={(s) => s.sha256}
          searchFrom={Infinity}
          initialSort={[{ id: 'created_at', desc: true }]}
          empty={samples.isPending ? 'Đang tải…' : 'Chưa có mẫu nào.'}
          onRowClick={(s) => navigate(`/samples/${s.sha256}`)}
        />
      </Panel>
    </div>
  );
}

const EMPTY: Sample[] = [];

function summarize(list: Sample[]) {
  const counts = { good: 0, warn: 0, bad: 0 };
  let active = 0;
  let errors = 0;
  let file = 0;
  let memory = 0;
  let artifact = 0;
  for (const s of list) {
    if (s.kind === 'memory') memory++;
    else if (s.kind === 'artifact') artifact++;
    else file++;
    if (s.status === 'queued' || s.status === 'running') active++;
    else if (s.status === 'error') errors++;
    else {
      const sev = scoreSeverity(s.score);
      if (sev !== 'muted') counts[sev]++;
    }
  }
  return { total: list.length, counts, active, errors, file, memory, artifact };
}

import { lazy, Suspense, useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { useNavigate, useParams } from 'react-router';
import { api } from '@/lib/api';
import { fmtDuration, fmtSize, fmtTime } from '@/lib/format';
import { invalidateSample, qk, useIocs, useResultFiles, useSample } from '@/hooks/queries';
import { useSampleLog } from '@/hooks/useSampleLog';
import type { Sample } from '@/lib/types';
import { ScoreGauge } from '@/components/charts';
import { CopyButton, ErrorText, Loading, Panel, SeverityBadge, Tabs } from '@/components/ui';
import { KIND_LABEL } from './sampleColumns';
import { LogView } from './LogView';
import { FilesView } from './FilesView';
import { Overview } from '@/features/iocs/Overview';
import { IocView } from '@/features/iocs/IocView';

// Markdown + sanitizer are only needed when the report tab is opened.
const ReportView = lazy(() => import('./ReportView'));
// IDA tab: big tables + code, loaded only when opened.
const IdaView = lazy(() => import('@/features/ida/IdaView'));
// Dynamic analysis (sandbox agent): loaded only when opened.
const DynamicView = lazy(() => import('@/features/dynamic/DynamicView'));

type Tab = 'overview' | 'report' | 'iocs' | 'ida' | 'dynamic' | 'files' | 'log';

export default function SamplePage() {
  const { sha = '' } = useParams();
  const sample = useSample(sha);
  if (sample.error) return <ErrorText error={sample.error} />;
  if (!sample.data) return <Loading />;
  // Remount per sample so tab/log state never leaks between samples.
  return <SampleDetail key={sha} s={sample.data} />;
}

function SampleDetail({ s }: { s: Sample }) {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const sha = s.sha256;
  const isDone = s.status === 'done';
  const finished = isDone || s.status === 'error';
  const [tab, setTab] = useState<Tab>(isDone ? 'overview' : 'log');
  const [runId, setRunId] = useState(0);
  const [actionError, setActionError] = useState<unknown>(null);

  const log = useSampleLog(sha, runId, (status) => {
    // Already-finished samples replay their log and end with "done": nothing changed.
    if (finished) return;
    invalidateSample(qc, sha);
    if (status === 'done') {
      qc.invalidateQueries({ queryKey: qk.iocs(sha) });
      qc.invalidateQueries({ queryKey: qk.report(sha) });
      qc.invalidateQueries({ queryKey: qk.files(sha) });
      qc.invalidateQueries({ queryKey: qk.ida(sha) });
      setTab((t) => (t === 'log' ? 'overview' : t));
    }
  });

  const iocs = useIocs(sha, isDone);
  const files = useResultFiles(sha, isDone);
  const hasIda = !!files.data?.some((f) => f.name === 'ida_analysis.json');

  async function rerun() {
    setActionError(null);
    try {
      await api(`/api/samples/${sha}/rerun`, { method: 'POST' });
      await invalidateSample(qc, sha);
      setTab('log');
      setRunId((n) => n + 1);
    } catch (e) {
      setActionError(e);
    }
  }

  async function remove() {
    if (!confirm('Xóa mẫu này cùng toàn bộ kết quả? Không thể hoàn tác.')) return;
    try {
      await api(`/api/samples/${sha}`, { method: 'DELETE' });
      qc.removeQueries({ queryKey: ['sample', sha], exact: false });
      qc.invalidateQueries({ queryKey: ['samples'] });
      navigate('/');
    } catch (e) {
      setActionError(e);
    }
  }

  const took = s.started_at && s.finished_at ? s.finished_at - s.started_at : null;

  return (
    <div className="stack">
      <Panel>
        <div className="sample-head">
          <div className="grow">
            <h1 className="break">{s.filename}</h1>
            <div className="muted">
              <span className="badge">{KIND_LABEL[s.kind]}</span> {s.file_type && s.kind === 'file' ? `${s.file_type} · ` : ''}
              {fmtSize(s.size)} · tải lên {fmtTime(s.created_at)}
              {took != null ? ` · phân tích ${fmtDuration(took)}` : ''}
            </div>
            <table className="hashes mono dense">
              <tbody>
                {(
                  [
                    ['SHA-256', s.sha256],
                    ['SHA-1', s.sha1],
                    ['MD5', s.md5],
                  ] as const
                ).map(([k, v]) =>
                  v ? (
                    <tr key={k}>
                      <th>{k}</th>
                      <td className="break">{v}</td>
                      <td>
                        <CopyButton text={v} />
                      </td>
                    </tr>
                  ) : null,
                )}
              </tbody>
            </table>
          </div>
          <div className="sample-score">
            {isDone && s.score != null ? (
              <ScoreGauge score={s.score} verdict={s.verdict} />
            ) : s.status === 'error' ? (
              <SeverityBadge severity="bad">lỗi: {s.error}</SeverityBadge>
            ) : (
              <span className="badge pulse">{s.status === 'queued' ? 'đang chờ hàng đợi' : 'đang phân tích…'}</span>
            )}
            <div className="row end">
              <button type="button" onClick={rerun} disabled={!finished}>
                Phân tích lại
              </button>
              <button type="button" className="danger" onClick={remove}>
                Xóa
              </button>
            </div>
          </div>
        </div>
        <ErrorText error={actionError} />
      </Panel>

      <Panel>
        <Tabs<Tab>
          value={tab}
          onChange={setTab}
          items={[
            { key: 'overview', label: 'Tổng quan', disabled: !iocs.data },
            { key: 'report', label: 'Báo cáo', disabled: !isDone },
            { key: 'iocs', label: 'IOCs', disabled: !iocs.data },
            ...(hasIda ? [{ key: 'ida' as const, label: 'IDA Pro' }] : []),
            ...(s.kind === 'file' ? [{ key: 'dynamic' as const, label: 'Phân tích động' }] : []),
            { key: 'files', label: `File kết quả${files.data ? ` (${files.data.length})` : ''}`, disabled: !files.data?.length },
            { key: 'log', label: `Log (${log.lines.length})` },
          ]}
        />
        {tab === 'overview' && iocs.data ? (
          <Overview iocs={iocs.data} />
        ) : tab === 'report' ? (
          <Suspense fallback={<Loading />}>
            <ReportView sha={sha} />
          </Suspense>
        ) : tab === 'iocs' && iocs.data ? (
          <IocView iocs={iocs.data} sha={sha} />
        ) : tab === 'ida' && hasIda ? (
          <Suspense fallback={<Loading />}>
            <IdaView sha={sha} />
          </Suspense>
        ) : tab === 'dynamic' && s.kind === 'file' ? (
          <Suspense fallback={<Loading />}>
            <DynamicView sample={s} />
          </Suspense>
        ) : tab === 'files' && files.data ? (
          <FilesView sha={sha} files={files.data} />
        ) : (
          <LogView lines={log.lines} live={log.streaming && !finished} />
        )}
      </Panel>
    </div>
  );
}

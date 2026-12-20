import { useMemo, useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { Link, useNavigate } from 'react-router';
import { api } from '@/lib/api';
import { fmtTime } from '@/lib/format';
import { qk, useIntelJobs, useIntelSources } from '@/hooks/queries';
import type { IntelJob, IntelSourcesState, IntelTarget } from '@/lib/types';
import { DataTable, type Columns } from '@/components/DataTable';
import { ErrorText, Panel } from '@/components/ui';
import { JobStatus, previewTargets, SummaryLine } from './shared';

const PLACEHOLDER = `Mỗi dòng một domain / IP / URL (có thể dán defang):
evil-domain[.]top
hxxps://login.paypa1[.]com/verify
185.220.101.1
8.8.8.8, example.com`;

const SOURCE_LABELS: [keyof IntelSourcesState, string, string][] = [
  ['virustotal', 'VirusTotal', 'VT_API_KEY'],
  ['otx', 'AlienVault OTX', ''],
  ['abuseipdb', 'AbuseIPDB', 'ABUSEIPDB_API_KEY'],
  ['urlhaus', 'URLhaus', 'ABUSECH_AUTH_KEY'],
  ['threatfox', 'ThreatFox', 'ABUSECH_AUTH_KEY'],
  ['internetdb', 'Shodan InternetDB', ''],
  ['rdap', 'RDAP/WHOIS', ''],
];

const jobColumns: Columns<IntelJob> = [
  {
    accessorKey: 'title',
    header: 'Đối tượng',
    cell: ({ row }) => (
      <Link to={`/intel/${row.original.id}`} className="mono break" onClick={(e) => e.stopPropagation()}>
        {row.original.title}
      </Link>
    ),
  },
  { accessorKey: 'count', header: 'Số mục' },
  { accessorKey: 'status', header: 'Trạng thái', cell: ({ row }) => <JobStatus job={row.original} /> },
  {
    id: 'summary',
    header: 'Kết quả',
    enableSorting: false,
    cell: ({ row }) =>
      row.original.status === 'error' ? (
        <span className="bad small">{row.original.error}</span>
      ) : (
        <SummaryLine summary={row.original.summary} />
      ),
  },
  { accessorKey: 'created_at', header: 'Thời gian', cell: ({ getValue }) => <span className="nowrap">{fmtTime(getValue() as number)}</span> },
];

export default function IntelPage() {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const jobs = useIntelJobs();
  const sources = useIntelSources();
  const [text, setText] = useState('');
  const [vt, setVt] = useState(true);
  const [probe, setProbe] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const preview = useMemo(() => previewTargets(text), [text]);
  const src = sources.data?.sources;
  const max = sources.data?.max_targets ?? 200;
  const vtAvailable = !!src?.virustotal;

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await api<{ id: string; targets: IntelTarget[]; rejected?: string[] }>('/api/intel', {
        method: 'POST',
        body: { targets: text, vt: vt && vtAvailable, probe },
      });
      qc.invalidateQueries({ queryKey: qk.intelJobs });
      navigate(`/intel/${r.id}`, { state: { rejected: r.rejected ?? [] } });
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  const vtMinutes = src?.vt_rate_per_min && vt && vtAvailable ? Math.ceil(preview.length / src.vt_rate_per_min) : 0;

  return (
    <div className="stack">
      <Panel title="Đánh giá Domain / IP">
        <form className="intel-form" onSubmit={submit}>
          <div>
            <label htmlFor="intel-targets">Danh sách domain / IP / URL (tối đa {max})</label>
            <textarea
              id="intel-targets"
              value={text}
              onChange={(e) => setText(e.target.value)}
              placeholder={PLACEHOLDER}
              spellCheck={false}
              autoComplete="off"
            />
            <div className="row small" style={{ marginTop: 6 }}>
              <span className="muted">
                {preview.length ? `${preview.length} mục (sau khi bỏ trùng)` : 'Phân tách bằng xuống dòng, dấu phẩy, chấm phẩy hoặc khoảng trắng.'}
              </span>
              {preview.length > max ? <span className="bad">vượt quá {max} mục</span> : null}
            </div>
            <ErrorText error={error} />
          </div>
          <div className="opts">
            <label className="chk" title={vtAvailable ? '' : 'Worker chưa có VT_API_KEY'}>
              <input type="checkbox" checked={vt && vtAvailable} disabled={!vtAvailable} onChange={(e) => setVt(e.target.checked)} />
              Tra VirusTotal
            </label>
            {vtMinutes > 1 ? (
              <div className="muted small">
                VT giới hạn {src?.vt_rate_per_min} lượt/phút: khoảng {vtMinutes} phút cho {preview.length} mục.
              </div>
            ) : null}
            <label className="chk">
              <input type="checkbox" checked={probe} onChange={(e) => setProbe(e.target.checked)} />
              Truy cập trực tiếp (HTTP/HTTPS) để kiểm tra trạng thái
            </label>
            <div className="muted small">
              Server sẽ gửi 1 request GET tới domain/IP: đối tượng thấy IP của server. Bỏ chọn khi cần ẩn danh; khi đó
              trạng thái active chỉ dựa vào DNS / Shodan.
            </div>
            <div>
              <label>Nguồn dữ liệu</label>
              {sources.data && !sources.data.online ? (
                <div className="warn small">▲ Intel worker chưa chạy (service intelworker): job sẽ nằm trong hàng đợi.</div>
              ) : (
                <div className="src-list">
                  {SOURCE_LABELS.map(([k, label, env]) => (
                    <span key={k} className={`badge ${src?.[k] ? 'good' : 'muted'}`} title={!src?.[k] && env ? `Thiếu ${env}` : undefined}>
                      <span aria-hidden>{src?.[k] ? '✓' : '○'}</span> {label}
                    </span>
                  ))}
                </div>
              )}
              <div className="muted small" style={{ marginTop: 6 }}>
                URLVoid, Fortinet và Google không có API miễn phí: báo cáo kèm link để tra thủ công.
              </div>
            </div>
            <button type="submit" className="primary" disabled={busy || !preview.length || preview.length > max}>
              {busy ? 'Đang gửi…' : `Đánh giá ${preview.length || ''} mục`}
            </button>
          </div>
        </form>
      </Panel>

      <Panel title="Lịch sử đánh giá">
        <ErrorText error={jobs.error} />
        <DataTable
          data={jobs.data ?? EMPTY}
          columns={jobColumns}
          getRowId={(j) => j.id}
          initialSort={[{ id: 'created_at', desc: true }]}
          empty={jobs.isPending ? 'Đang tải…' : 'Chưa có lần đánh giá nào.'}
          onRowClick={(j) => navigate(`/intel/${j.id}`)}
        />
      </Panel>
    </div>
  );
}

const EMPTY: IntelJob[] = [];

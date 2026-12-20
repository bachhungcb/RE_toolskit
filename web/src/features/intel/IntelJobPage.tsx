import { Fragment, useMemo, useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { Link, useLocation, useNavigate, useParams } from 'react-router';
import { api } from '@/lib/api';
import { fmtDuration, fmtTime } from '@/lib/format';
import { qk, useIntelJob } from '@/hooks/queries';
import type { IntelJobDetail, IntelLevel, IntelResult } from '@/lib/types';
import { ErrorText, Loading, Panel, ProgressBar, StatTile } from '@/components/ui';
import { JobStatus, LEVEL_SEVERITY, LEVELS, LevelBadge, RichText } from './shared';

const SECTIONS: [keyof IntelResult['columns'], string][] = [
  ['reputation', '1. Đánh giá rủi ro & Danh tiếng'],
  ['campaigns', '2. Chiến dịch tấn công'],
  ['hidden', '3. Rủi ro tiềm ẩn (domain fake / VPS)'],
  ['whois', '4a. Tổ chức đăng ký (WHOIS)'],
  ['hosting', '4b. IP Hosting'],
  ['active', '4c. Trạng thái Active'],
  ['services', '5. Dịch vụ đang chạy'],
];

export default function IntelJobPage() {
  const { id = '' } = useParams();
  const q = useIntelJob(id);
  if (q.error) return <ErrorText error={q.error} />;
  if (!q.data) return <Loading />;
  return <JobDetail key={id} d={q.data} />;
}

function JobDetail({ d }: { d: IntelJobDetail }) {
  const { job, result } = d;
  const qc = useQueryClient();
  const navigate = useNavigate();
  const location = useLocation();
  const rejected = (location.state as { rejected?: string[] } | null)?.rejected ?? [];
  const [filter, setFilter] = useState<IntelLevel | null>(null);
  const [open, setOpen] = useState<Set<string>>(() => new Set());
  const [actionError, setActionError] = useState<unknown>(null);
  const active = job.status === 'queued' || job.status === 'running';

  // Finished targets in input order, then the ones still waiting.
  const rows = useMemo(() => {
    const done = new Map((result?.results ?? []).map((r) => [r.value, r]));
    return d.targets.map((t, i) => ({ t, i, r: done.get(t.value) }));
  }, [d.targets, result]);
  const counts = useMemo(() => {
    const c: Record<IntelLevel, number> = { 'Độc hại': 0, 'Nghi ngờ': 0, 'Rủi ro thấp': 0, 'An toàn': 0 };
    for (const { r } of rows) if (r) c[r.level] = (c[r.level] ?? 0) + 1;
    return c;
  }, [rows]);
  const shown = filter ? rows.filter((x) => x.r?.level === filter) : rows;
  const doneCount = result?.done ?? 0;

  function toggle(v: string) {
    setOpen((s) => {
      const n = new Set(s);
      if (n.has(v)) n.delete(v);
      else n.add(v);
      return n;
    });
  }

  async function rerun() {
    setActionError(null);
    try {
      const r = await api<{ id: string }>('/api/intel', {
        method: 'POST',
        body: { targets: d.targets.map((t) => t.input || t.value).join('\n'), vt: job.vt, probe: job.probe },
      });
      qc.invalidateQueries({ queryKey: qk.intelJobs });
      navigate(`/intel/${r.id}`);
    } catch (e) {
      setActionError(e);
    }
  }

  async function remove() {
    if (!window.confirm('Xoá kết quả đánh giá này?')) return;
    try {
      await api(`/api/intel/${job.id}`, { method: 'DELETE' });
      qc.invalidateQueries({ queryKey: qk.intelJobs });
      navigate('/intel');
    } catch (e) {
      setActionError(e);
    }
  }

  return (
    <div className="stack">
      <div className="row">
        <Link to="/intel">‹ Domain/IP</Link>
      </div>
      <Panel
        title={
          <span className="row">
            <span className="mono break">{job.title}</span> <JobStatus job={job} />
          </span>
        }
        actions={
          <div className="row">
            {d.has_xlsx ? (
              <a className="btn btn-sm" href={`/api/intel/${job.id}/report.xlsx`}>
                Tải Excel
              </a>
            ) : null}
            {result ? (
              <a className="btn btn-sm" href={`/api/intel/${job.id}/result.json`}>
                JSON
              </a>
            ) : null}
            <button type="button" className="btn-sm" onClick={rerun} disabled={active}>
              Đánh giá lại
            </button>
            <button type="button" className="btn-sm danger" onClick={remove} disabled={active}>
              Xoá
            </button>
          </div>
        }
      >
        <div className="muted small">
          {job.count} mục · tạo {fmtTime(job.created_at)}
          {job.finished_at && job.started_at ? ` · chạy ${fmtDuration(job.finished_at - job.started_at)}` : ''}
          {' · '}VirusTotal {result?.options.vt ?? job.vt ? 'có' : 'không'} · HTTP probe {job.probe ? 'có' : 'không'}
        </div>
        {active ? (
          <div style={{ marginTop: 10 }}>
            <ProgressBar value={job.count ? doneCount / job.count : 0} label="Tiến độ" />
            <div className="muted small" style={{ marginTop: 4 }}>
              {job.status === 'queued' ? 'Đang chờ intel worker…' : `Đã xong ${doneCount}/${job.count}`}
            </div>
          </div>
        ) : null}
        {job.error ? <div className="err">{job.error}</div> : null}
        {rejected.length ? <div className="warn small">Bỏ qua (không phải domain/IP): {rejected.join(', ')}</div> : null}
        <ErrorText error={actionError} />
      </Panel>

      <div className="stats">
        {LEVELS.map((l) => (
          <button
            key={l}
            type="button"
            className={`stat ${filter === l ? 'chip on' : ''}`}
            style={{ textAlign: 'left' }}
            aria-pressed={filter === l}
            onClick={() => setFilter((f) => (f === l ? null : l))}
          >
            <div className="stat-label">{l}</div>
            <div className={`stat-value ${counts[l] && LEVEL_SEVERITY[l] !== 'muted' ? LEVEL_SEVERITY[l] : ''}`}>{counts[l]}</div>
          </button>
        ))}
        <StatTile label="Tổng" value={`${doneCount}/${job.count}`} hint={filter ? 'bấm ô đang chọn để bỏ lọc' : 'bấm một mức để lọc'} />
      </div>

      <Panel title="Kết quả" actions={<span className="muted small">Bấm một dòng để xem chi tiết 5 bước</span>}>
        <div className="dt-scroll">
          <table>
            <thead>
              <tr>
                <th>STT</th>
                <th>Domain / IP</th>
                <th>Mức rủi ro</th>
                <th>Miêu tả rủi ro</th>
                <th>Khuyến nghị</th>
              </tr>
            </thead>
            <tbody>
              {shown.length ? (
                shown.map(({ t, i, r }) => (
                  <Fragment key={t.value}>
                    <tr className={r ? 'clickable' : undefined} onClick={r ? () => toggle(t.value) : undefined}>
                      <td>{i + 1}</td>
                      <td>
                        <div className="mono break">{t.value}</div>
                        {t.input && t.input !== t.value ? <div className="muted small break">{t.input}</div> : null}
                        <div className="muted small">{t.kind === 'ip' ? 'IP' : 'domain'}</div>
                      </td>
                      <td>{r ? <LevelBadge level={r.level} /> : <span className="badge pulse">đang chờ</span>}</td>
                      <td className="intel-desc">{r?.description ?? ''}</td>
                      <td className="intel-desc small">{r?.recommendation ?? ''}</td>
                    </tr>
                    {r && open.has(t.value) ? (
                      <tr>
                        <td colSpan={5}>
                          <ResultDetail r={r} />
                        </td>
                      </tr>
                    ) : null}
                  </Fragment>
                ))
              ) : (
                <tr>
                  <td colSpan={5} className="muted">
                    {filter ? 'Không có mục nào ở mức này.' : 'Chưa có kết quả.'}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
}

function ResultDetail({ r }: { r: IntelResult }) {
  const ev = r.evidence;
  return (
    <div className="intel-detail stack">
      <div className="grid-2">
        {SECTIONS.map(([k, title]) => (
          <section key={k} className="panel flat">
            <h3>{title}</h3>
            <RichText text={r.columns[k]} />
          </section>
        ))}
        {ev ? (
          <section className="panel flat">
            <h3>Căn cứ phân loại (điểm {r.points ?? 0})</h3>
            <ul className="reasons small">
              {ev.strong.map((s) => (
                <li key={s} className="bad">
                  ● {s}
                </li>
              ))}
              {ev.risks.map((x) => (
                <li key={x.text}>
                  +{x.points} {x.text}
                </li>
              ))}
              {ev.good.map((s) => (
                <li key={s} className="good">
                  ✓ {s}
                </li>
              ))}
              {!ev.strong.length && !ev.risks.length && !ev.good.length ? <li className="muted">Không có căn cứ.</li> : null}
            </ul>
          </section>
        ) : null}
      </div>
      {r.links ? (
        <div className="row small">
          <span className="muted">Tra thủ công:</span>
          {Object.entries(r.links).map(([name, url]) => (
            <a key={name} href={url} target="_blank" rel="noopener noreferrer">
              {name}
            </a>
          ))}
        </div>
      ) : null}
    </div>
  );
}

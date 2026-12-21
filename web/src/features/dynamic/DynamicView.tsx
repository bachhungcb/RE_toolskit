import { useMemo, useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { marked } from 'marked';
import DOMPurify from 'dompurify';
import { api } from '@/lib/api';
import { fmtDuration, fmtSize, fmtTime, scoreSeverity, type Severity } from '@/lib/format';
import { qk, useDynamic, useDynamicIocs, useDynamicReport } from '@/hooks/queries';
import type { DynBehavior, DynFileIoc, DynInfo, DynJob, DynNetworkIoc, DynProcess, DynRegistryIoc, Sample } from '@/lib/types';
import { DataTable, type Columns } from '@/components/DataTable';
import { CopyButton, ErrorText, Loading, Panel, SeverityBadge, StatTile } from '@/components/ui';

/*
 * Dynamic analysis tab. The sample runs on the analyst's own sandbox PC
 * (VMware Win10 + REMnux/INetSim) through the agent; this page queues a run,
 * follows its progress and shows what the agent uploaded. Every value comes
 * from malware behaviour: rendered as text, the Markdown report is sanitized.
 */

const SEV: Record<DynBehavior['severity'], Severity> = { high: 'bad', medium: 'warn', low: 'muted' };
const SEV_LABEL: Record<DynBehavior['severity'], string> = { high: 'Cao', medium: 'Trung bình', low: 'Thấp' };
const dash = <span className="muted">—</span>;
const isActive = (j?: DynJob) => j?.status === 'queued' || j?.status === 'running';

const behaviorColumns: Columns<DynBehavior> = [
  {
    accessorKey: 'severity',
    header: 'Mức',
    cell: ({ row }) => <SeverityBadge severity={SEV[row.original.severity]}>{SEV_LABEL[row.original.severity]}</SeverityBadge>,
  },
  { accessorKey: 'title', header: 'Hành vi', cell: ({ row }) => <span>{row.original.title} <span className="muted mono small">{row.original.id}</span></span> },
  {
    id: 'evidence',
    accessorFn: (b) => b.evidence.join(' | '),
    header: 'Bằng chứng',
    cell: ({ row }) => (
      <div className="mono small break">
        {row.original.evidence.slice(0, 4).map((e, i) => <div key={i}>{e}</div>)}
        {row.original.evidence.length > 4 ? <div className="muted">+{row.original.evidence.length - 4}</div> : null}
      </div>
    ),
  },
  { accessorKey: 'reference', header: 'Tham chiếu', cell: ({ getValue }) => <span className="small muted">{String(getValue())}</span> },
];

const networkColumns: Columns<DynNetworkIoc> = [
  { accessorKey: 'type', header: 'Loại' },
  {
    accessorKey: 'defanged',
    header: 'Giá trị',
    cell: ({ row }) => (
      <span className="hash">
        <span className="mono break">{row.original.defanged}</span>
        <CopyButton text={row.original.value} />
      </span>
    ),
  },
  {
    id: 'detail',
    header: 'Chi tiết',
    enableSorting: false,
    cell: ({ row }) => {
      const n = row.original;
      const parts = [n.method, n.user_agent ? `UA: ${n.user_agent}` : '', n.ports?.length ? `cổng ${n.ports.join(', ')}` : '', n.status]
        .filter(Boolean)
        .join(' · ');
      return <span className="small break">{parts || dash}</span>;
    },
  },
  { accessorKey: 'evidence', header: 'Nguồn', cell: ({ getValue }) => <span className="small muted">{String(getValue())}</span> },
];

const fileColumns: Columns<DynFileIoc> = [
  { accessorKey: 'behavior', header: 'Thao tác' },
  {
    accessorKey: 'path',
    header: 'Đường dẫn',
    cell: ({ row }) => (
      <span className="mono small break" title={row.original.raw_path}>
        {row.original.path}
        {row.original.new_path ? ` → ${row.original.new_path}` : ''}
      </span>
    ),
  },
  { accessorKey: 'process', header: 'Tiến trình', cell: ({ getValue }) => <span className="mono small">{(getValue() as string) || '—'}</span> },
  {
    accessorKey: 'sha256',
    header: 'SHA-256',
    cell: ({ getValue }) => (getValue() ? <span className="mono small break">{String(getValue())}</span> : dash),
  },
];

const regColumns: Columns<DynRegistryIoc> = [
  {
    accessorKey: 'behavior',
    header: 'Thao tác',
    cell: ({ row }) => (
      <span>
        {row.original.behavior} {row.original.persistence ? <SeverityBadge severity="bad">persistence</SeverityBadge> : null}
      </span>
    ),
  },
  { accessorKey: 'key', header: 'Khoá', cell: ({ getValue }) => <span className="mono small break">{String(getValue())}</span> },
  { accessorKey: 'data', header: 'Dữ liệu', cell: ({ getValue }) => <span className="mono small break">{(getValue() as string) || '—'}</span> },
  { accessorKey: 'process', header: 'Tiến trình', cell: ({ getValue }) => <span className="mono small">{(getValue() as string) || '—'}</span> },
];

// Children that usually mean "the sample is doing something" (PMA ch.3: watch the process tree).
const NOISY_CHILD = /^(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|schtasks|reg|net1?|sc|vssadmin|bitsadmin|certutil|wmic|taskkill|attrib|icacls|bcdedit|whoami)\.exe$/i;

interface PNode {
  p: DynProcess;
  children: PNode[];
}

/** Build the tree from pid / parent_pid; a process whose parent is not in the list is a root. */
function buildTree(procs: DynProcess[]): PNode[] {
  const nodes = new Map<number, PNode>();
  procs.forEach((p) => nodes.set(p.pid, { p, children: [] }));
  const roots: PNode[] = [];
  nodes.forEach((n) => {
    const parent = n.p.parent_pid != null && n.p.parent_pid !== n.p.pid ? nodes.get(n.p.parent_pid) : undefined;
    (parent ? parent.children : roots).push(n);
  });
  return roots;
}

/** Count file / registry events per PID ("name (pid)" in the IOC rows). */
function activityByPid(rows: { process?: string }[]) {
  const m = new Map<number, number>();
  rows.forEach((r) => {
    const pid = Number(/\((\d+)\)\s*$/.exec(r.process ?? '')?.[1]);
    if (pid) m.set(pid, (m.get(pid) ?? 0) + 1);
  });
  return m;
}

function ProcessNode({ n, root, files, regs, depth }: { n: PNode; root: boolean; files: Map<number, number>; regs: Map<number, number>; depth: number }) {
  const [open, setOpen] = useState(depth < 6);
  const { p } = n;
  const nf = files.get(p.pid) ?? 0;
  const nr = regs.get(p.pid) ?? 0;
  const flag = !root && NOISY_CHILD.test(p.name);
  const cmd = p.command_line || p.image;
  return (
    <li>
      <div className={`pnode${root ? ' root' : ''}${flag ? ' flag' : ''}`}>
        <div className="phead">
          {n.children.length ? (
            <button type="button" className="ptoggle" onClick={() => setOpen(!open)} aria-label={open ? 'Thu gọn' : 'Mở rộng'}>
              {open ? '▾' : '▸'}
            </button>
          ) : null}
          <span className="pname">{p.name}</span>
          <span className="muted small">PID {p.pid}</span>
          {root ? <span className="badge">mẫu</span> : null}
          {flag ? <SeverityBadge severity="warn">tiến trình con đáng chú ý</SeverityBadge> : null}
          {nf ? <span className="badge">{nf} file</span> : null}
          {nr ? <span className="badge">{nr} registry</span> : null}
          {n.children.length && !open ? <span className="muted small">{n.children.length} tiến trình con</span> : null}
        </div>
        {cmd && cmd !== p.name ? <div className="pcmd">{cmd}</div> : null}
      </div>
      {n.children.length && open ? (
        <ul>
          {n.children.map((c) => (
            <ProcessNode key={c.p.pid} n={c} root={false} files={files} regs={regs} depth={depth + 1} />
          ))}
        </ul>
      ) : null}
    </li>
  );
}

function ProcessTree({ procs, files, regs }: { procs: DynProcess[]; files: { process?: string }[]; regs: { process?: string }[] }) {
  const roots = useMemo(() => buildTree(procs), [procs]);
  const f = useMemo(() => activityByPid(files), [files]);
  const r = useMemo(() => activityByPid(regs), [regs]);
  if (!procs.length) return <div className="muted">Không có.</div>;
  return (
    <ul className="ptree">
      {roots.map((n) => (
        <ProcessNode key={n.p.pid} n={n} root files={f} regs={r} depth={0} />
      ))}
    </ul>
  );
}

function agentOnline(info?: DynInfo) {
  const seen = info?.agent?.last_seen;
  return !!seen && Date.now() / 1000 - seen < 90;
}

function StatusBadge({ job }: { job: DynJob }) {
  if (job.status === 'error') return <SeverityBadge plain severity="bad">lỗi</SeverityBadge>;
  if (job.status === 'done') return <SeverityBadge plain severity={scoreSeverity(job.score)}>xong {job.score ?? '?'}/10</SeverityBadge>;
  return <span className="badge pulse">{job.status === 'queued' ? 'đang chờ agent' : 'đang chạy'}</span>;
}

export default function DynamicView({ sample }: { sample: Sample }) {
  const sha = sample.sha256;
  const qc = useQueryClient();
  const dyn = useDynamic(sha);
  const jobs = dyn.data?.jobs ?? [];
  const active = jobs.find(isActive);
  const lastDone = jobs.find((j) => j.status === 'done');
  const hasResult = !!dyn.data?.files.some((f) => f.name === 'IOCs_dynamic.json');
  const iocs = useDynamicIocs(sha, hasResult ? lastDone?.id ?? 'latest' : undefined);
  const [showReport, setShowReport] = useState(false);
  const report = useDynamicReport(sha, lastDone?.id ?? 'latest', showReport && hasResult);

  const isDll = /\.dll$/i.test(sample.filename);
  const [duration, setDuration] = useState(120);
  const [args, setArgs] = useState('');
  const [dllExport, setDllExport] = useState('');
  const [noAutoruns, setNoAutoruns] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const reportHtml = useMemo(
    () => (report.data ? DOMPurify.sanitize(marked.parse(report.data, { async: false }), { USE_PROFILES: { html: true } }) : ''),
    [report.data],
  );

  if (dyn.error) return <ErrorText error={dyn.error} />;
  if (!dyn.data) return <Loading />;
  const info = dyn.data;
  const online = agentOnline(info);

  async function start(e: React.FormEvent) {
    e.preventDefault();
    if (
      !confirm(
        'Mẫu sẽ được THỰC THI THẬT trong VM sandbox (mạng host-only + INetSim) trên máy phân tích của bạn. ' +
          'Chắc chắn VM đang cô lập và snapshot sạch?',
      )
    )
      return;
    setBusy(true);
    setError(null);
    try {
      await api(`/api/samples/${sha}/dynamic`, {
        method: 'POST',
        body: { duration, args, dll_export: isDll ? dllExport : '', dump: false, no_autoruns: noAutoruns },
      });
      await qc.invalidateQueries({ queryKey: qk.dynamic(sha) });
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  async function cancel(id: string) {
    if (!confirm('Huỷ lần chạy này?')) return;
    try {
      await api(`/api/dynamic/${id}`, { method: 'DELETE' });
      await qc.invalidateQueries({ queryKey: qk.dynamic(sha) });
    } catch (err) {
      setError(err);
    }
  }

  const base = `/api/samples/${sha}/dynamic/files`;
  const shots = info.files.filter((f) => /^shot_.*\.png$/.test(f.name));
  const downloads = info.files.filter((f) => !/^shot_/.test(f.name));
  const d = iocs.data;

  return (
    <div className="stack">
      <div className="row small">
        <span className={`badge ${online ? 'good' : 'muted'}`}>
          <span aria-hidden>{online ? '●' : '○'}</span> Agent {info.agent ? `${info.agent.name} v${info.agent.version}` : ''}{' '}
          {online ? 'đang kết nối' : info.agent ? `offline (lần cuối ${fmtTime(info.agent.last_seen)})` : 'chưa từng kết nối'}
        </span>
        {!info.enabled ? <span className="warn">▲ Server chưa bật phân tích động: đặt DYN_AGENT_TOKEN trong .env rồi khởi động lại api.</span> : null}
        {info.enabled && !online ? (
          <span className="muted">Job sẽ nằm trong hàng đợi tới khi bạn bật agent trên PC: python -m dynsandbox agent --config config.json</span>
        ) : null}
      </div>

      {active ? (
        <Panel title="Lần chạy hiện tại" actions={<button type="button" className="danger btn-sm" onClick={() => cancel(active.id)}>Huỷ</button>}>
          <div className="row">
            <StatusBadge job={active} />
            <span className="mono small break grow">{active.progress || '…'}</span>
            <span className="muted small">
              {active.options.duration}s · tạo {fmtTime(active.created_at)}
              {active.claimed_at ? ` · agent nhận ${fmtTime(active.claimed_at)}` : ''}
            </span>
          </div>
        </Panel>
      ) : sample.kind !== 'file' ? (
        <div className="muted">Chỉ chạy động được mẫu loại file.</div>
      ) : (
        <Panel title="Chạy trong sandbox (PMA ch.3)">
          <form className="row" onSubmit={start}>
            <label className="row small">
              Thời gian (giây)
              <input type="number" min={30} max={900} step={10} value={duration} onChange={(e) => setDuration(Number(e.target.value))} style={{ width: 90 }} />
            </label>
            <label className="row small grow">
              Tham số
              <input className="grow mono" value={args} maxLength={512} onChange={(e) => setArgs(e.target.value)} placeholder="(không bắt buộc)" />
            </label>
            {isDll ? (
              <label className="row small">
                Export (rundll32)
                <input className="mono" value={dllExport} maxLength={128} onChange={(e) => setDllExport(e.target.value)} placeholder="#1" style={{ width: 160 }} />
              </label>
            ) : null}
            <label className="chk small" title="Nhanh hơn 2-4 phút nhưng không phát hiện mục tự khởi động mới qua Autoruns">
              <input type="checkbox" checked={noAutoruns} onChange={(e) => setNoAutoruns(e.target.checked)} /> Bỏ Autoruns
            </label>
            <button type="submit" className="primary" disabled={busy || !info.enabled || duration < 30 || duration > 900}>
              {busy ? 'Đang gửi…' : 'Chạy động'}
            </button>
          </form>
          <div className="muted small" style={{ marginTop: 8 }}>
            Snapshot sạch → Procmon + chụp registry/Autoruns/file → chạy mẫu → INetSim + pcap trên REMnux → chụp màn hình → khôi phục snapshot.
            Mỗi lần mất khoảng thời gian chạy + 4-6 phút.
          </div>
          <ErrorText error={error} />
        </Panel>
      )}

      {hasResult && iocs.error ? <ErrorText error={iocs.error} /> : null}
      {hasResult && d ? (
        <>
          <div className="stats">
            <StatTile label="Điểm động" value={`${d.dynamic_score}/10`} tone={scoreSeverity(d.dynamic_score)} hint={d.verdict} />
            <StatTile label="Hành vi" value={d.behaviors.length} hint={`${d.behaviors.filter((b) => b.severity === 'high').length} mức cao`} />
            <StatTile label="IOC mạng" value={d.network.length} />
            <StatTile label="File / registry" value={`${d.filesystem.length} / ${d.registry.length}`} />
            <StatTile label="Tiến trình" value={d.process_context.length} />
            <StatTile
              label="Lần chạy"
              value={lastDone ? fmtDuration(d.run.duration_s ?? lastDone.options.duration) : '—'}
              hint={lastDone ? `${fmtTime(lastDone.finished_at)} · ${lastDone.agent ?? ''}` : undefined}
            />
          </div>

          <Panel title="Hành vi quan sát được">
            <DataTable data={d.behaviors} columns={behaviorColumns} empty="Không phát hiện hành vi đáng chú ý." pageSize={50} />
          </Panel>

          <Panel title="Mạng (DNS / HTTP / TLS / IP cứng)">
            <div className="muted small" style={{ marginBottom: 8 }}>
              INetSim trả lời mọi truy vấn bằng IP của REMnux: tên miền và URL là IOC, IP phân giải thì không phải.
            </div>
            <DataTable data={d.network} columns={networkColumns} empty="Không có lưu lượng ngoài Windows." />
          </Panel>

          <Panel title="Cây tiến trình">
            <ProcessTree procs={d.process_context} files={d.filesystem} regs={d.registry} />
          </Panel>

          <Panel title="Hệ thống tệp">
            <DataTable data={d.filesystem} columns={fileColumns} empty="Không có thay đổi file." />
          </Panel>

          <Panel title="Registry">
            <DataTable data={d.registry} columns={regColumns} empty="Không ghi registry." />
          </Panel>

          {d.signatures.suricata.length ? (
            <Panel title="Rule Suricata nháp (PMA ch.14)" actions={<CopyButton text={d.signatures.suricata.join('\n')} label="Copy rules" />}>
              <pre className="code-block mono small">{d.signatures.suricata.join('\n')}</pre>
            </Panel>
          ) : null}

          {shots.length ? (
            <Panel title="Ảnh chụp màn hình VM">
              <div className="dyn-shots">
                {shots.map((f) => (
                  <a key={f.name} href={`${base}/${f.name}`} target="_blank" rel="noreferrer">
                    <img src={`${base}/${f.name}`} alt={f.name} loading="lazy" />
                    <span className="small muted">{f.name}</span>
                  </a>
                ))}
              </div>
            </Panel>
          ) : null}

          <Panel
            title="Báo cáo động"
            actions={
              <button type="button" className="btn-sm" onClick={() => setShowReport((v) => !v)}>
                {showReport ? 'Ẩn' : 'Hiện báo cáo'}
              </button>
            }
          >
            <div className="row small">
              {downloads.map((f) => (
                <a key={f.name} href={`${base}/${f.name}?download=1`}>
                  {f.name} ({fmtSize(f.size)})
                </a>
              ))}
            </div>
            {showReport ? (
              report.error ? <ErrorText error={report.error} /> : report.data ? <article className="md" dangerouslySetInnerHTML={{ __html: reportHtml }} /> : <Loading />
            ) : null}
          </Panel>
        </>
      ) : hasResult ? (
        <Loading />
      ) : !active ? (
        <div className="muted">Chưa có kết quả phân tích động cho mẫu này.</div>
      ) : null}

      {jobs.length ? (
        <Panel title="Lịch sử chạy">
          <table className="dense">
            <thead>
              <tr>
                <th>Thời gian</th>
                <th>Trạng thái</th>
                <th>Tuỳ chọn</th>
                <th>Agent</th>
                <th>Ghi chú</th>
              </tr>
            </thead>
            <tbody>
              {jobs.map((j) => (
                <tr key={j.id}>
                  <td className="nowrap">{fmtTime(j.created_at)}</td>
                  <td><StatusBadge job={j} /></td>
                  <td className="mono small">
                    {j.options.duration}s{j.options.args ? ` · ${j.options.args}` : ''}
                    {j.options.dll_export ? ` · ${j.options.dll_export}` : ''}
                  </td>
                  <td className="small">{j.agent ?? '—'}</td>
                  <td className="small break">{j.status === 'error' ? <span className="bad">{j.error}</span> : j.verdict ?? j.progress ?? ''}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Panel>
      ) : null}
    </div>
  );
}

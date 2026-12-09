// Column definitions live at module scope so table models stay cached.
import type { Columns } from '@/components/DataTable';
import { SeverityBadge } from '@/components/ui';
import { fmtSize, mitreUrl, type Severity } from '@/lib/format';
import { CopyButton } from '@/components/ui';
import type {
  BehaviorHit,
  FileHash,
  FileIoc,
  MitreTechnique,
  MutexIoc,
  NetworkIoc,
  ProcessIoc,
  RegistryIoc,
  ServiceIoc,
  ToolAlert,
  ToolResult,
  ProcessContext,
} from '@/lib/types';

const CONF: Record<string, Severity> = { high: 'bad', medium: 'warn', low: 'good' };

function Confidence({ value }: { value?: string }) {
  if (!value) return <span className="muted">—</span>;
  return <SeverityBadge severity={CONF[value.toLowerCase()] ?? 'muted'}>{value}</SeverityBadge>;
}

const text = (v: unknown) => (v == null || v === '' ? <span className="muted">—</span> : String(v));

export function MitreLink({ id }: { id: string }) {
  return (
    <a className="mono nowrap" href={mitreUrl(id)} target="_blank" rel="noreferrer noopener">
      {id}
    </a>
  );
}

export const networkColumns: Columns<NetworkIoc> = [
  { accessorKey: 'type', header: 'Loại', cell: ({ getValue }) => <span className="badge">{String(getValue())}</span> },
  {
    id: 'value',
    accessorFn: (n) => n.defanged || n.value,
    header: 'Giá trị (defang)',
    cell: ({ getValue }) => <span className="mono break">{String(getValue())}</span>,
  },
  { id: 'port', accessorFn: (n) => (n.port == null ? '' : String(n.port)), header: 'Port', cell: ({ getValue }) => text(getValue()) },
  {
    id: 'process',
    accessorFn: (n) => (n.process ? `${n.process}${n.pid != null ? ` (${n.pid})` : ''}` : ''),
    header: 'Tiến trình',
    cell: ({ getValue }) => text(getValue()),
  },
  { id: 'state', accessorFn: (n) => n.state || n.status || '', header: 'Trạng thái', cell: ({ getValue }) => text(getValue()) },
  { id: 'source', accessorFn: (n) => n.source ?? '', header: 'Nguồn', cell: ({ getValue }) => text(getValue()) },
  { id: 'confidence', accessorFn: (n) => n.confidence ?? '', header: 'Độ tin cậy', cell: ({ row }) => <Confidence value={row.original.confidence} /> },
];

export const processColumns: Columns<ProcessIoc> = [
  { accessorKey: 'pid', header: 'PID', cell: ({ getValue }) => <span className="mono">{String(getValue())}</span> },
  { id: 'ppid', accessorFn: (p) => p.ppid ?? -1, header: 'PPID', cell: ({ row }) => text(row.original.ppid) },
  { id: 'name', accessorFn: (p) => p.name ?? '', header: 'Tên', cell: ({ getValue }) => <strong>{text(getValue())}</strong> },
  {
    id: 'image_path',
    accessorFn: (p) => p.image_path ?? '',
    header: 'Đường dẫn file',
    cell: ({ row }) => {
      const p = row.original;
      if (!p.image_path && !p.file_objects?.length) return <span className="muted">—</span>;
      return (
        <div className="small">
          {p.image_path ? <div className="mono break">{p.image_path}</div> : null}
          {p.file_objects?.length ? (
            <div className="muted">filescan: {p.file_objects.map((o) => o.offset).join(', ')}</div>
          ) : p.image_path ? (
            <div className="muted">filescan: không thấy</div>
          ) : null}
        </div>
      );
    },
  },
  {
    id: 'cmdline',
    accessorFn: (p) => p.cmdline ?? '',
    header: 'Command line',
    enableSorting: false,
    cell: ({ getValue }) => <span className="mono break small">{text(getValue())}</span>,
  },
  {
    id: 'reasons',
    accessorFn: (p) => (p.reasons ?? []).join('; '),
    header: 'Lý do nghi ngờ',
    cell: ({ row }) =>
      row.original.reasons?.length ? (
        <ul className="reasons">
          {row.original.reasons.map((r) => (
            <li key={r}>{r}</li>
          ))}
        </ul>
      ) : (
        <span className="muted">—</span>
      ),
  },
  { id: 'create_time', accessorFn: (p) => p.create_time ?? '', header: 'Tạo lúc', cell: ({ getValue }) => <span className="nowrap small">{text(getValue())}</span> },
];

export const serviceColumns: Columns<ServiceIoc> = [
  { accessorKey: 'name', header: 'Service', cell: ({ getValue }) => <strong>{String(getValue())}</strong> },
  { id: 'state', accessorFn: (s) => s.state ?? '', header: 'Trạng thái', cell: ({ getValue }) => text(getValue()) },
  { id: 'binary', accessorFn: (s) => s.binary ?? '', header: 'Binary', cell: ({ getValue }) => <span className="mono break small">{text(getValue())}</span> },
  { id: 'dll', accessorFn: (s) => s.dll ?? '', header: 'ServiceDll', cell: ({ getValue }) => <span className="mono break small">{text(getValue())}</span> },
];

export const fileColumns: Columns<FileIoc> = [
  { accessorKey: 'path', header: 'Đường dẫn', cell: ({ getValue }) => <span className="mono break">{String(getValue())}</span> },
  { id: 'behavior', accessorFn: (f) => f.behavior ?? '', header: 'Hành vi', cell: ({ getValue }) => text(getValue()) },
  { id: 'confidence', accessorFn: (f) => f.confidence ?? '', header: 'Độ tin cậy', cell: ({ row }) => <Confidence value={row.original.confidence} /> },
];

export const registryColumns: Columns<RegistryIoc> = [
  { accessorKey: 'key', header: 'Khóa registry', cell: ({ getValue }) => <span className="mono break">{String(getValue())}</span> },
  { id: 'behavior', accessorFn: (r) => r.behavior ?? '', header: 'Hành vi', cell: ({ getValue }) => text(getValue()) },
  {
    id: 'standalone',
    accessorFn: (r) => (r.standalone_ioc ? 1 : 0),
    header: 'IOC độc lập',
    cell: ({ row }) => (row.original.standalone_ioc ? <SeverityBadge severity="warn">có</SeverityBadge> : <span className="muted">—</span>),
  },
];

export const mutexColumns: Columns<MutexIoc> = [
  { accessorKey: 'value', header: 'Mutex', cell: ({ getValue }) => <span className="mono break">{String(getValue())}</span> },
  {
    id: 'process',
    accessorFn: (m) => (m.process ? `${m.process}${m.pid != null ? ` (${m.pid})` : ''}` : ''),
    header: 'Tiến trình',
    cell: ({ getValue }) => text(getValue()),
  },
  { id: 'confidence', accessorFn: (m) => m.confidence ?? '', header: 'Độ tin cậy', cell: ({ row }) => <Confidence value={row.original.confidence} /> },
];

export const mitreColumns: Columns<MitreTechnique> = [
  { accessorKey: 'technique_id', header: 'ID', cell: ({ row }) => <MitreLink id={row.original.technique_id} /> },
  { accessorKey: 'technique_name', header: 'Kỹ thuật' },
  {
    id: 'evidence',
    accessorFn: (m) => m.evidence ?? '',
    header: 'Bằng chứng',
    enableSorting: false,
    cell: ({ getValue }) => <span className="small break">{text(getValue())}</span>,
  },
];

export const behaviorColumns: Columns<BehaviorHit> = [
  {
    id: 'points',
    accessorFn: (b) => b.points_applied ?? b.points ?? 0,
    header: 'Điểm',
    cell: ({ row }) => {
      const p = row.original.points_applied ?? row.original.points ?? 0;
      return <SeverityBadge severity={p >= 3 ? 'bad' : p >= 2 ? 'warn' : 'muted'}>+{p}</SeverityBadge>;
    },
  },
  { accessorKey: 'family', header: 'Nhóm', cell: ({ getValue }) => <span className="nowrap">{String(getValue())}</span> },
  {
    accessorKey: 'title',
    header: 'Hành vi',
    cell: ({ row }) => (
      <span>
        <strong>{row.original.title}</strong> <span className="mono small muted">{row.original.id}</span>
        {row.original.detail ? <div className="small muted">{row.original.detail}</div> : null}
      </span>
    ),
  },
  {
    id: 'evidence',
    accessorFn: (b) => b.evidence.join('; '),
    header: 'Bằng chứng',
    enableSorting: false,
    cell: ({ getValue }) => <span className="mono small break">{String(getValue())}</span>,
  },
  {
    id: 'functions',
    accessorFn: (b) => (b.ida_functions ?? []).join(', '),
    header: 'Hàm (IDA)',
    enableSorting: false,
    cell: ({ getValue }) => <span className="mono small break">{text(getValue())}</span>,
  },
  {
    id: 'mitre',
    accessorFn: (b) => b.mitre?.[0] ?? '',
    header: 'MITRE',
    cell: ({ row }) => (row.original.mitre ? <MitreLink id={row.original.mitre[0]} /> : <span className="muted">—</span>),
  },
];

export const processContextColumns: Columns<ProcessContext> = [
  { accessorKey: 'name', header: 'Tiến trình', cell: ({ getValue }) => <span className="mono">{String(getValue())}</span> },
  { id: 'behavior', accessorFn: (p) => p.behavior ?? '', header: 'Liên quan', cell: ({ getValue }) => text(getValue()) },
];

export const alertColumns: Columns<ToolAlert> = [
  {
    accessorKey: 'points',
    header: 'Điểm',
    cell: ({ getValue }) => {
      const p = getValue() as number;
      return <SeverityBadge severity={p >= 3 ? 'bad' : p >= 2 ? 'warn' : 'muted'}>+{p}</SeverityBadge>;
    },
  },
  { accessorKey: 'tool', header: 'Tool', cell: ({ getValue }) => <span className="mono">{String(getValue())}</span> },
  { accessorKey: 'title', header: 'Cảnh báo' },
  { accessorKey: 'count', header: 'Số dòng' },
  {
    id: 'mitre',
    accessorFn: (a) => a.mitre?.[0] ?? '',
    header: 'MITRE',
    cell: ({ row }) => (row.original.mitre ? <MitreLink id={row.original.mitre[0]} /> : <span className="muted">—</span>),
  },
  {
    id: 'examples',
    header: 'Ví dụ',
    enableSorting: false,
    cell: ({ row }) =>
      row.original.examples?.length ? (
        <details>
          <summary className="small">{row.original.examples.length} ví dụ</summary>
          <ul className="examples mono small">
            {row.original.examples.map((ex, i) => (
              <li key={i} className="break">
                {Object.entries(ex)
                  .filter(([, v]) => v)
                  .map(([k, v]) => `${k}=${v}`)
                  .join(' · ')}
              </li>
            ))}
          </ul>
        </details>
      ) : (
        <span className="muted">—</span>
      ),
  },
];

export const toolColumns: Columns<ToolResult> = [
  { accessorKey: 'tool', header: 'Tool', cell: ({ getValue }) => <span className="mono">{String(getValue())}</span> },
  {
    accessorKey: 'status',
    header: 'Trạng thái',
    cell: ({ getValue }) => {
      const s = String(getValue());
      return <SeverityBadge severity={s === 'ok' ? 'good' : s === 'no output' ? 'warn' : 'bad'}>{s}</SeverityBadge>;
    },
  },
  { accessorKey: 'inputs', header: 'Input' },
  { accessorKey: 'rows', header: 'Dòng', cell: ({ getValue }) => (getValue() as number).toLocaleString() },
  { accessorKey: 'alerts', header: 'Cảnh báo' },
  {
    id: 'outputs',
    accessorFn: (t) => t.outputs.reduce((a, o) => a + o.size, 0),
    header: 'Output',
    cell: ({ row }) => `${row.original.outputs.length} file · ${fmtSize(row.getValue('outputs') as number)}`,
  },
];

function HashCell({ value }: { value: string }) {
  return (
    <span className="hash">
      <span className="mono break small">{value}</span> <CopyButton text={value} />
    </span>
  );
}

export const hashColumns: Columns<FileHash> = [
  {
    id: 'process',
    accessorFn: (h) => `${h.process ?? ''} (${h.pid ?? ''})`,
    header: 'Tiến trình',
    cell: ({ getValue }) => <strong className="nowrap">{String(getValue())}</strong>,
  },
  {
    id: 'source',
    accessorFn: (h) => h.source,
    header: 'Nguồn',
    cell: ({ row }) => (
      <div className="small">
        <div>{row.original.source}</div>
        <div className="mono break muted">{row.original.path ?? ''}</div>
        <div className="muted">{fmtSize(row.original.size)}</div>
      </div>
    ),
  },
  { accessorKey: 'sha256', header: 'SHA-256', enableSorting: false, cell: ({ getValue }) => <HashCell value={String(getValue())} /> },
  { accessorKey: 'sha1', header: 'SHA-1', enableSorting: false, cell: ({ getValue }) => <HashCell value={String(getValue())} /> },
  { accessorKey: 'md5', header: 'MD5', enableSorting: false, cell: ({ getValue }) => <HashCell value={String(getValue())} /> },
];

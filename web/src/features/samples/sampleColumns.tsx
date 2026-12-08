import { Link } from 'react-router';
import type { Columns } from '@/components/DataTable';
import { ScoreBadge, SeverityBadge } from '@/components/ui';
import { fmtSize, fmtTime, scoreSeverity } from '@/lib/format';
import type { Sample } from '@/lib/types';

export const KIND_LABEL: Record<Sample['kind'], string> = { file: 'file', memory: 'memory dump', artifact: 'artifact' };

export function StatusCell({ s }: { s: Sample }) {
  if (s.status === 'done') return <SeverityBadge plain severity={scoreSeverity(s.score)}>{s.verdict?.split(' — ')[0] ?? 'xong'}</SeverityBadge>;
  if (s.status === 'error') return <SeverityBadge plain severity="bad">lỗi</SeverityBadge>;
  return <span className="badge pulse">{s.status === 'queued' ? 'đang chờ' : 'đang chạy'}</span>;
}

// Module scope: a stable column array keeps the table models cached.
export const sampleColumns: Columns<Sample> = [
  {
    accessorKey: 'filename',
    header: 'Tên file',
    cell: ({ row }) => <span className="break">{row.original.filename}</span>,
  },
  {
    accessorKey: 'sha256',
    header: 'SHA-256',
    enableSorting: false,
    cell: ({ row }) => (
      <Link className="mono" to={`/samples/${row.original.sha256}`} onClick={(e) => e.stopPropagation()}>
        {row.original.sha256.slice(0, 16)}…
      </Link>
    ),
  },
  {
    id: 'type',
    accessorFn: (s) => (s.kind === 'file' ? (s.file_type ?? '') : KIND_LABEL[s.kind]),
    header: 'Loại',
    cell: ({ row, getValue }) =>
      row.original.kind === 'file' ? String(getValue() || '—') : <span className="badge">{String(getValue())}</span>,
  },
  { accessorKey: 'size', header: 'Kích thước', cell: ({ getValue }) => fmtSize(getValue() as number) },
  {
    accessorKey: 'score',
    header: 'Điểm',
    sortUndefined: 'last',
    cell: ({ row }) => <ScoreBadge plain score={row.original.status === 'done' ? row.original.score : null} />,
  },
  { accessorKey: 'status', header: 'Trạng thái', cell: ({ row }) => <StatusCell s={row.original} /> },
  {
    accessorKey: 'created_at',
    header: 'Thời gian',
    cell: ({ getValue }) => <span className="muted nowrap">{fmtTime(getValue() as number)}</span>,
  },
];

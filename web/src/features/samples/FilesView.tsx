import { DataTable, type Columns } from '@/components/DataTable';
import { fmtSize } from '@/lib/format';
import type { ResultFile } from '@/lib/types';

const fileUrl = (sha: string, name: string) => `/api/samples/${sha}/files/${encodeURIComponent(name)}`;

function group(name: string) {
  if (name.startsWith('tool_')) return 'tool ngoài';
  if (name.startsWith('vol_')) return 'volatility';
  if (name.startsWith('ida_') || name === 'ida.log') return 'IDA Pro';
  if (name.startsWith('malware_report_') || name.startsWith('IOCs_')) return 'báo cáo';
  return 'engine';
}

export function FilesView({ sha, files }: { sha: string; files: ResultFile[] }) {
  // Columns close over sha: build them per sample (FilesView remounts per sample).
  const columns: Columns<ResultFile> = [
    {
      accessorKey: 'name',
      header: 'File',
      cell: ({ row }) => (
        <a className="mono break" href={fileUrl(sha, row.original.name)}>
          {row.original.name}
        </a>
      ),
    },
    { id: 'group', accessorFn: (f) => group(f.name), header: 'Nhóm' },
    { accessorKey: 'size', header: 'Kích thước', cell: ({ getValue }) => fmtSize(getValue() as number) },
  ];
  return <DataTable data={files} columns={columns} searchFrom={10} pageSize={50} getRowId={(f) => f.name} />;
}

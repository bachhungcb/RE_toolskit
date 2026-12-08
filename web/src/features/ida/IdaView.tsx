import { useMemo, useState } from 'react';
import { DataTable, type Columns } from '@/components/DataTable';
import { CopyButton, ErrorText, Loading, Panel, SeverityBadge, StatTile } from '@/components/ui';
import { useIda, useIocs } from '@/hooks/queries';
import type {
  IdaAnalysis,
  IdaCapability,
  IdaDynamicApi,
  IdaFunction,
  IdaImport,
  IdaKeyFunction,
  IdaString,
} from '@/lib/types';
import { MitreLink } from '@/features/iocs/columns';

/*
 * IDA Pro stage results. Every value here comes from the sample (names,
 * strings, decompiled code): it is rendered as text only, never as HTML.
 */

const dash = <span className="muted">—</span>;
const list = (v: string[] | undefined, n = 6) =>
  v?.length ? `${v.slice(0, n).join(', ')}${v.length > n ? ` +${v.length - n}` : ''}` : '';

const capColumns: Columns<IdaCapability> = [
  {
    accessorKey: 'category',
    header: 'Năng lực',
    cell: ({ row }) => (
      <span>
        {row.original.high_risk ? <SeverityBadge severity="bad">{row.original.category}</SeverityBadge> : row.original.category}
      </span>
    ),
  },
  { id: 'apis', accessorFn: (c) => c.apis.join(', '), header: 'API (import)', cell: ({ row }) => <span className="mono break">{list(row.original.apis) || dash}</span> },
  {
    id: 'dyn',
    accessorFn: (c) => c.dynamic_apis.join(', '),
    header: 'Resolve lúc chạy',
    cell: ({ row }) => <span className="mono break">{list(row.original.dynamic_apis) || dash}</span>,
  },
  {
    accessorKey: 'function_count',
    header: 'Hàm gọi',
    cell: ({ row }) => (
      <span className="mono break" title={row.original.functions.join(', ')}>
        {row.original.function_count} {row.original.functions.length ? `(${list(row.original.functions, 3)})` : ''}
      </span>
    ),
  },
  {
    id: 'mitre',
    accessorFn: (c) => c.mitre?.[0] ?? '',
    header: 'ATT&CK',
    cell: ({ row }) => (row.original.mitre ? <span><MitreLink id={row.original.mitre[0]} /> {row.original.mitre[1]}</span> : dash),
  },
];

const dynColumns: Columns<IdaDynamicApi> = [
  { accessorKey: 'api', header: 'API (chuỗi)', cell: ({ getValue }) => <span className="mono">{String(getValue())}</span> },
  { accessorKey: 'category', header: 'Nhóm' },
  { accessorKey: 'string_ea', header: 'Địa chỉ chuỗi', cell: ({ getValue }) => <span className="mono">{String(getValue())}</span> },
  { id: 'xrefs', accessorFn: (d) => d.xrefs.join(', '), header: 'Tham chiếu từ', cell: ({ row }) => <span className="mono break">{list(row.original.xrefs) || dash}</span> },
];

const funcColumns: Columns<IdaFunction> = [
  { accessorKey: 'ea', header: 'Địa chỉ', cell: ({ getValue }) => <span className="mono">{String(getValue())}</span> },
  {
    accessorKey: 'name',
    header: 'Hàm',
    cell: ({ row }) => (
      <span className="mono break">
        {row.original.name} {row.original.lib ? <span className="badge">lib</span> : null}
        {row.original.thunk ? <span className="badge">thunk</span> : null}
      </span>
    ),
  },
  { accessorKey: 'score', header: 'Điểm' },
  { accessorKey: 'size', header: 'Byte' },
  { accessorKey: 'callers', header: 'Caller' },
  { accessorKey: 'callees', header: 'Callee' },
  { accessorKey: 'xor', header: 'XOR' },
  { id: 'apis', accessorFn: (f) => f.apis.join(', '), header: 'API nghi vấn', cell: ({ row }) => <span className="mono break">{list(row.original.apis, 5) || dash}</span> },
];

const importColumns: Columns<IdaImport> = [
  { accessorKey: 'module', header: 'Module', cell: ({ getValue }) => <span className="mono">{String(getValue() || '—')}</span> },
  { accessorKey: 'name', header: 'Hàm', cell: ({ getValue }) => <span className="mono">{String(getValue())}</span> },
  {
    id: 'category',
    accessorFn: (i) => i.category ?? '',
    header: 'Nhóm',
    cell: ({ row }) => (row.original.category ? <SeverityBadge severity="warn">{row.original.category}</SeverityBadge> : dash),
  },
  { accessorKey: 'refs', header: 'Xref' },
  { id: 'callers', accessorFn: (i) => i.callers.join(', '), header: 'Gọi từ', cell: ({ row }) => <span className="mono break">{list(row.original.callers, 4) || dash}</span> },
];

const stringColumns: Columns<IdaString> = [
  { accessorKey: 'ea', header: 'Địa chỉ', cell: ({ getValue }) => <span className="mono">{String(getValue())}</span> },
  { accessorKey: 'value', header: 'Chuỗi', cell: ({ getValue }) => <span className="mono break">{String(getValue())}</span> },
  { accessorKey: 'type', header: 'Kiểu' },
  { accessorKey: 'xref_count', header: 'Xref' },
  { id: 'xrefs', accessorFn: (s) => s.xrefs.join(', '), header: 'Hàm tham chiếu', cell: ({ row }) => <span className="mono break">{list(row.original.xrefs, 3) || dash}</span> },
];

function KeyFunction({ f }: { f: IdaKeyFunction }) {
  return (
    <details className="ida-fn">
      <summary>
        <span className="mono">{f.ea}</span> <strong className="mono break">{f.name}</strong>{' '}
        <span className="badge">điểm {f.score}</span>{' '}
        <span className="badge">{f.kind === 'pseudocode' ? 'pseudocode' : 'disassembly'}</span>
        <div className="muted small">{f.reasons.join(' · ')}</div>
      </summary>
      {f.strings.length ? (
        <div className="small">
          Chuỗi: <span className="mono break">{f.strings.slice(0, 8).map((s) => JSON.stringify(s)).join(', ')}</span>
        </div>
      ) : null}
      <div className="row end">
        <CopyButton text={f.code} label="Copy code" />
      </div>
      <pre className="code-block">{f.code}{f.truncated ? '\n// … (cắt bớt, xem ida_pseudocode.c)' : ''}</pre>
    </details>
  );
}

type Section = 'caps' | 'key' | 'anti' | 'dyn' | 'imports' | 'strings' | 'functions' | 'segments';

export default function IdaView({ sha }: { sha: string }) {
  const ida = useIda(sha, true);
  const iocs = useIocs(sha, true);
  const [only, setOnly] = useState<Section | null>(null);
  const caps = iocs.data?.ida?.capabilities ?? [];
  const anti = iocs.data?.ida?.anti_analysis ?? [];

  const referenced = useMemo(() => (ida.data?.strings ?? []).filter((s) => s.xref_count > 0), [ida.data]);
  const [allStrings, setAllStrings] = useState(false);

  if (ida.error) return <ErrorText error={ida.error} />;
  if (!ida.data) return <Loading />;
  const d: IdaAnalysis = ida.data;
  const st = d.stats ?? {};

  const sections: { key: Section; title: string; n: number }[] = [
    { key: 'caps', title: 'Năng lực (API có call site)', n: caps.length },
    { key: 'key', title: 'Hàm quan trọng', n: d.key_functions.length },
    { key: 'anti', title: 'Anti-analysis', n: anti.length + d.xor_functions.length },
    { key: 'dyn', title: 'API resolve lúc chạy', n: d.dynamic_apis.length },
    { key: 'imports', title: 'Imports', n: d.imports.length },
    { key: 'strings', title: 'Strings', n: d.strings.length },
    { key: 'functions', title: 'Hàm', n: d.functions.length },
    { key: 'segments', title: 'Segment', n: d.segments.length },
  ];
  const show = (k: Section) => (only == null || only === k) && sections.find((s) => s.key === k)!.n > 0;

  return (
    <div className="stack">
      <div className="stats">
        <StatTile label="IDA" value={d.meta.ida_version ?? '—'} hint={`${d.meta.file_format ?? ''} · ${d.meta.processor ?? ''} ${d.meta.bits ?? ''}-bit`} />
        <StatTile label="Hàm" value={st.functions ?? 0} hint={`${st.library_functions ?? 0} lib · ${st.thunks ?? 0} thunk`} />
        <StatTile label="Imports" value={st.imports ?? 0} />
        <StatTile label="Strings" value={st.strings_total ?? 0} hint={`${referenced.length} có xref`} />
        <StatTile label="Decompiler" value={d.decompiler ? 'có' : 'không'} tone={d.decompiler ? 'good' : 'warn'} hint={d.decompiler ? 'Hex-Rays' : 'hiển thị disassembly'} />
        <StatTile label="Thời gian" value={d.timing ? `${Math.round(d.timing.total_s)} s` : '—'} hint={d.timing ? `auto-analysis ${Math.round(d.timing.auto_analysis_s)} s` : undefined} />
      </div>

      <div className="row wrap">
        <div className="chips" role="group" aria-label="Lọc nhóm kết quả IDA">
          <button type="button" className={only == null ? 'chip on' : 'chip'} onClick={() => setOnly(null)}>
            Tất cả
          </button>
          {sections
            .filter((s) => s.n > 0)
            .map((s) => (
              <button key={s.key} type="button" className={only === s.key ? 'chip on' : 'chip'} onClick={() => setOnly((o) => (o === s.key ? null : s.key))}>
                {s.title} <span className="muted">{s.n}</span>
              </button>
            ))}
        </div>
        <span className="grow" />
        <a className="btn btn-sm" href={`/api/samples/${sha}/ida?download=1`}>
          Tải ida_analysis.json
        </a>
        <a className="btn btn-sm" href={`/api/samples/${sha}/files/ida_pseudocode.c`}>
          Tải pseudocode
        </a>
      </div>

      {show('caps') ? (
        <Panel title={`Năng lực có call site (${caps.length})`} className="flat">
          <DataTable data={caps} columns={capColumns} dense pageSize={only ? 100 : 15} getRowId={(c) => c.category} />
        </Panel>
      ) : null}

      {show('key') ? (
        <Panel title={`Hàm quan trọng (${d.key_functions.length})`} className="flat">
          <p className="muted small">
            Xếp hạng theo API nghi vấn, chuỗi giống IOC, vòng XOR và lệnh anti-analysis. Mở từng hàm để xem {d.decompiler ? 'pseudocode' : 'disassembly'}.
          </p>
          {d.key_functions.map((f) => (
            <KeyFunction key={f.ea} f={f} />
          ))}
        </Panel>
      ) : null}

      {show('anti') ? (
        <Panel title="Anti-analysis và mã hóa" className="flat">
          <ul>
            {anti.map((a) => (
              <li key={a.label}>
                <strong>{a.label}</strong> {a.mitre ? <MitreLink id={a.mitre[0]} /> : null}{' '}
                <span className="mono break small">{list(a.functions, 6)}</span>
              </li>
            ))}
            {d.xor_functions.length ? (
              <li>
                <strong>Vòng XOR nghi vấn</strong>{' '}
                <span className="mono break small">{d.xor_functions.slice(0, 8).map((x) => `${x.func} (${x.xor})`).join(', ')}</span>
              </li>
            ) : null}
          </ul>
        </Panel>
      ) : null}

      {show('dyn') ? (
        <Panel title={`API resolve lúc chạy (${d.dynamic_apis.length})`} className="flat">
          <DataTable data={d.dynamic_apis} columns={dynColumns} dense pageSize={only ? 100 : 15} />
        </Panel>
      ) : null}

      {show('imports') ? (
        <Panel title={`Imports (${d.imports.length})`} className="flat">
          <DataTable
            data={d.imports}
            columns={importColumns}
            dense
            pageSize={only ? 100 : 15}
            initialSort={[{ id: 'category', desc: true }]}
          />
        </Panel>
      ) : null}

      {show('strings') ? (
        <Panel
          title={`Strings (${allStrings ? d.strings.length : referenced.length})`}
          className="flat"
          actions={
            <label className="small">
              <input type="checkbox" checked={allStrings} onChange={(e) => setAllStrings(e.target.checked)} /> cả chuỗi không có xref
            </label>
          }
        >
          <DataTable key={String(allStrings)} data={allStrings ? d.strings : referenced} columns={stringColumns} dense pageSize={only ? 100 : 25} />
        </Panel>
      ) : null}

      {show('functions') ? (
        <Panel title={`Hàm (${d.functions.length}${st.functions > d.functions.length ? ` / ${st.functions}` : ''})`} className="flat">
          <DataTable data={d.functions} columns={funcColumns} dense pageSize={only ? 100 : 25} getRowId={(f) => f.ea} />
        </Panel>
      ) : null}

      {show('segments') ? (
        <Panel title="Segment" className="flat">
          <table className="dense mono">
            <thead>
              <tr>
                <th>Tên</th>
                <th>Bắt đầu</th>
                <th>Kết thúc</th>
                <th>Kích thước</th>
                <th>Quyền</th>
              </tr>
            </thead>
            <tbody>
              {d.segments.map((s) => (
                <tr key={s.start}>
                  <td>{s.name}</td>
                  <td>{s.start}</td>
                  <td>{s.end}</td>
                  <td>{s.size}</td>
                  <td className={s.perm.includes('w') && s.perm.includes('x') ? 'bad' : undefined}>{s.perm}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Panel>
      ) : null}

      {d.errors.length ? (
        <details>
          <summary className="muted small">Cảnh báo từ script IDA ({d.errors.length})</summary>
          <pre className="code-block">{d.errors.join('\n')}</pre>
        </details>
      ) : null}
    </div>
  );
}

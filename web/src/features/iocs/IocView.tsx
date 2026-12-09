import { useMemo, useState } from 'react';
import type { RowData } from '@tanstack/react-table';
import { DataTable, type Columns } from '@/components/DataTable';
import { CopyButton, Panel } from '@/components/ui';
import type { Iocs } from '@/lib/types';
import {
  alertColumns,
  behaviorColumns,
  processContextColumns,
  fileColumns,
  hashColumns,
  mitreColumns,
  mutexColumns,
  networkColumns,
  processColumns,
  registryColumns,
  serviceColumns,
  toolColumns,
} from './columns';

interface Section<T extends RowData> {
  key: string;
  title: string;
  rows: T[] | undefined;
  columns: Columns<T>;
  getRowId?: (row: T, i: number) => string;
}

// Erase the element type so sections of different shapes fit one list.
function section<T extends RowData>(s: Section<T>) {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  return s as unknown as Section<any>;
}

/** All IOCs as sortable/filterable tables, one per category, with a jump bar. */
export function IocView({ iocs, sha }: { iocs: Iocs; sha: string }) {
  const sections = useMemo(
    () =>
      [
        section({ key: 'behaviors', title: 'Hành vi (PMA ch.11)', rows: iocs.behaviors, columns: behaviorColumns }),
        section({ key: 'alerts', title: 'Cảnh báo (rule & tool)', rows: iocs.alerts, columns: alertColumns }),
        section({
          key: 'process_context',
          title: 'Tiến trình liên quan',
          rows: iocs.process_context,
          columns: processContextColumns,
        }),
        section({ key: 'network', title: 'Mạng', rows: iocs.network, columns: networkColumns }),
        section({ key: 'processes', title: 'Tiến trình đáng ngờ', rows: iocs.processes, columns: processColumns }),
        section({ key: 'hashes', title: 'Hash file tiến trình', rows: iocs.hashes, columns: hashColumns }),
        section({ key: 'services', title: 'Service', rows: iocs.services, columns: serviceColumns }),
        section({ key: 'filesystem', title: 'File system', rows: iocs.filesystem, columns: fileColumns }),
        section({ key: 'registry', title: 'Registry', rows: iocs.registry, columns: registryColumns }),
        section({ key: 'mutexes', title: 'Mutex', rows: iocs.mutexes, columns: mutexColumns }),
        section({ key: 'mitre', title: 'MITRE ATT&CK', rows: iocs.mitre_attck, columns: mitreColumns }),
        section({ key: 'tools', title: 'Tool đã chạy', rows: iocs.tools, columns: toolColumns }),
      ].filter((s) => s.rows?.length),
    [iocs],
  );
  const [only, setOnly] = useState<string | null>(null);

  // Defanged network indicators, one per line, ready to paste into a ticket.
  const defanged = useMemo(
    () => [...new Set((iocs.network ?? []).map((n) => n.defanged || n.value))].join('\n'),
    [iocs.network],
  );

  return (
    <div className="stack">
      <div className="row wrap">
        <div className="chips" role="group" aria-label="Lọc nhóm IOC">
          <button type="button" className={only == null ? 'chip on' : 'chip'} onClick={() => setOnly(null)}>
            Tất cả
          </button>
          {sections.map((s) => (
            <button
              key={s.key}
              type="button"
              className={only === s.key ? 'chip on' : 'chip'}
              onClick={() => setOnly((o) => (o === s.key ? null : s.key))}
            >
              {s.title} <span className="muted">{s.rows!.length}</span>
            </button>
          ))}
        </div>
        <span className="grow" />
        {defanged ? <CopyButton text={defanged} label="Copy IOC mạng (defang)" /> : null}
        <a className="btn btn-sm" href={`/api/samples/${sha}/iocs?download=1`}>
          Tải IOCs.json
        </a>
      </div>

      {sections.length ? null : <div className="muted">Không trích được IOC nào.</div>}

      {sections
        .filter((s) => only == null || s.key === only)
        .map((s) => (
          // Remount on focus change so the page size switches too.
          <Panel key={only ? `${s.key}:only` : s.key} title={`${s.title} (${s.rows!.length})`} className="flat">
            <DataTable data={s.rows!} columns={s.columns} dense pageSize={only ? 100 : 15} searchFrom={6} />
          </Panel>
        ))}
    </div>
  );
}

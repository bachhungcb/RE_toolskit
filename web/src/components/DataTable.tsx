import { useState, type ReactNode } from 'react';
import {
  columnFilteringFeature,
  createFilteredRowModel,
  createPaginatedRowModel,
  createSortedRowModel,
  filterFn_includesString,
  globalFilteringFeature,
  rowPaginationFeature,
  rowSortingFeature,
  sortFn_alphanumeric,
  sortFn_basic,
  sortFn_text,
  tableFeatures,
  useTable,
  type ColumnDef,
  type PaginationState,
  type RowData,
  type SortingState,
} from '@tanstack/react-table';

// One feature set for every table in the app (module scope = stable identity).
export const tableFx = tableFeatures({
  rowSortingFeature,
  sortedRowModel: createSortedRowModel(),
  sortFns: { alphanumeric: sortFn_alphanumeric, basic: sortFn_basic, text: sortFn_text },
  columnFilteringFeature,
  globalFilteringFeature,
  filteredRowModel: createFilteredRowModel(),
  filterFns: { includesString: filterFn_includesString },
  rowPaginationFeature,
  paginatedRowModel: createPaginatedRowModel(),
});

export type Columns<T extends RowData> = ColumnDef<typeof tableFx, T>[];

interface Props<T extends RowData> {
  data: T[];
  /** Define at module scope or memoize: a new array re-creates the table models. */
  columns: Columns<T>;
  /** Show a filter box when the table has more rows than this. */
  searchFrom?: number;
  pageSize?: number;
  initialSort?: SortingState;
  empty?: ReactNode;
  onRowClick?: (row: T) => void;
  getRowId?: (row: T, index: number) => string;
  caption?: ReactNode;
  dense?: boolean;
}

/**
 * Sortable, filterable, paginated table (TanStack Table v9, headless).
 * Markup, styling and accessibility live here; the table only computes rows.
 */
export function DataTable<T extends RowData>({
  data,
  columns,
  searchFrom = 8,
  pageSize = 25,
  initialSort = [],
  empty = 'Không có dữ liệu.',
  onRowClick,
  getRowId,
  caption,
  dense,
}: Props<T>) {
  const [sorting, setSorting] = useState<SortingState>(initialSort);
  const [globalFilter, setGlobalFilter] = useState('');
  const [pagination, setPagination] = useState<PaginationState>({ pageIndex: 0, pageSize });

  const table = useTable({
    features: tableFx,
    columns,
    data,
    getRowId,
    state: { sorting, globalFilter, pagination },
    onSortingChange: setSorting,
    onGlobalFilterChange: (u) => {
      setGlobalFilter(u);
      setPagination((p) => ({ ...p, pageIndex: 0 }));
    },
    onPaginationChange: setPagination,
    globalFilterFn: 'includesString',
  });

  const rows = table.getRowModel().rows;
  const filteredCount = table.getFilteredRowModel().rows.length;
  const pageCount = table.getPageCount();
  const showSearch = data.length > searchFrom;

  return (
    <div className="dt">
      {(showSearch || caption) && (
        <div className="dt-toolbar">
          {caption ? <div className="dt-caption">{caption}</div> : null}
          <span className="grow" />
          {showSearch ? (
            <input
              type="search"
              className="dt-search"
              placeholder="Lọc…"
              aria-label="Lọc bảng"
              value={globalFilter}
              onChange={(e) => table.setGlobalFilter(e.target.value)}
            />
          ) : null}
        </div>
      )}
      <div className="dt-scroll">
        <table className={dense ? 'dense' : undefined}>
          <thead>
            {table.getHeaderGroups().map((group) => (
              <tr key={group.id}>
                {group.headers.map((header) => {
                  const sorted = header.column.getIsSorted();
                  const canSort = header.column.getCanSort();
                  return (
                    <th
                      key={header.id}
                      aria-sort={sorted === 'asc' ? 'ascending' : sorted === 'desc' ? 'descending' : undefined}
                    >
                      {header.isPlaceholder ? null : canSort ? (
                        <button type="button" className="th-sort" onClick={header.column.getToggleSortingHandler()}>
                          <table.FlexRender header={header} />
                          <span className="th-arrow" aria-hidden>
                            {sorted === 'asc' ? '▲' : sorted === 'desc' ? '▼' : '↕'}
                          </span>
                        </button>
                      ) : (
                        <table.FlexRender header={header} />
                      )}
                    </th>
                  );
                })}
              </tr>
            ))}
          </thead>
          <tbody>
            {rows.length ? (
              rows.map((row) => (
                <tr
                  key={row.id}
                  className={onRowClick ? 'clickable' : undefined}
                  onClick={onRowClick ? () => onRowClick(row.original) : undefined}
                >
                  {row.getAllCells().map((cell) => (
                    <td key={cell.id}>
                      <table.FlexRender cell={cell} />
                    </td>
                  ))}
                </tr>
              ))
            ) : (
              <tr>
                <td colSpan={columns.length} className="muted">
                  {globalFilter ? 'Không có dòng nào khớp bộ lọc.' : empty}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      {pageCount > 1 ? (
        <div className="dt-pager">
          <span className="muted">
            {filteredCount.toLocaleString()} dòng · trang {pagination.pageIndex + 1}/{pageCount}
          </span>
          <button type="button" onClick={() => table.previousPage()} disabled={!table.getCanPreviousPage()}>
            ‹ Trước
          </button>
          <button type="button" onClick={() => table.nextPage()} disabled={!table.getCanNextPage()}>
            Sau ›
          </button>
        </div>
      ) : null}
    </div>
  );
}

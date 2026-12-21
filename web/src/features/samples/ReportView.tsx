import { lazy, Suspense, useMemo, useState } from 'react';
import { marked } from 'marked';
import DOMPurify from 'dompurify';
import { useReport } from '@/hooks/queries';
import { ErrorText, Loading } from '@/components/ui';

// IDA appendix (big tables + code): loaded only when it is opened.
const IdaView = lazy(() => import('@/features/ida/IdaView'));

interface TocItem {
  id: string;
  text: string;
  level: 2 | 3;
  ida: boolean;
}

/**
 * Markdown report. Reports quote strings pulled out of malware, so the HTML is
 * always sanitized before it reaches the DOM (plus a strict CSP in nginx).
 * After sanitizing, headings get ids for the table of contents and the blocks
 * the IDA stage merged into each section get a marker so they stand out.
 */
function render(md: string): { html: string; toc: TocItem[] } {
  const clean = DOMPurify.sanitize(marked.parse(md, { async: false }), { USE_PROFILES: { html: true } });
  const doc = new DOMParser().parseFromString(`<div>${clean}</div>`, 'text/html');
  const root = doc.body.firstElementChild as HTMLElement;
  const toc: TocItem[] = [];
  root.querySelectorAll('h2, h3').forEach((h, i) => {
    const text = (h.textContent ?? '').trim();
    const ida = /IDA Pro/.test(text);
    h.id = `rpt-${i}`;
    if (ida) h.classList.add('ida-h');
    toc.push({ id: h.id, text, level: h.tagName === 'H2' ? 2 : 3, ida });
  });
  // "**Bổ sung từ IDA Pro**" paragraph in the conclusion.
  root.querySelectorAll('p > strong:first-child').forEach((s) => {
    if (/^Bổ sung từ IDA Pro/.test(s.textContent ?? '')) s.parentElement?.classList.add('ida-p');
  });
  // Score rows that came from IDA.
  root.querySelectorAll('td').forEach((td) => {
    if (/^IDA Pro: /.test(td.textContent ?? '')) td.parentElement?.classList.add('ida-row');
  });
  return { html: root.innerHTML, toc };
}

export default function ReportView({ sha, hasIda = false }: { sha: string; hasIda?: boolean }) {
  const report = useReport(sha, true);
  const { html, toc } = useMemo(() => (report.data ? render(report.data) : { html: '', toc: [] }), [report.data]);
  const [idaOpen, setIdaOpen] = useState(false);
  if (report.error) return <ErrorText error={report.error} />;
  if (!report.data) return <Loading />;

  const go = (id: string) => document.getElementById(id)?.scrollIntoView({ behavior: 'smooth', block: 'start' });

  return (
    <div className="report-layout">
      <nav className="report-toc" aria-label="Mục lục báo cáo">
        <div className="row">
          <strong className="grow">Mục lục</strong>
          <a href={`/api/samples/${sha}/report?download=1`}>Tải .md</a>
        </div>
        <ul>
          {toc.map((t) => (
            <li key={t.id} className={`lvl${t.level}${t.ida ? ' ida' : ''}`}>
              <button type="button" className="link" onClick={() => go(t.id)} title={t.text}>
                {t.text}
              </button>
            </li>
          ))}
          {hasIda ? (
            <li className="lvl2 ida">
              <button
                type="button"
                className="link"
                onClick={() => {
                  setIdaOpen(true);
                  setTimeout(() => go('rpt-ida-appendix'), 50);
                }}
              >
                Phụ lục: IDA Pro chi tiết
              </button>
            </li>
          ) : null}
        </ul>
      </nav>
      <div className="report-body">
        <article className="md report" dangerouslySetInnerHTML={{ __html: html }} />
        {hasIda ? (
          <details
            id="rpt-ida-appendix"
            className="report-appendix"
            open={idaOpen}
            onToggle={(e) => setIdaOpen((e.target as HTMLDetailsElement).open)}
          >
            <summary>
              <span className="ida-tag">IDA</span> Phụ lục: IDA Pro chi tiết (imports, chuỗi, toàn bộ hàm, pseudocode)
            </summary>
            {idaOpen ? (
              <Suspense fallback={<Loading />}>
                <IdaView sha={sha} />
              </Suspense>
            ) : null}
          </details>
        ) : null}
      </div>
    </div>
  );
}

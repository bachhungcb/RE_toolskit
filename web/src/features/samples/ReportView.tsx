import { useMemo } from 'react';
import { marked } from 'marked';
import DOMPurify from 'dompurify';
import { useReport } from '@/hooks/queries';
import { ErrorText, Loading } from '@/components/ui';

/**
 * Markdown report. Reports quote strings pulled out of malware, so the HTML is
 * always sanitized before it reaches the DOM (plus a strict CSP in nginx).
 */
export default function ReportView({ sha }: { sha: string }) {
  const report = useReport(sha, true);
  const html = useMemo(
    () =>
      report.data
        ? DOMPurify.sanitize(marked.parse(report.data, { async: false }), { USE_PROFILES: { html: true } })
        : '',
    [report.data],
  );
  if (report.error) return <ErrorText error={report.error} />;
  if (!report.data) return <Loading />;
  return (
    <div className="stack">
      <div className="row end">
        <a href={`/api/samples/${sha}/report?download=1`}>Tải .md</a>
      </div>
      <article className="md" dangerouslySetInnerHTML={{ __html: html }} />
    </div>
  );
}

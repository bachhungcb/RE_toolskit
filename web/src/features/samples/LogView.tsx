import { memo, useLayoutEffect, useRef } from 'react';

const PHASE_RE = /PHASE \d|EXTRA \d/;
const BAD_RE = /⚠|🔴|ERROR|\[worker\]|! /;
const GOOD_RE = /✓/;

function lineClass(line: string) {
  if (PHASE_RE.test(line)) return 'phase';
  if (BAD_RE.test(line)) return 'bad';
  if (GOOD_RE.test(line)) return 'good';
  return undefined;
}

/** Live analysis log; follows the bottom unless the user scrolled up. */
export const LogView = memo(function LogView({ lines, live }: { lines: string[]; live: boolean }) {
  const box = useRef<HTMLPreElement>(null);
  const stick = useRef(true);

  useLayoutEffect(() => {
    const el = box.current;
    if (el && stick.current) el.scrollTop = el.scrollHeight;
  }, [lines.length]);

  return (
    <pre
      ref={box}
      className="log"
      onScroll={(e) => {
        const el = e.currentTarget;
        stick.current = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
      }}
    >
      {lines.map((line, i) => (
        <div key={i} className={lineClass(line)}>
          {line || ' '}
        </div>
      ))}
      {live ? <div className="muted cursor">▍</div> : null}
    </pre>
  );
});

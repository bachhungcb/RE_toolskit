import { useEffect, useEffectEvent, useState } from 'react';
import type { LogEvent, SampleStatus } from '@/lib/types';

/**
 * Follows the analysis log over Server-Sent Events. The API replays the stored
 * log first, then streams live lines, then sends one `done` event.
 * Reconnects after a network drop until the job is finished.
 */
export function useSampleLog(sha: string, runId: number, onDone: (status: SampleStatus) => void) {
  const [lines, setLines] = useState<string[]>([]);
  const [streaming, setStreaming] = useState(true);
  const handleDone = useEffectEvent(onDone);

  useEffect(() => {
    let es: EventSource | null = null;
    let retry: ReturnType<typeof setTimeout> | undefined;
    let finished = false;
    let buffer: string[] = [];
    let frame = 0;

    // Batch lines per animation frame: a fast engine prints hundreds per second.
    const flush = () => {
      frame = 0;
      const batch = buffer;
      buffer = [];
      setLines((prev) => prev.concat(batch));
    };

    const connect = () => {
      setLines([]);
      buffer = [];
      setStreaming(true);
      es = new EventSource(`/api/samples/${sha}/events`);
      es.onmessage = (e) => {
        const ev = JSON.parse(e.data) as LogEvent;
        if (ev.type === 'log') {
          buffer.push(ev.line);
          if (!frame) frame = requestAnimationFrame(flush);
        } else {
          finished = true;
          es?.close();
          if (frame) cancelAnimationFrame(frame);
          flush();
          setStreaming(false);
          handleDone(ev.status);
        }
      };
      es.onerror = () => {
        if (finished || es?.readyState === EventSource.CLOSED) return;
        es?.close();
        retry = setTimeout(connect, 3000);
      };
    };
    connect();
    return () => {
      finished = true;
      es?.close();
      clearTimeout(retry);
      if (frame) cancelAnimationFrame(frame);
    };
  }, [sha, runId]);

  return { lines, streaming };
}

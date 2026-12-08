import { useRef, useState, type ReactNode } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { useNavigate } from 'react-router';
import { api, uploadChunked, uploadSample } from '@/lib/api';
import { fmtDuration, fmtSize, fmtTime } from '@/lib/format';
import { qk, useInbox, useLimits } from '@/hooks/queries';
import type { Sample } from '@/lib/types';
import { ErrorText, Panel, ProgressBar, Tabs } from '@/components/ui';

type Mode = 'file' | 'memory' | 'artifact';
type Registered = { sample: Sample; cached: boolean };

const MODE_KEY = 'ui:uploadMode';
const PARALLEL_KEY = 'ui:uploadParallel';
const readMode = (): Mode => {
  const v = localStorage.getItem(MODE_KEY);
  return v === 'memory' || v === 'artifact' ? v : 'file';
};

const MODES = [
  { key: 'file' as const, label: 'File mẫu' },
  { key: 'memory' as const, label: 'Memory dump (Windows)' },
  { key: 'artifact' as const, label: 'Artifact / KAPE' },
];

const DROP_TEXT: Record<Mode, { title: string; hint: string }> = {
  file: {
    title: 'Kéo thả mẫu vào đây hoặc bấm để chọn file',
    hint: 'PE / DLL / ELF / Office / script. Chỉ phân tích tĩnh, mẫu không bao giờ được thực thi.',
  },
  memory: {
    title: 'Kéo thả memory dump Windows (.raw / .mem / .vmem / .dmp / .lime)',
    hint: 'Upload song song từng phần 32 MB; mất mạng thì chọn lại đúng file để tải tiếp.',
  },
  artifact: {
    title: 'Kéo thả gói KAPE (.zip / .tar.gz), file .evtx, $MFT, registry hive…',
    hint: 'Xử lý bằng các tool khai báo trong tools.yml. Upload song song, tải tiếp được.',
  },
};

export function UploadPanel({ vtEnabled }: { vtEnabled: boolean }) {
  const [mode, setMode] = useState<Mode>(readMode);
  const change = (m: Mode) => {
    setMode(m);
    localStorage.setItem(MODE_KEY, m);
  };
  return (
    <Panel>
      <Tabs items={MODES} value={mode} onChange={change} />
      {mode === 'file' ? <FileUpload vtEnabled={vtEnabled} /> : <LargeUpload key={mode} kind={mode} />}
    </Panel>
  );
}

function useAfterUpload() {
  const qc = useQueryClient();
  const navigate = useNavigate();
  return (r: Registered) => {
    qc.invalidateQueries({ queryKey: ['samples'] });
    qc.setQueryData(qk.sample(r.sample.sha256), r.sample);
    navigate(`/samples/${r.sample.sha256}`);
  };
}

function DropZone({ busy, onFile, children }: { busy: boolean; onFile: (f: File) => void; children: ReactNode }) {
  const input = useRef<HTMLInputElement>(null);
  const [over, setOver] = useState(false);
  return (
    <div
      className={`drop${over ? ' over' : ''}${busy ? ' busy' : ''}`}
      role="button"
      tabIndex={0}
      aria-disabled={busy}
      onClick={() => !busy && input.current?.click()}
      onKeyDown={(e) => !busy && (e.key === 'Enter' || e.key === ' ') && input.current?.click()}
      onDragOver={(e) => {
        e.preventDefault();
        setOver(true);
      }}
      onDragLeave={() => setOver(false)}
      onDrop={(e) => {
        e.preventDefault();
        setOver(false);
        const f = e.dataTransfer.files[0];
        if (f && !busy) onFile(f);
      }}
    >
      {children}
      <input
        ref={input}
        type="file"
        hidden
        onChange={(e) => {
          const f = e.currentTarget.files?.[0];
          e.currentTarget.value = '';
          if (f) onFile(f);
        }}
      />
    </div>
  );
}

function FileUpload({ vtEnabled }: { vtEnabled: boolean }) {
  const done = useAfterUpload();
  const [force, setForce] = useState(false);
  const [vt, setVt] = useState(vtEnabled);
  const [progress, setProgress] = useState<{ name: string; value: number } | null>(null);
  const [error, setError] = useState<unknown>(null);

  async function upload(file: File) {
    setError(null);
    setProgress({ name: file.name, value: 0 });
    try {
      done(await uploadSample<Registered>(file, { force, vt }, (value) => setProgress({ name: file.name, value })));
    } catch (e) {
      setError(e);
    } finally {
      setProgress(null);
    }
  }

  return (
    <div className="stack">
      <DropZone busy={!!progress} onFile={upload}>
        {progress ? (
          <>
            <div className="mono">{progress.name}</div>
            <ProgressBar value={progress.value} label="Tiến độ upload" />
            <div className="muted">Đang tải lên… {Math.round(progress.value * 100)}%</div>
          </>
        ) : (
          <>
            <div className="drop-title">{DROP_TEXT.file.title}</div>
            <div className="muted">{DROP_TEXT.file.hint}</div>
          </>
        )}
      </DropZone>
      <div className="row">
        <label className="chk">
          <input type="checkbox" checked={force} onChange={(e) => setForce(e.target.checked)} /> Phân tích lại nếu đã có
        </label>
        {vtEnabled ? (
          <label className="chk">
            <input type="checkbox" checked={vt} onChange={(e) => setVt(e.target.checked)} /> Tra VirusTotal
          </label>
        ) : null}
      </div>
      <ErrorText error={error} />
    </div>
  );
}

interface UpState {
  name: string;
  size: number;
  progress: number;
  speed: number;
}

function LargeUpload({ kind }: { kind: 'memory' | 'artifact' }) {
  const done = useAfterUpload();
  const limits = useLimits();
  const inbox = useInbox();
  const [force, setForce] = useState(false);
  const [parallel, setParallel] = useState(() => Number(localStorage.getItem(PARALLEL_KEY)) || 4);
  const [up, setUp] = useState<UpState | null>(null);
  const [importing, setImporting] = useState('');
  const [error, setError] = useState<unknown>(null);
  const ctrl = useRef<AbortController | null>(null);

  async function upload(file: File) {
    setError(null);
    const max = limits.data?.max_dump_bytes;
    if (max && file.size > max) {
      setError(new Error(`File ${fmtSize(file.size)} vượt giới hạn ${fmtSize(max)} (MAX_DUMP_GB).`));
      return;
    }
    ctrl.current = new AbortController();
    setUp({ name: file.name, size: file.size, progress: 0, speed: 0 });
    try {
      done(
        await uploadChunked<Registered>(file, {
          kind,
          force,
          parallel,
          signal: ctrl.current.signal,
          onProgress: (progress, speed) => setUp((u) => (u ? { ...u, progress, speed } : u)),
        }),
      );
    } catch (e) {
      setError(new Error(`${e instanceof Error ? e.message : e}. Chọn lại đúng file để tiếp tục từ chỗ đã dừng.`));
    } finally {
      setUp(null);
    }
  }

  async function importFile(name: string) {
    setError(null);
    setImporting(name);
    try {
      done(await api<Registered>('/api/inbox/import', { method: 'POST', body: { name, kind, force } }));
    } catch (e) {
      setError(e);
      inbox.refetch();
    } finally {
      setImporting('');
    }
  }

  const eta = up && up.speed > 0 ? ((1 - up.progress) * up.size) / up.speed : null;
  const text = DROP_TEXT[kind];

  return (
    <div className="stack">
      <DropZone busy={!!up} onFile={upload}>
        {up ? (
          <>
            <div className="mono">
              {up.name} · {fmtSize(up.size)}
            </div>
            <ProgressBar value={up.progress} label="Tiến độ upload" />
            <div className="muted">
              {(up.progress * 100).toFixed(1)}% · {fmtSize(up.speed)}/s{eta != null ? ` · còn khoảng ${fmtDuration(eta)}` : ''}
            </div>
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                ctrl.current?.abort();
              }}
            >
              Tạm dừng
            </button>
          </>
        ) : (
          <>
            <div className="drop-title">{text.title}</div>
            <div className="muted">
              {text.hint}
              {limits.data ? ` Tối đa ${fmtSize(limits.data.max_dump_bytes)} · ổ đĩa còn ${fmtSize(limits.data.free_bytes)}.` : ''}
            </div>
          </>
        )}
      </DropZone>

      <div className="row">
        <label className="chk">
          <input type="checkbox" checked={force} onChange={(e) => setForce(e.target.checked)} /> Phân tích lại nếu đã có
        </label>
        <label className="chk" title="Số phần gửi cùng lúc. Tăng khi ping tới VPS cao; nếu đường truyền đã đầy thì không nhanh thêm.">
          Luồng upload
          <select
            value={parallel}
            disabled={!!up}
            onChange={(e) => {
              setParallel(Number(e.target.value));
              localStorage.setItem(PARALLEL_KEY, e.target.value);
            }}
          >
            {[1, 2, 3, 4, 6, 8].map((n) => (
              <option key={n} value={n}>
                {n}
              </option>
            ))}
          </select>
        </label>
        <span className="grow" />
        {kind === 'memory' && limits.data && !limits.data.keep_dumps ? (
          <span className="muted small">Dump bị xóa khỏi máy chủ sau khi phân tích xong, chỉ giữ kết quả.</span>
        ) : null}
      </div>
      <ErrorText error={error} />

      <details className="inbox" open={!!inbox.data?.length}>
        <summary>
          Inbox trên VPS ({inbox.data?.length ?? 0}) <span className="muted small">— file quá lớn: scp vào <code>data/inbox</code></span>
        </summary>
        <div className="row small muted">
          <span className="grow">
            Ví dụ <code>scp {kind === 'memory' ? 'memory.raw' : 'kape.zip'} user@vps:/đường/dẫn/RE_toolskit/data/inbox/</code>
          </span>
          <button type="button" className="btn-sm" onClick={() => inbox.refetch()}>
            Làm mới
          </button>
        </div>
        <table className="dense">
          <thead>
            <tr>
              <th>File</th>
              <th>Kích thước</th>
              <th>Sửa lúc</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {inbox.data?.length ? (
              inbox.data.map((f) => (
                <tr key={f.name}>
                  <td className="mono break">{f.name}</td>
                  <td>{fmtSize(f.size)}</td>
                  <td className="muted">{fmtTime(f.mtime)}</td>
                  <td className="right">
                    <button type="button" className="primary btn-sm" disabled={!!importing} onClick={() => importFile(f.name)}>
                      {importing === f.name ? 'Đang băm SHA-256…' : 'Phân tích'}
                    </button>
                  </td>
                </tr>
              ))
            ) : (
              <tr>
                <td colSpan={4} className="muted">
                  Inbox trống.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </details>
    </div>
  );
}

// Thin fetch wrapper around the Go API. Every mutating call carries the CSRF
// header the API requires; a 401 outside /api/auth/* signs the user out.

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

const CSRF = { 'X-Requested-With': 're-toolkit' } as const;

let onUnauthorized: () => void = () => {};
export function setUnauthorizedHandler(fn: () => void) {
  onUnauthorized = fn;
}

interface ApiOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'DELETE';
  body?: unknown;
  query?: Record<string, string | number | undefined>;
  signal?: AbortSignal;
}

function buildUrl(path: string, query?: ApiOptions['query']) {
  if (!query) return path;
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(query)) if (v !== undefined && v !== '') q.set(k, String(v));
  const s = q.toString();
  return s ? `${path}?${s}` : path;
}

async function errorFrom(res: Response) {
  let msg = res.statusText;
  try {
    msg = ((await res.json()) as { error?: string }).error || msg;
  } catch {
    /* not JSON */
  }
  return new ApiError(res.status, msg);
}

export async function api<T = unknown>(path: string, opts: ApiOptions = {}): Promise<T> {
  const { method = 'GET', body, query, signal } = opts;
  const headers: Record<string, string> = { ...CSRF };
  let payload: BodyInit | undefined;
  if (body instanceof FormData) payload = body;
  else if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    payload = JSON.stringify(body);
  }
  const res = await fetch(buildUrl(path, query), { method, headers, body: payload, credentials: 'same-origin', signal });
  if (res.status === 401 && !path.startsWith('/api/auth/')) onUnauthorized();
  if (!res.ok) throw await errorFrom(res);
  const ct = res.headers.get('content-type') || '';
  return (ct.includes('application/json') ? res.json() : res.text()) as Promise<T>;
}

/** Single-request upload with progress (fetch has no upload progress events). */
export function uploadSample<T>(
  file: File,
  { force = false, vt = false }: { force?: boolean; vt?: boolean },
  onProgress?: (fraction: number) => void,
): Promise<T> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    const q = new URLSearchParams();
    if (force) q.set('force', '1');
    if (!vt) q.set('vt', '0');
    xhr.open('POST', `/api/samples?${q}`);
    xhr.setRequestHeader('X-Requested-With', CSRF['X-Requested-With']);
    xhr.upload.onprogress = (e) => e.lengthComputable && onProgress?.(e.loaded / e.total);
    xhr.onload = () => {
      let data: { error?: string } = {};
      try {
        data = JSON.parse(xhr.responseText);
      } catch {
        /* empty */
      }
      if (xhr.status >= 200 && xhr.status < 300) resolve(data as T);
      else {
        if (xhr.status === 401) onUnauthorized();
        reject(new ApiError(xhr.status, data.error || xhr.statusText));
      }
    };
    xhr.onerror = () => reject(new ApiError(0, 'network error'));
    const fd = new FormData();
    fd.append('file', file);
    xhr.send(fd);
  });
}

/**
 * PUT a blob with upload progress. fetch() cannot report upload progress, so
 * this uses XHR; network failures reject (retryable), HTTP errors resolve.
 */
function putWithProgress(
  url: string,
  body: Blob,
  signal: AbortSignal | undefined,
  onBytes: (loaded: number) => void,
): Promise<{ ok: boolean; status: number; error: string }> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(new ApiError(0, 'đã tạm dừng'));
    const xhr = new XMLHttpRequest();
    const onAbort = () => xhr.abort();
    signal?.addEventListener('abort', onAbort, { once: true });
    const cleanup = () => signal?.removeEventListener('abort', onAbort);
    xhr.open('PUT', url);
    xhr.setRequestHeader('X-Requested-With', CSRF['X-Requested-With']);
    xhr.setRequestHeader('Content-Type', 'application/octet-stream');
    xhr.upload.onprogress = (e) => onBytes(e.loaded);
    xhr.onload = () => {
      cleanup();
      let error = xhr.statusText;
      try {
        error = (JSON.parse(xhr.responseText) as { error?: string }).error || error;
      } catch {
        /* not JSON */
      }
      resolve({ ok: xhr.status >= 200 && xhr.status < 300, status: xhr.status, error });
    };
    xhr.onerror = () => {
      cleanup();
      reject(new Error('network error'));
    };
    xhr.onabort = () => {
      cleanup();
      reject(new ApiError(0, 'đã tạm dừng'));
    };
    xhr.send(body);
  });
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export interface ChunkedOptions {
  kind: 'memory' | 'artifact' | 'file';
  force?: boolean;
  /** Chunks sent at once (1-8). Helps when one TCP connection cannot fill the link. */
  parallel?: number;
  signal?: AbortSignal;
  onProgress?: (fraction: number, bytesPerSecond: number) => void;
}

/**
 * Resumable chunked upload for big files (memory dumps, artifact packages).
 * Chunks go out in parallel and in any order; the upload id is remembered in
 * localStorage so picking the same file again skips what the server already has.
 */
export async function uploadChunked<T>(file: File, opts: ChunkedOptions): Promise<T> {
  const { kind, force = false, parallel = 4, signal, onProgress } = opts;
  const key = `upload:v1:${kind}:${file.name}:${file.size}:${file.lastModified}`;
  let id = localStorage.getItem(key);
  let chunk = 32 << 20;
  let offset = 0;
  let pending: number[] = [];
  if (id) {
    try {
      const st = await api<{ offset: number; pending: number[]; chunk_size: number }>(`/api/uploads/${id}`);
      ({ offset, pending } = st);
      chunk = st.chunk_size;
    } catch {
      id = null;
    }
  }
  if (!id) {
    const r = await api<{ id: string; chunk_size: number }>('/api/uploads', {
      method: 'POST',
      body: { filename: file.name, size: file.size, kind },
    });
    id = r.id;
    chunk = r.chunk_size;
    localStorage.setItem(key, id);
  }

  const total = Math.ceil(file.size / chunk);
  const lenOf = (i: number) => Math.min(chunk, file.size - i * chunk);
  const done = new Set(pending);
  for (let i = 0; i < Math.floor(offset / chunk); i++) done.add(i);
  const todo: number[] = [];
  for (let i = 0; i < total; i++) if (!done.has(i)) todo.push(i);

  // Progress counts bytes the browser has actually handed to the network,
  // including the in-flight part of every parallel chunk, so the bar moves
  // continuously instead of jumping one chunk (32 MB) at a time.
  let sent = 0;
  for (const i of done) sent += lenOf(i);
  const inflight = new Map<number, number>();
  const started = performance.now();
  // Speed over a sliding window: reacts to changing bandwidth, no early spikes.
  const samples: [number, number][] = [];
  let shown = 0;
  let lastReport = 0;
  const report = (force = false) => {
    const now = performance.now();
    if (!force && now - lastReport < 100) return; // ~10 updates/s is plenty
    lastReport = now;
    let bytes = sent;
    for (const b of inflight.values()) bytes += b;
    samples.push([now, bytes]);
    while (samples.length > 2 && now - samples[0][0] > 5000) samples.shift();
    const [t0, b0] = samples[0];
    const speed = now - started > 1000 && now > t0 ? ((bytes - b0) * 1000) / (now - t0) : 0;
    // A retried chunk restarts from zero; never move the bar backwards.
    shown = Math.max(shown, bytes / file.size);
    onProgress?.(shown, Math.max(0, speed));
  };
  report(true);

  const putChunk = async (i: number) => {
    for (let attempt = 0; ; attempt++) {
      if (signal?.aborted) throw new ApiError(0, 'đã tạm dừng');
      try {
        const res = await putWithProgress(`/api/uploads/${id}?index=${i}`, file.slice(i * chunk, i * chunk + lenOf(i)), signal, (b) => {
          inflight.set(i, b);
          report();
        });
        inflight.delete(i);
        if (res.ok) return;
        if (res.status === 429) {
          // Too far ahead of a slow chunk: wait without counting a failure.
          await sleep(2000);
          attempt--;
          continue;
        }
        if (res.status === 401) onUnauthorized();
        if (res.status === 404) localStorage.removeItem(key);
        const err = new ApiError(res.status, res.error);
        if (res.status < 500 && res.status !== 400) throw err;
        throw new Error(err.message);
      } catch (e) {
        inflight.delete(i);
        if (e instanceof ApiError || signal?.aborted || attempt >= 6) throw e;
        await sleep(Math.min(30_000, 1000 * 2 ** attempt));
      }
    }
  };

  // Worker pool: each lane takes the lowest index left so the server can
  // assemble (and hash) the prefix as chunks arrive. One failing lane stops all.
  let next = 0;
  let failed = false;
  const lane = async () => {
    while (!failed && next < todo.length) {
      const i = todo[next++];
      try {
        await putChunk(i);
      } catch (e) {
        failed = true;
        throw e;
      }
      sent += lenOf(i);
      report(true);
    }
  };
  const lanes = Math.max(1, Math.min(8, Math.floor(parallel)));
  const results = await Promise.allSettled(Array.from({ length: lanes }, lane));
  const rejected = results.find((r): r is PromiseRejectedResult => r.status === 'rejected');
  if (rejected) throw rejected.reason;

  const r = await api<T>(`/api/uploads/${id}/complete`, { method: 'POST', query: force ? { force: '1' } : undefined });
  localStorage.removeItem(key);
  return r;
}

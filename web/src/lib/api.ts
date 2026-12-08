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

  let sent = 0;
  for (const i of done) sent += lenOf(i);
  const startBytes = sent;
  const started = performance.now();
  const report = () => {
    const secs = (performance.now() - started) / 1000;
    onProgress?.(sent / file.size, secs > 0.5 ? (sent - startBytes) / secs : 0);
  };
  report();

  const putChunk = async (i: number) => {
    for (let attempt = 0; ; attempt++) {
      if (signal?.aborted) throw new ApiError(0, 'đã tạm dừng');
      try {
        const res = await fetch(`/api/uploads/${id}?index=${i}`, {
          method: 'PUT',
          headers: { ...CSRF, 'Content-Type': 'application/octet-stream' },
          body: file.slice(i * chunk, i * chunk + lenOf(i)),
          credentials: 'same-origin',
          signal,
        });
        if (res.ok) return;
        if (res.status === 429) {
          // Too far ahead of a slow chunk: wait without counting a failure.
          await sleep(2000);
          attempt--;
          continue;
        }
        if (res.status === 401) onUnauthorized();
        if (res.status === 404) localStorage.removeItem(key);
        const err = await errorFrom(res);
        if (res.status < 500 && res.status !== 400) throw err;
        throw new Error(err.message);
      } catch (e) {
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
      report();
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

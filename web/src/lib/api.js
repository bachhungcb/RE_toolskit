// Thin fetch wrapper. Every mutating call carries the CSRF header the API requires.
export class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

let onUnauthorized = () => {};
export function setUnauthorizedHandler(fn) {
  onUnauthorized = fn;
}

export async function api(path, { method = 'GET', body, raw = false, query } = {}) {
  const headers = { 'X-Requested-With': 're-toolkit' };
  let payload = body;
  if (body && !(body instanceof FormData)) {
    headers['Content-Type'] = 'application/json';
    payload = JSON.stringify(body);
  }
  const url = query ? `${path}?${new URLSearchParams(query)}` : path;
  const res = await fetch(url, { method, headers, body: payload, credentials: 'same-origin' });
  if (res.status === 401 && !path.startsWith('/api/auth/')) onUnauthorized();
  if (!res.ok) {
    let msg = res.statusText;
    try {
      msg = (await res.json()).error || msg;
    } catch {}
    throw new ApiError(res.status, msg);
  }
  if (raw) return res;
  const ct = res.headers.get('content-type') || '';
  return ct.includes('application/json') ? res.json() : res.text();
}

// Upload with progress (fetch has no upload progress events).
export function uploadSample(file, { force = false, vt = false } = {}, onProgress) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    const q = new URLSearchParams();
    if (force) q.set('force', '1');
    if (!vt) q.set('vt', '0');
    xhr.open('POST', `/api/samples?${q}`);
    xhr.setRequestHeader('X-Requested-With', 're-toolkit');
    xhr.upload.onprogress = (e) => e.lengthComputable && onProgress?.(e.loaded / e.total);
    xhr.onload = () => {
      let data = {};
      try {
        data = JSON.parse(xhr.responseText);
      } catch {}
      if (xhr.status >= 200 && xhr.status < 300) resolve(data);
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

// Resumable chunked upload for big files (memory dumps). The upload id is kept
// in localStorage, so picking the same file again after a network drop or a
// page reload continues from the last committed chunk.
export async function uploadChunked(file, { kind = 'memory', force = false } = {}, onProgress, signal) {
  const key = `upload:${kind}:${file.name}:${file.size}:${file.lastModified}`;
  let id = localStorage.getItem(key);
  let offset = 0;
  let chunk = 32 << 20;
  if (id) {
    try {
      const st = await api(`/api/uploads/${id}`);
      offset = st.offset;
      chunk = st.chunk_size;
    } catch {
      id = null;
    }
  }
  if (!id) {
    const r = await api('/api/uploads', { method: 'POST', body: { filename: file.name, size: file.size, kind } });
    id = r.id;
    chunk = r.chunk_size;
    localStorage.setItem(key, id);
  }
  const started = performance.now();
  const startOffset = offset;
  onProgress?.(offset / file.size, 0);

  while (offset < file.size) {
    if (signal?.aborted) throw new ApiError(0, 'đã hủy');
    const end = Math.min(offset + chunk, file.size);
    let attempt = 0;
    for (;;) {
      try {
        const res = await fetch(`/api/uploads/${id}?offset=${offset}`, {
          method: 'PUT',
          headers: { 'X-Requested-With': 're-toolkit', 'Content-Type': 'application/octet-stream' },
          body: file.slice(offset, end),
          credentials: 'same-origin',
          signal,
        });
        const data = await res.json().catch(() => ({}));
        if (res.ok) {
          offset = data.offset;
          break;
        }
        if (res.status === 409 && typeof data.offset === 'number') {
          offset = data.offset; // server knows better: resync
          break;
        }
        if (res.status === 404) localStorage.removeItem(key);
        if (res.status < 500 && res.status !== 400) throw new ApiError(res.status, data.error || res.statusText);
        throw new Error(data.error || res.statusText);
      } catch (e) {
        if (e instanceof ApiError || signal?.aborted || ++attempt > 6) throw e;
        await new Promise((r) => setTimeout(r, Math.min(30000, 1000 * 2 ** attempt)));
      }
    }
    const secs = (performance.now() - started) / 1000;
    onProgress?.(offset / file.size, secs > 0 ? (offset - startOffset) / secs : 0);
  }
  const done = await api(`/api/uploads/${id}/complete`, { method: 'POST', query: force ? { force: '1' } : undefined });
  localStorage.removeItem(key);
  return done;
}

export const fmtSize = (n) => {
  const u = ['B', 'KB', 'MB', 'GB'];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) {
    n /= 1024;
    i++;
  }
  return `${n.toFixed(i ? 1 : 0)} ${u[i]}`;
};

export const fmtTime = (ts) =>
  ts ? new Date(ts * 1000).toLocaleString('vi-VN', { hour12: false }) : '—';

export function scoreClass(score) {
  if (score == null) return 'muted';
  if (score >= 7) return 'bad';
  if (score >= 3) return 'warn';
  return 'good';
}

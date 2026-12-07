<script>
  import { api, fmtSize, fmtTime, scoreClass } from '../lib/api.js';
  import { go } from '../lib/router.svelte.js';
  import IocView from './IocView.svelte';

  let { sha } = $props();

  let s = $state(null);
  let error = $state('');
  let tab = $state('log');
  let log = $state([]);
  let reportHtml = $state('');
  let iocs = $state(null);
  let files = $state([]);
  let logBox = $state();

  const finished = $derived(s && (s.status === 'done' || s.status === 'error'));

  async function loadSample() {
    try {
      s = await api(`/api/samples/${sha}`);
    } catch (e) {
      error = e.message;
    }
  }

  async function loadResults() {
    const [rep, ioc, fl] = await Promise.allSettled([
      api(`/api/samples/${sha}/report`),
      api(`/api/samples/${sha}/iocs`),
      api(`/api/samples/${sha}/files`),
    ]);
    // Reports quote strings pulled out of malware: always sanitize before rendering.
    if (rep.status === 'fulfilled') {
      const [{ marked }, { default: DOMPurify }] = await Promise.all([import('marked'), import('dompurify')]);
      reportHtml = DOMPurify.sanitize(marked.parse(rep.value), { USE_PROFILES: { html: true } });
    }
    if (ioc.status === 'fulfilled') iocs = ioc.value;
    if (fl.status === 'fulfilled') files = fl.value.files;
  }

  function stream() {
    log = [];
    const es = new EventSource(`/api/samples/${sha}/events`);
    es.onmessage = async (e) => {
      const ev = JSON.parse(e.data);
      if (ev.type === 'log') {
        log.push(ev.line);
        queueMicrotask(() => logBox && (logBox.scrollTop = logBox.scrollHeight));
      } else if (ev.type === 'done') {
        es.close();
        await loadSample();
        if (s?.status === 'done') {
          await loadResults();
          if (tab === 'log') tab = 'report';
        }
      }
    };
    es.onerror = () => {
      if (es.readyState === EventSource.CLOSED) return;
      es.close();
      setTimeout(() => !finished && stream(), 3000);
    };
    return es;
  }

  let es;
  (async () => {
    await loadSample();
    if (!s) return;
    if (s.status === 'done') {
      tab = 'report';
      loadResults();
    }
    es = stream();
  })();
  $effect(() => () => es?.close());

  async function rerun() {
    await api(`/api/samples/${sha}/rerun`, { method: 'POST' });
    reportHtml = ''; iocs = null; files = []; tab = 'log';
    await loadSample();
    es?.close();
    es = stream();
  }

  async function remove() {
    if (!confirm('Xóa mẫu này cùng toàn bộ kết quả? Không thể hoàn tác.')) return;
    await api(`/api/samples/${sha}`, { method: 'DELETE' });
    go('/');
  }

  function copy(text) {
    navigator.clipboard?.writeText(text);
  }

  function phaseClass(line) {
    if (/PHASE \d/.test(line)) return 'phase';
    if (/⚠|🔴|ERROR|\[worker\]/.test(line)) return 'bad';
    if (/✓/.test(line)) return 'good';
    return '';
  }
</script>

{#if error}
  <div class="err">{error}</div>
{:else if !s}
  <div class="muted">Đang tải…</div>
{:else}
  <div class="stack">
    <div class="panel">
      <div class="row">
        <div class="grow">
          <h1 style="margin:0">{s.filename}</h1>
          <div class="muted">{fmtSize(s.size)} · {s.file_type ?? 'chưa xác định'} · tải lên {fmtTime(s.created_at)}</div>
        </div>
        {#if s.status === 'done'}
          <div class="score {scoreClass(s.score)}">
            <div class="num">{s.score}<span>/10</span></div>
            <div>{s.verdict}</div>
          </div>
        {:else if s.status === 'error'}
          <span class="badge bad">lỗi: {s.error}</span>
        {:else}
          <span class="badge">{s.status === 'queued' ? 'đang chờ hàng đợi' : 'đang phân tích…'}</span>
        {/if}
      </div>
      <table class="hashes mono">
        <tbody>
          {#each [['SHA-256', s.sha256], ['SHA-1', s.sha1], ['MD5', s.md5]] as [k, v]}
            <tr><th>{k}</th><td class="break">{v}</td><td><button onclick={() => copy(v)}>Copy</button></td></tr>
          {/each}
        </tbody>
      </table>
      <div class="row" style="margin-top:10px">
        <span class="grow"></span>
        <button onclick={rerun} disabled={!finished}>Phân tích lại</button>
        <button class="danger" onclick={remove}>Xóa</button>
      </div>
    </div>

    <div class="panel">
      <div class="tabs">
        <button class:on={tab === 'report'} onclick={() => (tab = 'report')} disabled={!reportHtml}>Báo cáo</button>
        <button class:on={tab === 'iocs'} onclick={() => (tab = 'iocs')} disabled={!iocs}>IOCs</button>
        <button class:on={tab === 'files'} onclick={() => (tab = 'files')} disabled={!files.length}>File kết quả</button>
        <button class:on={tab === 'log'} onclick={() => (tab = 'log')}>Log ({log.length})</button>
      </div>

      {#if tab === 'report'}
        <div class="row" style="justify-content:flex-end">
          <a href="/api/samples/{sha}/report?download=1">Tải .md</a>
        </div>
        <div class="md">{@html reportHtml}</div>
      {:else if tab === 'iocs' && iocs}
        <IocView {iocs} {sha} />
      {:else if tab === 'files'}
        <table>
          <thead><tr><th>File</th><th>Kích thước</th></tr></thead>
          <tbody>
            {#each files as f}
              <tr><td class="mono"><a href="/api/samples/{sha}/files/{encodeURIComponent(f.name)}">{f.name}</a></td><td>{fmtSize(f.size)}</td></tr>
            {/each}
          </tbody>
        </table>
      {:else}
        <pre class="log" bind:this={logBox}>{#each log as line}<div class={phaseClass(line)}>{line}</div>{/each}{#if !finished}<div class="muted">▍</div>{/if}</pre>
      {/if}
    </div>
  </div>
{/if}

<style>
  .score { text-align: right; }
  .score .num { font-size: 32px; font-weight: 700; line-height: 1; }
  .score .num span { font-size: 14px; color: var(--muted); }
  .hashes { margin-top: 12px; }
  .hashes th { width: 80px; }
  .hashes td:last-child { width: 1%; }
  .hashes button { padding: 2px 8px; font-size: 12px; }
  .log { background: var(--bg); border: 1px solid var(--line); border-radius: 6px; padding: 10px; margin: 0;
    max-height: 560px; overflow: auto; white-space: pre-wrap; word-break: break-all; }
  .log .phase { color: var(--accent); font-weight: 700; }
  .log .bad { color: var(--warn); }
  .log .good { color: var(--good); }
</style>

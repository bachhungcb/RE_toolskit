<script>
  import { api, uploadSample, fmtSize, fmtTime, scoreClass } from '../lib/api.js';
  import { go } from '../lib/router.svelte.js';
  import LargeUpload from './LargeUpload.svelte';
  let { vtEnabled = false } = $props();

  let samples = $state([]);
  let q = $state('');
  let loading = $state(false);
  let error = $state('');
  let dragging = $state(false);
  let uploading = $state(null); // {name, progress}
  let useVT = $state(vtEnabled);
  let force = $state(false);
  let fileInput = $state();
  let mode = $state(localStorage.getItem('uploadMode') || 'file');
  $effect(() => localStorage.setItem('uploadMode', mode));

  async function load() {
    loading = true;
    try {
      const r = await api('/api/samples', { query: q ? { q, limit: 100 } : { limit: 100 } });
      samples = r.samples;
      error = '';
    } catch (e) {
      error = e.message;
    } finally {
      loading = false;
    }
  }
  load();

  let t;
  function onSearch() {
    clearTimeout(t);
    t = setTimeout(load, 250);
  }

  // Refresh while something is queued/running.
  $effect(() => {
    if (!samples.some((s) => s.status === 'queued' || s.status === 'running')) return;
    const id = setInterval(load, 3000);
    return () => clearInterval(id);
  });

  async function upload(file) {
    if (!file) return;
    error = '';
    uploading = { name: file.name, progress: 0 };
    try {
      const r = await uploadSample(file, { force, vt: useVT }, (p) => (uploading.progress = p));
      go(`/sample/${r.sample.sha256}`);
    } catch (e) {
      error = e.message;
    } finally {
      uploading = null;
    }
  }

  function onDrop(e) {
    e.preventDefault();
    dragging = false;
    upload(e.dataTransfer.files[0]);
  }
</script>

<div class="stack">
  <div class="tabs">
    <button class:active={mode === 'file'} onclick={() => (mode = 'file')}>File mẫu</button>
    <button class:active={mode === 'memory'} onclick={() => (mode = 'memory')}>Memory dump (Windows)</button>
    <button class:active={mode === 'artifact'} onclick={() => (mode = 'artifact')}>Artifact / KAPE</button>
  </div>

  {#if mode !== 'file'}
  {#key mode}<LargeUpload kind={mode} />{/key}
  {:else}
  <div
    class="drop panel"
    class:dragging
    role="button"
    tabindex="0"
    ondragover={(e) => { e.preventDefault(); dragging = true; }}
    ondragleave={() => (dragging = false)}
    ondrop={onDrop}
    onclick={() => fileInput.click()}
    onkeydown={(e) => (e.key === 'Enter' || e.key === ' ') && fileInput.click()}
  >
    {#if uploading}
      <div class="mono">{uploading.name}</div>
      <div class="bar"><div style="width:{Math.round(uploading.progress * 100)}%"></div></div>
      <div class="muted">Đang tải lên… {Math.round(uploading.progress * 100)}%</div>
    {:else}
      <div class="big">Kéo thả mẫu vào đây hoặc bấm để chọn file</div>
      <div class="muted">PE / DLL / ELF / Office / script. Chỉ phân tích tĩnh, mẫu không bao giờ được thực thi.</div>
    {/if}
    <input type="file" bind:this={fileInput} hidden onchange={(e) => upload(e.currentTarget.files[0])} />
  </div>
  <div class="row opts">
    <label class="chk"><input type="checkbox" bind:checked={force} /> Phân tích lại nếu đã có</label>
    {#if vtEnabled}<label class="chk"><input type="checkbox" bind:checked={useVT} /> Tra VirusTotal</label>{/if}
  </div>
  {/if}

  {#if error}<div class="err">{error}</div>{/if}

  <div class="panel">
    <div class="row" style="margin-bottom:10px">
      <h2 class="grow" style="margin:0">Mẫu đã phân tích</h2>
      <input type="search" style="max-width:360px" placeholder="Tìm theo SHA-256 / MD5 / SHA-1 / tên file"
        bind:value={q} oninput={onSearch} />
    </div>
    <table>
      <thead><tr><th>Tên file</th><th>SHA-256</th><th>Loại</th><th>Kích thước</th><th>Điểm</th><th>Trạng thái</th><th>Thời gian</th></tr></thead>
      <tbody>
        {#each samples as s (s.sha256)}
          <tr onclick={() => go(`/sample/${s.sha256}`)} style="cursor:pointer">
            <td>{s.filename}</td>
            <td class="mono"><a href="#/sample/{s.sha256}">{s.sha256.slice(0, 16)}…</a></td>
            <td>{#if s.kind === 'memory' || s.kind === 'artifact'}<span class="badge">{s.kind}</span>{:else}{s.file_type ?? '—'}{/if}</td>
            <td>{fmtSize(s.size)}</td>
            <td class={scoreClass(s.score)}>{s.score ?? '—'}{s.score != null ? '/10' : ''}</td>
            <td>
              {#if s.status === 'done'}<span class="badge {scoreClass(s.score)}">{s.verdict}</span>
              {:else if s.status === 'error'}<span class="badge bad">lỗi</span>
              {:else}<span class="badge">{s.status === 'queued' ? 'đang chờ' : 'đang chạy'}</span>{/if}
            </td>
            <td class="muted">{fmtTime(s.created_at)}</td>
          </tr>
        {:else}
          <tr><td colspan="7" class="muted">{loading ? 'Đang tải…' : 'Chưa có mẫu nào.'}</td></tr>
        {/each}
      </tbody>
    </table>
  </div>
</div>

<style>
  .drop { text-align: center; padding: 36px 16px; border-style: dashed; cursor: pointer; transition: border-color .15s; }
  .drop:hover, .drop.dragging { border-color: var(--accent); }
  .big { font-size: 16px; margin-bottom: 4px; }
  .bar { height: 6px; background: var(--bg); border-radius: 3px; margin: 10px auto; max-width: 420px; overflow: hidden; }
  .bar div { height: 100%; background: var(--accent); transition: width .1s; }
  .opts { margin-top: 8px; }
  .tabs { display: flex; gap: 6px; }
  .tabs button.active { border-color: var(--accent); color: var(--accent); }
  .chk { display: inline-flex; gap: 6px; align-items: center; color: var(--text); font-size: 13px; margin: 0; }
</style>

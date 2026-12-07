<script>
  import { api, uploadChunked, fmtSize, fmtTime } from '../lib/api.js';
  import { go } from '../lib/router.svelte.js';

  // kind: 'memory' (Windows memory dump -> Volatility 3) or 'artifact'
  // (KAPE zip / .evtx / $MFT / registry hive -> external tools).
  let { kind = 'memory' } = $props();
  const TEXT = {
    memory: {
      drop: 'Kéo thả memory dump Windows (.raw / .mem / .vmem / .dmp / .lime)',
      scp: 'memory.raw',
    },
    artifact: {
      drop: 'Kéo thả artifact: gói KAPE (.zip / .tar.gz), file .evtx, $MFT, registry hive (NTUSER.DAT, SYSTEM…)',
      scp: 'kape_triage.zip',
    },
  };
  const text = $derived(TEXT[kind] ?? TEXT.memory);

  let limits = $state(null);
  let inbox = $state([]);
  let error = $state('');
  let dragging = $state(false);
  let force = $state(false);
  let up = $state(null); // {name, size, progress, speed}
  let importing = $state('');
  let fileInput = $state();
  let parallel = $state(+(localStorage.getItem('uploadParallel') || 4));
  $effect(() => localStorage.setItem('uploadParallel', String(parallel)));
  let ctrl;

  async function loadInfo() {
    try {
      [limits, inbox] = await Promise.all([api('/api/limits'), api('/api/inbox').then((r) => r.files)]);
    } catch (e) {
      error = e.message;
    }
  }
  loadInfo();

  async function upload(file) {
    if (!file) return;
    error = '';
    if (limits && file.size > limits.max_dump_bytes) {
      error = `File ${fmtSize(file.size)} vượt giới hạn ${fmtSize(limits.max_dump_bytes)} (MAX_DUMP_GB).`;
      return;
    }
    ctrl = new AbortController();
    up = { name: file.name, size: file.size, progress: 0, speed: 0 };
    try {
      const r = await uploadChunked(file, { kind, force, parallel }, (p, speed) => {
        up.progress = p;
        up.speed = speed;
      }, ctrl.signal);
      go(`/sample/${r.sample.sha256}`);
    } catch (e) {
      error = `${e.message}. Chọn lại đúng file để tiếp tục từ chỗ đã dừng.`;
    } finally {
      up = null;
    }
  }

  async function importFile(name) {
    error = '';
    importing = name;
    try {
      const r = await api('/api/inbox/import', { method: 'POST', body: { name, kind, force } });
      go(`/sample/${r.sample.sha256}`);
    } catch (e) {
      error = e.message;
      loadInfo();
    } finally {
      importing = '';
    }
  }

  const eta = $derived(up && up.speed > 0 ? Math.round(((1 - up.progress) * up.size) / up.speed) : null);
  const fmtEta = (s) => (s == null ? '' : s > 3600 ? `${Math.floor(s / 3600)}h${Math.round((s % 3600) / 60)}m` : s > 60 ? `${Math.floor(s / 60)}m${s % 60}s` : `${s}s`);
</script>

<div class="stack">
  <div
    class="drop panel"
    class:dragging
    role="button"
    tabindex="0"
    ondragover={(e) => { e.preventDefault(); dragging = true; }}
    ondragleave={() => (dragging = false)}
    ondrop={(e) => { e.preventDefault(); dragging = false; if (!up) upload(e.dataTransfer.files[0]); }}
    onclick={() => !up && fileInput.click()}
    onkeydown={(e) => !up && (e.key === 'Enter' || e.key === ' ') && fileInput.click()}
  >
    {#if up}
      <div class="mono">{up.name} · {fmtSize(up.size)}</div>
      <div class="bar"><div style="width:{(up.progress * 100).toFixed(1)}%"></div></div>
      <div class="muted">
        {(up.progress * 100).toFixed(1)}% · {fmtSize(up.speed)}/s {#if eta != null}· còn khoảng {fmtEta(eta)}{/if}
      </div>
      <button style="margin-top:8px" onclick={(e) => { e.stopPropagation(); ctrl?.abort(); }}>Tạm dừng</button>
    {:else}
      <div class="big">{text.drop}</div>
      <div class="muted">
        Upload song song từng phần 32 MB, mất mạng thì chọn lại đúng file để tải tiếp.
        {#if limits}Tối đa {fmtSize(limits.max_dump_bytes)} · ổ đĩa còn trống {fmtSize(limits.free_bytes)}.{/if}
      </div>
    {/if}
    <input type="file" bind:this={fileInput} hidden onchange={(e) => upload(e.currentTarget.files[0])} />
  </div>
  <div class="row">
    <label class="chk"><input type="checkbox" bind:checked={force} /> Phân tích lại nếu đã có</label>
    <label class="chk" title="Số phần gửi cùng lúc. Tăng khi ping tới VPS cao; nếu đường truyền đã đầy thì không nhanh thêm.">
      Luồng upload
      <select bind:value={parallel} disabled={!!up}>
        {#each [1, 2, 3, 4, 6, 8] as n}<option value={n}>{n}</option>{/each}
      </select>
    </label>
    <span class="grow"></span>
    {#if kind === 'memory' && limits && !limits.keep_dumps}<span class="muted small">Dump sẽ bị xóa khỏi máy chủ sau khi phân tích xong, chỉ giữ kết quả.</span>{/if}
  </div>

  {#if error}<div class="err">{error}</div>{/if}

  <div class="panel">
    <div class="row" style="margin-bottom:8px">
      <h2 class="grow" style="margin:0">Inbox trên VPS</h2>
      <button onclick={loadInfo}>Làm mới</button>
    </div>
    <p class="muted small">
      File quá lớn để upload qua trình duyệt: chép thẳng lên VPS vào thư mục <code>data/inbox</code> trong thư mục dự án,
      ví dụ <code>scp {text.scp} user@vps:/opt/RE_toolskit/data/inbox/</code>, rồi bấm Phân tích.
    </p>
    <table>
      <thead><tr><th>File</th><th>Kích thước</th><th>Sửa lúc</th><th></th></tr></thead>
      <tbody>
        {#each inbox as f (f.name)}
          <tr>
            <td class="mono break">{f.name}</td>
            <td>{fmtSize(f.size)}</td>
            <td class="muted">{fmtTime(f.mtime)}</td>
            <td style="text-align:right">
              <button class="primary" disabled={!!importing} onclick={() => importFile(f.name)}>
                {importing === f.name ? 'Đang băm SHA-256…' : 'Phân tích'}
              </button>
            </td>
          </tr>
        {:else}
          <tr><td colspan="4" class="muted">Inbox trống.</td></tr>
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
  .bar div { height: 100%; background: var(--accent); transition: width .2s; }
  .chk { display: inline-flex; gap: 6px; align-items: center; color: var(--text); font-size: 13px; margin: 0; }
  .small { font-size: 12.5px; }
  select { width: auto; padding: 2px 6px; }
</style>

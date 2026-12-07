<script>
  let { iocs, sha } = $props();

  const network = $derived(iocs.network ?? []);
  const filesystem = $derived(iocs.filesystem ?? []);
  const registry = $derived(iocs.registry ?? []);
  const mutexes = $derived(iocs.mutexes ?? []);
  const mitre = $derived(iocs.mitre_attck ?? []);
  const scoring = $derived(iocs.scoring);
  const processes = $derived(iocs.processes ?? []);
  const services = $derived(iocs.services ?? []);
  const isMemory = $derived(iocs.sample_info?.file_type === 'memory');
  const alerts = $derived(iocs.alerts ?? []);
  const tools = $derived(iocs.tools ?? []);

  // Plain-text defanged list for pasting into tickets / blocklists.
  function exportDefanged() {
    const lines = [
      `# IOCs ${iocs.sample_info?.filename ?? ''} sha256=${iocs.sha256}`,
      ...network.map((n) => `${n.type}\t${n.defanged ?? n.value}`),
      ...filesystem.map((f) => `path\t${f.path}`),
      ...registry.map((r) => `registry\t${r.key}`),
      ...mutexes.map((m) => `mutex\t${m.value}`),
    ];
    navigator.clipboard?.writeText(lines.join('\n'));
  }
</script>

<div class="stack">
  <div class="row">
    <span class="muted grow">{iocs.analysis} · {iocs.tool}</span>
    <button onclick={exportDefanged}>Copy danh sách (defang)</button>
    <a href="/api/samples/{sha}/iocs?download=1"><button>Tải IOCs.json</button></a>
  </div>

  {#if scoring}
    <section>
      <h3>Chấm điểm: {scoring.total}/{scoring.max} — {scoring.verdict}</h3>
      <table>
        <tbody>
          {#each scoring.breakdown as b}<tr><td class="bad mono" style="width:50px">+{b.points}</td><td>{b.reason}</td></tr>{/each}
          {#each scoring.trust_reductions as b}<tr><td class="good mono">-{b.points}</td><td>{b.reason}</td></tr>{/each}
        </tbody>
      </table>
    </section>
  {/if}

  {#if tools.length}
    <section>
      <h3>Tool ngoài ({tools.length})</h3>
      <table>
        <thead><tr><th>Tool</th><th>File đầu vào</th><th>Trạng thái</th><th>Số dòng</th><th>Cảnh báo</th></tr></thead>
        <tbody>
          {#each tools as t}
            <tr>
              <td>{t.tool}</td><td>{t.inputs}</td>
              <td class={t.status === 'ok' ? 'good' : 'warn'}>{t.status}</td>
              <td>{t.rows?.toLocaleString()}</td><td class={t.alerts ? 'bad' : 'muted'}>{t.alerts}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </section>
  {/if}

  {#if alerts.length}
    <section>
      <h3>Cảnh báo từ tool ({alerts.length})</h3>
      <table>
        <thead><tr><th>+</th><th>Tool</th><th>Cảnh báo</th><th>Số lần</th><th>ATT&CK</th></tr></thead>
        <tbody>
          {#each alerts as a}
            <tr>
              <td class="bad mono">+{a.points}</td><td>{a.tool}</td><td>{a.title}</td><td>{a.count}</td>
              <td class="mono">{a.mitre?.[0] ?? ''}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </section>
  {/if}

  <section>
    <h3>Mạng ({network.length})</h3>
    {#if network.length}
      <table>
        <thead><tr><th>Loại</th><th>Giá trị (defang)</th>{#if isMemory}<th>Port</th><th>Tiến trình</th>{/if}<th>Trạng thái</th><th>Độ tin cậy</th></tr></thead>
        <tbody>
          {#each network as n}
            <tr>
              <td>{n.type}</td><td class="mono break">{n.defanged ?? n.value}</td>
              {#if isMemory}<td class="mono">{n.port ?? ''}</td><td>{n.process ?? ''}{n.pid != null ? ` (${n.pid})` : ''}</td>{/if}
              <td class="muted">{n.status ?? n.state ?? n.source ?? ''}</td><td>{n.confidence ?? ''}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    {:else}<div class="muted">Không có.</div>{/if}
  </section>

  {#if processes.length}
    <section>
      <h3>Tiến trình đáng ngờ ({processes.length})</h3>
      <table>
        <thead><tr><th>PID</th><th>PPID</th><th>Tên</th><th>Command line</th><th>Lý do</th></tr></thead>
        <tbody>
          {#each processes as p}
            <tr>
              <td class="mono">{p.pid}</td><td class="mono muted">{p.ppid ?? ''}</td><td>{p.name}</td>
              <td class="mono break">{p.cmdline ?? ''}</td>
              <td class="muted">{p.reasons?.join('; ')}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </section>
  {/if}

  {#if services.length}
    <section>
      <h3>Service đáng ngờ ({services.length})</h3>
      <table>
        <tbody>
          {#each services as s}
            <tr><td>{s.name}</td><td class="muted">{s.state ?? ''}</td><td class="mono break">{s.binary || s.dll || ''}</td></tr>
          {/each}
        </tbody>
      </table>
    </section>
  {/if}

  <section>
    <h3>Hệ thống file ({filesystem.length})</h3>
    {#if filesystem.length}
      <table>
        <tbody>{#each filesystem as f}<tr><td class="mono break">{f.path}</td><td class="muted">{f.behavior}</td></tr>{/each}</tbody>
      </table>
    {:else}<div class="muted">Không có.</div>{/if}
  </section>

  {#if !isMemory}
  <section>
    <h3>Registry ({registry.length})</h3>
    {#if registry.length}
      <table>
        <tbody>
          {#each registry as r}
            <tr><td class="mono break">{r.key}</td><td class={r.standalone_ioc ? 'bad' : 'muted'}>{r.behavior}</td></tr>
          {/each}
        </tbody>
      </table>
    {:else}<div class="muted">Không có.</div>{/if}
  </section>
  {/if}

  {#if mutexes.length}
    <section>
      <h3>Mutex ({mutexes.length})</h3>
      <table><tbody>{#each mutexes as m}<tr><td class="mono">{m.value}</td><td class="muted">{m.process ? `${m.process} (${m.pid})` : ''}</td></tr>{/each}</tbody></table>
    </section>
  {/if}

  {#if mitre.length}
    <section>
      <h3>MITRE ATT&CK ({mitre.length})</h3>
      <table>
        <tbody>
          {#each mitre as t}
            <tr>
              <td class="mono" style="width:110px">
                <a href="https://attack.mitre.org/techniques/{t.technique_id.replace('.', '/')}/" target="_blank" rel="noopener noreferrer">{t.technique_id}</a>
              </td>
              <td>{t.technique_name}</td>
              <td class="muted">{t.evidence}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </section>
  {/if}
</div>

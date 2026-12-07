<script>
  import { api, setUnauthorizedHandler } from './lib/api.js';
  import { route, go } from './lib/router.svelte.js';
  import Login from './pages/Login.svelte';
  import Home from './pages/Home.svelte';
  import Sample from './pages/Sample.svelte';
  import Settings from './pages/Settings.svelte';

  let me = $state(null); // null = unknown, false = logged out, object = session
  async function loadMe() {
    try {
      me = await api('/api/me');
    } catch {
      me = false;
    }
  }
  setUnauthorizedHandler(() => (me = false));
  loadMe();

  async function logout() {
    try { await api('/api/auth/logout', { method: 'POST' }); } catch {}
    me = false;
    go('/');
  }
</script>

{#if me === null}
  <div class="wrap muted">Đang tải…</div>
{:else if me === false || me.mfa_pending}
  <Login pendingMFA={!!me?.mfa_pending} onDone={loadMe} />
{:else}
  <header>
    <div class="wrap row">
      <a href="#/" class="brand mono">RE<span>/</span>toolkit</a>
      <span class="grow"></span>
      {#if !me.mfa_enabled}<a href="#/settings" class="warn">Chưa bật MFA</a>{/if}
      <a href="#/settings">{me.username}</a>
      <button onclick={logout}>Đăng xuất</button>
    </div>
  </header>
  <main class="wrap">
    {#if route.parts[0] === 'sample' && route.parts[1]}
      {#key route.parts[1]}<Sample sha={route.parts[1]} />{/key}
    {:else if route.parts[0] === 'settings'}
      <Settings {me} onChange={loadMe} />
    {:else}
      <Home vtEnabled={me.vt_enabled} />
    {/if}
  </main>
{/if}

<style>
  header { border-bottom: 1px solid var(--line); background: var(--panel); }
  header .wrap { padding-top: 10px; padding-bottom: 10px; }
  .brand { color: var(--text); font-weight: 700; font-size: 16px; }
  .brand span { color: var(--accent); }
</style>

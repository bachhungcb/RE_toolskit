<script>
  import { api } from '../lib/api.js';
  let { pendingMFA = false, onDone } = $props();

  let step = $state(pendingMFA ? 'mfa' : 'password');
  let username = $state('');
  let password = $state('');
  let code = $state('');
  let error = $state('');
  let busy = $state(false);

  async function submit(e) {
    e.preventDefault();
    error = '';
    busy = true;
    try {
      if (step === 'password') {
        const r = await api('/api/auth/login', { method: 'POST', body: { username, password } });
        password = '';
        if (r.mfa_required) step = 'mfa';
        else onDone();
      } else {
        await api('/api/auth/mfa', { method: 'POST', body: { code: code.trim() } });
        onDone();
      }
    } catch (err) {
      error = err.message;
      code = '';
    } finally {
      busy = false;
    }
  }
</script>

<div class="center">
  <form class="panel stack" onsubmit={submit}>
    <h1 class="mono">RE<span>/</span>toolkit</h1>
    {#if step === 'password'}
      <div>
        <label for="u">Tài khoản</label>
        <input id="u" autocomplete="username" bind:value={username} required />
      </div>
      <div>
        <label for="p">Mật khẩu</label>
        <input id="p" type="password" autocomplete="current-password" bind:value={password} required />
      </div>
    {:else}
      <p class="muted">Nhập mã 6 số từ ứng dụng xác thực (Google Authenticator, Authy…).</p>
      <div>
        <label for="c">Mã MFA</label>
        <!-- svelte-ignore a11y_autofocus -->
        <input id="c" class="mono" inputmode="numeric" autocomplete="one-time-code" maxlength="6"
          pattern={"[0-9]{6}"} bind:value={code} required autofocus />
      </div>
    {/if}
    {#if error}<div class="err">{error}</div>{/if}
    <button class="primary" disabled={busy}>{step === 'password' ? 'Đăng nhập' : 'Xác nhận'}</button>
  </form>
</div>

<style>
  .center { min-height: 100vh; display: grid; place-items: center; padding: 20px; }
  form { width: 340px; }
  h1 span { color: var(--accent); }
  button { width: 100%; }
</style>

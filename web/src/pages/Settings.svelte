<script>
  import { api } from '../lib/api.js';
  let { me, onChange } = $props();

  let setup = $state(null);
  let code = $state('');
  let msg = $state('');
  let err = $state('');

  let oldPw = $state('');
  let newPw = $state('');
  let disablePw = $state('');
  let disableCode = $state('');

  function reset() { msg = ''; err = ''; }

  async function startSetup() {
    reset();
    try { setup = await api('/api/mfa/setup', { method: 'POST' }); } catch (e) { err = e.message; }
  }
  async function enable(e) {
    e.preventDefault(); reset();
    try {
      await api('/api/mfa/enable', { method: 'POST', body: { code: code.trim() } });
      setup = null; code = ''; msg = 'Đã bật MFA. Các phiên đăng nhập khác đã bị đăng xuất.';
      onChange();
    } catch (e) { err = e.message; }
  }
  async function disable(e) {
    e.preventDefault(); reset();
    try {
      await api('/api/mfa/disable', { method: 'POST', body: { password: disablePw, code: disableCode.trim() } });
      disablePw = ''; disableCode = ''; msg = 'Đã tắt MFA.';
      onChange();
    } catch (e) { err = e.message; }
  }
  async function changePw(e) {
    e.preventDefault(); reset();
    try {
      await api('/api/me/password', { method: 'POST', body: { old: oldPw, new: newPw } });
      oldPw = ''; newPw = ''; msg = 'Đã đổi mật khẩu.';
    } catch (e) { err = e.message; }
  }
</script>

<div class="stack" style="max-width:640px">
  <h1>Cài đặt tài khoản</h1>
  {#if msg}<div class="good">{msg}</div>{/if}
  {#if err}<div class="err">{err}</div>{/if}

  <div class="panel stack">
    <h2>Xác thực hai lớp (TOTP)</h2>
    {#if me.mfa_enabled}
      <p class="good">MFA đang bật.</p>
      <form class="stack" onsubmit={disable}>
        <div><label for="dp">Mật khẩu</label><input id="dp" type="password" bind:value={disablePw} required /></div>
        <div><label for="dc">Mã MFA hiện tại</label><input id="dc" class="mono" inputmode="numeric" maxlength="6" bind:value={disableCode} required /></div>
        <button class="danger">Tắt MFA</button>
      </form>
    {:else if setup}
      <p>Quét mã QR bằng ứng dụng xác thực, rồi nhập mã 6 số để xác nhận.</p>
      <img src={setup.qr_png} alt="Mã QR MFA" width="220" height="220" />
      <div><label for="sec">Hoặc nhập khóa thủ công</label><input id="sec" class="mono" readonly value={setup.secret} /></div>
      <form class="row" onsubmit={enable}>
        <input class="mono" style="max-width:160px" inputmode="numeric" maxlength="6" placeholder="123456" bind:value={code} required />
        <button class="primary">Bật MFA</button>
      </form>
    {:else}
      <p class="warn">MFA chưa bật. Nên bật ngay vì web này lưu mẫu malware.</p>
      <button class="primary" onclick={startSetup}>Thiết lập MFA</button>
    {/if}
  </div>

  <form class="panel stack" onsubmit={changePw}>
    <h2>Đổi mật khẩu</h2>
    <div><label for="op">Mật khẩu hiện tại</label><input id="op" type="password" autocomplete="current-password" bind:value={oldPw} required /></div>
    <div><label for="np">Mật khẩu mới (tối thiểu 12 ký tự)</label><input id="np" type="password" autocomplete="new-password" minlength="12" bind:value={newPw} required /></div>
    <button>Đổi mật khẩu</button>
  </form>
</div>

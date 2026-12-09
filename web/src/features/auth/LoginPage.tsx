import { useState, type FormEvent } from 'react';
import { api } from '@/lib/api';
import { ErrorText } from '@/components/ui';
import { OtpInput } from '@/components/OtpInput';

/*
 * Two steps, each its own keyed <form>, so React unmounts the password form when
 * moving to MFA. Previously both steps shared one form and React reused the DOM
 * <input> of the password field for the MFA field (same position in the tree),
 * only swapping its attributes: type="password" was dropped and the typed
 * password stayed in the box, shown in plain text as the "MFA code".
 *
 * The password is never kept in React state: it is read once from FormData,
 * the form is reset, and the whole form is unmounted.
 */
export function LoginPage({ pendingMFA, onDone }: { pendingMFA: boolean; onDone: () => void }) {
  const [step, setStep] = useState<'password' | 'mfa'>(pendingMFA ? 'mfa' : 'password');
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  async function submitPassword(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const formEl = e.currentTarget;
    const form = new FormData(formEl);
    setError(null);
    setBusy(true);
    try {
      const r = await api<{ mfa_required: boolean }>('/api/auth/login', {
        method: 'POST',
        body: { username: form.get('username'), password: form.get('password') },
      });
      // Wipe the credentials from the DOM before the step changes.
      formEl.reset();
      if (r.mfa_required) setStep('mfa');
      else onDone();
    } catch (err) {
      setError(err);
      // Keep the username, drop the wrong password.
      const pw = formEl.elements.namedItem('password');
      if (pw instanceof HTMLInputElement) pw.value = '';
    } finally {
      setBusy(false);
    }
  }

  async function submitCode(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (busy) return;
    const formEl = e.currentTarget;
    const code = String(new FormData(formEl).get('code') ?? '').replace(/\D/g, '');
    if (code.length !== 6) {
      setError(new Error('Nhập đủ 6 chữ số.'));
      return;
    }
    setError(null);
    setBusy(true);
    try {
      await api('/api/auth/mfa', { method: 'POST', body: { code } });
      onDone();
    } catch (err) {
      setError(err);
      formEl.reset(); // clears the six boxes and refocuses the first one
    } finally {
      setBusy(false);
    }
  }

  const brand = (
    <h1 className="brand mono">
      RE<span>/</span>toolkit
    </h1>
  );

  return (
    <div className="login">
      {step === 'password' ? (
        <form key="password" className="panel stack" onSubmit={submitPassword}>
          {brand}
          <div>
            <label htmlFor="u">Tài khoản</label>
            <input id="u" name="username" autoComplete="username" required />
          </div>
          <div>
            <label htmlFor="p">Mật khẩu</label>
            <input id="p" name="password" type="password" autoComplete="current-password" required />
          </div>
          <ErrorText error={error} />
          <button className="primary" disabled={busy}>
            Đăng nhập
          </button>
        </form>
      ) : (
        <form key="mfa" className="panel stack" onSubmit={submitCode} autoComplete="off">
          {brand}
          <p className="muted">Nhập mã 6 số từ ứng dụng xác thực (Google Authenticator, Authy…).</p>
          <OtpInput name="code" label="Mã MFA" autoFocus autoSubmit disabled={busy} />
          <ErrorText error={error} />
          <button className="primary" disabled={busy}>
            Xác nhận
          </button>
        </form>
      )}
    </div>
  );
}

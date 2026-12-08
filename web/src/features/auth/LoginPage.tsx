import { useState, type FormEvent } from 'react';
import { api } from '@/lib/api';
import { ErrorText } from '@/components/ui';

export function LoginPage({ pendingMFA, onDone }: { pendingMFA: boolean; onDone: () => void }) {
  const [step, setStep] = useState<'password' | 'mfa'>(pendingMFA ? 'mfa' : 'password');
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const formEl = e.currentTarget;
    const form = new FormData(formEl);
    setError(null);
    setBusy(true);
    try {
      if (step === 'password') {
        const r = await api<{ mfa_required: boolean }>('/api/auth/login', {
          method: 'POST',
          body: { username: form.get('username'), password: form.get('password') },
        });
        if (r.mfa_required) setStep('mfa');
        else onDone();
      } else {
        // Authenticator apps often display "123 456": accept spaces.
        const code = String(form.get('code') ?? '').replace(/\s/g, '');
        await api('/api/auth/mfa', { method: 'POST', body: { code } });
        onDone();
      }
    } catch (err) {
      setError(err);
      if (step === 'mfa') formEl.reset();
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="login">
      <form className="panel stack" onSubmit={submit}>
        <h1 className="brand mono">
          RE<span>/</span>toolkit
        </h1>
        {step === 'password' ? (
          <>
            <div>
              <label htmlFor="u">Tài khoản</label>
              <input id="u" name="username" autoComplete="username" required />
            </div>
            <div>
              <label htmlFor="p">Mật khẩu</label>
              <input id="p" name="password" type="password" autoComplete="current-password" required />
            </div>
          </>
        ) : (
          <>
            <p className="muted">Nhập mã 6 số từ ứng dụng xác thực (Google Authenticator, Authy…).</p>
            <div>
              <label htmlFor="c">Mã MFA</label>
              <input
                id="c"
                name="code"
                className="mono otp"
                inputMode="numeric"
                autoComplete="one-time-code"
                pattern="\s*(\d\s*){6}"
                title="6 chữ số"
                maxLength={7}
                required
                autoFocus
              />
            </div>
          </>
        )}
        <ErrorText error={error} />
        <button className="primary" disabled={busy}>
          {step === 'password' ? 'Đăng nhập' : 'Xác nhận'}
        </button>
      </form>
    </div>
  );
}

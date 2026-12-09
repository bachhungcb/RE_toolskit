import { useState, type FormEvent } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { api } from '@/lib/api';
import { qk } from '@/hooks/queries';
import type { Me } from '@/lib/types';
import { ErrorText, Panel } from '@/components/ui';
import { OtpInput } from '@/components/OtpInput';

interface MfaSetup {
  secret: string;
  otpauth_url: string;
  qr_png: string;
}

const digits = (v: FormDataEntryValue | null) => String(v ?? '').replace(/\s/g, '');

export default function SettingsPage({ me }: { me: Me }) {
  const qc = useQueryClient();
  const [setup, setSetup] = useState<MfaSetup | null>(null);
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState<unknown>(null);

  // Shared submit wrapper: reset messages, run, report.
  const action = (fn: (form: FormData) => Promise<string>) => async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const formEl = e.currentTarget;
    setMsg('');
    setErr(null);
    try {
      setMsg(await fn(new FormData(formEl)));
      formEl.reset();
    } catch (x) {
      setErr(x);
    }
  };

  const refreshMe = () => qc.invalidateQueries({ queryKey: qk.me });

  return (
    <div className="stack narrow">
      <h1>Cài đặt tài khoản</h1>
      {msg ? <div className="good" role="status">{msg}</div> : null}
      <ErrorText error={err} />

      <Panel title="Xác thực hai lớp (TOTP)">
        {me.mfa_enabled ? (
          <form
            key="mfa-disable"
            className="stack"
            onSubmit={action(async (f) => {
              await api('/api/mfa/disable', { method: 'POST', body: { password: f.get('password'), code: digits(f.get('code')) } });
              await refreshMe();
              return 'Đã tắt MFA.';
            })}
          >
            <p className="good">✓ MFA đang bật.</p>
            <div>
              <label htmlFor="dp">Mật khẩu</label>
              <input id="dp" name="password" type="password" autoComplete="current-password" required />
            </div>
            <div>
              <label>Mã MFA hiện tại</label>
              <OtpInput name="code" label="Mã MFA hiện tại" />
            </div>
            <div>
              <button className="danger">Tắt MFA</button>
            </div>
          </form>
        ) : setup ? (
          <form
            key="mfa-enable"
            className="stack"
            onSubmit={action(async (f) => {
              await api('/api/mfa/enable', { method: 'POST', body: { code: digits(f.get('code')) } });
              setSetup(null);
              await refreshMe();
              return 'Đã bật MFA. Các phiên đăng nhập khác đã bị đăng xuất.';
            })}
          >
            <p>Quét mã QR bằng ứng dụng xác thực, rồi nhập mã 6 số để xác nhận.</p>
            <img src={setup.qr_png} alt="Mã QR MFA" width={220} height={220} className="qr" />
            <div>
              <label htmlFor="sec">Hoặc nhập khóa thủ công</label>
              <input id="sec" className="mono" readOnly value={setup.secret} />
            </div>
            <div>
              <label>Mã 6 số từ ứng dụng</label>
              <OtpInput name="code" label="Mã MFA" autoSubmit />
            </div>
            <div>
              <button className="primary">Bật MFA</button>
            </div>
          </form>
        ) : (
          <div className="stack">
            <p className="warn">▲ MFA chưa bật. Nên bật ngay vì web này lưu mẫu malware.</p>
            <div>
              <button
                type="button"
                className="primary"
                onClick={async () => {
                  setErr(null);
                  try {
                    setSetup(await api<MfaSetup>('/api/mfa/setup', { method: 'POST' }));
                  } catch (x) {
                    setErr(x);
                  }
                }}
              >
                Thiết lập MFA
              </button>
            </div>
          </div>
        )}
      </Panel>

      <Panel title="Đổi mật khẩu">
        <form
          className="stack"
          onSubmit={action(async (f) => {
            await api('/api/me/password', { method: 'POST', body: { old: f.get('old'), new: f.get('new') } });
            return 'Đã đổi mật khẩu.';
          })}
        >
          <div>
            <label htmlFor="op">Mật khẩu hiện tại</label>
            <input id="op" name="old" type="password" autoComplete="current-password" required />
          </div>
          <div>
            <label htmlFor="np">Mật khẩu mới (tối thiểu 12 ký tự)</label>
            <input id="np" name="new" type="password" autoComplete="new-password" minLength={12} required />
          </div>
          <div>
            <button>Đổi mật khẩu</button>
          </div>
        </form>
      </Panel>
    </div>
  );
}

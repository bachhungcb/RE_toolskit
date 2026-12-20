import { useQueryClient } from '@tanstack/react-query';
import { Link, NavLink, Outlet, useNavigate } from 'react-router';
import { api } from '@/lib/api';
import type { Me } from '@/lib/types';

export function Layout({ me }: { me: Me }) {
  const qc = useQueryClient();
  const navigate = useNavigate();

  async function logout() {
    try {
      await api('/api/auth/logout', { method: 'POST' });
    } catch {
      /* session already gone */
    }
    qc.clear();
    navigate('/');
    qc.setQueryData(['me'], null);
  }

  return (
    <>
      <header className="topbar">
        <div className="wrap row">
          <Link to="/" className="brand mono">
            RE<span>/</span>toolkit
          </Link>
          <nav className="nav">
            <NavLink to="/" end>
              Mẫu
            </NavLink>
            <NavLink to="/intel">Domain/IP</NavLink>
            <NavLink to="/settings">Cài đặt</NavLink>
          </nav>
          <span className="grow" />
          {!me.mfa_enabled ? (
            <Link to="/settings" className="badge warn">
              ▲ Chưa bật MFA
            </Link>
          ) : null}
          <span className="muted">{me.username}</span>
          <button type="button" onClick={logout}>
            Đăng xuất
          </button>
        </div>
      </header>
      <main className="wrap">
        <Outlet />
      </main>
    </>
  );
}

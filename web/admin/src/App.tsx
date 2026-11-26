import { NavLink, Navigate, Route, Routes } from 'react-router-dom';
import { AuthProvider, useAuth } from './auth/AuthProvider';
import type { AppConfig } from './config';
import { AuditPage } from './pages/AuditPage';
import { CertsPage } from './pages/CertsPage';
import { DevicesPage } from './pages/DevicesPage';
import { GrantsPage } from './pages/GrantsPage';
import { ServerByName, ServerDetailPage } from './pages/ServerDetailPage';
import { ServersPage } from './pages/ServersPage';
import { UserDetailPage, UsersPage } from './pages/UsersPage';

export function App({ config }: { config: AppConfig }) {
  return (
    <AuthProvider config={config}>
      <Gate />
    </AuthProvider>
  );
}

function Gate() {
  const { status, error, isAdmin, username, login, logout } = useAuth();
  if (status === 'loading' || status === 'unauthenticated') {
    return (
      <main className="center-card">
        <h1>SSHTrust - Quản trị</h1>
        <p className="muted" role="status">
          {status === 'loading' ? 'Đang kiểm tra phiên đăng nhập…' : 'Đang chuyển tới Keycloak để đăng nhập…'}
        </p>
      </main>
    );
  }
  if (status === 'signedout') {
    return (
      <main className="center-card">
        <h1>Đã đăng xuất</h1>
        <button className="btn btn-primary" onClick={() => login('/')}>
          Đăng nhập lại
        </button>
      </main>
    );
  }
  if (status === 'error') {
    return (
      <main className="center-card">
        <h1>Không đăng nhập được</h1>
        <div className="alert alert-error" role="alert">{error}</div>
        <button className="btn btn-primary" onClick={() => login('/')}>
          Thử đăng nhập lại
        </button>
      </main>
    );
  }
  if (!isAdmin) {
    return (
      <main className="center-card">
        <h1>Không có quyền truy cập</h1>
        <p>
          Tài khoản <strong>{username}</strong> không thuộc nhóm quản trị của SSHTrust. Liên hệ quản trị viên nếu bạn
          cần quyền này.
        </p>
        <button className="btn" onClick={logout}>
          Đăng xuất
        </button>
      </main>
    );
  }
  return <Shell />;
}

const NAV = [
  ['/servers', 'Servers'],
  ['/grants', 'Quyền'],
  ['/users', 'Người dùng'],
  ['/devices', 'Thiết bị'],
  ['/certs', 'Chứng chỉ'],
  ['/audit', 'Log truy cập'],
] as const;

function Shell() {
  const { username, logout } = useAuth();
  return (
    <>
      <header className="topbar">
        <strong className="brand">SSHTrust</strong>
        <nav aria-label="Chính">
          {NAV.map(([to, label]) => (
            <NavLink key={to} to={to} className={({ isActive }) => (isActive ? 'active' : undefined)}>
              {label}
            </NavLink>
          ))}
        </nav>
        <span className="spacer" />
        <span className="who">{username}</span>
        <button className="btn btn-small" onClick={logout}>
          Đăng xuất
        </button>
      </header>
      <main className="content">
        <Routes>
          <Route index element={<Navigate to="/servers" replace />} />
          <Route path="servers" element={<ServersPage />} />
          <Route path="servers/by-name/:name" element={<ServerByName />} />
          <Route path="servers/:id" element={<ServerDetailPage />} />
          <Route path="grants" element={<GrantsPage />} />
          <Route path="users" element={<UsersPage />} />
          <Route path="users/:username" element={<UserDetailPage />} />
          <Route path="devices" element={<DevicesPage />} />
          <Route path="certs" element={<CertsPage />} />
          <Route path="audit" element={<AuditPage />} />
          <Route path="*" element={<p>Không tìm thấy trang.</p>} />
        </Routes>
      </main>
    </>
  );
}

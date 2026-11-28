import { useState } from 'react';
import { Link, Navigate, Route, Routes, matchPath, useLocation, useMatch } from 'react-router-dom';
import { AuthProvider, useAuth } from './auth/AuthProvider';
import { CenterCard, Icon } from './components/ui';
import type { AppConfig } from './config';
import { AuditPage } from './pages/AuditPage';
import { CertsPage } from './pages/CertsPage';
import { DevicesPage } from './pages/DevicesPage';
import { GrantsPage } from './pages/GrantsPage';
import { HostAllowPage } from './pages/HostAllowPage';
import { ServerGroupDetailPage } from './pages/ServerGroupDetailPage';
import { ServerGroupsPage } from './pages/ServerGroupsPage';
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
      <CenterCard title="SSHTrust - Quản trị">
        <p className="text-secondary mb-0" role="status">
          {status === 'loading' ? 'Đang kiểm tra phiên đăng nhập…' : 'Đang chuyển tới Keycloak để đăng nhập…'}
        </p>
      </CenterCard>
    );
  }
  if (status === 'signedout') {
    return (
      <CenterCard title="Đã đăng xuất">
        <button className="btn btn-primary" onClick={() => login('/')}>
          Đăng nhập lại
        </button>
      </CenterCard>
    );
  }
  if (status === 'error') {
    return (
      <CenterCard title="Không đăng nhập được">
        <div className="alert alert-danger text-start" role="alert">
          {error}
        </div>
        <button className="btn btn-primary" onClick={() => login('/')}>
          Thử đăng nhập lại
        </button>
      </CenterCard>
    );
  }
  if (!isAdmin) {
    return (
      <CenterCard title="Không có quyền truy cập">
        <p>
          Tài khoản <strong>{username}</strong> không thuộc nhóm quản trị của SSHTrust. Liên hệ quản trị viên nếu bạn cần
          quyền này.
        </p>
        <button className="btn" onClick={logout}>
          Đăng xuất
        </button>
      </CenterCard>
    );
  }
  return <Shell />;
}

const NAV = [
  ['/servers', 'Servers', 'server'],
  ['/server-groups', 'Nhóm server', 'category'],
  ['/grants', 'Quyền', 'key'],
  ['/users', 'Người dùng', 'users'],
  ['/devices', 'Thiết bị', 'devices'],
  ['/certs', 'Chứng chỉ', 'certificate'],
  ['/host-allow', 'Host cert', 'list-check'],
  ['/audit', 'Log truy cập', 'history'],
] as const;

function NavItem({ to, label, icon, onNavigate }: { to: string; label: string; icon: string; onNavigate: () => void }) {
  const active = useMatch(`${to}/*`) !== null;
  return (
    <li className={`nav-item${active ? ' active' : ''}`}>
      <Link className="nav-link" to={to} aria-current={active ? 'page' : undefined} onClick={onNavigate}>
        <span className="nav-link-icon d-inline-block">
          <Icon name={icon} />
        </span>
        <span className="nav-link-title">{label}</span>
      </Link>
    </li>
  );
}

function Shell() {
  const { username, logout, reauthNotice, dismissReauthNotice } = useAuth();
  const { pathname } = useLocation();
  // Menu hamburger ở màn hình hẹp do React quản lý (không dùng JS của Bootstrap).
  const [menuOpen, setMenuOpen] = useState(false);
  const section = NAV.find(([to]) => matchPath(`${to}/*`, pathname))?.[1];
  return (
    <div className="page">
      <aside className="navbar navbar-vertical navbar-expand-lg" data-bs-theme="dark">
        <div className="container-fluid">
          <button
            className="navbar-toggler"
            type="button"
            aria-controls="sidebar-menu"
            aria-expanded={menuOpen}
            aria-label={menuOpen ? 'Đóng menu' : 'Mở menu'}
            onClick={() => setMenuOpen((o) => !o)}
          >
            <span className="navbar-toggler-icon" />
          </button>
          <Link className="navbar-brand navbar-brand-autodark d-inline-flex align-items-center gap-2" to="/servers" onClick={() => setMenuOpen(false)}>
            <Icon name="shield-lock" />
            SSHTrust
          </Link>
          <div className={`collapse navbar-collapse${menuOpen ? ' show' : ''}`} id="sidebar-menu">
            <nav aria-label="Chính">
              <ul className="navbar-nav pt-lg-3">
                {NAV.map(([to, label, icon]) => (
                  <NavItem key={to} to={to} label={label} icon={icon} onNavigate={() => setMenuOpen(false)} />
                ))}
              </ul>
            </nav>
          </div>
        </div>
      </aside>
      <div className="page-wrapper">
        <header className="navbar navbar-expand-md sticky-top d-print-none">
          <div className="container-xl">
            <nav aria-label="Vị trí hiện tại" className="me-auto">
              <ol className="breadcrumb breadcrumb-arrows mb-0">
                <li className="breadcrumb-item">SSHTrust</li>
                {section && (
                  <li className="breadcrumb-item active" aria-current="page">
                    {section}
                  </li>
                )}
              </ol>
            </nav>
            <div className="d-flex align-items-center gap-2">
              <span className="avatar avatar-sm bg-primary-lt" title={username} aria-hidden="true">
                {username.slice(0, 2).toUpperCase()}
              </span>
              <div className="d-none d-sm-block lh-1">
                <div>{username}</div>
                <div className="mt-1 small text-secondary">Quản trị viên</div>
              </div>
              <button className="btn btn-sm ms-2" onClick={logout}>
                <Icon name="logout" />
                <span className="ms-1">Đăng xuất</span>
              </button>
            </div>
          </div>
        </header>
        <main className="page-body">
          <div className="container-xl">
            {reauthNotice && (
              <div className="alert alert-success d-flex align-items-center justify-content-between gap-2" role="status">
                <span>Đã xác thực lại — hãy thực hiện lại thao tác.</span>
                <button type="button" className="btn-close" aria-label="Đóng thông báo" onClick={dismissReauthNotice} />
              </div>
            )}
            <Routes>
              <Route index element={<Navigate to="/servers" replace />} />
              <Route path="servers" element={<ServersPage />} />
              <Route path="servers/by-name/:name" element={<ServerByName />} />
              <Route path="servers/:id" element={<ServerDetailPage />} />
              <Route path="server-groups" element={<ServerGroupsPage />} />
              <Route path="server-groups/:id" element={<ServerGroupDetailPage />} />
              <Route path="grants" element={<GrantsPage />} />
              <Route path="users" element={<UsersPage />} />
              <Route path="users/:username" element={<UserDetailPage />} />
              <Route path="devices" element={<DevicesPage />} />
              <Route path="certs" element={<CertsPage />} />
              <Route path="host-allow" element={<HostAllowPage />} />
              <Route path="audit" element={<AuditPage />} />
              <Route path="*" element={<div className="alert alert-warning">Không tìm thấy trang.</div>} />
            </Routes>
          </div>
        </main>
      </div>
    </div>
  );
}

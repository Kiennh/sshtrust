import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, Navigate, Route, Routes, matchPath, useLocation, useMatch } from 'react-router-dom';
import { AuthProvider, useAuth } from './auth/AuthProvider';
import { CenterCard, Icon } from './components/ui';
import type { AppConfig } from './config';
import { changeLanguage, type SupportedLanguage } from './i18n';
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
import { ExecProfileDetailPage, ExecProfilesPage } from './pages/ExecProfilesPage';
import { WorkloadDetailPage } from './pages/WorkloadDetailPage';
import { WorkloadsPage } from './pages/WorkloadsPage';
import { useFeatures } from './auth/useFeatures';

export function App({ config }: { config: AppConfig }) {
  return (
    <AuthProvider config={config}>
      <Gate />
    </AuthProvider>
  );
}

function Gate() {
  const { t } = useTranslation();
  const { status, error, isAdmin, username, login, logout } = useAuth();
  if (status === 'loading' || status === 'unauthenticated') {
    return (
      <CenterCard title={t('app.title')}>
        <p className="text-secondary mb-0" role="status">
          {status === 'loading' ? t('auth.checking') : t('auth.redirecting')}
        </p>
      </CenterCard>
    );
  }
  if (status === 'signedout') {
    return (
      <CenterCard title={t('auth.signedOut')}>
        <button className="btn btn-primary" onClick={() => login('/')}>
          {t('auth.signInAgain')}
        </button>
      </CenterCard>
    );
  }
  if (status === 'error') {
    return (
      <CenterCard title={t('auth.signInFailed')}>
        <div className="alert alert-danger text-start" role="alert">
          {error}
        </div>
        <button className="btn btn-primary" onClick={() => login('/')}>
          {t('auth.retrySignIn')}
        </button>
      </CenterCard>
    );
  }
  if (!isAdmin) {
    return (
      <CenterCard title={t('auth.noAccess')}>
        <p>{t('auth.notAdmin', { username })}</p>
        <button className="btn" onClick={logout}>
          {t('auth.signOut')}
        </button>
      </CenterCard>
    );
  }
  return <Shell />;
}

function LanguageSwitcher() {
  const { t, i18n } = useTranslation();
  const current = i18n.language.toLowerCase().startsWith('vi') ? 'vi' : 'en';
  return (
    <label className="d-flex align-items-center gap-1 mb-0" title={t('language.label')}>
      <span className="visually-hidden">{t('language.label')}</span>
      <select
        className="form-select form-select-sm"
        value={current}
        aria-label={t('language.label')}
        onChange={(e) => void changeLanguage(e.target.value as SupportedLanguage)}
      >
        <option value="vi">{t('language.vi')}</option>
        <option value="en">{t('language.en')}</option>
      </select>
    </label>
  );
}

// Mục điều hướng cần bật features.workload_access (CA 0.18.0); CA tắt => ẩn mục và trang báo tính năng tắt.
const WORKLOAD_NAV = new Set(['/workloads', '/exec-profiles']);

const NAV = [
  ['/servers', 'nav.servers', 'server'],
  ['/server-groups', 'nav.serverGroups', 'category'],
  ['/grants', 'nav.grants', 'key'],
  ['/users', 'nav.users', 'users'],
  ['/devices', 'nav.devices', 'devices'],
  ['/certs', 'nav.certs', 'certificate'],
  ['/host-allow', 'nav.hostAllow', 'list-check'],
  ['/audit', 'nav.audit', 'history'],
  ['/workloads', 'workloads.nav', 'robot'],
  ['/exec-profiles', 'execProfiles.nav', 'terminal-2'],
] as const;

function NavItem({ to, label, icon, onNavigate }: { to: string; label: string; icon: string; onNavigate: () => void }) {
  const { t } = useTranslation();
  const active = useMatch(`${to}/*`) !== null;
  return (
    <li className={`nav-item${active ? ' active' : ''}`}>
      <Link className="nav-link" to={to} aria-current={active ? 'page' : undefined} onClick={onNavigate}>
        <span className="nav-link-icon d-inline-block">
          <Icon name={icon} />
        </span>
        <span className="nav-link-title">{t(label as never)}</span>
      </Link>
    </li>
  );
}

function Shell() {
  const { t } = useTranslation();
  const { username, logout, reauthNotice, dismissReauthNotice } = useAuth();
  const { pathname } = useLocation();
  const { features } = useFeatures();
  const navItems = NAV.filter(([to]) => !WORKLOAD_NAV.has(to) || features?.workload_access === true);
  // Menu hamburger ở màn hình hẹp do React quản lý (không dùng JS của Bootstrap).
  const [menuOpen, setMenuOpen] = useState(false);
  const sectionKey = NAV.find(([to]) => matchPath(`${to}/*`, pathname))?.[1];
  const section = sectionKey ? t(sectionKey) : undefined;
  return (
    <div className="page">
      <aside className="navbar navbar-vertical navbar-expand-lg" data-bs-theme="dark">
        <div className="container-fluid">
          <button
            className="navbar-toggler"
            type="button"
            aria-controls="sidebar-menu"
            aria-expanded={menuOpen}
            aria-label={menuOpen ? t('common.close') : t('app.primaryNav')}
            onClick={() => setMenuOpen((o) => !o)}
          >
            <span className="navbar-toggler-icon" />
          </button>
          <Link className="navbar-brand navbar-brand-autodark d-inline-flex align-items-center gap-2" to="/servers" onClick={() => setMenuOpen(false)}>
            <Icon name="shield-lock" />
            SSHTrust
          </Link>
          <div className={`collapse navbar-collapse${menuOpen ? ' show' : ''}`} id="sidebar-menu">
            <nav aria-label={t('app.primaryNav')}>
              <ul className="navbar-nav pt-lg-3">
                {navItems.map(([to, label, icon]) => (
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
            <nav aria-label={t('app.breadcrumb')} className="me-auto">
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
              <LanguageSwitcher />
              <span className="avatar avatar-sm bg-primary-lt" title={username} aria-hidden="true">
                {username.slice(0, 2).toUpperCase()}
              </span>
              <div className="d-none d-sm-block lh-1">
                <div>{username}</div>
                <div className="mt-1 small text-secondary">{t('app.admin')}</div>
              </div>
              <button className="btn btn-sm ms-2" onClick={logout}>
                <Icon name="logout" />
                <span className="ms-1">{t('auth.signOut')}</span>
              </button>
            </div>
          </div>
        </header>
        <main className="page-body">
          <div className="container-xl">
            {reauthNotice && (
              <div className="alert alert-success d-flex align-items-center justify-content-between gap-2" role="status">
                <span>{t('auth.reauthNotice')}</span>
                <button type="button" className="btn-close" aria-label={t('auth.closeNotice')} onClick={dismissReauthNotice} />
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
              <Route path="workloads" element={<WorkloadsPage />} />
              <Route path="workloads/:id" element={<WorkloadDetailPage />} />
              <Route path="exec-profiles" element={<ExecProfilesPage />} />
              <Route path="exec-profiles/:name" element={<ExecProfileDetailPage />} />
              <Route path="*" element={<div className="alert alert-warning">{t('common.pageNotFound')}</div>} />
            </Routes>
          </div>
        </main>
      </div>
    </div>
  );
}

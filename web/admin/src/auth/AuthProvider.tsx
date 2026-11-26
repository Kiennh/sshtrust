import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { InMemoryWebStorage, UserManager, WebStorageStateStore, type User } from 'oidc-client-ts';
import { createApi, type Api } from '../api/client';
import type { AppConfig } from '../config';
import { groupsFromAccessToken, isAdminGroup } from '../lib/claims';

export const CALLBACK_PATH = '/auth/callback';
export const SIGNED_OUT_PATH = '/auth/signed-out';

type Status = 'loading' | 'authenticated' | 'unauthenticated' | 'signedout' | 'error';

interface AuthContextValue {
  status: Status;
  username: string;
  isAdmin: boolean;
  error?: string;
  api: Api;
  /** URL gốc của CA (VITE_CA_URL, đã bỏ `/` cuối). */
  caUrl: string;
  login: (returnTo?: string) => void;
  logout: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function useAuth(): AuthContextValue {
  const v = useContext(AuthContext);
  if (!v) throw new Error('useAuth phải nằm trong AuthProvider');
  return v;
}

/** Chỉ cho phép đường dẫn nội bộ, tránh open redirect sau khi đăng nhập. */
export function safeReturnPath(p: unknown): string {
  if (typeof p !== 'string' || !p.startsWith('/') || p.startsWith('//') || p.startsWith('/\\')) return '/';
  if (p.startsWith('/auth/')) return '/';
  return p;
}

function createManager(cfg: AppConfig): UserManager {
  const origin = window.location.origin;
  return new UserManager({
    authority: cfg.oidcIssuer,
    client_id: cfg.oidcClientId,
    redirect_uri: origin + CALLBACK_PATH,
    post_logout_redirect_uri: origin + SIGNED_OUT_PATH,
    response_type: 'code', // Authorization Code + PKCE (S256, do thư viện bật mặc định)
    scope: 'openid profile',
    loadUserInfo: false,
    automaticSilentRenew: true,
    silentRequestTimeoutInSeconds: 10,
    // Token (user) chỉ ở bộ nhớ: tải lại trang => đăng nhập lại qua SSO của Keycloak.
    userStore: new WebStorageStateStore({ store: new InMemoryWebStorage() }),
    // State/PKCE verifier tạm thời phải sống qua lần chuyển hướng => sessionStorage (không chứa token).
    stateStore: new WebStorageStateStore({ store: window.sessionStorage }),
  });
}

function authenticatedState(u: User, adminGroup: string) {
  return {
    status: 'authenticated' as const,
    username: String(u.profile.preferred_username ?? u.profile.sub),
    // Chỉ để ẩn/hiện UI; CA kiểm tra lại nhóm admin ở mọi /v1/admin/*.
    isAdmin: isAdminGroup(groupsFromAccessToken(u.access_token), adminGroup),
  };
}

let callbackPromise: Promise<User> | null = null;

export function AuthProvider({ config, children }: { config: AppConfig; children: ReactNode }) {
  const manager = useMemo(() => createManager(config), [config]);
  const navigate = useNavigate();
  const location = useLocation();
  const [state, setState] = useState<{ status: Status; username: string; isAdmin: boolean; error?: string }>({
    status: 'loading',
    username: '',
    isAdmin: false,
  });
  const loggingIn = useRef(false);

  const login = useCallback(
    (returnTo?: string) => {
      if (loggingIn.current) return;
      loggingIn.current = true;
      const target = returnTo ?? window.location.pathname + window.location.search;
      manager.signinRedirect({ state: safeReturnPath(target) }).catch((e: unknown) => {
        loggingIn.current = false;
        setState((s) => ({ ...s, status: 'error', error: describe(e, 'Không chuyển được tới trang đăng nhập Keycloak') }));
      });
    },
    [manager],
  );

  const logout = useCallback(() => {
    manager.signoutRedirect().catch(async () => {
      await manager.removeUser();
      setState({ status: 'signedout', username: '', isAdmin: false });
    });
  }, [manager]);

  const api = useMemo(
    () =>
      createApi({
        baseUrl: config.caUrl,
        getToken: async () => {
          let u = await manager.getUser();
          if (u?.expired) {
            try {
              u = await manager.signinSilent();
            } catch {
              u = null;
            }
          }
          return u?.access_token ?? null;
        },
        onUnauthorized: () => login(),
      }),
    [config, manager, login],
  );

  useEffect(() => {
    const apply = (u: User) => setState(authenticatedState(u, config.adminGroup));
    const onLoaded = (u: User) => apply(u);
    const onExpired = () => login();
    manager.events.addUserLoaded(onLoaded);
    manager.events.addAccessTokenExpired(onExpired);
    manager.events.addSilentRenewError(onExpired);
    return () => {
      manager.events.removeUserLoaded(onLoaded);
      manager.events.removeAccessTokenExpired(onExpired);
      manager.events.removeSilentRenewError(onExpired);
    };
  }, [manager, config.adminGroup, login]);

  // Khởi tạo một lần: xử lý callback, hoặc kiểm tra phiên, hoặc chuyển tới Keycloak.
  useEffect(() => {
    const apply = (u: User) => setState(authenticatedState(u, config.adminGroup));
    (async () => {
      try {
        if (location.pathname === SIGNED_OUT_PATH) {
          setState({ status: 'signedout', username: '', isAdmin: false });
          return;
        }
        if (location.pathname === CALLBACK_PATH) {
          callbackPromise ??= manager.signinRedirectCallback();
          const u = await callbackPromise;
          apply(u);
          navigate(safeReturnPath(u.state), { replace: true });
          return;
        }
        const u = await manager.getUser();
        if (u && !u.expired) {
          apply(u);
        } else {
          setState({ status: 'unauthenticated', username: '', isAdmin: false });
          login();
        }
      } catch (e) {
        setState({ status: 'error', username: '', isAdmin: false, error: describe(e, 'Đăng nhập thất bại') });
      }
    })();
    // Chỉ chạy lúc mount: pathname đổi sau đó do router, không phải do xác thực.
  }, []);

  const value: AuthContextValue = { ...state, api, caUrl: config.caUrl, login, logout };
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

function describe(e: unknown, prefix: string): string {
  // Không kèm URL/state/token: chỉ thông điệp lỗi của thư viện (error_description của Keycloak).
  const msg = e instanceof Error ? e.message : '';
  return msg ? `${prefix}: ${msg}` : prefix;
}

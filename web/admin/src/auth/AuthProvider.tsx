import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { InMemoryWebStorage, UserManager, WebStorageStateStore, type User } from 'oidc-client-ts';
import { createApi, type Api } from '../api/client';
import type { AppConfig } from '../config';
import { authTimeFromAccessToken, groupsFromAccessToken, isAdminGroup } from '../lib/claims';
import { classifyPopupError, ElevatedTokenHolder, sameSubject, toElevatedToken, type ElevateOutcome } from '../lib/elevated';
import { decodeLoginState, encodeLoginState, safeReturnPath } from '../lib/returnPath';
import { tKey } from '../i18n';

// Giữ export cũ: nơi khác (và test) import safeReturnPath từ đây.
export { safeReturnPath };

export const CALLBACK_PATH = '/auth/callback';
export const SIGNED_OUT_PATH = '/auth/signed-out';
/** Trang đích của cửa sổ popup đăng nhập nâng quyền: phải được đăng ký trong Valid redirect URIs của client nâng quyền. */
export const POPUP_CALLBACK_PATH = '/auth/popup-callback';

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
  /**
   * Đăng nhập lại BẮT BUỘC nhập thông tin (prompt=login, max_age=0; Keycloak áp MFA theo chính sách) cho thao
   * tác nguy hiểm. Chuyển hướng khỏi trang: dữ liệu form đang nhập bị mất (không lưu vào storage).
   */
  reauthenticate: (returnTo?: string) => void;
  /** true khi portal có client nâng quyền (VITE_OIDC_ELEVATED_CLIENT_ID): thao tác nguy hiểm dùng token riêng. */
  elevatedEnabled: boolean;
  /** Token nâng quyền (chỉ bộ nhớ) còn dùng được theo exp và auth_time (so với maxAgeSeconds); không thì null. */
  hasValidElevated: (maxAgeSeconds?: number) => boolean;
  /**
   * Lấy token nâng quyền: đăng nhập lại (prompt=login, max_age=0) trong cửa sổ popup để GIỮ NGUYÊN trang/form.
   * Phải gọi từ một cú bấm của người dùng (nếu không trình duyệt chặn popup).
   */
  elevate: () => Promise<ElevateOutcome>;
  /** auth_time (giây epoch) của access token hiện tại; undefined nếu chưa đăng nhập hoặc token thiếu claim. */
  getAuthTime: () => Promise<number | undefined>;
  /** true ngay sau khi quay về từ lần đăng nhập lại: hiện thông báo "hãy thực hiện lại thao tác". */
  reauthNotice: boolean;
  dismissReauthNotice: () => void;
  logout: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function useAuth(): AuthContextValue {
  const v = useContext(AuthContext);
  if (!v) throw new Error('useAuth must be used inside AuthProvider');
  return v;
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

/**
 * Manager thứ hai cho client nâng quyền: chỉ phục vụ signinPopup. Không tự gia hạn, không lưu storage (user và state
 * đều ở bộ nhớ; popup chỉ chuyển URL về cửa sổ mở nó qua postMessage nên không cần state ở sessionStorage).
 */
export function createElevatedManager(cfg: AppConfig): UserManager | null {
  if (!cfg.oidcElevatedClientId) return null;
  const origin = window.location.origin;
  return new UserManager({
    authority: cfg.oidcIssuer,
    client_id: cfg.oidcElevatedClientId,
    redirect_uri: origin + POPUP_CALLBACK_PATH,
    popup_redirect_uri: origin + POPUP_CALLBACK_PATH,
    response_type: 'code',
    scope: 'openid profile',
    loadUserInfo: false,
    automaticSilentRenew: false,
    monitorSession: false,
    userStore: new WebStorageStateStore({ store: new InMemoryWebStorage() }),
    stateStore: new WebStorageStateStore({ store: new InMemoryWebStorage() }),
  });
}

let callbackPromise: Promise<User> | null = null;

export function AuthProvider({ config, children }: { config: AppConfig; children: ReactNode }) {
  const manager = useMemo(() => createManager(config), [config]);
  const elevatedManager = useMemo(() => createElevatedManager(config), [config]);
  const elevatedHolder = useMemo(() => new ElevatedTokenHolder(), []);
  const navigate = useNavigate();
  const location = useLocation();
  const [state, setState] = useState<{ status: Status; username: string; isAdmin: boolean; error?: string }>({
    status: 'loading',
    username: '',
    isAdmin: false,
  });
  const [reauthNotice, setReauthNotice] = useState(false);
  const loggingIn = useRef(false);

  const login = useCallback(
    (returnTo?: string) => {
      if (loggingIn.current) return;
      loggingIn.current = true;
      const target = returnTo ?? window.location.pathname + window.location.search;
      manager.signinRedirect({ state: encodeLoginState(target, false) }).catch((e: unknown) => {
        loggingIn.current = false;
        setState((s) => ({ ...s, status: 'error', error: describe(e, tKey('authFlow.redirectFailed')) }));
      });
    },
    [manager],
  );

  const reauthenticate = useCallback(
    (returnTo?: string) => {
      if (loggingIn.current) return;
      loggingIn.current = true;
      const target = returnTo ?? window.location.pathname + window.location.search;
      // Giữ phiên cũ trong bộ nhớ tới khi Keycloak chuyển hướng đi; lỗi chuyển hướng không làm mất phiên.
      manager
        .signinRedirect({ prompt: 'login', max_age: 0, state: encodeLoginState(target, true) })
        .catch((e: unknown) => {
          loggingIn.current = false;
          setState((s) => ({ ...s, status: 'error', error: describe(e, tKey('authFlow.redirectFailed')) }));
        });
    },
    [manager],
  );

  const getAuthTime = useCallback(async () => {
    const u = await manager.getUser();
    return u ? authTimeFromAccessToken(u.access_token) : undefined;
  }, [manager]);

  const hasValidElevated = useCallback(
    (maxAgeSeconds?: number) => elevatedHolder.get(Date.now(), maxAgeSeconds) !== null,
    [elevatedHolder],
  );

  const elevate = useCallback(async (): Promise<ElevateOutcome> => {
    if (!elevatedManager) return 'unavailable';
    try {
      const u = await elevatedManager.signinPopup({ prompt: 'login', max_age: 0, popupAbortOnClose: true });
      const t = toElevatedToken(u);
      // Phải đúng tài khoản đang dùng portal: prompt=login cho phép gõ tài khoản khác.
      const main = await manager.getUser();
      // Bắt buộc có CẢ HAI sub và bằng nhau; thiếu một trong hai cũng từ chối (fail-closed).
      if (!sameSubject(main?.profile.sub, t.sub)) {
        elevatedHolder.clear();
        return 'mismatch';
      }
      elevatedHolder.set(t);
      return 'ok';
    } catch (e) {
      return classifyPopupError(e);
    } finally {
      // Token chỉ giữ ở elevatedHolder (một nơi, bộ nhớ); bỏ bản trong userStore của thư viện.
      void elevatedManager.removeUser().catch(() => undefined);
    }
  }, [elevatedManager, elevatedHolder, manager]);

  const dismissReauthNotice = useCallback(() => setReauthNotice(false), []);

  const logout = useCallback(() => {
    elevatedHolder.clear();
    manager.signoutRedirect().catch(async () => {
      await manager.removeUser();
      setState({ status: 'signedout', username: '', isAdmin: false });
    });
  }, [manager, elevatedHolder]);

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
        getElevatedToken: () => elevatedHolder.get(Date.now()),
        onUnauthorized: () => login(),
        // CA từ chối token nâng quyền (vd. thiếu audience): bỏ token đó, KHÔNG đăng nhập lại ngầm.
        onElevatedRejected: () => elevatedHolder.clear(),
      }),
    [config, manager, login, elevatedHolder],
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
          const back = decodeLoginState(u.state);
          if (back.reauthenticated) setReauthNotice(true);
          navigate(back.path, { replace: true });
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
        setState({ status: 'error', username: '', isAdmin: false, error: describe(e, tKey('authFlow.loginFailed')) });
      }
    })();
    // Chỉ chạy lúc mount: pathname đổi sau đó do router, không phải do xác thực.
  }, []);

  const value: AuthContextValue = { ...state, api, caUrl: config.caUrl, login, reauthenticate, elevatedEnabled: elevatedManager !== null, hasValidElevated, elevate, getAuthTime, reauthNotice, dismissReauthNotice, logout };
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

function describe(e: unknown, prefix: string): string {
  // Không kèm URL/state/token: chỉ thông điệp lỗi của thư viện (error_description của Keycloak).
  const msg = e instanceof Error ? e.message : '';
  return msg ? `${prefix}: ${msg}` : prefix;
}

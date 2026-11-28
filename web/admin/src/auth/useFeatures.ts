import { useCallback, useEffect, useState } from 'react';
import type { Api } from '../api/client';
import type { Features } from '../api/types';
import { useAuth } from './AuthProvider';

// Một lần gọi cho mỗi phiên (mỗi instance Api); lỗi => null (coi như tính năng tắt).
const cache = new WeakMap<Api, Promise<Features | null>>();

function loadFeatures(api: Api): Promise<Features | null> {
  let p = cache.get(api);
  if (!p) {
    p = api.getFeatures().catch(() => null);
    cache.set(api, p);
  }
  return p;
}

/**
 * Bỏ bản features đã nhớ: lần `useFeatures` kế tiếp (component mới gắn) tải lại từ CA. Gọi sau khi thao tác làm đổi
 * features (vd. thêm/gỡ mẫu host_allow: form server dựa vào `features.host_allow` để biết khi nào gắn node_client cần
 * đăng nhập lại).
 */
export function invalidateFeatures(api: Api): void {
  cache.delete(api);
}

/** Features của CA, tải một lần và dùng chung. `loading` đúng cho tới khi có kết quả; `reload` bỏ bản nhớ và tải lại. */
export function useFeatures(): { features: Features | null; loading: boolean; reload: () => void } {
  const { api } = useAuth();
  const [state, setState] = useState<{ features: Features | null; loading: boolean }>({ features: null, loading: true });
  const [tick, setTick] = useState(0);
  useEffect(() => {
    let cancelled = false;
    loadFeatures(api).then((f) => !cancelled && setState({ features: f, loading: false }));
    return () => {
      cancelled = true;
    };
  }, [api, tick]);
  const reload = useCallback(() => {
    invalidateFeatures(api);
    setTick((t) => t + 1);
  }, [api]);
  return { ...state, reload };
}

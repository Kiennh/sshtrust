import { useEffect, useState } from 'react';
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

/** Features của CA, tải một lần và dùng chung. `loading` đúng cho tới khi có kết quả. */
export function useFeatures(): { features: Features | null; loading: boolean } {
  const { api } = useAuth();
  const [state, setState] = useState<{ features: Features | null; loading: boolean }>({ features: null, loading: true });
  useEffect(() => {
    let cancelled = false;
    loadFeatures(api).then((f) => !cancelled && setState({ features: f, loading: false }));
    return () => {
      cancelled = true;
    };
  }, [api]);
  return state;
}

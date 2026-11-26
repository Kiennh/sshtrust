import { useCallback, useEffect, useRef, useState } from 'react';
import { errorMessage } from '../api/client';

export interface AsyncState<T> {
  data?: T;
  error?: string;
  loading: boolean;
  reload: () => void;
}

/** Tải dữ liệu khi deps đổi; reload() tải lại. Bỏ kết quả của lần gọi cũ. */
export function useAsync<T>(fn: () => Promise<T>, deps: readonly unknown[]): AsyncState<T> {
  const [state, setState] = useState<{ data?: T; error?: string; loading: boolean }>({ loading: true });
  const [tick, setTick] = useState(0);
  const fnRef = useRef(fn);
  fnRef.current = fn;
  useEffect(() => {
    let cancelled = false;
    setState((s) => ({ data: s.data, loading: true }));
    fnRef.current().then(
      (data) => !cancelled && setState({ data, loading: false }),
      (e: unknown) => !cancelled && setState({ error: errorMessage(e), loading: false }),
    );
    return () => {
      cancelled = true;
    };
  }, [...deps, tick]);
  const reload = useCallback(() => setTick((t) => t + 1), []);
  return { ...state, reload };
}

export interface Page<T> {
  items: T[];
  next?: string;
}

export interface PagedState<T> {
  items: T[];
  hasMore: boolean;
  loading: boolean;
  loadingMore: boolean;
  error?: string;
  loadMore: () => void;
  reload: () => void;
}

/** Danh sách phân trang theo con trỏ ("Tải thêm"); đổi deps => tải lại từ đầu. */
export function usePaged<T>(fetchPage: (cursor?: string) => Promise<Page<T>>, deps: readonly unknown[]): PagedState<T> {
  const [items, setItems] = useState<T[]>([]);
  const [next, setNext] = useState<string | undefined>();
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [tick, setTick] = useState(0);
  const gen = useRef(0);
  const fetchRef = useRef(fetchPage);
  fetchRef.current = fetchPage;

  useEffect(() => {
    const g = ++gen.current;
    setLoading(true);
    setError(undefined);
    setItems([]);
    setNext(undefined);
    fetchRef.current().then(
      (p) => {
        if (g !== gen.current) return;
        setItems(p.items);
        setNext(p.next);
        setLoading(false);
      },
      (e: unknown) => {
        if (g !== gen.current) return;
        setError(errorMessage(e));
        setLoading(false);
      },
    );
  }, [...deps, tick]);

  const loadMore = useCallback(() => {
    if (!next) return;
    const g = gen.current;
    setLoadingMore(true);
    setError(undefined);
    fetchRef.current(next).then(
      (p) => {
        if (g !== gen.current) return;
        setItems((cur) => [...cur, ...p.items]);
        setNext(p.next);
        setLoadingMore(false);
      },
      (e: unknown) => {
        if (g !== gen.current) return;
        setError(errorMessage(e));
        setLoadingMore(false);
      },
    );
  }, [next]);

  const reload = useCallback(() => setTick((t) => t + 1), []);
  return { items, hasMore: !!next, loading, loadingMore, error, loadMore, reload };
}

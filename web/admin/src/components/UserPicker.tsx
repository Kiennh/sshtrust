import { useCallback, useEffect, useId, useMemo, useRef, useState, type KeyboardEvent } from 'react';
import type { DirectoryUser } from '../api/types';
import { useAuth } from '../auth/AuthProvider';
import {
  directoryHint,
  DIRECTORY_LIMIT,
  DIRECTORY_MAX_QUERY,
  createDirectorySearch,
  moveActive,
  type DirectoryState,
  type DirectorySearch,
} from '../lib/directorySearch';
import { ElevateButton } from './ElevateAction';
import { Icon } from './ui';
import { useTranslation } from 'react-i18next';

interface Props {
  label: string;
  /** Username đã chọn ('' = chưa chọn). Chỉ đổi qua danh sách của thư mục hoặc prefill từ nơi gọi. */
  value: string;
  onChange: (username: string) => void;
  error?: string;
}

/**
 * Combobox bất đồng bộ chọn người dùng Keycloak (WAI-ARIA combobox + listbox). Bắt buộc chọn một mục:
 * không có đường gõ tự do rồi submit. Đã chọn thì hiện dạng chip kèm nút "Đổi".
 */
export function UserPicker({ label, value, onChange, error }: Props) {
  const { api } = useAuth();
  const { t } = useTranslation();
  const uid = useId();
  const inputId = `${uid}-input`;
  const listId = `${uid}-list`;
  const hintId = `${uid}-hint`;
  const [text, setText] = useState('');
  const [state, setState] = useState<DirectoryState>({ status: 'idle' });
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(-1);
  // Thông tin hiển thị của mục vừa chọn (prefill chỉ có username).
  const [pickedInfo, setPickedInfo] = useState<DirectoryUser | undefined>();
  const inputRef = useRef<HTMLInputElement>(null);
  const focusInput = useRef(false);

  const searcher = useRef<DirectorySearch | null>(null);
  const apiRef = useRef(api);
  apiRef.current = api;
  useEffect(() => {
    const s = createDirectorySearch({
      search: (q, signal) => apiRef.current.searchDirectoryUsers(q, DIRECTORY_LIMIT, signal),
      onState: (st) => {
        setState(st);
        setActive(-1);
      },
    });
    searcher.current = s;
    return () => {
      s.cancel();
      searcher.current = null;
    };
  }, []);

  // Sau khi bấm "Đổi" thì ô nhập mới được render: đưa focus vào đó.
  useEffect(() => {
    if (value === '' && focusInput.current) {
      focusInput.current = false;
      inputRef.current?.focus();
    }
  }, [value]);

  const items = useMemo(() => (state.status === 'ok' ? state.items : []), [state]);
  const expanded = open && items.length > 0;

  const select = useCallback(
    (u: DirectoryUser) => {
      searcher.current?.cancel();
      setPickedInfo(u);
      setText('');
      setState({ status: 'idle' });
      setOpen(false);
      setActive(-1);
      onChange(u.username);
    },
    [onChange],
  );

  function onInput(v: string) {
    setText(v);
    setOpen(true);
    searcher.current?.query(v);
  }

  function reselect() {
    focusInput.current = true;
    const prev = value;
    setPickedInfo(undefined);
    onChange('');
    // Đưa username cũ vào ô để sửa tiếp; vẫn phải chọn lại từ danh sách.
    setText(prev);
    setOpen(true);
    searcher.current?.query(prev);
  }

  function onKeyDown(e: KeyboardEvent<HTMLInputElement>) {
    switch (e.key) {
      case 'ArrowDown':
      case 'ArrowUp':
      case 'Home':
      case 'End':
        if (items.length === 0) return;
        if ((e.key === 'Home' || e.key === 'End') && !expanded) return; // để con trỏ trong ô nhập di chuyển
        e.preventDefault();
        if (!open) {
          setOpen(true);
          setActive(e.key === 'ArrowUp' ? items.length - 1 : 0);
        } else {
          setActive((a) => moveActive(a, items.length, e.key as 'ArrowDown'));
        }
        return;
      case 'Enter':
        // Có mục đang chọn thì chọn, không submit form; ngược lại để form tự báo "Chọn người dùng từ danh sách."
        if (expanded && active >= 0 && items[active]) {
          e.preventDefault();
          select(items[active]);
        }
        return;
      case 'Escape':
        // Đóng danh sách trước; hộp thoại chỉ đóng khi danh sách đã đóng.
        if (expanded) {
          e.preventDefault();
          e.stopPropagation();
          setOpen(false);
          setActive(-1);
        }
        return;
      case 'Tab':
        setOpen(false);
        return;
    }
  }

  const activeId = expanded && active >= 0 ? `${listId}-${active}` : undefined;

  let status: { text: string; kind: 'muted' | 'error' } | undefined;
  switch (state.status) {
    case 'idle':
      status = { text: directoryHint('short'), kind: 'muted' };
      break;
    case 'invalid':
      status = { text: directoryHint(state.reason), kind: state.reason === 'short' ? 'muted' : 'error' };
      break;
    case 'loading':
      status = { text: t('userPicker.searching'), kind: 'muted' };
      break;
    case 'error':
      status = { text: state.message, kind: 'error' };
      break;
    case 'ok':
      status = items.length === 0 ? { text: t('userPicker.notFound'), kind: 'muted' } : undefined;
      break;
  }

  return (
    <div className="mb-3">
      <label className="form-label" htmlFor={inputId}>
        {label}
      </label>
      {value ? (
        <div className={`form-control d-flex align-items-center justify-content-between gap-2${error ? ' is-invalid' : ''}`} data-testid="picked-user">
          <span className="text-truncate">
            <Icon name="user-check" /> <strong>{value}</strong>
            {pickedInfo?.display_name && <span className="text-secondary ms-2">{pickedInfo.display_name}</span>}
            {pickedInfo?.email && <span className="text-secondary ms-2 small">{pickedInfo.email}</span>}
          </span>
          <button type="button" className="btn btn-sm" aria-label={t('userPicker.changeAria', { value })} onClick={reselect}>
            {t('userPicker.change')}
          </button>
        </div>
      ) : (
        <>
          <input
            id={inputId}
            ref={inputRef}
            className={`form-control${error ? ' is-invalid' : ''}`}
            role="combobox"
            aria-expanded={expanded}
            aria-controls={listId}
            aria-autocomplete="list"
            aria-activedescendant={activeId}
            aria-describedby={hintId}
            aria-invalid={error ? true : undefined}
            value={text}
            maxLength={DIRECTORY_MAX_QUERY + 16}
            placeholder={t('userPicker.placeholder')}
            onChange={(e) => onInput(e.target.value)}
            onKeyDown={onKeyDown}
            onFocus={() => items.length > 0 && setOpen(true)}
            onBlur={() => setOpen(false)}
            spellCheck={false}
            autoComplete="off"
          />
          {/* Listbox luôn có trong DOM để aria-controls hợp lệ; ẩn khi đóng. */}
          <ul id={listId} role="listbox" aria-label={t('userPicker.resultsAria', { label })} className="list-group picker-list mt-1" hidden={!expanded}>
            {items.map((u, i) => (
              <li
                key={u.username}
                id={`${listId}-${i}`}
                role="option"
                aria-selected={i === active}
                className={`list-group-item list-group-item-action py-2${i === active ? ' active' : ''}`}
                // mousedown + preventDefault giữ focus ở ô nhập (không kích onBlur trước onClick)
                onMouseDown={(e) => e.preventDefault()}
                onClick={() => select(u)}
                onMouseMove={() => i !== active && setActive(i)}
              >
                <div>
                  <strong>{u.username}</strong>
                  {u.display_name && <span className="ms-2">{u.display_name}</span>}
                </div>
                {u.email && <div className={`small ${i === active ? '' : 'text-secondary'}`}>{u.email}</div>}
              </li>
            ))}
          </ul>
        </>
      )}
      {error && <div className="invalid-feedback d-block">{error}</div>}
      {!value && state.status === 'error' && state.canElevate && (
        // Tìm lại ngay (không debounce) sau khi có token nâng quyền: các lần gõ sau dùng token đó (client ghi nhớ route).
        <div className="mt-1">
          <ElevateButton small onElevated={() => searcher.current?.query(text, true)} />
        </div>
      )}
      {!value && (
        <div id={hintId} role="status" aria-live="polite" className={`form-hint small mt-1 ${status?.kind === 'error' ? 'text-danger' : 'text-secondary'}`}>
          {status?.text ?? (expanded || items.length > 0 ? t('userPicker.resultCount', { n: items.length }) : '')}
        </div>
      )}
    </div>
  );
}

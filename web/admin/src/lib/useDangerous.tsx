import { useCallback, useRef, useState, type ReactNode } from 'react';
import { useAuth } from '../auth/AuthProvider';
import { useFeatures } from '../auth/useFeatures';
import { ReauthDialog } from '../components/ReauthDialog';
import { describeElevateOutcome } from './elevated';
import { needsReauthNow, type ReauthPurpose } from './reauth';
import { CANCELLED, runWithReauth } from './reauthFlow';

export { CANCELLED };

export interface Dangerous {
  /**
   * Chạy thao tác nguy hiểm. Trước khi gửi: kiểm tra token nâng quyền (hoặc auth_time của token thường khi portal không
   * có client nâng quyền) và hỏi đăng nhập lại nếu cần. Nếu CA trả 401 reauth_required: hỏi đăng nhập lại rồi THỬ LẠI
   * đúng một lần. Trả CANCELLED khi người dùng hủy hoặc trang đang chuyển hướng (đừng hiện lỗi); lỗi khác ném nguyên.
   */
  run: <T>(op: () => Promise<T>) => Promise<T | typeof CANCELLED>;
  /** Phần tử hộp thoại: nơi gọi phải render nó (cạnh Modal của mình). */
  dialog: ReactNode;
}

interface Prompt {
  maxAge?: number;
  rejectedByServer: boolean;
  busy: boolean;
  error?: string;
  resolve: (ok: boolean) => void;
}

/** Bọc thao tác nguy hiểm: kiểm tra trước + token nâng quyền (popup) + xử lý 401 reauth_required từ CA. */
export function useDangerous(purpose?: ReauthPurpose): Dangerous {
  const { getAuthTime, reauthenticate, elevatedEnabled, hasValidElevated, elevate } = useAuth();
  const { features } = useFeatures();
  const maxAge = features?.reauth_max_age_seconds;
  const [prompt, setPrompt] = useState<Prompt | null>(null);
  const promptRef = useRef<Prompt | null>(null);
  promptRef.current = prompt;

  const needsPrompt = useCallback(async () => {
    // Chỉ để UX; CA vẫn kiểm tra và quyết định.
    if (elevatedEnabled) return !hasValidElevated(maxAge);
    return needsReauthNow(maxAge, getAuthTime, Date.now());
  }, [elevatedEnabled, hasValidElevated, maxAge, getAuthTime]);

  const acquire = useCallback(
    (rejectedByServer: boolean, serverMaxAge?: number) =>
      new Promise<boolean>((resolve) => {
        setPrompt({ maxAge: serverMaxAge ?? maxAge, rejectedByServer, busy: false, resolve });
      }),
    [maxAge],
  );

  const run = useCallback(
    <T,>(op: () => Promise<T>) => runWithReauth(op, { elevatedEnabled, needsPrompt, acquire }),
    [elevatedEnabled, needsPrompt, acquire],
  );

  const cancel = () => {
    const p = promptRef.current;
    if (p?.busy) return;
    setPrompt(null);
    p?.resolve(false);
  };

  const confirm = async () => {
    const p = promptRef.current;
    if (!p || p.busy) return;
    if (!elevatedEnabled) {
      // Không có client nâng quyền: đăng nhập lại cùng client bằng chuyển hướng (như trước); trang rời đi, form mất.
      setPrompt(null);
      p.resolve(false);
      reauthenticate();
      return;
    }
    setPrompt({ ...p, busy: true, error: undefined });
    // Gọi elevate() ngay trong cú bấm để popup không bị chặn.
    const outcome = await elevate();
    const msg = describeElevateOutcome(outcome);
    if (msg === null) {
      setPrompt(null);
      p.resolve(true);
    } else {
      setPrompt({ ...p, busy: false, error: msg });
    }
  };

  const dialog = prompt ? (
    <ReauthDialog
      purpose={purpose}
      maxAgeSeconds={prompt.maxAge}
      rejectedByServer={prompt.rejectedByServer}
      elevated={elevatedEnabled}
      busy={prompt.busy}
      error={prompt.error}
      onCancel={cancel}
      onConfirm={confirm}
    />
  ) : null;

  return { run, dialog };
}

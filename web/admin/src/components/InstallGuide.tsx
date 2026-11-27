import { useState } from "react";
import { Link } from "react-router-dom";
import type { Server } from "../api/types";
import { useFeatures } from "../auth/useFeatures";
import { chooseInstallFlow } from "../lib/installSession";
import {
  buildInstallCommand,
  DEFAULT_SECRET_FILE,
} from "../lib/installCommand";
import { CopyBlock } from "./CopyBlock";
import { InstallSessionCard } from "./InstallSessionCard";
import { SecretField } from "./SecretField";
import { Alert, Icon, Loading } from "./ui";

/** Nhập secret ở terminal (không echo, không vào history/argv); file root:root 0600. */
export function secretCommand(secretFile: string): string {
  const dir = secretFile.replace(/\/[^/]+$/, "") || "/";
  return `sudo install -d -m 0700 ${dir} && sudo bash -c 'umask 077; read -rsp "Secret của client: " s; echo; printf %s "$s" > ${secretFile}'`;
}

const NO_PUBLIC_URL =
  "CA chưa bật cài node: đặt public_url (CA_PUBLIC_URL trong .env) rồi chạy lại make up";

const STEPS = [
  "Tạo client Keycloak",
  "Đặt secret trên server",
  "Chạy lệnh cài",
  "Kiểm tra & cấp quyền",
] as const;

/**
 * Hướng dẫn từng bước đưa một server SSH vào hệ thống. Hiển thị trong hộp thoại ngay sau khi tạo
 * server và trên trang chi tiết. Không chứa secret: portal không bao giờ thấy secret của node.
 */
export function InstallGuide({
  server,
  onEdit,
  onDone,
  nodeClientSecret,
}: {
  server: Server;
  onEdit: () => void;
  onDone?: () => void;
  /** Secret CA vừa tạo (chỉ có ngay sau khi tạo server); chỉ hiển thị ở bước 2, không đưa vào lệnh. */
  nodeClientSecret?: string;
}) {
  const auto = !!nodeClientSecret;
  const [step, setStep] = useState(0);
  const { features, loading } = useFeatures();
  const publicUrl = features?.public_url?.trim() ?? "";
  const flow = chooseInstallFlow(features, loading);
  const r = buildInstallCommand({
    publicUrl,
    nodeClient: server.node_client,
    serverName: server.name,
  });

  if (flow === "loading") return <Loading text="Đang tải cấu hình CA…" />;

  // Luồng chính: lệnh cài một dòng do CA cấp. Secret (nếu CA vừa tạo client) không hiển thị và không cần.
  if (flow === "session") {
    if (!server.node_client.trim()) {
      return (
        <Alert kind="warn">
          Server chưa có node_client (client Keycloak của node). Hãy đặt node_client trước.{" "}
          <button type="button" className="btn btn-sm ms-2" onClick={onEdit}>
            Sửa server
          </button>
        </Alert>
      );
    }
    return (
      <InstallSessionCard
        key={server.id}
        server={server}
        publicUrl={publicUrl}
        autoStart={auto}
        onDone={onDone}
      />
    );
  }

  if (!r.ok && r.field !== "url") {
    return (
      <Alert kind={server.node_client.trim() ? "error" : "warn"}>
        {r.error}{" "}
        <button type="button" className="btn btn-sm ms-2" onClick={onEdit}>
          Sửa server
        </button>
      </Alert>
    );
  }

  const nodeAccounts = server.accounts.length
    ? server.accounts.join(", ")
    : null;

  return (
    <div>
      {features && (
        <Alert kind="info">
          Bật tính năng tự tạo client Keycloak cho node và đặt <code>public_url</code> trên CA để dùng lệnh cài một
          dòng; dưới đây là hướng dẫn thủ công.
        </Alert>
      )}
      <ol className="list-unstyled d-flex flex-wrap gap-2 mb-3 p-0">
        {STEPS.map((t, i) => (
          <li key={t}>
            <button
              type="button"
              className={`btn btn-sm ${i === step ? "btn-primary" : i < step ? "" : "btn-outline-secondary"}`}
              aria-current={i === step ? "step" : undefined}
              onClick={() => setStep(i)}
            >
              {i < step ? <Icon name="check" /> : `${i + 1}.`}{" "}
              <span className="ms-1">
                {auto && i === 0 ? "Client Keycloak đã được tạo tự động" : t}
              </span>
            </button>
          </li>
        ))}
      </ol>

      {step === 0 && auto && (
        <>
          <p>
            CA đã tạo client Keycloak <code>{server.node_client}</code>{" "}
            (confidential, chỉ service account, có mapper audience{" "}
            <code>sshtrust-ca</code>) cho server <strong>{server.name}</strong>.
            Client này sẽ bị xóa theo khi xóa server.
          </p>
          <Alert kind="info">
            Mỗi server một client riêng: lộ secret của server này không ảnh
            hưởng server khác.
          </Alert>
        </>
      )}

      {step === 0 && !auto && (
        <>
          <p>
            Trong Keycloak, tạo client <code>{server.node_client}</code> cho
            riêng server <strong>{server.name}</strong>:
          </p>
          <ul className="small">
            <li>
              <em>Client authentication</em>: bật (confidential).
            </li>
            <li>
              Chỉ bật <em>Service accounts roles</em>; tắt{" "}
              <em>Standard flow</em> và <em>Direct access grants</em>.
            </li>
            <li>
              Thêm mapper <em>Audience</em> với giá trị <code>sshtrust-ca</code>{" "}
              (included in access token).
            </li>
            <li>
              Vào tab <em>Credentials</em> và sao chép{" "}
              <strong>Client secret</strong> cho bước sau.
            </li>
          </ul>
          <Alert kind="info">
            Mỗi server một client riêng: lộ secret của server này không ảnh
            hưởng server khác.
          </Alert>
        </>
      )}

      {step === 1 && (
        <>
          <p>
            Trên server <strong>{server.hostname}</strong>, lưu secret vào{" "}
            <code>{DEFAULT_SECRET_FILE}</code> (root, <code>0600</code>). Lệnh
            dưới sẽ hỏi secret ở terminal, không hiển thị và không lưu vào
            history:
          </p>
          <CopyBlock
            label={
              auto && nodeClientSecret
                ? "Bước 1: chạy lệnh này trên server (sẽ hỏi secret)"
                : "Lưu secret"
            }
            text={secretCommand(DEFAULT_SECRET_FILE)}
          />
          {auto && nodeClientSecret && (
            <>
              <p className="mb-1">
                <strong>Bước 2:</strong> khi lệnh hỏi{" "}
                <code>Secret của client:</code>, dán secret dưới đây rồi nhấn
                Enter (không hiển thị khi dán).
              </p>
              <Alert kind="warn" strong>
                Secret chỉ hiện một lần, đóng hộp thoại là mất; mất thì dùng
                "Tạo lại secret" ở trang server (secret cũ mất hiệu lực) hoặc
                tạo lệnh cài mới (dùng secret hiện tại).
              </Alert>
              <SecretField label="Client secret" secret={nodeClientSecret} />
            </>
          )}
          <Alert kind="warn">
            Không dán secret vào lệnh cài, chat hay ticket.
            {auto
              ? " Lệnh cài ở bước sau không chứa secret."
              : " Portal cũng không hiển thị secret."}
          </Alert>
        </>
      )}

      {step === 2 && (
        <>
          {!r.ok ? (
            <Alert kind="warn">{publicUrl ? r.error : NO_PUBLIC_URL}</Alert>
          ) : (
            <>
              <p>
                Chạy trên server <strong>{server.name}</strong> (cần quyền
                sudo). Nên xem trước bằng dry-run, không thay đổi gì:
              </p>
              <CopyBlock label="1. Xem trước (dry-run)" text={r.dryRun} />
              <CopyBlock label="2. Cài đặt" text={r.install} />
              <p className="small text-secondary mb-1">
                Script cài <code>sshtrust-node</code>, chạy như dịch vụ systemd,
                ghi drop-in sshd (tin cậy User CA, đồng bộ KRL và principals) và
                tự kiểm tra cấu hình sshd trước khi nạp lại. Gỡ cài đặt:
              </p>
              <CopyBlock label="Gỡ cài đặt (khi cần)" text={r.uninstall} />
            </>
          )}
        </>
      )}

      {step === 3 && (
        <>
          <p>Kiểm tra node đã chạy và đồng bộ được với CA:</p>
          <CopyBlock
            label="Trạng thái dịch vụ"
            text="sudo systemctl status sshtrust-node --no-pager && sudo journalctl -u sshtrust-node -n 20 --no-pager"
          />
          <p className="mb-1">Rồi hoàn tất phía CA:</p>
          <ul className="small">
            <li>
              Trên server, tạo sẵn account Unix tương ứng
              {nodeAccounts ? ` (${nodeAccounts})` : ""}: node chỉ ghi
              principals, không tạo user.
              {!nodeAccounts &&
                ' Server chưa khai báo account nào: thêm ở mục "Account đăng nhập" của trang server.'}
            </li>
            <li>
              Cấp quyền cho người dùng tại{" "}
              <Link to={`/grants?server=${server.id}`} onClick={onDone}>
                Quản lý quyền
              </Link>
              ; quyền có hiệu lực trên server sau tối đa 1 phút (chu kỳ đồng
              bộ).
            </li>
            <li>
              Nếu log báo <code>-server ... but the CA lists only [...]</code>,{" "}
              <code>node_client</code> đang gắn với server khác: sửa lại ở trang
              server.
            </li>
          </ul>
        </>
      )}

      <div className="d-flex justify-content-between mt-3">
        <button
          type="button"
          className="btn"
          disabled={step === 0}
          onClick={() => setStep(step - 1)}
        >
          Quay lại
        </button>
        {step < STEPS.length - 1 ? (
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => setStep(step + 1)}
          >
            Tiếp tục
          </button>
        ) : (
          onDone && (
            <button type="button" className="btn btn-primary" onClick={onDone}>
              Xong
            </button>
          )
        )}
      </div>
    </div>
  );
}

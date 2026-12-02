import { useState } from "react";
import { useTranslation } from "react-i18next";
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
export function secretCommand(secretFile: string, prompt = "Client secret: "): string {
  const dir = secretFile.replace(/\/[^/]+$/, "") || "/";
  return `sudo install -d -m 0700 ${dir} && sudo bash -c 'umask 077; read -rsp "${prompt}" s; echo; printf %s "$s" > ${secretFile}'`;
}

const STEPS = ["install.keycloakClient", "install.storeSecret", "install.runInstall", "install.verifyGrant"] as const;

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
  const { t } = useTranslation();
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

  if (flow === "loading") return <Loading text={t("install.loadingConfig")} />;

  // Luồng chính: lệnh cài một dòng do CA cấp. Secret (nếu CA vừa tạo client) không hiển thị và không cần.
  if (flow === "session") {
    if (!server.node_client.trim()) {
      return (
        <Alert kind="warn">
          {t("install.nodeMissing")} {" "}
          <button type="button" className="btn btn-sm ms-2" onClick={onEdit}>
            {t("install.editServer")}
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
          {t('installGuide.editServer')}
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
          {t("install.sessionHint")}
        </Alert>
      )}
      <ol className="list-unstyled d-flex flex-wrap gap-2 mb-3 p-0">
        {STEPS.map((stepKey, i) => (
          <li key={stepKey}>
            <button
              type="button"
              className={`btn btn-sm ${i === step ? "btn-primary" : i < step ? "" : "btn-outline-secondary"}`}
              aria-current={i === step ? "step" : undefined}
              onClick={() => setStep(i)}
            >
              {i < step ? <Icon name="check" /> : `${i + 1}.`}{" "}
              <span className="ms-1">
                {auto && i === 0 ? t("install.autoClient") : t(stepKey)}
              </span>
            </button>
          </li>
        ))}
      </ol>

      {step === 0 && auto && (
        <>
          <p>{t("install.autoCreated", { client: server.node_client, server: server.name })}</p>
          <Alert kind="info">{t("install.isolatedSecret")}</Alert>
        </>
      )}

      {step === 0 && !auto && (
        <>
          <p>{t("install.createClient", { client: server.node_client, server: server.name })}</p>
          <ul className="small">
            <li>{t("install.clientAuth")}</li>
            <li>{t("install.serviceAccounts")}</li>
            <li>{t("install.audience")}</li>
            <li>{t("install.credentials")}</li>
          </ul>
          <Alert kind="info">{t("install.isolatedSecret")}</Alert>
        </>
      )}

      {step === 1 && (
        <>
          <p>{t("install.storeOnServer", { hostname: server.hostname, file: DEFAULT_SECRET_FILE })}</p>
          <CopyBlock
            label={auto && nodeClientSecret ? t("install.runSecret") : t("install.saveSecret")}
            text={secretCommand(DEFAULT_SECRET_FILE, t("install.secretLabel") + ": ")}
          />
          {auto && nodeClientSecret && (
            <>
              <p className="mb-1">{t("install.secretPrompt")}</p>
              <Alert kind="warn" strong>{t("install.secretOnce")}</Alert>
              <SecretField label={t("install.secretLabel")} secret={nodeClientSecret} />
            </>
          )}
          <Alert kind="warn">
            {t("install.noPaste")}{auto ? t("install.commandNoSecret") : t("install.portalNoSecret")}
          </Alert>
        </>
      )}

      {step === 2 && (
        <>
          {!r.ok ? (
            <Alert kind="warn">{publicUrl ? r.error : t("install.noPublicURL")}</Alert>
          ) : (
            <>
              <p>{t("install.runOnServer", { server: server.name })}</p>
              <CopyBlock label={t("install.dryRun")} text={r.dryRun} />
              <CopyBlock label={t("install.install")} text={r.install} />
              <p className="small text-secondary mb-1">{t("install.script")}</p>
              <CopyBlock label={t("install.uninstall")} text={r.uninstall} />
            </>
          )}
        </>
      )}

      {step === 3 && (
        <>
          <p>{t("install.verifyNode")}</p>
          <CopyBlock
            label={t("install.serviceStatus")}
            text="sudo systemctl status sshtrust-node --no-pager && sudo journalctl -u sshtrust-node -n 20 --no-pager"
          />
          <p className="mb-1">{t("install.finishCA")}</p>
          <ul className="small">
            <li>
              {t("install.account", { accounts: nodeAccounts ? ` (${nodeAccounts})` : "" })}
              {!nodeAccounts && t("install.missingAccounts")}
            </li>
            <li>
              {t("install.grant")} {" "}
              <Link to={`/grants?server=${server.id}`} onClick={onDone}>
                {t("install.grantsLink")}
              </Link>
              {t("install.grantDelay")}
            </li>
            <li>{t("install.mismatch")}</li>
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
          {t("install.back")}
        </button>
        {step < STEPS.length - 1 ? (
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => setStep(step + 1)}
          >
            {t("install.next")}
          </button>
        ) : (
          onDone && (
            <button type="button" className="btn btn-primary" onClick={onDone}>
              {t("install.done")}
            </button>
          )
        )}
      </div>
    </div>
  );
}

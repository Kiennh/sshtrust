import { useTranslation } from 'react-i18next';
import type { Features, Server } from '../api/types';
import { useAuth } from '../auth/AuthProvider';
import { describeClientRemoval } from '../lib/provision';
import { describeRevokedHostCerts } from '../lib/hostCerts';
import { describeCancelledSessions } from '../lib/nodeSecret';
import { describeOldSecretStatus, describeRotatedSecretPurgeFailed } from '../lib/rotatedSecret';
import { ConfirmDialog, RevokedCerts, type ConfirmOutcome } from './ConfirmDialog';
import { SecretField } from './SecretField';

/** Đổi secret của node client: hiện secret mới đúng một lần (thao tác nguy hiểm, cần xác nhận gõ lại tên server). */
export function RotateSecretDialog({ server: s, onClose }: { server: Server; onClose: () => void }) {
  const { t } = useTranslation();
  const { api } = useAuth();
  return (
        <ConfirmDialog
          title={t('pages.serverDetail.rotateTitle', { node: s.node_client })}
          danger
          confirmText={s.name}
          reauth="node-secret-rotate"
          keycloak="clients"
          confirmLabel={t('components.newSecret')}
          run={async () => {
            const r = await api.rotateNodeClientSecret(s.id);
            // Secret mới chỉ nằm trong ReactNode này (state của hộp thoại): đóng hộp thoại hoặc rời trang là mất.
            const purgeWarning = describeRotatedSecretPurgeFailed(r);
            const out: ConfirmOutcome = {
              outcome: true,
              // Cảnh báo purge nằm cùng hộp kết quả với secret mới (không tự ẩn), nên nâng cả hộp lên kiểu nguy hiểm.
              kind: purgeWarning ? 'error' : 'warn',
              node: (
                <>
                  {purgeWarning && (
                    <p className="mb-2">
                      <strong>{t('pages.serverDetail.securityWarning')}:</strong> {purgeWarning}
                    </p>
                  )}
                  <p className="mb-2">
                    {t('pages.serverDetail.secretCreated', { node: r.node_client })} {describeOldSecretStatus(r)} {describeCancelledSessions(r)}
                  </p>
                  {describeRevokedHostCerts(r.revoked_host_certs) && <p className="mb-2">{describeRevokedHostCerts(r.revoked_host_certs)}</p>}
                  <p className="mb-2">
                    {t('pages.serverDetail.secretOnce')}
                  </p>
                  <SecretField label={t('pages.serverDetail.newClientSecret')} secret={r.node_client_secret} />
                </>
              ),
            };
            return out;
          }}
          onClose={onClose}
        >
          <p>
            {t('pages.serverDetail.rotatePrompt', { node: s.node_client, server: s.name, hostname: s.hostname, port: s.port })}
          </p>
          <ul>
            <li>{t('pages.serverDetail.rotateRule1')}</li>
            <li>{t('pages.serverDetail.rotateRule2')}</li>
            <li>{t('pages.serverDetail.rotateRule3')}</li>
            <li>{t('pages.serverDetail.rotateRule4')}</li>
            <li>{t('pages.serverDetail.rotateRule5')}</li>
          </ul>
        </ConfirmDialog>
  );
}

/** Xoá server: thu hồi cert liên quan, gõ lại tên server để xác nhận. */
export function DeleteServerDialog({
  server: s,
  grantsCount,
  features,
  onClose,
}: {
  server: Server;
  grantsCount: number;
  features: Features | null;
  onClose: (done: boolean) => void;
}) {
  const { t } = useTranslation();
  const { api } = useAuth();
  return (
        <ConfirmDialog
          title={t('pages.serverDetail.deleteTitle', { name: s.name })}
          danger
          confirmText={s.name}
          reauth="server-delete"
          keycloak="clients"
          confirmLabel={t('pages.serverDetail.deleteServer')}
          run={async () => {
            const r = await api.deleteServer(s.id);
            const kc = describeClientRemoval(r);
            const out: ConfirmOutcome = {
              outcome: true,
              kind: kc?.kind ?? 'ok',
              node: (
                <>
                  <RevokedCerts n={r.revoked_certs} hosts={r.revoked_host_certs} prefix={t('pages.serverDetail.deletedPrefix', { name: s.name })} />
                  {kc && (
                    <div className="mt-2">
                      <strong>{t(kc.kind === 'warn' ? 'pages.serverDetail.keycloakNotDeleted' : 'pages.serverDetail.keycloakClient')}</strong>
                      {kc.text}
                    </div>
                  )}
                </>
              ),
            };
            return out;
          }}
          onClose={onClose}
        >
          <p>
            {t('pages.serverDetail.deletePrompt', { name: s.name, hostname: s.hostname, port: s.port, environment: s.env })}
          </p>
          <ul>
            <li>{t('pages.serverDetail.deleteRule1', { count: grantsCount })}</li>
            <li>{t('pages.serverDetail.deleteRule2', { principal: `${s.name}:*` })}</li>
            <li>{t('pages.serverDetail.deleteRule3', { hostname: s.hostname })}</li>
            {features?.node_client_provisioning && s.node_client && <li>{t('pages.serverDetail.deleteRule4', { node: s.node_client })}</li>}
            <li>{t('pages.serverDetail.deleteRule5')}</li>
          </ul>
        </ConfirmDialog>
  );
}

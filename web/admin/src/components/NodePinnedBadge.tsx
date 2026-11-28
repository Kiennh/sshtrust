import type { Server } from '../api/types';
import { Badge, Icon } from './ui';

/**
 * Server có `node_client_pinned` (0.7.0): CA đã ghim sub của service account của node client, endpoint node chỉ nhận
 * token có đúng sub đó. Vắng/false (client gắn tay): không hiện gì.
 */
export function NodePinnedBadge({ server }: { server: Pick<Server, 'node_client' | 'node_client_pinned'> }) {
  if (!server.node_client || server.node_client_pinned !== true) return null;
  return (
    <span className="ms-2">
      <Badge kind="ok" title="CA đã ghim sub của service account của node client: node chỉ được nhận diện bằng đúng tài khoản đó">
        <Icon name="shield-check" /> đã ghim danh tính node
      </Badge>
    </span>
  );
}

-- Each sshtrust-node client serves exactly one server. If two servers shared
-- a node_client, the node would merge both servers' principals into the
-- principals file of an account and a cert for one server would log into
-- the other (e.g. dev -> prod).
--
-- Existing duplicates are NOT fixed silently (choosing which server keeps the
-- node is an admin decision): the migration aborts with the list of offending
-- servers. Fix with e.g.
--   UPDATE servers SET node_client = '' WHERE name = '<server>';
-- then rerun. Clearing node_client only stops that server's node from
-- receiving principals; it grants nothing.

DO $$
DECLARE
    dup TEXT;
BEGIN
    SELECT string_agg(node_client || ': ' || names, '; ')
      INTO dup
      FROM (SELECT node_client, string_agg(name, ', ' ORDER BY name) AS names
              FROM servers
             WHERE node_client <> ''
             GROUP BY node_client
            HAVING count(*) > 1) d;
    IF dup IS NOT NULL THEN
        RAISE EXCEPTION 'sshtrust 0005: node_client dùng chung cho nhiều server (%). Mỗi node_client chỉ được gắn một server; đặt node_client = '''' cho các server thừa rồi chạy lại migration.', dup;
    END IF;
END $$;

DROP INDEX IF EXISTS servers_node_client_idx;
CREATE UNIQUE INDEX servers_node_client_uniq ON servers (node_client) WHERE node_client <> '';

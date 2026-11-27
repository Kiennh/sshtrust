-- Keyset pagination of GET /v1/admin/grants?limit=&cursor=: rows are read in
-- (created_at, id) order starting after the cursor position.
CREATE INDEX grants_created_idx ON grants (created_at, id);

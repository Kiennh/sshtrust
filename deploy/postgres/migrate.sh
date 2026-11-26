#!/bin/sh
# Áp các file /migrations/*.sql chưa áp vào DB sshtrust và ghi vào bảng schema_migrations.
# Chạy BÊN TRONG container postgres của docker compose:
#   - lần khởi tạo volume (docker-entrypoint-initdb.d/00-migrate.sh);
#   - `make migrate` trên DB đã có sẵn (nâng cấp).
# Mỗi migration chạy trong MỘT giao dịch cùng với việc ghi version: lỗi thì không áp một nửa.
# DB có từ trước khi có schema_migrations (đã áp 0001-0005 bằng initdb) được nhận diện bằng cách
# kiểm tra bảng/index mà từng migration tạo; chỉ đánh dấu những bản thấy đúng dấu vết đó.
set -eu
: "${POSTGRES_USER:=sshtrust}" "${POSTGRES_DB:=sshtrust}"
DIR="${MIGRATIONS_DIR:-/migrations}"
psql() { command psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" "$@"; }

psql -c "CREATE TABLE IF NOT EXISTS schema_migrations (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())"

# Bảng vừa tạo (trống) = DB chưa được quản lý phiên bản: nhận diện bản đã áp.
if [ "$(psql -tA -c 'SELECT count(*) FROM schema_migrations')" = "0" ]; then
  mark() { # version, to_regclass target
    if [ "$(psql -tA -c "SELECT to_regclass('$2') IS NOT NULL")" = "t" ]; then
      psql -c "INSERT INTO schema_migrations(version) VALUES ('$1') ON CONFLICT DO NOTHING"
      echo "migrate: $1 đã có sẵn trong DB, đánh dấu đã áp"
    fi
  }
  mark 0001_init devices
  mark 0002_host_certs host_certs
  mark 0003_servers_grants servers
  mark 0004_audit_events audit_events_at_id_idx
  mark 0005_servers_node_client_unique servers_node_client_uniq
fi

applied=0
for f in "$DIR"/*.sql; do
  [ -e "$f" ] || continue
  v=$(basename "$f" .sql)
  case "$v" in *[!A-Za-z0-9_.-]*) echo "migrate: tên file lạ: $v" >&2; exit 1;; esac
  if [ "$(psql -tA -c "SELECT 1 FROM schema_migrations WHERE version = '$v'")" = "1" ]; then
    continue
  fi
  echo "migrate: áp $v"
  psql --single-transaction -f "$f" -c "INSERT INTO schema_migrations(version) VALUES ('$v')"
  applied=$((applied + 1))
done
echo "migrate: xong ($applied bản mới)"

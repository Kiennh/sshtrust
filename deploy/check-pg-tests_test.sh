#!/bin/sh
# Test deploy/check-pg-tests.sh bằng log giả (POSIX sh, không cần Go/Postgres). Chạy qua `make check-install`.
set -u
cd "$(dirname "$0")" || exit 1

tmp="$(mktemp -d)" || exit 1
trap 'rm -rf "$tmp"' EXIT

PG_NAMES="TestEnrollWaitsForDeviceDelete TestMigration0005RejectsSharedNodeClient TestMigration0008DeviceGrantsUpgrade TestMigration0010AttestationMethod TestMigration0014RoleGrantsUpgrade TestMigration0015ServerGroupsUpgrade TestPostgresGroupLockSeesConcurrentMember TestRecheckWaitsForServerMutation TestPostgresServerMutationRollsBackWhenHostCertRevocationFails TestPostgresDeviceRecheckWaitsForUnattest"

# good_log: mọi test PG PASS, có nhánh /postgres và TestStoreRotateNodeClient/postgres.
good_log() {
  for t in $PG_NAMES; do
    printf -- '--- PASS: %s (0.01s)\n' "$t"
  done
  printf '    --- PASS: TestStoreRotateNodeClient/memory (0.00s)\n'
  printf '    --- PASS: TestStoreRotateNodeClient/postgres (0.02s)\n'
  printf '    --- PASS: TestServerCRUD/postgres (0.02s)\n'
  printf 'ok  \tsshtrust/internal/registry\t1.2s\n'
}

rc=0
# expect KỲ_VỌNG TÊN_FILE_LOG: 0 = phải PASS, 1 = phải FAIL.
expect() {
  want="$1"
  f="$2"
  sh ./check-pg-tests.sh "$f" >"$tmp/out" 2>&1
  got=$?
  if [ "$got" != "$want" ]; then
    echo "check-pg-tests_test: $f trả $got, cần $want:" >&2
    cat "$tmp/out" >&2
    rc=1
  fi
}

good_log >"$tmp/good.log"
expect 0 "$tmp/good.log"

# Skip hợp lệ không liên quan PG KHÔNG làm đỏ job.
{ good_log; printf -- '--- SKIP: TestSomethingElse (0.00s)\n'; } >"$tmp/unrelated_skip.log"
expect 0 "$tmp/unrelated_skip.log"

# Thông báo DSN không có -> đỏ (dù có PASS khác).
{ good_log; printf '    store_test.go:441: SSHTRUST_TEST_PG_DSN not set\n'; } >"$tmp/dsn_msg.log"
expect 1 "$tmp/dsn_msg.log"

# Skip lặng lẽ (không có thông báo) của test PG đã biết -> đỏ.
{ good_log; printf -- '--- SKIP: TestRecheckWaitsForServerMutation (0.00s)\n'; } >"$tmp/silent_skip.log"
expect 1 "$tmp/silent_skip.log"

# Skip của nhánh con PG -> đỏ.
{ good_log; printf '    --- SKIP: TestServerCRUD/postgres (0.00s)\n'; } >"$tmp/sub_skip.log"
expect 1 "$tmp/sub_skip.log"

# Một test PG thiếu PASS (vd đổi tên hoặc không biên dịch vào) -> đỏ.
grep -v -- '--- PASS: TestPostgresDeviceRecheckWaitsForUnattest ' "$tmp/good.log" >"$tmp/missing.log"
expect 1 "$tmp/missing.log"

# Không có nhánh /postgres nào PASS (chỉ memory) -> đỏ.
grep -v -- '/postgres' "$tmp/good.log" >"$tmp/memory_only.log"
expect 1 "$tmp/memory_only.log"

# Log rỗng hoặc thiếu -> đỏ.
: >"$tmp/empty.log"
expect 1 "$tmp/empty.log"
expect 1 "$tmp/does-not-exist.log"

if [ "$rc" = 0 ]; then
  echo "check-pg-tests_test: OK"
fi
exit $rc

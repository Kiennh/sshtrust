#!/bin/sh
# check-pg-tests.sh LOG: kiểm log `go test -v ./internal/registry/...` của job registry-pg (ci.yml, R3-01).
#
# Vì sao cần: test PostgreSQL tự t.Skip khi thiếu SSHTRUST_TEST_PG_DSN, và stores() khi đó chỉ chạy nhánh memory.
# Mã thoát của go test KHÔNG đủ để biết PG đã chạy thật. Mã thoát của go test do shell của CI (pipefail, xem ci.yml)
# xử lý; script này bắt phần còn lại:
#   - log có thông báo "SSHTRUST_TEST_PG_DSN not set" (test PG bị skip);
#   - một test PG đã biết có "--- SKIP:" (skip lặng lẽ không kèm thông báo vẫn bị bắt);
#   - một test PG đã biết KHÔNG có "--- PASS:" (không chạy, thiếu, hoặc đổi tên: cố ý làm job đỏ, cập nhật danh sách);
#   - nhánh "/postgres" của stores() không PASS nào (PG không được dùng).
# Skip khác KHÔNG liên quan PG thì không làm đỏ job.
# Danh sách PG_TESTS = mọi hàm Test* đọc SSHTRUST_TEST_PG_DSN trực tiếp trong internal/registry/*_test.go.
# check-pg-tests_test.sh (make lint) so khớp hai bên và ĐỎ khi lệch (R4-03): thêm test đọc DSN mà quên đây thì job đỏ.
set -u

log="${1:-}"
if [ -z "$log" ] || [ ! -s "$log" ]; then
  echo "check-pg-tests: thiếu hoặc rỗng log '$log'" >&2
  exit 1
fi

PG_TESTS="TestEnrollWaitsForDeviceDelete
TestMigration0005RejectsSharedNodeClient
TestMigration0008DeviceGrantsUpgrade
TestMigration0010AttestationMethod
TestMigration0014RoleGrantsUpgrade
TestMigration0015ServerGroupsUpgrade
TestPostgresGroupLockSeesConcurrentMember
TestRecheckWaitsForServerMutation
TestPostgresServerMutationRollsBackWhenHostCertRevocationFails
TestPostgresServerRecheckWaitsForMutation
TestPostgresDeviceRecheckWaitsForUnattest"

# Nhánh PG bắt buộc của test dùng stores() (t.Run("postgres")).
PG_SUBTESTS="TestStoreRotateNodeClient/postgres"

rc=0
fail() {
  echo "check-pg-tests: $*" >&2
  rc=1
}

if grep -q 'SSHTRUST_TEST_PG_DSN not set' "$log"; then
  fail "test Postgres bị skip: SSHTRUST_TEST_PG_DSN không được đặt trong job."
fi

skip_re="^[[:space:]]*--- SKIP: ($(printf '%s' "$PG_TESTS" | tr '\n' '|'))( |/|\$)"
if grep -E -q -- "$skip_re" "$log"; then
  fail "test Postgres bị skip (không chạy trên Postgres thật): $(grep -E -- "$skip_re" "$log" | head -n 3 | tr '\n' ' ')"
fi

if grep -E -q -- '--- SKIP: [A-Za-z0-9_]+/postgres( |$)' "$log"; then
  fail "nhánh /postgres bị skip: stores() không chạy PostgreSQL ở test này."
fi

for t in $PG_TESTS; do
  if ! grep -E -q -- "^[[:space:]]*--- PASS: ${t}( |\$)" "$log"; then
    fail "test Postgres $t không PASS (thiếu, đổi tên, hoặc không chạy)."
  fi
done

for t in $PG_SUBTESTS; do
  if ! grep -E -q -- "^[[:space:]]*--- PASS: ${t}( |\$)" "$log"; then
    fail "nhánh Postgres $t không PASS."
  fi
done

if ! grep -E -q -- '--- PASS: [A-Za-z0-9_]+/postgres( |$)' "$log"; then
  fail "không có nhánh /postgres nào PASS: stores() không chạy PostgreSQL."
fi

if [ "$rc" = 0 ]; then
  echo "check-pg-tests: test Postgres đã chạy và PASS."
fi
exit $rc

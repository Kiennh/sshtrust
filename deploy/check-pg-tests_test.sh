#!/bin/sh
# Test deploy/check-pg-tests.sh bằng log giả (POSIX sh, không cần Go/Postgres). Chạy qua `make check-install`.
#
# R4-03: danh sách PG_TESTS lấy TRỰC TIẾP từ check-pg-tests.sh và được so với tập hàm Test* trong internal/registry
# đọc SSHTRUST_TEST_PG_DSN (Getenv trong thân hàm). Lệch (thiếu, hoặc thừa/đổi tên) thì đỏ.
set -u
cd "$(dirname "$0")" || exit 1

tmp="$(mktemp -d)" || exit 1
trap 'rm -rf "$tmp"' EXIT
LC_ALL=C
export LC_ALL

# Danh sách PG_TESTS trong check-pg-tests.sh, mỗi tên một dòng, đã sắp xếp.
listed="$tmp/listed.txt"
awk '/^PG_TESTS="/ { on = 1 } on { print } on && /"$/ { exit }' check-pg-tests.sh \
  | sed -e 's/^PG_TESTS="//' -e 's/"$//' | sort -u >"$listed"

# direct_pg_tests DIR: tên các hàm Test* có Getenv("SSHTRUST_TEST_PG_DSN") trong thân hàm (bỏ comment, bỏ hàm
# không phải Test như stores(); hàm đó được kiểm gián tiếp qua nhánh /postgres ở dưới).
direct_pg_tests() {
  for f in "$1"/*_test.go; do
    [ -f "$f" ] || continue
    awk '
      /^func / { name = ""; if ($0 ~ /^func Test/) { name = $2; sub(/\(.*$/, "", name) } }
      /^}/ { name = "" }
      /^[ \t]*\/\// { next }
      name != "" && /Getenv\("SSHTRUST_TEST_PG_DSN"\)/ { print name }
    ' "$f"
  done | sort -u
}

rc=0
# check_list DANH_SÁCH DIR: 0 nếu danh sách khớp đúng tập test đọc DSN trong DIR; khác 0 và in chi tiết nếu lệch.
#   "<" = có trong danh sách nhưng không còn đọc DSN (đổi tên/xóa); ">" = đọc DSN nhưng thiếu trong danh sách.
check_list() {
  direct_pg_tests "$2" >"$tmp/direct.txt"
  if [ ! -s "$tmp/direct.txt" ]; then
    echo "check-pg-tests_test: không tìm thấy hàm Test nào đọc SSHTRUST_TEST_PG_DSN trong $2 (sai đường dẫn?)." >&2
    return 1
  fi
  if ! diff "$1" "$tmp/direct.txt" >"$tmp/diff.txt"; then
    echo "check-pg-tests_test: PG_TESTS trong check-pg-tests.sh lệch test đọc SSHTRUST_TEST_PG_DSN ('<' = thừa/đổi tên, '>' = thiếu):" >&2
    sed 's/^/  /' "$tmp/diff.txt" >&2
    return 1
  fi
  return 0
}

# Log giả: mọi test trong danh sách PASS (đọc từ $listed), có nhánh /postgres và TestStoreRotateNodeClient/postgres.
good_log() {
  while IFS= read -r t; do
    [ -n "$t" ] && printf -- '--- PASS: %s (0.01s)\n' "$t"
  done <"$listed"
  printf '    --- PASS: TestStoreRotateNodeClient/memory (0.00s)\n'
  printf '    --- PASS: TestStoreRotateNodeClient/postgres (0.02s)\n'
  printf '    --- PASS: TestServerCRUD/postgres (0.02s)\n'
  printf 'ok  \tsshtrust/internal/registry\t1.2s\n'
}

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

# --- R4-03: danh sách khớp tập test đọc DSN thật trong internal/registry ---
if [ ! -s "$listed" ]; then
  echo "check-pg-tests_test: không đọc được PG_TESTS từ check-pg-tests.sh." >&2
  rc=1
elif ! check_list "$listed" ../internal/registry; then
  rc=1
fi

# Hàm kiểm: thiếu một test đọc DSN trong danh sách phải đỏ (đúng tình huống TestPostgresServerRecheckWaitsForMutation).
grep -v -x -- 'TestPostgresServerRecheckWaitsForMutation' "$listed" >"$tmp/listed_missing.txt"
if check_list "$tmp/listed_missing.txt" ../internal/registry 2>/dev/null; then
  echo "check-pg-tests_test: danh sách thiếu TestPostgresServerRecheckWaitsForMutation mà không đỏ." >&2
  rc=1
fi
# Tên thừa (không còn đọc DSN) cũng phải đỏ.
{ cat "$listed"; echo TestNoSuchPostgresTest; } | sort -u >"$tmp/listed_extra.txt"
if check_list "$tmp/listed_extra.txt" ../internal/registry 2>/dev/null; then
  echo "check-pg-tests_test: tên thừa TestNoSuchPostgresTest mà không đỏ." >&2
  rc=1
fi

# Self-test của bộ dò: hàm helper không phải Test và comment không được tính; Test đọc DSN thật thì được tính.
fx="$tmp/fx"
mkdir -p "$fx"
cat >"$fx/a_test.go" <<'EOF'
package registry

func helper() string { return os.Getenv("SSHTRUST_TEST_PG_DSN") }

func TestAlpha(t *testing.T) {
	// os.Getenv("SSHTRUST_TEST_PG_DSN") chỉ trong comment
	dsn := os.Getenv("SSHTRUST_TEST_PG_DSN")
	_ = dsn
}

func TestBeta(t *testing.T) {
	t.Skip("không đọc DSN")
}
EOF
got_fx="$(direct_pg_tests "$fx")"
if [ "$got_fx" != "TestAlpha" ]; then
  echo "check-pg-tests_test: bộ dò trả '$got_fx' trên fixture, cần 'TestAlpha'." >&2
  rc=1
fi

# --- log giả ---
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

# TestPostgresServerRecheckWaitsForMutation (R4-03) phải có trong danh sách: thiếu PASS của nó -> đỏ.
grep -v -- '--- PASS: TestPostgresServerRecheckWaitsForMutation ' "$tmp/good.log" >"$tmp/missing_srv.log"
expect 1 "$tmp/missing_srv.log"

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

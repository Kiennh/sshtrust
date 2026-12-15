#!/usr/bin/env bash
# sshtrust-node installer. The CA serves it in two forms and replaces placeholders in the file:
#   GET /i/<token>   one-time link made by the admin portal: all six placeholders are replaced
#                    (CA URL, token URL, User CA fingerprint, client id, server name, client
#                    secret). This is the "session mode": no arguments, no variables, no prompt.
#   GET /install.sh  generic: only the first three are replaced; the other three stay as the
#                    "at-at" marker and count as "not set" (use it for --uninstall/--dry-run or a
#                    manual install with SSHTRUST_* variables).
# When a value still starts with the marker the file was run locally and the matching SSHTRUST_*
# variable must be set instead.
#
#   curl -fsSL https://<ca>/i/<token> | sudo bash                      # one command, from the portal
#   curl -fsSL https://<ca>/install.sh | sudo SSHTRUST_CLIENT_ID=... SSHTRUST_CLIENT_SECRET_FILE=... bash
#   (do not pass the secret itself through SSHTRUST_CLIENT_SECRET: see README-node.md, "Secret")
#   ... | sudo ... bash -s -- --dry-run      # print/verify only, write nothing
#   ... | sudo bash -s -- --uninstall        # remove node, unit and sshd drop-in
#
# Supported: Ubuntu 20.04+, Rocky Linux 8/9 (and AlmaLinux/RHEL/CentOS 8/9); other systemd Linux
# distributions run with a warning. Output: one line per step; details on failure or with
# SSHTRUST_VERBOSE=1. The run ends with a result block (success or "LỖI ở bước ...", exit != 0).
#
# Host certificate (SSHTRUST_HOST_CERT, default 1): the installer makes sure the server has an ECDSA P-256
# host key, asks the CA for a host certificate once (node -once) and only then adds HostCertificate to
# sshd; a CA that refuses (the server's hostname in the CA is not what this host asks for, or is outside
# the allowed-hostname patterns (admin portal "hostname được phép" or policy.host_allow in the CA YAML);
# on an older CA no policy.hosts entry) leaves sshd exactly as without the feature.
#
# Full documentation: deploy/README-node.md ("Cài nhanh bằng một lệnh").
set -euo pipefail

CA_URL="${SSHTRUST_CA_URL:-@@CA_URL@@}"
TOKEN_URL="${SSHTRUST_TOKEN_URL:-@@TOKEN_URL@@}"
USER_CA_FP="${SSHTRUST_USER_CA_FINGERPRINT:-@@USER_CA_FP@@}"
CLIENT_ID_IN="${SSHTRUST_CLIENT_ID:-@@CLIENT_ID@@}"
SERVER_IN="${SSHTRUST_SERVER:-@@SERVER@@}"
# Remember whether tracing was on, then switch it off before the secret line is executed: with
# xtrace the assignment below (and later uses of the value) would be printed to stderr. Session mode
# refuses to continue when the user asked for tracing (checked in main, before the secret is read).
XTRACE_ON=0
case $- in *x*) XTRACE_ON=1 ;; esac
case :${SHELLOPTS:-}: in *:xtrace:*) XTRACE_ON=1 ;; esac
{ set +x; } 2>/dev/null
# Embedded secret of a /i/<token> script: a plain shell variable (never exported), so it is in no
# child's environment or argv. Cleared as soon as it is read.
SECRET_EMBED='@@CLIENT_SECRET@@'
# Global (not local to main): the EXIT trap runs after main has returned.
WORK=''
BIN_TMP=''
BIN_PATH=''
RESTORE_BIN=0     # 1 between replacing the binary and a successful trial run
RESTORE_HAD_PREV=0
STAGED_SECRET=''  # new secret written next to the real one; moved into place only after the trial run
UCA_PATH=''       # user_ca.pub is put back (from $WORK) when the trial run fails
RESTORE_UCA=0
UCA_HAD=0
VERBOSE="${SSHTRUST_VERBOSE:-0}"
STEP_NO=0 STEP_TOTAL=12 STEP_NAME='khởi động' STEP_ACTIVE=0 STEP_OPEN=0 STEP_LOG='' FAIL_SHOWN=0 DRY_RUN=0

# Everything lives inside main() and main is invoked on the very last line: a download that is
# cut half way ends in a syntax error before anything has been executed.
main() {
  # The script itself arrives on stdin (curl | bash): never let a child command read it.
  exec </dev/null
  export LC_ALL=C # bracket ranges below must be bytewise
  PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"
  export PATH
  umask 022

  # The secret may arrive in the environment; take it out of the environment at once so no
  # child process (curl, systemctl, ...) inherits it. The script never puts it in a unit or on
  # a command line of its own; but how the variable GOT here (sudo VAR=... bash) is outside the
  # script's control: sudo/env carry it in their argv (visible in ps, possibly in the sudo log).
  local SECRET="${SSHTRUST_CLIENT_SECRET:-}"
  unset SSHTRUST_CLIENT_SECRET
  local FORCE=${SSHTRUST_FORCE:-0}
  case $FORCE in 0 | 1) ;; *) printf 'LỖI: SSHTRUST_FORCE chỉ nhận 0 hoặc 1.\n' >&2; return 2 ;; esac

  local DRY=0 UNINSTALL=0 SESSION=0
  local arg
  for arg in "$@"; do
    case $arg in
      --dry-run) DRY=1; DRY_RUN=1 ;;
      --uninstall) UNINSTALL=1 ;;
      -h | --help) usage; return 0 ;;
      *) printf 'LỖI: tham số không hợp lệ: %s\n' "$arg" >&2; usage >&2; return 2 ;;
    esac
  done

  # ---- constants -------------------------------------------------------------------------
  local BIN=/usr/local/bin/sshtrust-node
  local ETC_SSHTRUST=/etc/ssh/sshtrust
  local SSHD_CONFIG=/etc/ssh/sshd_config
  local SSHD_DROPIN_DIR=/etc/ssh/sshd_config.d
  # 00- prefix: for single-valued directives sshd keeps the FIRST value it reads, and
  # distribution files such as cloud-init's 50-cloud-init.conf would win over a later name.
  local SSHD_DROPIN=$SSHD_DROPIN_DIR/00-sshtrust.conf
  local SSHD_INCLUDE_LINE='Include /etc/ssh/sshd_config.d/*.conf'
  local SSHD_BAK=/etc/ssh/sshd_config.sshtrust-bak
  local UNIT=/etc/systemd/system/sshtrust-node.service
  local UNIT_DIR=/etc/systemd/system/sshtrust-node.service.d
  local UNIT_DROPIN=$UNIT_DIR/10-config.conf
  local SECRET_DIR=/etc/sshtrust
  local SECRET_DEFAULT=$SECRET_DIR/node-client-secret
  # Host certificate: the P-256 host key sshd already uses (or that we create when absent) and the
  # certificate the node writes next to the other node files (the node may only write there).
  local HOST_KEY=/etc/ssh/ssh_host_ecdsa_key
  local HOST_CERT_FILE=$ETC_SSHTRUST/ssh_host_ecdsa_key-cert.pub

  # ---- state -----------------------------------------------------------------------------
  local LAST_CHANGED=0 SSHD_UNIT='' SSHD_BIN='' SSHD_CHANGED=0 INLINE=0
  local OS_ID='' OS_LIKE='' OS_VER='' OS_NAME='' PKG='' OS_SUPPORTED=0
  local CHK_CA='' CHK_KRL='' CHK_NODE='' PR_TOTAL=0 PR_MISSING='' PR_NAMES='' SELINUX_NOTE=''
  local target_desc=
  local SECRET_PATH='' SECRET_FROM_ENV=0 USER_CA_PINS='' ARCH='' SUMS_NOTE='' SHIP='' HARDEN='' INSECURE='' SERVER='' CLIENT_ID=''
  local CURL_BASE=() CURL_OPTS=() SERVICE_START='' BIN_SHA=''
  local MATCH_SEEN=0 HITS_TXT='' MATCH_TXT='' SCAN_INCOMPLETE='' TRIAL_SECRET=''
  # Host certificate state. HOST_CERT: requested (SSHTRUST_HOST_CERT). HOST_CERT_OK: a valid certificate
  # exists (only then the node service is told to renew it and sshd gets HostCertificate).
  # HC_STATE: off | pending | ok | denied | failed | foreign | nokey. HK_LINE: add a HostKey line (only
  # when sshd lists explicit host keys without the ECDSA one: a HostKey line makes sshd stop loading
  # its default keys). HC_RETRY: apply_sshd_config rolled back and wants a second pass without the
  # host certificate directives.
  local HOST_CERT=1 HOST_NAMES='' HOST_CA_PINS='' HOST_CERT_OK=0 HC_ENV=0 HC_DIRECTIVES=0 HK_LINE=0 HC_RETRY=0
  local HC_STATE=off HC_FOREIGN='' HK_BEFORE='' HC_CHANGED=0 HC_DETAIL='' HC_LIVE='' HC_CREATED=0
  local HOSTKEYS_TXT='' HOSTCERT_TXT=''
  [ -z "$SECRET" ] || SECRET_FROM_ENV=1
  # Session mode: the CA replaced the client-secret placeholder (script from /i/<token>).
  if [ -n "$SECRET_EMBED" ]; then
    case $SECRET_EMBED in @@*) ;; *) SESSION=1 ;; esac
  fi
  [ "$VERBOSE" = 1 ] || VERBOSE=0
  # The host certificate step is the 13th; SSHTRUST_HOST_CERT=0 (checked properly in resolve_config) drops it.
  if [ "${SSHTRUST_HOST_CERT:-1}" != 0 ]; then STEP_TOTAL=13; fi
  if [ "$UNINSTALL" = 1 ]; then STEP_TOTAL=1; fi
  RERUN_HINT='chạy lại đúng lệnh cài (cài lại an toàn)'
  if [ "$SESSION" = 1 ]; then RERUN_HINT='tạo lệnh cài MỚI trong admin portal (link /i/ chỉ dùng được một lần)'; fi

  # ---- helpers ---------------------------------------------------------------------------
  # Output model: "[n/N] step name ... ok" per step. say() details are kept per step and shown
  # only with SSHTRUST_VERBOSE=1 or when the step fails; warn()/plan() always print.
  close_line() { if [ "$STEP_OPEN" = 1 ]; then printf '\n'; STEP_OPEN=0; fi; }
  end_step() {
    [ "$STEP_ACTIVE" = 1 ] || return 0
    STEP_ACTIVE=0
    if [ "$STEP_OPEN" = 1 ]; then
      printf ' ok\n'
      STEP_OPEN=0
    elif [ "$DRY_RUN" != 1 ]; then
      printf '    ... ok\n'
    fi
  }
  step() {
    end_step
    STEP_NO=$((STEP_NO + 1))
    STEP_NAME=$1
    STEP_LOG=''
    STEP_ACTIVE=1
    STEP_OPEN=1
    printf '[%s/%s] %s ...' "$STEP_NO" "$STEP_TOTAL" "$1"
  }
  say() {
    STEP_LOG+="    $*"$'\n'
    if [ "$VERBOSE" = 1 ]; then close_line; printf '    %s\n' "$*"; fi
    return 0
  }
  plan() { close_line; printf '    [dry-run] %s\n' "$*"; }
  warn() { close_line; printf 'CẢNH BÁO: %s\n' "$*" >&2; }
  # fail <cause> [fix]: the closing summary line of a failed run; exits 1.
  fail() {
    local cause=$1 fix=${2:-'xem chi tiết ở trên, sửa rồi chạy lại đúng lệnh cài (cài lại an toàn)'}
    close_line
    if [ "${SESSION:-0}" = 1 ]; then
      # The link is single use (already consumed by the download), so "run the same command again" is
      # wrong whatever the cause. The CA does NOT rotate the node's secret when a session is created
      # (it only reads it), so the Keycloak secret is unchanged and an already installed node keeps
      # working; say what is true instead.
      printf '\nLƯU Ý (chế độ phiên, link /i/): link này đã dùng. Secret của node trên Keycloak KHÔNG đổi: node cũ (nếu đã cài từ trước) vẫn chạy bình thường với secret cũ, không mất gì. Chạy lại cùng lệnh sẽ không được; chỉ cần tạo lệnh cài MỚI trong admin portal sau khi xử lý nguyên nhân.\n' >&2
      fix='xử lý nguyên nhân ở trên rồi tạo lệnh cài MỚI trong admin portal (link /i/ đã dùng; secret của node trên Keycloak không đổi)'
    fi
    printf '\n✘ LỖI ở bước %s: %s — %s\n' "$STEP_NAME" "$cause" "$fix" >&2
    FAIL_SHOWN=1
    exit 1
  }
  # die <message> [fix]: full message first (unchanged wording), then the one-line summary last.
  die() {
    local msg=$1 fix=${2:-} cause
    close_line
    if [ "$VERBOSE" != 1 ] && [ -n "$STEP_LOG" ]; then printf '%s' "$STEP_LOG" >&2; fi
    printf 'LỖI: %s\n' "$msg" >&2
    cause=${msg%%$'\n'*}
    cause=${cause%%. *}
    cause=${cause%.}
    if [ "${#cause}" -gt 220 ]; then cause="${cause:0:217}..."; fi
    fail "$cause" "$fix"
  }
  # soft_fail: a hard error in a real run, only a warning in --dry-run (so a dry run on a
  # machine that is not the target still shows the whole plan).
  soft_fail() {
    if [ "$DRY" = 1 ]; then warn "(dry-run, bỏ qua) $1"; else die "$1" "${2:-}"; fi
  }
  # Value that may end up in a systemd unit / URL: no whitespace, quotes, %, $, backslash.
  is_safe() {
    case $1 in '' | *[!A-Za-z0-9:/._+=@-]*) return 1 ;; esac
    return 0
  }
  is_placeholder() {
    case $1 in @@*) return 0 ;; esac
    return 1
  }
  have() { command -v "$1" >/dev/null 2>&1; }
  cleanup() {
    local rc=$?
    if [ -n "$BIN_TMP" ]; then rm -f "$BIN_TMP"; fi
    # The trial run did not succeed: nothing it was about to change may stay changed. The staged
    # secret is dropped (the old one was never touched) and the previous user_ca.pub comes back
    # (WORK is still there: it is removed below). KRL/principals written by the trial itself are
    # not rolled back: the node's KRL anti-rollback guard and principals sync make that safe.
    if [ "$RESTORE_UCA" = 1 ] && [ -n "$UCA_PATH" ]; then
      if [ "$UCA_HAD" = 1 ] && [ -f "$WORK/user_ca.pub.bak" ]; then
        cp -p "$WORK/user_ca.pub.bak" "$UCA_PATH.rst" && mv -f "$UCA_PATH.rst" "$UCA_PATH"
      else
        rm -f "$UCA_PATH"
      fi
    fi
    if [ -n "$STAGED_SECRET" ]; then rm -f "$STAGED_SECRET"; fi
    # The trial run did not succeed: put the previous binary back (or remove a fresh one).
    if [ "$RESTORE_BIN" = 1 ] && [ -n "$BIN_PATH" ]; then
      if [ "$RESTORE_HAD_PREV" = 1 ] && [ -e "$BIN_PATH.prev" ]; then mv -f "$BIN_PATH.prev" "$BIN_PATH"; else rm -f "$BIN_PATH" "$BIN_PATH.prev"; fi
    fi
    if [ -n "$WORK" ]; then rm -rf "$WORK"; fi
    # Any exit that did not go through fail(): still end with the one summary line.
    if [ "$rc" != 0 ] && [ "$FAIL_SHOWN" = 0 ]; then
      close_line
      printf '\n✘ LỖI ở bước %s: lỗi không mong đợi (mã thoát %s) — chạy lại với SSHTRUST_VERBOSE=1 để xem chi tiết\n' "$STEP_NAME" "$rc" >&2
    fi
    return 0
  }
  trap cleanup EXIT
  trap 'exit 130' INT TERM HUP

  sha256_of() {
    if have sha256sum; then sha256sum "$1" | awk '{print $1}'; else shasum -a 256 "$1" | awk '{print $1}'; fi
  }

  # put_file <src> <dst> <mode>: atomic install (temp file in the same directory + rename).
  # Sets LAST_CHANGED=1 when the content differs (or dst did not exist), else 0.
  put_file() {
    local src=$1 dst=$2 mode=$3 tmp
    if [ -f "$dst" ] && cmp -s "$src" "$dst"; then
      LAST_CHANGED=0
      chmod "$mode" "$dst"
      chown 0:0 "$dst"
      return 0
    fi
    LAST_CHANGED=1
    tmp=$(mktemp "$dst.XXXXXX")
    if ! { cat "$src" >"$tmp" && chmod "$mode" "$tmp" && chown 0:0 "$tmp" && mv -f "$tmp" "$dst"; }; then
      rm -f "$tmp"
      return 1
    fi
  }

  fetch() { # fetch <url> <out>
    curl "${CURL_OPTS[@]}" -o "$2" "$1"
  }

  # fetch_dl <url> <out>: download from the CA's rate-limited /dl/. One attempt only; on HTTP 429
  # print Retry-After and stop (no loop, no retry).
  fetch_dl() {
    local url=$1 out=$2 code ra
    code=$(curl "${CURL_BASE[@]}" -D "$WORK/dl.hdr" -o "$out" -w '%{http_code}' "$url") || die "Không tải được $url (lỗi mạng/TLS)." "kiểm tra mạng/DNS/đồng hồ máy và chứng chỉ TLS của CA rồi chạy lại"
    case $code in
      200) ;;
      429)
        ra=$(awk 'tolower($1) == "retry-after:" { gsub(/\r/, "", $2); v = $2 } END { print v }' "$WORK/dl.hdr")
        case $ra in '' | *[!0-9]*) ra=60 ;; esac
        die "CA đang giới hạn tốc độ tải /dl/ (HTTP 429, tối đa 10 lần/phút mỗi IP). Đợi $ra giây rồi chạy lại lệnh cài. Script không tự thử lại. Nhiều server cùng một IP (NAT) dùng chung hạn mức: cài lần lượt, hoặc ghim SSHTRUST_NODE_SHA256." "đợi $ra giây rồi chạy lại đúng lệnh cài"
        ;;
      *) die "Tải $url thất bại: HTTP $code." "kiểm tra CA đang chạy và có binary trong thư mục dist" ;;
    esac
  }

  # Unit name of sshd: "ssh" (Debian/Ubuntu) or "sshd" (RHEL, Arch). Prefer the real unit
  # name because journald records _SYSTEMD_UNIT with it.
  detect_sshd_unit() {
    local u
    for u in ssh sshd; do
      if systemctl cat "$u.service" >/dev/null 2>&1; then
        SSHD_UNIT=$u
        return 0
      fi
    done
    SSHD_UNIT=ssh
    soft_fail "Không tìm thấy unit systemd của sshd (đã thử ssh.service, sshd.service)."
  }

  reload_sshd() {
    if [ "$DRY" = 1 ]; then plan "systemctl reload $SSHD_UNIT (chỉ khi cấu hình sshd đổi; không restart)"; return 0; fi
    if [ "$SSHD_CHANGED" != 1 ]; then
      say "Cấu hình sshd không đổi: không reload."
    elif systemctl is-active --quiet "$SSHD_UNIT"; then
      if systemctl reload "$SSHD_UNIT"; then
        say "Đã reload $SSHD_UNIT (phiên SSH đang mở không bị cắt)."
      else
        warn "Không reload được $SSHD_UNIT; cấu hình đã qua 'sshd -t'. Chạy tay: systemctl reload $SSHD_UNIT"
        return 1
      fi
    elif systemctl is-active --quiet "$SSHD_UNIT.socket" 2>/dev/null; then
      say "$SSHD_UNIT.service chưa chạy nhưng $SSHD_UNIT.socket đang lắng nghe (socket activation, Ubuntu 22.10+): sshd đọc cấu hình mới ở kết nối kế tiếp, không cần restart."
    else
      say "$SSHD_UNIT chưa chạy: cấu hình áp dụng khi sshd khởi động."
    fi
  }

  # ======================================================================================
  # --uninstall
  # ======================================================================================
  do_uninstall() {
    step "Gỡ sshtrust-node"
    if [ "$(id -u)" != 0 ]; then soft_fail "Cần chạy bằng root (sudo)." "chạy lại bằng sudo"; fi
    [ "$(uname -s)" = Linux ] || die "Chỉ hỗ trợ Linux." "chạy trên server Linux"
    have systemctl && [ -d /run/systemd/system ] || soft_fail "Cần systemd." "chạy trên server dùng systemd"
    if have systemctl; then detect_sshd_unit; fi
    SSHD_BIN=$(command -v sshd || true)
    # What this installer put into sshd: the drop-in file and/or the inline block (sshd without Include).
    local has_dropin=0 has_block=0
    if [ -e "$SSHD_DROPIN" ]; then has_dropin=1; fi
    if [ -f "$SSHD_CONFIG" ]; then
      case $(block_state) in
        ok) has_block=1 ;;
        bad) [ "$DRY" = 1 ] || die "Khối '# BEGIN sshtrust' ... '# END sshtrust' trong $SSHD_CONFIG bị hỏng (thiếu/thừa dòng đánh dấu). Dừng, chưa gỡ gì." "sửa tay khối đó trong $SSHD_CONFIG rồi chạy lại --uninstall" ;;
      esac
    fi
    if [ "$DRY" = 1 ]; then
      plan "nếu $SSHD_DROPIN hoặc khối '# BEGIN sshtrust' trong $SSHD_CONFIG tồn tại: 'sshd -t' phải đạt TRƯỚC (đang lỗi thì dừng, trừ SSHTRUST_FORCE=1)"
      plan "gỡ $SSHD_DROPIN và/hoặc khối inline; sshd -t; reload ${SSHD_UNIT:-ssh} (lỗi thì khôi phục và dừng, node vẫn chạy)"
      plan "SAU ĐÓ: systemctl disable --now sshtrust-node; xóa $UNIT, $UNIT_DROPIN, $BIN; systemctl daemon-reload"
    else
      # Safe order: take sshd away from the node first (drop-in removed, validated, reloaded),
      # and only then stop the node. Stopping the node first would leave sshd trusting the CA
      # with a KRL that is never refreshed again.
      if [ "$has_dropin" = 1 ] || [ "$has_block" = 1 ]; then
        local pre_ok=0
        if [ -z "$SSHD_BIN" ]; then
          [ "$FORCE" = 1 ] || die "Không thấy sshd để kiểm tra cấu hình sau khi gỡ drop-in. Dừng, chưa gỡ gì. Nếu chắc chắn, chạy lại với SSHTRUST_FORCE=1." "cài/khôi phục sshd rồi chạy lại, hoặc SSHTRUST_FORCE=1 nếu chắc chắn"
          warn "Không thấy sshd: gỡ drop-in mà không kiểm tra (SSHTRUST_FORCE=1)."
        elif ! "$SSHD_BIN" -t 2>"$WORK/sshd-t.log"; then
          close_line; sed 's/^/    | /' "$WORK/sshd-t.log" >&2 || true
          if [ "$FORCE" != 1 ]; then
            die "'sshd -t' đang LỖI từ trước khi gỡ. Nếu tiếp tục, node bị tắt trong khi sshd vẫn tin User CA và KRL không còn được cập nhật (thu hồi mới không tới server này), và không thể reload sshd để áp dụng thay đổi. Dừng, chưa gỡ gì. Sửa cấu hình sshd rồi chạy lại; hoặc chạy lại với SSHTRUST_FORCE=1 nếu chấp nhận rủi ro đó." "sửa cấu hình sshd (sshd -t) rồi chạy lại --uninstall, hoặc SSHTRUST_FORCE=1 nếu chấp nhận rủi ro"
          fi
          warn "'sshd -t' đang lỗi từ trước; tiếp tục vì SSHTRUST_FORCE=1. sshd sẽ KHÔNG được reload."
        else
          pre_ok=1
        fi
        # Back up everything about to change; uninstall_restore puts it all back.
        if [ "$has_dropin" = 1 ]; then cp -p "$SSHD_DROPIN" "$WORK/dropin.bak"; fi
        if [ "$has_block" = 1 ]; then cp -p "$SSHD_CONFIG" "$WORK/sshd_config.bak"; fi
        uninstall_restore() {
          if [ "$has_dropin" = 1 ]; then put_file "$WORK/dropin.bak" "$SSHD_DROPIN" 0644 || true; fi
          if [ "$has_block" = 1 ]; then put_file "$WORK/sshd_config.bak" "$SSHD_CONFIG" "$(stat -c %a "$SSHD_CONFIG")" || true; fi
        }
        rm -f "$SSHD_DROPIN"
        if [ "$has_block" = 1 ]; then
          strip_block "$WORK/sshd_config.bak" >"$WORK/sshd_config.stripped"
          put_file "$WORK/sshd_config.stripped" "$SSHD_CONFIG" "$(stat -c %a "$SSHD_CONFIG")"
        fi
        if [ -n "$SSHD_BIN" ] && "$SSHD_BIN" -t 2>"$WORK/sshd-t.log"; then
          SSHD_CHANGED=1
          if ! reload_sshd; then
            if [ "$FORCE" = 1 ]; then
              warn "Reload sshd lỗi; tiếp tục gỡ node vì SSHTRUST_FORCE=1. sshd vẫn đang chạy với cấu hình cũ (tin User CA, KRL không còn được cập nhật)."
            else
              uninstall_restore
              die "Reload sshd LỖI sau khi gỡ drop-in. Đã khôi phục cấu hình sshd (drop-in/khối inline) và KHÔNG tắt node (nếu tắt, sshd vẫn tin User CA và KRL ngừng cập nhật). Xử lý lỗi reload (systemctl status $SSHD_UNIT) rồi chạy lại; hoặc SSHTRUST_FORCE=1 để gỡ node bất chấp." "xử lý lỗi reload sshd (systemctl status $SSHD_UNIT) rồi chạy lại --uninstall"
            fi
          fi
        elif [ "$pre_ok" = 0 ]; then
          warn "'sshd -t' không đạt sau khi gỡ drop-in; KHÔNG reload sshd. Kiểm tra cấu hình sshd bằng tay."
        else
          close_line; sed 's/^/    | /' "$WORK/sshd-t.log" >&2 || true
          uninstall_restore
          die "'sshd -t' lỗi sau khi gỡ drop-in; đã khôi phục $SSHD_DROPIN và khối inline (nếu có), node vẫn chạy, chưa gỡ gì thêm. Kiểm tra cấu hình sshd rồi chạy lại." "kiểm tra cấu hình sshd (sshd -t) rồi chạy lại --uninstall"
        fi
      fi
      systemctl disable --now sshtrust-node >/dev/null 2>&1 || true
      rm -f "$UNIT" "$UNIT_DROPIN" "$BIN"
      rmdir "$UNIT_DIR" 2>/dev/null || true
      systemctl daemon-reload
    fi
    end_step
    if [ "$DRY" = 1 ]; then
      printf '\n✔ DRY-RUN XONG: không gỡ gì cả.\n'
      return 0
    fi
    cat <<EOF

✔ ĐÃ GỠ sshtrust-node (dịch vụ, unit, drop-in systemd, drop-in/khối inline sshd gồm cả HostCertificate, binary).
Còn giữ lại (xóa tay nếu không cần nữa):
  - $HOST_KEY            (khóa host của sshd: KHÔNG bao giờ bị installer xóa; sshd không còn trình chứng chỉ host sau khi reload)
  - $ETC_SSHTRUST        (user_ca.pub, revoked.krl, principals/, ssh_host_ecdsa_key-cert.pub, trạng thái)
  - /etc/sshtrust/exec.d (profil lệnh của workload access, nếu có)
  - $SECRET_DIR          (secret của node: $SECRET_DEFAULT)
  - $SSHD_BAK            (bản sao lưu sshd_config nếu installer đã sửa file đó)
  - dòng '$SSHD_INCLUDE_LINE' trong $SSHD_CONFIG (nếu installer chèn; vô hại)
Xóa tay:  sudo rm -rf $ETC_SSHTRUST $SECRET_DIR
Lưu ý: gỡ drop-in nghĩa là sshd KHÔNG còn tin User CA của sshtrust, và nếu trước đó bật SSHTRUST_HARDEN=1
thì các thiết lập cứng hóa (tắt mật khẩu...) cũng được gỡ theo.
Xóa secret ở phía Keycloak/CA nếu server này không dùng nữa.
EOF
  }

  # ======================================================================================
  # install
  # ======================================================================================
  # detect_os: the FIRST output line. Reads /etc/os-release without sourcing it (and without awk,
  # which may itself be missing). Sets OS_*, PKG (apt|dnf|yum|''), ARCH, OS_SUPPORTED.
  detect_os() {
    local k v major
    [ "$(uname -s)" = Linux ] || die "Chỉ hỗ trợ Linux (hệ điều hành hiện tại: $(uname -s))." "chạy trên server Linux (Ubuntu 20.04+ hoặc Rocky Linux 8/9)"
    case $(uname -m) in
      x86_64 | amd64) ARCH=amd64 ;;
      aarch64 | arm64) ARCH=arm64 ;;
      *)
        if [ "$UNINSTALL" = 1 ]; then ARCH=$(uname -m); else die "Kiến trúc CPU không được hỗ trợ: $(uname -m) (chỉ x86_64, aarch64)." "dùng máy x86_64 hoặc aarch64"; fi ;;
    esac
    if [ -r /etc/os-release ]; then
      while IFS='=' read -r k v || [ -n "$k" ]; do
        v=${v%\"}; v=${v#\"}; v=${v%\'}; v=${v#\'}
        case $k in
          ID) OS_ID=${v,,} ;;
          ID_LIKE) OS_LIKE=${v,,} ;;
          VERSION_ID) OS_VER=$v ;;
          NAME) OS_NAME=$v ;;
        esac
      done </etc/os-release
    fi
    [ -n "$OS_NAME" ] || OS_NAME=${OS_ID:-Linux}
    major=${OS_VER%%.*}
    case $major in '' | *[!0-9]*) major=0 ;; esac
    case $OS_ID in
      ubuntu) [ "$major" -ge 20 ] && OS_SUPPORTED=1 ;;
      rocky | almalinux | rhel | centos) { [ "$major" = 8 ] || [ "$major" = 9 ]; } && OS_SUPPORTED=1 ;;
    esac
    # Package manager: the RHEL family prefers dnf (yum on very old systems); everything else apt.
    case " $OS_ID $OS_LIKE " in
      *" rhel "* | *" fedora "* | *" centos "* | *" rocky "* | *" almalinux "*)
        if have dnf; then PKG=dnf; elif have yum; then PKG=yum; fi ;;
      *)
        if have apt-get; then PKG=apt; elif have dnf; then PKG=dnf; elif have yum; then PKG=yum; fi ;;
    esac
    local status='được hỗ trợ'
    if [ "$OS_SUPPORTED" != 1 ]; then status='CHƯA kiểm thử (hỗ trợ chính thức: Ubuntu 20.04+, Rocky Linux 8/9); vẫn chạy tiếp, có thể lỗi'; fi
    printf 'Hệ điều hành: %s%s (%s), kiến trúc %s — %s\n' "$OS_NAME" "${OS_VER:+ $OS_VER}" "${PKG:-không có apt/dnf/yum}" "$ARCH" "$status"
  }

  # Package that provides a command, for the detected family.
  pkg_for() {
    case $1 in
      curl) echo curl ;;
      ssh-keygen) if [ "$PKG" = apt ]; then echo openssh-client; else echo openssh-clients; fi ;;
      awk) echo gawk ;;
      cmp) echo diffutils ;;
      ca-certificates) echo ca-certificates ;;
      *) echo coreutils ;;
    esac
  }

  # ensure_deps: install the missing CLIENT tools (curl, ssh-keygen, ...) with the system package
  # manager. A missing sshd is NOT installed (the server must already run OpenSSH): see preflight.
  # SSHTRUST_NO_DEPS=1 turns the installation off (then a missing tool stops the run).
  ensure_deps() {
    local t pkgs='' cmds='' p
    for t in curl ssh-keygen awk cmp mktemp install; do
      if ! have "$t"; then cmds="$cmds $t"; pkgs="$pkgs $(pkg_for "$t")"; fi
    done
    if ! have sha256sum && ! have shasum; then cmds="$cmds sha256sum"; pkgs="$pkgs coreutils"; fi
    if [ ! -s /etc/ssl/certs/ca-certificates.crt ] && [ ! -s /etc/pki/tls/certs/ca-bundle.crt ] && [ ! -s /etc/ssl/ca-bundle.pem ]; then
      cmds="$cmds (gói chứng chỉ CA)"
      pkgs="$pkgs ca-certificates"
    fi
    if [ -z "$pkgs" ]; then say "Đủ công cụ cần thiết (curl, ssh-keygen, awk, ...)."; return 0; fi
    # de-duplicate the package list
    local uniq=''
    for p in $pkgs; do case " $uniq " in *" $p "*) ;; *) uniq="$uniq $p" ;; esac; done
    pkgs=${uniq# }
    if [ "${SSHTRUST_NO_DEPS:-0}" = 1 ]; then
      die "Thiếu:$cmds (SSHTRUST_NO_DEPS=1 nên không tự cài)." "cài gói '$pkgs' rồi chạy lại (hoặc bỏ SSHTRUST_NO_DEPS)"
    fi
    if [ -z "$PKG" ]; then
      die "Thiếu:$cmds và không thấy apt-get/dnf/yum để tự cài." "cài tay gói tương ứng ($pkgs) rồi chạy lại"
    fi
    if [ "$DRY" = 1 ]; then plan "cài phụ thuộc thiếu bằng $PKG: $pkgs"; return 0; fi
    say "Thiếu:$cmds. Cài gói bằng $PKG: $pkgs"
    local runner=() ok=0 prc=0
    if have timeout; then runner=(timeout 900); fi
    # shellcheck disable=SC2086 # $pkgs is a space separated list of package names
    case $PKG in
      apt)
        if { DEBIAN_FRONTEND=noninteractive ${runner[@]+"${runner[@]}"} apt-get update -qq &&
          DEBIAN_FRONTEND=noninteractive ${runner[@]+"${runner[@]}"} apt-get install -y -qq --no-install-recommends $pkgs; } >"$WORK/deps.log" 2>&1; then ok=1; else prc=$?; fi ;;
      *)
        if ${runner[@]+"${runner[@]}"} "$PKG" install -y -q $pkgs >"$WORK/deps.log" 2>&1; then ok=1; else prc=$?; fi ;;
    esac
    if [ "$ok" != 1 ]; then
      close_line; sed 's/^/    | /' "$WORK/deps.log" >&2 || true
      if [ "$prc" = 124 ]; then warn "$PKG chạy quá 15 phút nên bị dừng (mạng hoặc kho gói chậm/không tới được)."; fi
      die "Không cài được gói phụ thuộc: $pkgs (mã thoát $prc; xem log ở trên nếu có)." "kiểm tra mạng/kho gói rồi cài tay: $PKG install -y $pkgs"
    fi
    for t in curl ssh-keygen awk cmp mktemp install; do
      have "$t" || die "Đã cài gói nhưng vẫn thiếu lệnh '$t'." "cài tay gói '$(pkg_for "$t")' rồi chạy lại"
    done
    say "Đã cài: $pkgs"
  }

  # detect_include_support: does THIS sshd parse "Include"? (OpenSSH < 8.2, e.g. Rocky 8's 8.0,
  # does not.) The answer comes from a real parse of a tiny scratch config under $WORK: the only
  # evidence taken is sshd's own "Bad configuration option: Include". Any other failure (missing
  # host keys, no /run/sshd) proves nothing, so the normal Include path stays in force.
  detect_include_support() {
    INLINE=0
    [ -n "$SSHD_BIN" ] || return 0
    local d=$WORK/inc
    mkdir -p "$d"
    printf 'LogLevel VERBOSE\n' >"$d/frag.conf"
    printf 'Include %s\n' "$d/frag.conf" >"$d/with.conf"
    "$SSHD_BIN" -t -f "$d/with.conf" >"$d/out.log" 2>&1 || true
    if grep -qi 'bad configuration option: include' "$d/out.log"; then
      INLINE=1
      say "sshd này không hiểu 'Include' (OpenSSH < 8.2): dùng chế độ inline (khối '# BEGIN sshtrust' ở đầu $SSHD_CONFIG)."
    fi
  }

  preflight() {
    step "Kiểm tra hệ thống"
    if [ "$(id -u)" != 0 ]; then soft_fail "Cần chạy bằng root: ... | sudo bash" "chạy lại bằng sudo"; fi
    if ! have systemctl || [ ! -d /run/systemd/system ]; then soft_fail "Cần systemd (không thấy systemctl hoặc /run/systemd/system)." "chạy trên server dùng systemd (không phải container thường)"; fi
    # sshd is checked BEFORE any package is installed: a server without OpenSSH stops with nothing touched.
    SSHD_BIN=$(command -v sshd || true)
    [ -n "$SSHD_BIN" ] || soft_fail "Không tìm thấy sshd. Installer KHÔNG tự cài openssh-server (server chỉ cần OpenSSH + sshtrust-node)." "cài OpenSSH server (Ubuntu: apt-get install -y openssh-server; Rocky: dnf install -y openssh-server) rồi chạy lại"
    [ -f "$SSHD_CONFIG" ] || soft_fail "Không thấy $SSHD_CONFIG." "cài/khởi tạo OpenSSH server rồi chạy lại"
    ensure_deps
    if have systemctl; then detect_sshd_unit; fi
    detect_include_support
    say "Linux/$ARCH, sshd: ${SSHD_BIN:-không có}, unit: $SSHD_UNIT"
  }

  resolve_config() {
    step "Đọc cấu hình"
    local v
    for v in CA_URL TOKEN_URL USER_CA_FP; do
      if is_placeholder "${!v}"; then
        case $v in
          CA_URL) die "CA_URL chưa được thay (chạy file cục bộ?). Đặt biến môi trường SSHTRUST_CA_URL." "lấy lệnh cài từ admin portal (hoặc đặt SSHTRUST_CA_URL)" ;;
          TOKEN_URL) die "TOKEN_URL chưa được thay (chạy file cục bộ?). Đặt biến môi trường SSHTRUST_TOKEN_URL." "lấy lệnh cài từ admin portal (hoặc đặt SSHTRUST_TOKEN_URL)" ;;
          USER_CA_FP) die "Vân tay User CA chưa được thay (chạy file cục bộ?). Đặt SSHTRUST_USER_CA_FINGERPRINT=SHA256:..." "lấy lệnh cài từ admin portal (hoặc đặt SSHTRUST_USER_CA_FINGERPRINT)" ;;
        esac
      fi
    done
    CA_URL=${CA_URL%/}
    INSECURE=${SSHTRUST_INSECURE_DEV:-0}
    case $INSECURE in 0 | 1) ;; *) die "SSHTRUST_INSECURE_DEV chỉ nhận 0 hoặc 1." ;; esac
    SHIP=${SSHTRUST_SHIP_LOGINS:-1}
    case $SHIP in 0 | 1) ;; *) die "SSHTRUST_SHIP_LOGINS chỉ nhận 0 hoặc 1." ;; esac
    HARDEN=${SSHTRUST_HARDEN:-0}
    case $HARDEN in 0 | 1) ;; *) die "SSHTRUST_HARDEN chỉ nhận 0 hoặc 1." ;; esac
    HOST_CERT=${SSHTRUST_HOST_CERT:-1}
    case $HOST_CERT in 0 | 1) ;; *) die "SSHTRUST_HOST_CERT chỉ nhận 0 hoặc 1." ;; esac
    HOST_NAMES=${SSHTRUST_HOST_NAMES:-}
    # Comma separated DNS names / IP literals; the node normalizes them. Unset: the node uses the hostname
    # of its server in the CA registry (GET /v1/node/principals), else os.Hostname(). Goes into a systemd unit: only characters that cannot inject lines or variables.
    case $HOST_NAMES in *[!A-Za-z0-9.,:-]*) die "SSHTRUST_HOST_NAMES chỉ được chứa A-Za-z0-9 . , : - (danh sách tên host ngăn bằng dấu phẩy, không khoảng trắng, không wildcard)." "đặt ví dụ SSHTRUST_HOST_NAMES=db1.prod.evg.internal,10.20.0.11" ;; esac
    case $HOST_NAMES in ,* | *, | *,,*) die "SSHTRUST_HOST_NAMES có phần tử rỗng (dấu phẩy thừa)." "sửa danh sách, ví dụ db1.prod.evg.internal,10.20.0.11" ;; esac
    HOST_CA_PINS=''
    if [ -n "${SSHTRUST_HOST_CA_FINGERPRINT:-}" ]; then
      local hp_in hp
      read -ra hp_in <<<"${SSHTRUST_HOST_CA_FINGERPRINT//,/ }"
      for hp in "${hp_in[@]}"; do
        printf '%s\n' "$hp" | grep -Eq '^SHA256:[A-Za-z0-9+/]{43}$' || die "SSHTRUST_HOST_CA_FINGERPRINT phải có dạng SHA256:<43 ký tự base64> (nhận được '$hp'); nhiều vân tay ngăn bằng dấu phẩy (xoay khóa)." "lấy vân tay bằng: ssh-keygen -l -f host_ca.pub"
        HOST_CA_PINS=${HOST_CA_PINS:+$HOST_CA_PINS,}$hp
      done
    fi
    CLIENT_ID=$CLIENT_ID_IN
    if is_placeholder "$CLIENT_ID"; then CLIENT_ID=''; fi
    [ -n "$CLIENT_ID" ] || die "Thiếu client ID của node (client Keycloak, ví dụ sshtrust-node-db1-prod)." "dùng lệnh cài one-time từ admin portal (trang server), hoặc đặt SSHTRUST_CLIENT_ID"
    SERVER=$SERVER_IN
    if is_placeholder "$SERVER"; then SERVER=''; fi
    if [ "$SESSION" = 1 ]; then
      # The CA validates these before embedding; re-check what the shell is about to treat as data.
      case $SECRET_EMBED in *[!A-Za-z0-9._~+=-]*) die "Secret nhúng trong script có ký tự không hợp lệ (script bị sửa?)." "lấy lệnh cài mới từ admin portal" ;; esac
      [ "${#SECRET_EMBED}" -ge 16 ] && [ "${#SECRET_EMBED}" -le 256 ] || die "Secret nhúng trong script sai độ dài (script bị sửa?)." "lấy lệnh cài mới từ admin portal"
      say "Chế độ phiên: client/server/secret nhúng sẵn trong script, không cần nhập gì."
    fi

    # Everything below lands in a systemd unit: refuse any odd character (line/variable injection).
    is_safe "$CA_URL" || die "CA URL chứa ký tự không hợp lệ (chỉ cho phép A-Za-z0-9:/._+=@-)." "dùng URL CA không có ký tự lạ"
    is_safe "$TOKEN_URL" || die "Token URL chứa ký tự không hợp lệ (chỉ cho phép A-Za-z0-9:/._+=@-)."
    is_safe "$CLIENT_ID" || die "SSHTRUST_CLIENT_ID chứa ký tự không hợp lệ (chỉ cho phép A-Za-z0-9:/._+=@-)."
    if [ -n "$SERVER" ]; then is_safe "$SERVER" || die "SSHTRUST_SERVER chứa ký tự không hợp lệ."; fi
    # The pin may list several fingerprints (comma or whitespace separated; for CA key rotation).
    # Normalize to a comma-joined list for the unit/node and a space-padded list for matching.
    local fp_in fp joined=''
    read -ra fp_in <<<"${USER_CA_FP//,/ }"
    [ "${#fp_in[@]}" -gt 0 ] || die "Vân tay User CA rỗng."
    USER_CA_PINS=' '
    for fp in "${fp_in[@]}"; do
      fp=${fp%%=*}
      printf '%s\n' "$fp" | grep -Eq '^SHA256:[A-Za-z0-9+/]{43}$' || die "Vân tay User CA phải có dạng SHA256:<43 ký tự base64> (nhận được '$fp')."
      USER_CA_PINS="$USER_CA_PINS$fp "
      joined=${joined:+$joined,}$fp
    done
    USER_CA_FP=$joined

    if [ "$INSECURE" = 1 ]; then
      warn "SSHTRUST_INSECURE_DEV=1: cho phép http://. CHỈ dùng cho dev; User CA và KRL tải không có bảo vệ đường truyền."
      case $CA_URL in http://* | https://*) ;; *) die "CA URL phải bắt đầu bằng https:// (hoặc http:// khi INSECURE_DEV)." ;; esac
      case $TOKEN_URL in http://* | https://*) ;; *) die "Token URL phải bắt đầu bằng https://." ;; esac
      CURL_BASE=(-sSL --connect-timeout 10 --max-time 300 --proto '=http,https' --proto-redir '=http,https')
    else
      case $CA_URL in https://*) ;; *) die "CA URL phải bắt đầu bằng https:// (nhận được '$CA_URL'). Chỉ dev mới dùng SSHTRUST_INSECURE_DEV=1." ;; esac
      case $TOKEN_URL in https://*) ;; *) die "Token URL phải bắt đầu bằng https:// (nhận được '$TOKEN_URL')." ;; esac
      CURL_BASE=(-sSL --connect-timeout 10 --max-time 300 --proto '=https' --proto-redir '=https' --tlsv1.2)
    fi
    # CURL_OPTS (small files): fail on HTTP errors, retry twice. The binary download (fetch_dl) never
    # retries: the CA rate-limits /dl/ (429) and a fast retry would only make it worse.
    CURL_OPTS=(-f "${CURL_BASE[@]}" --retry 2)
    say "CA: $CA_URL"
    say "Token URL: $TOKEN_URL"
    say "Client ID: $CLIENT_ID${SERVER:+, server: $SERVER}"
    say "Gửi log đăng nhập: $([ "$SHIP" = 1 ] && echo bật || echo tắt); cứng hóa sshd: $([ "$HARDEN" = 1 ] && echo BẬT || echo tắt)"
    if [ "$HOST_CERT" = 1 ]; then
      say "Host certificate: bật (tên host: ${HOST_NAMES:-hostname của server trong CA [CA không trả thì hostname máy: $(uname -n)]}); host CA $([ -n "$HOST_CA_PINS" ] && echo "ghim $HOST_CA_PINS" || echo 'CHƯA ghim (đặt SSHTRUST_HOST_CA_FINGERPRINT)')"
    else
      say "Host certificate: tắt (SSHTRUST_HOST_CERT=0)."
    fi
  }

  # The unit always reads the secret from $SECRET_DEFAULT (root:root 0600 in a 0700 directory):
  # a secret kept in /tmp, /var/tmp, a home directory, behind a symlink or a ".." path may be
  # readable by this script yet invisible to the service (PrivateTmp, ProtectHome).
  ensure_secret_dir() {
    [ ! -L "$SECRET_DIR" ] || die "$SECRET_DIR là symlink: từ chối." "xóa symlink đó (chỉ root được tạo thư mục $SECRET_DIR) rồi chạy lại"
    install -d -m 0700 -o 0 -g 0 "$SECRET_DIR"
  }
  # store_secret: secret on stdin -> a STAGED temp file next to $SECRET_DEFAULT (0600 root). The
  # trial run reads the staged file (TRIAL_SECRET); commit_secret renames it over $SECRET_DEFAULT only
  # after the trial succeeded, so a failing trial leaves the old secret (which a running old node
  # reads on every token request) untouched. An empty secret is refused.
  store_secret() {
    local tmp
    ensure_secret_dir
    tmp=$(umask 077 && mktemp "$SECRET_DEFAULT.XXXXXX")
    STAGED_SECRET=$tmp
    if ! { cat >"$tmp" && [ -s "$tmp" ] && chmod 0600 "$tmp" && chown 0:0 "$tmp"; }; then
      rm -f "$tmp"
      STAGED_SECRET=''
      die "Không ghi được secret tạm cạnh $SECRET_DEFAULT (secret rỗng hoặc lỗi ghi)." "kiểm tra dung lượng đĩa và quyền ghi $SECRET_DIR rồi chạy lại"
    fi
    TRIAL_SECRET=$tmp
  }
  commit_secret() {
    if [ -n "$STAGED_SECRET" ]; then
      mv -f "$STAGED_SECRET" "$SECRET_DEFAULT" || die "Không thay được $SECRET_DEFAULT bằng secret mới." "kiểm tra quyền ghi $SECRET_DIR rồi chạy lại"
      say "Đã thay secret: $SECRET_DEFAULT (root:root 0600)."
    fi
    STAGED_SECRET=''
    TRIAL_SECRET=''
  }

  # Decide where the secret comes from and put it in $SECRET_DEFAULT. Sets SECRET_PATH.
  resolve_secret() {
    step "Ghi secret của node"
    SECRET_PATH=$SECRET_DEFAULT
    local given=${SSHTRUST_CLIENT_SECRET_FILE:-}
    # Session mode: the embedded secret is the default source (an explicit file/variable still wins).
    if [ "$SESSION" = 1 ] && [ -z "$SECRET" ] && [ -z "$given" ]; then SECRET=$SECRET_EMBED; fi
    SECRET_EMBED=''
    if [ "$SECRET_FROM_ENV" = 1 ]; then
      warn "Biến SSHTRUST_CLIENT_SECRET đã được đặt$([ -n "$given" ] && echo ' (bị bỏ qua vì có SSHTRUST_CLIENT_SECRET_FILE, nhưng giá trị vẫn đã lộ)'). Với 'sudo VAR=... bash' giá trị nằm trong dòng lệnh của sudo/env: người khác trên máy thấy được qua ps, và có thể vào log của sudo. Script không in hay đặt nó vào dòng lệnh nào, nhưng cách truyền này vẫn có thể làm lộ secret. Nên xoay secret nếu máy dùng chung, và dùng SSHTRUST_CLIENT_SECRET_FILE (file root:root 0600) hoặc nhập qua terminal."
    fi
    if [ -n "$given" ]; then
      is_safe "$given" || die "SSHTRUST_CLIENT_SECRET_FILE chứa ký tự không hợp lệ (chỉ cho phép A-Za-z0-9:/._+=@-)." "đặt đường dẫn tuyệt đối đơn giản, ví dụ /root/node-secret"
      case $given in /*) ;; *) die "SSHTRUST_CLIENT_SECRET_FILE phải là đường dẫn tuyệt đối." "đặt đường dẫn tuyệt đối, ví dụ /root/node-secret" ;; esac
      # Open once and inspect/copy through the same descriptor (no check-then-use race on the path).
      if ! { exec 9<"$given"; } 2>/dev/null; then die "Không mở được file secret: $given" "kiểm tra file tồn tại và root đọc được"; fi
      local st kind owner mode
      st=$(stat -L -c '%F|%u|%a' /dev/fd/9 2>/dev/null) || die "Không đọc được thuộc tính của file secret: $given" "kiểm tra file secret"
      IFS='|' read -r kind owner mode <<<"$st"
      [ "$kind" = "regular file" ] || die "File secret $given không phải file thường ($kind)." "dùng một file thường (root:root 0600)"
      # Linux only (the installer refuses other systems): stat -c is GNU/busybox.
      if [ "$owner" != 0 ]; then
        soft_fail "File secret $given thuộc uid $owner, không phải root: từ chối (người khác có thể đã đổi nội dung). Chạy: sudo chown root:root $given && sudo chmod 0600 $given" "chown root:root $given && chmod 0600 $given rồi chạy lại"
      fi
      if [ $((8#$mode & 077)) -ne 0 ]; then warn "File secret $given cho group/others truy cập (mode $mode); nên chmod 0600."; fi
      if [ "$given" -ef "$SECRET_DEFAULT" ]; then
        # Re-run with the default location itself: keep it, only normalize ownership/mode.
        say "Dùng lại file secret mặc định: $SECRET_DEFAULT"
        if [ "$DRY" != 1 ]; then
          [ -s "$SECRET_DEFAULT" ] || die "File secret rỗng: $SECRET_DEFAULT" "ghi lại secret (chạy lại lệnh cài từ admin portal, hoặc đặt SSHTRUST_CLIENT_SECRET_FILE)"
          chmod 0600 "$SECRET_DEFAULT"
          chown 0:0 "$SECRET_DEFAULT"
        fi
      else
        say "Sao chép secret từ $given sang $SECRET_DEFAULT (dịch vụ chỉ đọc file này; sandbox PrivateTmp/ProtectHome không thấy /tmp hay home)."
        if [ "$DRY" = 1 ]; then
          plan "ghi $SECRET_DEFAULT (root:root 0600, thư mục 0700) từ $given"
        else
          store_secret <&9
          say "Đã chuẩn bị secret (sẽ thay $SECRET_DEFAULT sau khi chạy thử thành công). File nguồn $given được giữ nguyên: xóa nếu không cần."
        fi
      fi
      exec 9<&-
      return 0
    fi

    if [ -z "$SECRET" ] && [ -s "$SECRET_DEFAULT" ]; then
      say "Dùng lại secret đã có: $SECRET_DEFAULT"
      if [ "$DRY" != 1 ]; then
        chmod 0600 "$SECRET_DEFAULT"
        chown 0:0 "$SECRET_DEFAULT"
      fi
      return 0
    fi
    if [ -z "$SECRET" ] && [ "$SESSION" != 1 ]; then
      if { : </dev/tty; } 2>/dev/null; then
        printf '    Nhập client secret của %s (không hiển thị): ' "$CLIENT_ID" >/dev/tty
        IFS= read -rs SECRET </dev/tty || true
        printf '\n' >/dev/tty
      fi
    fi
    if [ -z "$SECRET" ]; then
      die "Thiếu secret: đặt SSHTRUST_CLIENT_SECRET_FILE=/đường/dẫn (khuyến nghị), hoặc chạy trong terminal để nhập (SSHTRUST_CLIENT_SECRET chỉ là phương án cuối: lộ qua ps/log sudo)." "dùng lệnh cài one-time từ admin portal (đã kèm secret), hoặc đặt SSHTRUST_CLIENT_SECRET_FILE"
    fi
    if [ "$DRY" = 1 ]; then
      plan "ghi secret vào $SECRET_DEFAULT (root:root 0600) sau khi đồng bộ thử thành công"
    else
      store_secret < <(printf '%s' "$SECRET")
      say "Đã chuẩn bị secret (sẽ thay $SECRET_DEFAULT sau khi chạy thử thành công)."
    fi
    SECRET=''
  }

  # Phase 1 (read-only for the system): download into $WORK and verify. Nothing is installed yet,
  # so a rate limit, a bad checksum or a bad pin stops the run with the machine untouched.
  download_binary() {
    step "Tải sshtrust-node"
    local name=sshtrust-node-linux-$ARCH want got
    # Download and verify inside $WORK (0700, ours): the checksum is never computed on a file in
    # a directory somebody else could write to.
    local tmp=$WORK/sshtrust-node
    say "Tải $CA_URL/dl/$name (linux/$ARCH)"
    fetch_dl "$CA_URL/dl/$name" "$tmp"
    [ -s "$tmp" ] || die "Binary tải về rỗng." "kiểm tra CA có binary trong dist rồi chạy lại"

    want=${SSHTRUST_NODE_SHA256:-}
    if [ -n "$want" ]; then
      want=$(printf '%s' "$want" | tr 'A-F' 'a-f')
      case $want in *[!0-9a-f]* | '') die "SSHTRUST_NODE_SHA256 không phải chuỗi hex." "sửa SSHTRUST_NODE_SHA256 (64 ký tự hex) hoặc bỏ biến này" ;; esac
      [ "${#want}" = 64 ] || die "SSHTRUST_NODE_SHA256 phải dài 64 ký tự hex." "sửa SSHTRUST_NODE_SHA256 (64 ký tự hex) hoặc bỏ biến này"
      SUMS_NOTE="checksum ghim bằng SSHTRUST_NODE_SHA256"
    else
      fetch_dl "$CA_URL/dl/SHA256SUMS" "$WORK/SHA256SUMS"
      want=$(awk -v f="$name" '$2 == f || $2 == "*" f { print $1; exit }' "$WORK/SHA256SUMS" | tr 'A-F' 'a-f')
      [ -n "$want" ] || die "SHA256SUMS không có dòng cho $name." "báo admin CA cập nhật SHA256SUMS trong thư mục dist"
      case $want in *[!0-9a-f]*) die "SHA256SUMS có giá trị sai định dạng cho $name." ;; esac
      [ "${#want}" = 64 ] || die "SHA256SUMS có giá trị sai độ dài cho $name."
      SUMS_NOTE="checksum lấy từ SHA256SUMS của CA"
      # SHA256SUMS comes from the same origin as the binary: this only catches corruption, not a
      # compromised CA. Pin SSHTRUST_NODE_SHA256 (obtained out of band) for more than that.
      say "Lưu ý: SHA256SUMS cùng nguồn với binary nên chỉ chống file hỏng/tải dở, KHÔNG chống CA bị chiếm. Muốn chắc hơn: đặt SSHTRUST_NODE_SHA256=<hex lấy qua kênh khác>."
    fi
    got=$(sha256_of "$tmp")
    [ "$got" = "$want" ] || die "Sai checksum binary: nhận $got, mong đợi $want. Dừng, chưa thay đổi gì." "tải bị hỏng hoặc binary trên CA đã đổi: chạy lại; nếu vẫn lỗi, báo admin CA"
    say "Checksum đúng ($SUMS_NOTE): $got"
    BIN_SHA=$want
  }

  install_binary() {
    step "Cài sshtrust-node và User CA"
    local tmp=$WORK/sshtrust-node
    if [ "$DRY" = 1 ]; then
      plan "cài $BIN (install -m 0755 -o 0 -g 0 tới tên tạm cùng thư mục rồi mv atomic)"
      return 0
    fi
    install -d -m 0755 -o 0 -g 0 "$(dirname "$BIN")"
    BIN_TMP=$(mktemp "$(dirname "$BIN")/.sshtrust-node.XXXXXX")
    install -m 0755 -o 0 -g 0 "$tmp" "$BIN_TMP"
    [ "$(sha256_of "$BIN_TMP")" = "$BIN_SHA" ] || die "Bản sao binary ở $BIN_TMP sai checksum sau khi cài. Dừng."
    # Keep the previous binary until the trial run succeeds: a failing trial must not leave a new,
    # unproven binary in place of a working one (restored by cleanup, or removed on a fresh install).
    BIN_PATH=$BIN
    RESTORE_HAD_PREV=0
    # A symlink at .prev is never followed (cp would write through it): drop it first.
    if [ -L "$BIN.prev" ]; then rm -f "$BIN.prev" || die "Không xóa được symlink $BIN.prev. Dừng, chưa đổi gì."; fi
    if [ -f "$BIN.prev" ]; then
      # Left by an earlier run that was killed between the replacement and the end of its trial.
      # It is the last binary that worked; the current $BIN may be an unproven one, so it must not be
      # overwritten with a copy of $BIN.
      warn "Còn $BIN.prev từ một lần cài bị ngắt giữa chừng: giữ nguyên (đó là bản chạy được gần nhất, $BIN hiện tại có thể chưa được kiểm). Nếu bước chạy thử lần này lỗi, $BIN được trả về bản .prev đó."
      RESTORE_HAD_PREV=1
    elif [ -e "$BIN" ]; then
      rm -f "$BIN.prev" || die "Không dọn được $BIN.prev. Dừng, chưa đổi gì."
      if ! cp -p "$BIN" "$BIN.prev"; then
        rm -f "$BIN.prev"
        die "Không sao lưu được $BIN sang $BIN.prev. Dừng, chưa đổi gì (binary đang chạy giữ nguyên)."
      fi
      RESTORE_HAD_PREV=1
    fi
    RESTORE_BIN=1
    mv -f "$BIN_TMP" "$BIN"
    BIN_TMP=''
    say "Đã cài $BIN"
  }

  # filter_user_ca <in> <out>: every key line of <in> must match a pinned fingerprint, else the
  # whole file is refused (same rule as the node: UserCAPinFilter). <out> gets only the accepted
  # keys as "<type> <base64>" lines; comments and blank lines are skipped, anything else is an error.
  filter_user_ca() {
    local in=$1 out=$2 line t b rest one fp n=0 seen=' '
    : >"$out"
    one=$WORK/user.pub.line
    while IFS= read -r line || [ -n "$line" ]; do
      line=${line%$'\r'}
      t='' b='' rest=''
      read -r t b rest <<<"$line" || true
      case $t in '' | '#'*) continue ;; esac
      case $t in *-cert-v01@openssh.com) die "user.pub chứa chứng chỉ ($t), không phải khóa công khai. Dừng; sshd chưa bị đụng tới." "báo admin CA: /v1/ca/user.pub phải trả khóa công khai thuần" ;; esac
      printf '%s\n' "$t" | grep -Eq '^[a-z0-9@.-]+$' && printf '%s\n' "$b" | grep -Eq '^[A-Za-z0-9+/=]+$' ||
        die "user.pub có dòng không phải khóa công khai SSH thuần (tùy chọn hoặc rác?). Dừng; sshd chưa bị đụng tới." "báo admin CA kiểm tra nội dung /v1/ca/user.pub"
      n=$((n + 1))
      [ "$n" -le 20 ] || die "user.pub có quá nhiều khóa (>20). Dừng." "báo admin CA rút gọn danh sách khóa User CA"
      printf '%s %s\n' "$t" "$b" >"$one"
      fp=$(ssh-keygen -l -E sha256 -f "$one" 2>/dev/null | awk 'NR == 1 { print $2 }') || true
      [ -n "$fp" ] || die "user.pub có dòng không phải khóa công khai SSH hợp lệ. Dừng; sshd chưa bị đụng tới." "báo admin CA kiểm tra nội dung /v1/ca/user.pub"
      case $USER_CA_PINS in
        *" $fp "*) ;;
        *) die "User CA trả về khóa $fp KHÔNG nằm trong vân tay đã ghim ($USER_CA_FP). Từ chối cả file; sshd chưa bị đụng tới. Có thể CA đã xoay khóa, bạn đang nói chuyện với CA lạ, hoặc có khóa lạ bị nối thêm. Khi xoay khóa, ghim cả vân tay cũ và mới (ngăn bằng dấu phẩy)." "KHÔNG tiếp tục nếu chưa chắc: xác minh vân tay User CA với admin CA (khi xoay khóa, ghim cả cũ và mới)" ;;
      esac
      case $seen in *" $fp "*) continue ;; esac # duplicate key: written once (same as the node)
      seen="$seen$fp "
      printf '%s %s\n' "$t" "$b" >>"$out"
    done <"$in"
    [ "$n" -gt 0 ] || die "user.pub không chứa khóa công khai SSH nào." "báo admin CA kiểm tra khóa User CA"
  }

  # Phase 1: download and check the pin; nothing is written to the system.
  fetch_user_ca() {
    step "Lấy User CA"
    local f=$WORK/user.pub
    fetch "$CA_URL/v1/ca/user.pub" "$f" || die "Không tải được $CA_URL/v1/ca/user.pub" "kiểm tra mạng tới CA rồi chạy lại"
    [ -s "$f" ] || die "user.pub tải về rỗng." "báo admin CA kiểm tra khóa User CA"
    filter_user_ca "$f" "$WORK/user.pub.pinned"
    say "Mọi khóa trong user.pub đều khớp vân tay đã ghim: $USER_CA_FP"
  }

  install_user_ca() {
    local ok=$WORK/user.pub.pinned
    if [ "$DRY" = 1 ]; then
      plan "ghi $ETC_SSHTRUST/user_ca.pub (0644; chỉ gồm các khóa khớp ghim), thư mục $ETC_SSHTRUST root:root 0755"
      return 0
    fi
    install -d -m 0755 -o 0 -g 0 "$ETC_SSHTRUST"
    # Profil lệnh của workload access: tạo trước để trial sync (ProtectSystem=strict) ghi được vào đó.
    install -d -m 0755 -o 0 -g 0 /etc/sshtrust/exec.d
    # Keep the current file: restored by cleanup when the trial run fails.
    UCA_PATH=$ETC_SSHTRUST/user_ca.pub
    UCA_HAD=0
    if [ -f "$UCA_PATH" ]; then cp -p "$UCA_PATH" "$WORK/user_ca.pub.bak" && UCA_HAD=1; fi
    RESTORE_UCA=1
    put_file "$ok" "$UCA_PATH" 0644
    say "Đã ghi $UCA_PATH"
  }

  # The environment the node runs with (shared by the trial run and the systemd drop-in).
  node_env_lines() {
    printf '%s\n' "SSHTRUST_CA_URL=$CA_URL" "SSHTRUST_TOKEN_URL=$TOKEN_URL" "SSHTRUST_CLIENT_ID=$CLIENT_ID" \
      "SSHTRUST_CLIENT_SECRET_FILE=${TRIAL_SECRET:-$SECRET_PATH}" "SSHTRUST_USER_CA_FINGERPRINT=$USER_CA_FP"
    if [ -n "$SERVER" ]; then printf '%s\n' "SSHTRUST_SERVER=$SERVER"; fi
    if [ "$INSECURE" = 1 ]; then printf '%s\n' "SSHTRUST_INSECURE_DEV=1"; fi
    # Only once a certificate was really obtained (HC_ENV=1): until then the node must not keep asking
    # a CA that refused (the trial run in particular must not depend on the host certificate).
    if [ "$HC_ENV" = 1 ]; then host_env_lines; fi
  }
  host_env_lines() {
    printf '%s\n' "SSHTRUST_HOST_CERT=1"
    if [ -n "$HOST_NAMES" ]; then printf '%s\n' "SSHTRUST_HOST_NAMES=$HOST_NAMES"; fi
    if [ -n "$HOST_CA_PINS" ]; then printf '%s\n' "SSHTRUST_HOST_CA_FINGERPRINT=$HOST_CA_PINS"; fi
  }

  # run_node_once <log> [VAR=value ...]: run "$BIN -once" with the node's environment plus the extra
  # variables, in the same sandbox as the service when systemd-run can do that. Output goes to <log>.
  # Sets ONCE_SANDBOX (1 = sandboxed). Returns the node's exit status.
  run_node_once() {
    local log=$1 envs=() line
    shift
    while IFS= read -r line; do envs+=("$line"); done < <(node_env_lines)
    for line in "$@"; do envs+=("$line"); done
    local runner=()
    if have timeout; then runner=(timeout 120); fi
    local sd_ver
    sd_ver=$(systemctl --version 2>/dev/null | awk 'NR == 1 { print $2 }') || true
    case $sd_ver in '' | *[!0-9]*) sd_ver=0 ;; esac
    ONCE_SANDBOX=0
    if have systemd-run && [ "$sd_ver" -ge 240 ]; then
      # Same sandbox as the service (PrivateTmp, ProtectHome, ProtectSystem=strict): a secret or file
      # the service could not see must fail HERE, not once a minute in the background.
      local sargs=()
      for line in "${envs[@]}"; do sargs+=("--setenv=$line"); done
      ONCE_SANDBOX=1
      ${runner[@]+"${runner[@]}"} systemd-run --quiet --wait --pipe --collect \
        -p PrivateTmp=yes -p ProtectHome=yes -p ProtectSystem=strict -p "ReadWritePaths=$ETC_SSHTRUST" -p ReadWritePaths=/etc/sshtrust/exec.d -p NoNewPrivileges=yes -p RuntimeMaxSec=120 \
        "${sargs[@]}" "$BIN" -once >"$log" 2>&1
    else
      env -i PATH="$PATH" "${envs[@]}" ${runner[@]+"${runner[@]}"} "$BIN" -once >"$log" 2>&1
    fi
  }

  trial_sync() {
    step "Chạy thử đồng bộ với CA"
    if [ "$DRY" = 1 ]; then
      plan "$BIN -once với cấu hình trên; phải thành công trước khi đụng tới sshd"
      return 0
    fi
    local ok=0
    if run_node_once "$WORK/once.log"; then ok=1; fi
    if [ "$ONCE_SANDBOX" = 1 ]; then
      say "Chạy trong cùng sandbox với dịch vụ (systemd-run: PrivateTmp, ProtectHome, ProtectSystem=strict)."
    else
      say "Ghi chú: không có systemd-run (hoặc systemd < 240, ví dụ Rocky 8 có systemd 239) nên chạy thử NGOÀI sandbox của dịch vụ; lỗi đọc secret do sandbox chỉ lộ ra sau khi bật dịch vụ (bước kiểm tra sau restart sẽ bắt)."
    fi
    if [ "$ok" != 1 ]; then
      close_line; sed 's/^/    | /' "$WORK/once.log" >&2 || true
      cat >&2 <<EOF

LỖI: Đồng bộ thử với CA thất bại. sshd CHƯA bị thay đổi; binary, secret và user_ca.pub được trả về như cũ (binary bị gỡ nếu là cài mới). Kiểm tra:
  - Client Keycloak '$CLIENT_ID' có tồn tại, bật Service accounts, secret đúng, mapper audience 'sshtrust-ca'.
  - Trong CA đã có server với node_client = '$CLIENT_ID' (API /v1/admin/servers).
  - Nếu CA liệt kê nhiều server cho client này thì đặt SSHTRUST_SERVER=<tên server>; nếu đã đặt, tên phải khớp CA.
  - Máy này ra được $CA_URL và $TOKEN_URL (tường lửa, DNS, đồng hồ hệ thống).
  - Secret nằm ở $SECRET_PATH (root:root 0600); dịch vụ chỉ đọc file này.
  - File principals đã có sẵn do người vận hành viết tay (không nằm trong $ETC_SSHTRUST/principals/.managed) sẽ bị node từ chối ghi đè.
Sửa xong $RERUN_HINT.
EOF
      fail "đồng bộ thử với CA thất bại (client '$CLIENT_ID'); sshd chưa bị đổi, file của node cũ (nếu có) được giữ nguyên" "xem lý do trong log ở trên (secret/server/mạng tới CA), sửa rồi chạy lại đúng lệnh cài"
    fi
    say "Đồng bộ thử thành công (User CA, KRL, principals)."
    RESTORE_BIN=0
    RESTORE_UCA=0
    rm -f "$BIN.prev"
    commit_secret
  }

  # ---- host certificate ---------------------------------------------------------------------
  # host_key_type: the key type of $HOST_KEY ("ecdsa-sha2-nistp256" for P-256), empty when unreadable.
  host_key_type() {
    ssh-keygen -y -P '' -f "$HOST_KEY" 2>/dev/null | awk 'NR == 1 { print $1 }' || true
  }

  # check_host_key: read-only decisions, run before anything is installed. (1) An existing host key
  # that is not P-256 stops the run (the CA certifies only ecdsa-sha2-nistp256; the installer never
  # overwrites a host key). (2) A HostCertificate that someone else already configured is left alone.
  # (3) Whether a HostKey line is needed: a HostKey line turns sshd's default key list OFF, so it is
  # only added when explicit HostKey lines exist and none of them is the ECDSA key. Needs the text
  # scan of check_existing_sshd (HOSTKEYS_TXT/HOSTCERT_TXT; our own drop-in/block is skipped by it).
  check_host_key() {
    HC_STATE=off HC_FOREIGN='' HK_LINE=0
    [ "$HOST_CERT" = 1 ] || return 0
    HC_STATE=pending
    if [ -e "$HOST_KEY" ]; then
      local kt
      kt=$(host_key_type)
      case $kt in
        ecdsa-sha2-nistp256) ;;
        '') soft_fail "Không đọc được khóa host $HOST_KEY (hỏng, hoặc có passphrase). Installer không bao giờ ghi đè khóa host." "kiểm tra $HOST_KEY, hoặc chạy lại với SSHTRUST_HOST_CERT=0 (không cấp host certificate; app iOS sẽ không kết nối được)" ;;
        *) soft_fail "Khóa host $HOST_KEY là '$kt', không phải ECDSA P-256 (ecdsa-sha2-nistp256): CA chỉ chứng nhận P-256 và app iOS chỉ tin máy chủ trình chứng chỉ P-256. Installer không bao giờ ghi đè khóa host có sẵn. Hoặc chạy lại với SSHTRUST_HOST_CERT=0 (không cấp host certificate), hoặc tự thay khóa này bằng P-256 sau khi sao lưu khóa cũ (máy khách đã lưu khóa cũ sẽ báo đổi khóa host): ssh-keygen -q -t ecdsa -b 256 -N '' -f $HOST_KEY" "chạy lại với SSHTRUST_HOST_CERT=0, hoặc đổi khóa host sang P-256 như hướng dẫn ở trên" ;;
      esac
    fi
    local v hk_explicit=0 hk_ecdsa=0
    while IFS= read -r v; do
      [ -n "$v" ] || continue
      [ "$v" = "$HOST_CERT_FILE" ] || HC_FOREIGN="$HC_FOREIGN $v"
    done <<<"$HOSTCERT_TXT"
    while IFS= read -r v; do
      [ -n "$v" ] || continue
      hk_explicit=1
      if [ "$v" = "$HOST_KEY" ]; then hk_ecdsa=1; fi
    done <<<"$HOSTKEYS_TXT"
    if [ "$hk_explicit" = 1 ] && [ "$hk_ecdsa" = 0 ] && [ -z "$SCAN_INCOMPLETE" ]; then HK_LINE=1; fi
    if [ -n "$HC_FOREIGN" ]; then HC_STATE=foreign; fi
    return 0
  }

  cert_fingerprint() { # sha256 of the certificate file, empty when absent
    if [ -f "$HOST_CERT_FILE" ]; then sha256_of "$HOST_CERT_FILE"; fi
  }

  # obtain_host_cert: make sure the ECDSA host key exists, then ask the CA for the certificate once
  # (node -once with SSHTRUST_HOST_CERT=1). Best effort: a refusal (403: hostname not allowed), an
  # unreachable CA or a failing sshd -t never fail the install; they only leave HostCertificate out
  # of sshd (HOST_CERT_OK stays 0) and print what the admin must do. The node is told not to reload
  # sshd (RELOAD_CMD=none): the installer reloads it itself once the sshd config is written.
  obtain_host_cert() {
    [ "$HOST_CERT" = 1 ] || return 0
    step "Cấp host certificate (app iOS cần)"
    HOST_CERT_OK=0
    if [ "$HC_STATE" = foreign ]; then
      warn "sshd đã có HostCertificate khác:$HC_FOREIGN. Bỏ qua host certificate của sshtrust (hai chứng chỉ cho một khóa host làm sshd không đoán được). Gộp tay hoặc xóa dòng đó rồi chạy lại nếu muốn dùng chứng chỉ của sshtrust."
      HC_DETAIL="sshd đã có HostCertificate khác:$HC_FOREIGN"
      return 0
    fi
    if [ "$DRY" = 1 ]; then
      plan "bảo đảm có khóa host ECDSA P-256 $HOST_KEY (chưa có thì ssh-keygen -q -t ecdsa -b 256 -N ''; không bao giờ ghi đè khóa có sẵn)"
      plan "$BIN -once với SSHTRUST_HOST_CERT=1 (tên host: ${HOST_NAMES:-hostname của server trong CA, CA cũ không trả thì $(uname -n)}) để xin chứng chỉ từ CA, ghi $HOST_CERT_FILE"
      plan "chỉ khi xin được: thêm HostCertificate $HOST_CERT_FILE vào sshd$([ "$HK_LINE" = 1 ] && echo " (kèm HostKey $HOST_KEY vì sshd đang liệt kê HostKey tường minh không có khóa ECDSA)"); CA từ chối (403) thì KHÔNG bật HostCertificate, sshd giữ nguyên"
      HOST_CERT_OK=1
      HC_ENV=1
      return 0
    fi
    if [ ! -e "$HOST_KEY" ]; then
      if ! ssh-keygen -q -t ecdsa -b 256 -N '' -f "$HOST_KEY" >"$WORK/hostkey.log" 2>&1; then
        close_line; sed 's/^/    | /' "$WORK/hostkey.log" >&2 || true
        warn "Không tạo được khóa host $HOST_KEY: bỏ qua host certificate (sshd giữ nguyên)."
        HC_STATE=nokey
        HC_DETAIL="không tạo được khóa host $HOST_KEY"
        return 0
      fi
      HC_CREATED=1
      if have restorecon; then restorecon "$HOST_KEY" "$HOST_KEY.pub" >/dev/null 2>&1 || true; fi
      say "Đã tạo khóa host ECDSA P-256 $HOST_KEY (khóa host có sẵn của sshd không bị đụng tới)."
    else
      say "Dùng khóa host ECDSA P-256 sẵn có: $HOST_KEY"
    fi
    local before after extra=() line
    before=$(cert_fingerprint)
    while IFS= read -r line; do extra+=("$line"); done < <(host_env_lines)
    extra+=("SSHTRUST_HOST_CERT_RELOAD_CMD=none")
    # The exit status is not used: "-once" also fails for unrelated sync problems the trial run already
    # ruled out. What counts is whether the node reports a host certificate failure, and the file.
    run_node_once "$WORK/hostcert.log" "${extra[@]}" || true
    after=$(cert_fingerprint)
    local cert_txt=''
    if [ -n "$after" ]; then cert_txt=$(ssh-keygen -L -f "$HOST_CERT_FILE" 2>/dev/null || true); fi
    if [ -n "$after" ] && ! grep -q 'host certificate renewal failed' "$WORK/hostcert.log" &&
      case $cert_txt in *'host certificate'*) true ;; *) false ;; esac; then
      HOST_CERT_OK=1
      HC_STATE=ok
      HC_ENV=1
      if [ "$before" != "$after" ]; then HC_CHANGED=1; fi
      HC_DETAIL=$(printf '%s\n' "$cert_txt" | awk '/^ *Valid:/ { sub(/^ *Valid: */, ""); v = $0 } /^ *Principals:/ { p = 1; next } p && /^ *[A-Z][A-Za-z ]*:/ { p = 0 } p { gsub(/ /, ""); if ($0 != "") pr = pr (pr ? "," : "") $0 } END { printf "%s; tên host: %s", v, pr }')
      say "Có host certificate $HOST_CERT_FILE ($HC_DETAIL)."
      if [ -z "$HOST_CA_PINS" ]; then
        warn "Host CA CHƯA ghim: node chấp nhận chứng chỉ ký bởi bất kỳ khóa nào CA dùng. Ghim bằng SSHTRUST_HOST_CA_FINGERPRINT=SHA256:... (ssh-keygen -l -f host_ca.pub) rồi chạy lại."
      fi
      return 0
    fi
    # Not obtained: sshd stays as it is (no HostCertificate), the install goes on.
    # The names the node really asked for (it logs them), else what the installer knows.
    local names
    names=$(sed -n 's/.*"msg":"requesting host certificate".*"hostnames":\[\([^]]*\)\].*/\1/p' "$WORK/hostcert.log" | tail -n 1 | tr -d '"')
    names=${names:-${HOST_NAMES:-$(uname -n)}}
    names=${names,,}
    if grep -q 'CA answered 403' "$WORK/hostcert.log"; then
      HC_STATE=denied
      HC_DETAIL="CA từ chối cấp host certificate (403)"
      warn "CA TỪ CHỐI cấp host certificate cho '$names' (HTTP 403). Cài đặt vẫn tiếp tục và sshd KHÔNG bị bật HostCertificate (đăng nhập bằng chứng chỉ người dùng vẫn bình thường), nhưng app iOS chỉ kết nối tới máy trình chứng chỉ host P-256 nên sẽ báo \"máy chủ không có chứng chỉ host P-256\" tới khi xử lý xong."
      close_line; grep 'host certificate renewal failed' "$WORK/hostcert.log" | tail -n 1 | sed 's/^/    | /' >&2 || true
      printf '    CA chỉ cấp cho máy này ĐÚNG hostname của server trong registry của CA, nên kiểm tra theo thứ tự:\n      1. Trong admin portal, server của máy này (%s) có node_client = %s và hostname BẰNG tên máy này xin (%s) — tên dùng để ssh tới. Sửa hostname trong portal có hiệu lực ngay, không cần khởi động lại CA.\n      2. Hostname đó khớp một mẫu hostname được phép của CA (cấu hình MỘT LẦN cho mọi server, ví dụ *.prod.evg.internal): thêm mẫu trong admin portal (mục hostname được phép), có hiệu lực ngay, không cần khởi động lại CA; hoặc thêm vào policy.host_allow của YAML CA (chỉ đổi YAML mới cần khởi động lại CA).\n      3. Hoặc chạy lại installer với SSHTRUST_HOST_NAMES=<hostname của server trong CA> nếu tên máy này xin khác tên đó (chỉ một tên, không alias).\n    CA cũ (chưa có host_allow) dùng mục policy.hosts trong cấu hình CA, rồi khởi động lại CA:\n      policy:\n        hosts:\n          - client: %s\n            subject: "<sub của service account %s>"   # khuyến nghị\n            hostnames: ["%s"]\n    Xong chạy lại installer (cài lại an toàn).\n' "${SERVER:-<tên server>}" "$CLIENT_ID" "$names" "$CLIENT_ID" "$CLIENT_ID" "${names//,/\", \"}" >&2
    else
      HC_STATE=failed
      HC_DETAIL="không xin được host certificate"
      warn "Không xin được host certificate từ CA (không phải lỗi 403). Cài đặt vẫn tiếp tục, sshd KHÔNG bị bật HostCertificate. Log của node:"
      close_line; grep -E 'host certificate|"level":"ERROR"' "$WORK/hostcert.log" | tail -n 5 | sed 's/^/    | /' >&2 || true
      printf '    Sửa nguyên nhân (CA, mạng, tên host, khóa host) rồi chạy lại installer; xem deploy/README-node.md, mục "Host certificate".\n' >&2
    fi
    HOST_CERT_OK=0
    return 0
  }

  # The three directives the drop-in sets, and the value each must have.
  expect_of() {
    case $1 in
      trustedusercakeys) printf '%s' "$ETC_SSHTRUST/user_ca.pub" ;;
      authorizedprincipalsfile) printf '%s' "$ETC_SSHTRUST/principals/%u" ;;
      revokedkeys) printf '%s' "$ETC_SSHTRUST/revoked.krl" ;;
    esac
  }
  # read_sshd_effective: sets EFF (caller's local) from 'sshd -T' and 'sshd -T -C' for a sample
  # connection. Fails when sshd -T cannot run (no host keys, not root...).
  read_sshd_effective() {
    local a b
    a=$("$SSHD_BIN" -T 2>/dev/null) || return 1
    b=$("$SSHD_BIN" -T -C user=root,host=sshtrust.invalid,addr=127.0.0.1 2>/dev/null) || b=''
    EFF=$(printf '%s\n%s\n' "$a" "$b")
  }
  eff_values() { # <directive> <sshd -T text>: distinct effective values, one per line ("none" = unset)
    awk -v d="$1" 'tolower($1) == d { $1 = ""; sub(/^ /, ""); print }' <<<"$2" | sort -u
  }

  # split_quoted <string>: fill SPLIT_OUT with the arguments of an sshd_config line the way sshd
  # does (whitespace separated, double quotes group). Returns 1 when a quote is left open.
  split_quoted() {
    SPLIT_OUT=()
    local str=$1 cur='' inq=0 has=0 c i
    for ((i = 0; i < ${#str}; i++)); do
      c=${str:i:1}
      if [ "$inq" = 1 ]; then
        if [ "$c" = '"' ]; then inq=0; else cur+=$c; fi
      else
        case $c in
          '"') inq=1; has=1 ;;
          ' ' | $'\t') if [ "$has" = 1 ]; then SPLIT_OUT+=("$cur"); cur=''; has=0; fi ;;
          *) cur+=$c; has=1 ;;
        esac
      fi
    done
    if [ "$has" = 1 ]; then SPLIT_OUT+=("$cur"); fi
    [ "$inq" = 0 ]
  }
  # expand_glob <pattern>: existing regular files matching, one per line (spaces in names are kept).
  expand_glob() {
    local IFS=$'\n' p
    for p in $1; do
      if [ -f "$p" ]; then printf '%s\n' "$p"; fi
    done
  }

  # scan_sshd_file <file> <depth>: read sshd_config TEXT in the order sshd reads it (following
  # Include; sshd -T cannot show Match scopes). From the first Match line on, any line of the three
  # directives (any value, "none" too) is a hit: "<file>:<line>: <text>" appended to HITS_TXT. Every
  # Match line goes to MATCH_TXT as "<file>:<line>|<criteria>". Conservative: the Match state is
  # not reset at the end of an included file. Our own drop-in is skipped (it is rewritten anyway).
  # sshd accepts double quotes in keywords ("Match", Revoked"Keys") and values (Match User "deploy"),
  # so quotes are removed from the keyword before comparing. Anything that cannot be followed
  # (Include nesting deeper than sshd's 16, an unbalanced quote in an Include) goes to
  # SCAN_INCOMPLETE, which the caller treats as a blocking finding: a scan that did not cover the
  # whole configuration proves nothing.
  scan_sshd_file() {
    local f=$1 depth=$2 line n=0 key rest lk g p hv inblock=0
    if [ "$depth" -gt 16 ]; then
      SCAN_INCOMPLETE+="$f: Include lồng quá 16 tầng (giới hạn của sshd), không quét tiếp"$'\n'
      return 0
    fi
    [ -r "$f" ] || return 0
    while IFS= read -r line || [ -n "$line" ]; do
      n=$((n + 1))
      line=${line%$'\r'}
      line=${line#"${line%%[![:space:]]*}"}
      # Our own inline block (sshd without Include) is skipped like our drop-in: it is rewritten anyway.
      case $line in
        '# BEGIN sshtrust') inblock=1; continue ;;
        '# END sshtrust') inblock=0; continue ;;
      esac
      [ "$inblock" = 0 ] || continue
      case $line in '' | '#'*) continue ;; esac
      key=${line%%[[:space:]=]*}
      rest=${line#"$key"}
      rest=${rest#"${rest%%[![:space:]=]*}"}
      lk=${key//\"/}
      lk=${lk,,}
      case $lk in
        match)
          MATCH_SEEN=1
          MATCH_TXT+="$f:$n|${rest//\"/}"$'\n'
          ;;
        include)
          if ! split_quoted "$rest"; then
            SCAN_INCOMPLETE+="$f:$n: dòng Include có dấu nháy không cân: $line"$'\n'
          fi
          for g in ${SPLIT_OUT[@]+"${SPLIT_OUT[@]}"}; do
            case $g in /*) ;; *) g=/etc/ssh/$g ;; esac
            while IFS= read -r p; do
              [ -n "$p" ] || continue
              [ "$p" = "$SSHD_DROPIN" ] && continue
              scan_sshd_file "$p" $((depth + 1))
            done < <(expand_glob "$g")
          done
          ;;
        revokedkeys | trustedusercakeys | authorizedprincipalsfile)
          if [ "$MATCH_SEEN" = 1 ]; then HITS_TXT+="$f:$n: $line"$'\n'; fi
          ;;
        hostkey | hostcertificate)
          # Not allowed inside Match (sshd rejects it), so no Match handling; only what is listed
          # globally matters (see check_host_key). Value = first word, quotes removed.
          hv=${rest//\"/}
          read -r hv _ <<<"$hv" || true
          if [ "$lk" = hostkey ]; then HOSTKEYS_TXT+="$hv"$'\n'; else HOSTCERT_TXT+="$hv"$'\n'; fi
          ;;
      esac
    done <"$f"
  }
  scan_sshd_config() {
    MATCH_SEEN=0 HITS_TXT='' MATCH_TXT='' SCAN_INCOMPLETE='' HOSTKEYS_TXT='' HOSTCERT_TXT=''
    scan_sshd_file "$SSHD_CONFIG" 0
  }

  # match_ctx <criteria of one Match line>: print a "sshd -T -C" spec that satisfies it. Returns 1
  # when the criteria could not be fully reproduced (Group, negation, unknown keyword...).
  match_ctx() {
    local -a w
    local i=0 k v user=root host=sshtrust.invalid addr=127.0.0.1 laddr='' lport='' partial=0
    set -f
    w=($1)
    set +f
    while [ "$i" -lt "${#w[@]}" ]; do
      k=${w[$i]}
      k=${k//\"/}
      k=${k,,}
      v=${w[$((i + 1))]:-}
      v=${v//\"/}
      case $k in
        all) i=$((i + 1)); continue ;;
        user | address | host | localaddress | localport | group | rdomain) ;;
        *) partial=1; i=$((i + 1)); continue ;;
      esac
      v=${v%%,*}
      case $v in '' | '!'*) partial=1; i=$((i + 2)); continue ;; esac
      case $k in
        user) user=${v//[\*\?]/a} ;;
        host) host=${v//[\*\?]/a} ;;
        address) v=${v//[\*\?]/1}; addr=${v%%/*} ;;
        localaddress) v=${v//[\*\?]/1}; laddr=${v%%/*} ;;
        localport) lport=${v//[\*\?]/1} ;;
        *) partial=1 ;;
      esac
      i=$((i + 2))
    done
    printf 'user=%s,host=%s,addr=%s%s%s' "$user" "$host" "$addr" "${laddr:+,laddr=$laddr}" "${lport:+,lport=$lport}"
    return "$partial"
  }

  # L-3: sshd can get -o/-f from outside the config file (ExecStart, an EnvironmentFile such as
  # /etc/default/ssh SSHD_OPTS or /etc/sysconfig/sshd OPTIONS). Command-line -o beats every config
  # file, and 'sshd -T' (run without those options) does not show it. Read the unit's start command
  # and its environment files. -o naming one of the three directives, or -f pointing at another
  # config file, is a blocking finding (counts into the caller's `conflicts`); any other -o only warns.
  check_sshd_cmdline_options() {
    have systemctl || return 0
    local show text='' ef envf tok expect_f=0 has_o=0 has_f=0 fpath='' low
    show=$(systemctl show -p ExecStart -p EnvironmentFiles -p Environment "$SSHD_UNIT" 2>/dev/null) || return 0
    [ -n "$show" ] || return 0
    text=$(printf '%s\n' "$show" | sed -n -E 's/^ExecStart=.*argv\[\]=([^;]*) ;.*/\1/p; s/^Environment=(.*)/\1/p')
    while IFS= read -r ef; do
      envf=${ef#EnvironmentFiles=}
      envf=${envf%% *}
      [ -n "$envf" ] || continue
      envf=${envf#-}
      if [ -r "$envf" ]; then text="$text $(grep -v '^[[:space:]]*#' "$envf" 2>/dev/null | tr '\n' ' ')"; fi
    done < <(printf '%s\n' "$show" | grep '^EnvironmentFiles=' || true)
    text=${text//[\"\']/ }
    set -f
    for tok in $text; do
      if [ "$expect_f" = 1 ]; then fpath=$tok; expect_f=0; continue; fi
      case $tok in
        -f) has_f=1; expect_f=1 ;;
        -f?*) has_f=1; fpath=${tok#-f} ;;
        -o | -o?*) has_o=1 ;;
      esac
    done
    set +f
    low=${text,,}
    if [ "$has_o" = 1 ]; then
      case $low in
        *revokedkeys* | *trustedusercakeys* | *authorizedprincipalsfile*)
          conflicts=$((conflicts + 1))
          warn "Unit $SSHD_UNIT khởi động sshd với -o đặt RevokedKeys/TrustedUserCAKeys/AuthorizedPrincipalsFile (ExecStart hoặc EnvironmentFile như /etc/default/ssh, /etc/sysconfig/sshd). Tùy chọn dòng lệnh THẮNG mọi file cấu hình, nên drop-in sshtrust sẽ không có tác dụng (KRL có thể bị vô hiệu). Xóa -o đó (hoặc chuyển vào cấu hình) rồi chạy lại."
          ;;
        *)
          warn "Unit $SSHD_UNIT khởi động sshd với tùy chọn -o ngoài file cấu hình (ExecStart/EnvironmentFile). 'sshd -T' không thấy chúng; hãy tự kiểm chúng không đụng tới RevokedKeys/TrustedUserCAKeys/AuthorizedPrincipalsFile."
          ;;
      esac
    fi
    if [ "$has_f" = 1 ] && [ "$fpath" != "$SSHD_CONFIG" ]; then
      conflicts=$((conflicts + 1))
      warn "Unit $SSHD_UNIT khởi động sshd với -f ${fpath:-?}: sshd KHÔNG đọc $SSHD_CONFIG nên drop-in sshtrust và mọi kiểm tra ở đây đều áp lên sai file. Sửa unit/EnvironmentFile hoặc cài tay."
    fi
  }

  needs_include() { ! grep -Eiq '^[[:space:]]*Include[[:space:]].*sshd_config\.d' "$SSHD_CONFIG"; }

  # M1: sshd keeps the FIRST value of these single-valued directives and our drop-in is read first
  # (00-), so it would silently displace an existing RevokedKeys/TrustedUserCAKeys/
  # AuthorizedPrincipalsFile; and a Match block can set them again for some connections, winning over
  # the drop-in there. Look BEFORE changing anything.
  check_existing_sshd() {
    step "Kiểm tra thiết lập sshd sẵn có"
    local EFF='' d want v conflicts=0
    # A damaged inline block (see configure_sshd) is found now, while nothing has been installed.
    if [ "$(block_state)" = bad ]; then
      die "Khối '# BEGIN sshtrust' ... '# END sshtrust' trong $SSHD_CONFIG bị hỏng (thiếu/thừa dòng đánh dấu hoặc lặp). Dừng, chưa thay đổi gì; không tự sửa để khỏi xóa nhầm cấu hình của bạn." "sửa tay (giữ đúng một cặp BEGIN/END hoặc xóa cả khối) trong $SSHD_CONFIG rồi chạy lại"
    fi
    if read_sshd_effective; then
      HK_BEFORE=$(eff_values hostkey "$EFF")
      for d in revokedkeys trustedusercakeys authorizedprincipalsfile; do
        want=$(expect_of "$d")
        while IFS= read -r v; do
          if [ -z "$v" ] || [ "$v" = none ] || [ "$v" = "$want" ]; then continue; fi
          conflicts=$((conflicts + 1))
          warn "sshd đã đặt sẵn $d = $v (sshtrust cần $d = $want)."
          case $d in
            revokedkeys) printf '    sshd chỉ nhận MỘT file RevokedKeys. Nếu bỏ KRL này, các khóa/chứng chỉ đã thu hồi trong đó dùng lại được. Hãy đưa các mục thu hồi đó vào KRL do CA quản lý (nhờ admin CA) hoặc gộp tay KRL (ssh-keygen -k -u) trước; node ghi đè %s mỗi phút nên không gộp được vào file đó.\n' "$want" >&2 ;;
            trustedusercakeys) printf '    sshd chỉ nhận MỘT file TrustedUserCAKeys. Nếu thay, người dùng của CA hiện tại bị khóa ngoài. Hãy chuyển họ sang CA của sshtrust trước, hoặc không dùng installer này.\n' >&2 ;;
            authorizedprincipalsfile) printf '    Đổi AuthorizedPrincipalsFile làm tài khoản dùng file principals riêng mất cách đăng nhập hiện tại.\n' >&2 ;;
          esac
        done < <(eff_values "$d" "$EFF")
      done
    else
      warn "Không chạy được 'sshd -T' (thiếu host key, không phải root?): bỏ qua kiểm tra giá trị hiệu lực; vẫn quét văn bản sshd_config bên dưới."
    fi

    # Text scan: Match scopes are invisible to 'sshd -T' (it prints one connection's view).
    scan_sshd_config
    if [ -n "$HITS_TXT" ]; then
      conflicts=$((conflicts + 1))
      warn "Khối 'Match' trong cấu hình sshd đặt RevokedKeys/TrustedUserCAKeys/AuthorizedPrincipalsFile (kể cả giá trị 'none'). Trong khối Match giá trị đó THẮNG drop-in toàn cục của sshtrust với các kết nối khớp Match:"
      printf '%s' "$HITS_TXT" | sed 's/^/    | /' >&2
      printf '    Hậu quả: KRL của sshtrust có thể bị vô hiệu (khóa đã thu hồi dùng lại được), User CA bị thay, hoặc principals bị bỏ qua (cert chỉ cần khớp tên user, không qua grant). Cách xử lý: xóa 3 chỉ thị đó khỏi khối Match (hoặc đặt chúng ngoài Match, trước mọi Match) rồi chạy lại.\n' >&2
    fi
    if [ -n "$SCAN_INCOMPLETE" ]; then
      conflicts=$((conflicts + 1))
      warn "Không quét hết được cấu hình sshd, nên không chứng minh được là không có khối Match ghi đè RevokedKeys/TrustedUserCAKeys/AuthorizedPrincipalsFile:"
      printf '%s' "$SCAN_INCOMPLETE" | sed 's/^/    | /' >&2
      printf '    Rút gọn/sửa các dòng Include đó (sshd cho tối đa 16 tầng) rồi chạy lại.\n' >&2
    fi
    check_sshd_cmdline_options
    # A sshd_config without the Include would start reading stale files in sshd_config.d once we add it.
    if needs_include && [ "$INLINE" != 1 ]; then
      local stale='' pth
      for pth in "$SSHD_DROPIN_DIR"/*.conf; do
        if [ -f "$pth" ] && [ "$pth" != "$SSHD_DROPIN" ]; then stale="$stale $pth"; fi
      done
      if [ -n "$stale" ]; then
        conflicts=$((conflicts + 1))
        warn "$SSHD_CONFIG chưa có Include cho sshd_config.d nhưng thư mục đó đã có file:$stale"
        printf '    Chèn Include sẽ khiến các file này bắt đầu có hiệu lực (và thắng sshd_config chính, vì sshd lấy giá trị đầu tiên). Xem/xóa chúng, hoặc tự thêm Include đúng chỗ rồi chạy lại.\n' >&2
      fi
    fi

    if [ "$conflicts" = 0 ]; then
      say "Không có thiết lập xung đột."
    elif [ "$FORCE" = 1 ]; then
      warn "SSHTRUST_FORCE=1: tiếp tục dù có xung đột. Drop-in $SSHD_DROPIN được đọc ĐẦU TIÊN nên sẽ ĐÈ lên các giá trị toàn cục trên; nhưng khối Match (nếu có, xem trên) vẫn GHI ĐÈ drop-in với kết nối khớp Match: KRL/CA/principals của sshtrust không áp dụng cho các kết nối đó. Những gì cấu hình cũ phụ thuộc vào có thể ngừng hoạt động."
    else
      soft_fail "Dừng, chưa thay đổi gì. Xử lý các xung đột trên rồi chạy lại; hoặc chạy lại với SSHTRUST_FORCE=1 nếu chấp nhận." "xử lý xung đột sshd nêu ở trên (hoặc SSHTRUST_FORCE=1 nếu chấp nhận rủi ro) rồi chạy lại"
    fi
  }

  rollback_sshd() { # <had_dropin> <config_changed>: put the drop-in and sshd_config back as they were
    if [ "$1" = 1 ]; then put_file "$WORK/dropin.bak" "$SSHD_DROPIN" 0644; else rm -f "$SSHD_DROPIN"; fi
    if [ "$2" = 1 ]; then put_file "$WORK/sshd_config.orig" "$SSHD_CONFIG" "$(stat -c %a "$SSHD_CONFIG")"; fi
    SSHD_CHANGED=0
  }

  # The directives sshtrust needs; shared by the drop-in file and the inline block.
  sshd_directives() {
    cat <<'EOF'
TrustedUserCAKeys /etc/ssh/sshtrust/user_ca.pub
AuthorizedPrincipalsFile /etc/ssh/sshtrust/principals/%u
RevokedKeys /etc/ssh/sshtrust/revoked.krl
PubkeyAuthentication yes
LogLevel VERBOSE
# ~/.ssh/rc runs before a forced command (workload access): off.
PermitUserRC no
EOF
    if [ "$HC_DIRECTIVES" = 1 ]; then
      printf '%s\n' "# Host certificate (P-256) issued by the CA; sshtrust-node renews it and reloads sshd."
      if [ "$HK_LINE" = 1 ]; then printf 'HostKey %s\n' "$HOST_KEY"; fi
      printf 'HostCertificate %s\n' "$HOST_CERT_FILE"
    fi
    if [ "$HARDEN" = 1 ]; then
      cat <<'EOF'
# SSHTRUST_HARDEN=1: certificate-only logins. Password and authorized_keys logins are disabled.
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthorizedKeysFile none
EOF
    fi
  }
  sshd_dropin_content() {
    printf '%s\n' "# Managed by the sshtrust installer (install-node.sh); re-running it overwrites this file." \
      "# The 00- prefix matters: sshd keeps the FIRST value of a single-valued directive."
    sshd_directives
  }
  # Inline mode (sshd without Include support): the same directives as a marked block at the very
  # top of sshd_config, i.e. before every Match.
  sshd_inline_block() {
    printf '%s\n' '# BEGIN sshtrust' \
      "# Managed by the sshtrust installer (install-node.sh); re-running it rewrites this block, --uninstall removes it." \
      "# Placed first on purpose: sshd keeps the FIRST value of a single-valued directive, and this sshd has no Include."
    sshd_directives
    printf '%s\n' '# END sshtrust'
  }
  # block_state: none (no block) | ok (exactly one well-formed block) | bad (unbalanced/repeated markers).
  block_state() {
    [ -f "$SSHD_CONFIG" ] || { echo none; return 0; }
    awk 'BEGIN { st = "none" }
      /^# BEGIN sshtrust$/ { if (st == "none") st = "open"; else st = "bad"; next }
      /^# END sshtrust$/ { if (st == "open") st = "closed"; else st = "bad"; next }
      END { if (st == "closed") print "ok"; else if (st == "none") print "none"; else print "bad" }' "$SSHD_CONFIG"
  }
  # strip_block <file>: the file without the marked block (only call when block_state is ok).
  strip_block() {
    awk '/^# BEGIN sshtrust$/ { skip = 1; next } /^# END sshtrust$/ { skip = 0; next } !skip { print }' "$1"
  }

  configure_sshd() {
    step "Cấu hình sshd"
    if [ "$HARDEN" = 1 ]; then
      warn "SSHTRUST_HARDEN=1: sshd sẽ TẮT đăng nhập bằng mật khẩu và authorized_keys. Nếu chứng chỉ/principals chưa hoạt động bạn sẽ bị khóa ngoài."
      warn "Giữ nguyên phiên SSH đang mở và thử đăng nhập bằng chứng chỉ ở phiên mới TRƯỚC khi đóng phiên này."
    fi
    local need_include=0 bstate target=$SSHD_DROPIN
    HC_DIRECTIVES=$HOST_CERT_OK
    if needs_include; then need_include=1; fi
    if [ "$INLINE" = 1 ]; then target="khối '# BEGIN sshtrust' trong $SSHD_CONFIG"; fi
    target_desc=$target
    bstate=$(block_state)
    [ "$bstate" != bad ] || die "Khối '# BEGIN sshtrust' ... '# END sshtrust' trong $SSHD_CONFIG bị hỏng (thiếu/thừa dòng đánh dấu hoặc lặp). Không tự sửa để khỏi xóa nhầm cấu hình của bạn." "sửa tay (giữ đúng một cặp BEGIN/END hoặc xóa cả khối) trong $SSHD_CONFIG rồi chạy lại"
    if [ "$DRY" = 1 ]; then
      if [ "$INLINE" = 1 ]; then
        plan "sshd không hiểu Include: sao lưu $SSHD_CONFIG -> $SSHD_BAK và chèn khối sau ở ĐẦU file (trước mọi Match); không ghi $SSHD_DROPIN:"
        sshd_inline_block | sed 's/^/        /'
      else
        if [ "$need_include" = 1 ]; then plan "sao lưu $SSHD_CONFIG -> $SSHD_BAK và chèn '$SSHD_INCLUDE_LINE' ở ĐẦU file (Include phải đứng trước mọi Match)"; fi
        plan "ghi $SSHD_DROPIN (0644):"
        sshd_dropin_content | sed 's/^/        /'
      fi
      plan "sshd -t; nếu lỗi thì khôi phục và dừng"
      return 0
    fi

    HC_RETRY=0
    apply_sshd_config
    if [ "$HC_RETRY" = 1 ]; then
      # The host certificate directives were rolled back with everything else (see apply_sshd_config):
      # write the config again without them. The certificate is optional, the rest must still happen.
      HC_RETRY=0 HC_DIRECTIVES=0 HOST_CERT_OK=0 HC_STATE=failed
      # The node service was told to renew the certificate (SSHTRUST_HOST_CERT=1) before sshd was
      # configured; without HostCertificate in sshd that would be pointless, so take it out again.
      drop_host_env_from_service
      apply_sshd_config
    fi
  }

  # drop_host_env_from_service: rewrite the service's 10-config.conf without the host certificate
  # variables and restart the node so the running process stops asking for certificates.
  drop_host_env_from_service() {
    HC_ENV=0
    write_unit_dropin
    if [ "$LAST_CHANGED" = 1 ]; then
      systemctl daemon-reload
      systemctl restart sshtrust-node || warn "Không restart được sshtrust-node sau khi gỡ SSHTRUST_HOST_CERT khỏi cấu hình dịch vụ; chạy tay: systemctl restart sshtrust-node"
    fi
  }

  # apply_sshd_config: write the drop-in / inline block (and the Include line when needed), then verify
  # with sshd -t and sshd -T and roll back on any problem. Uses need_include, bstate and target of
  # configure_sshd (bash dynamic scope). With HC_DIRECTIVES=1 and a problem that only concerns the host
  # certificate directives it rolls back, sets HC_RETRY=1 and returns 0 (the caller applies again without them).
  apply_sshd_config() {
    local new=$WORK/dropin.conf had_dropin=0 had_include_change=0
    sshd_dropin_content >"$new"
    if [ "$INLINE" != 1 ]; then install -d -m 0755 -o 0 -g 0 "$SSHD_DROPIN_DIR"; fi
    if [ -f "$SSHD_DROPIN" ]; then
      cp -p "$SSHD_DROPIN" "$WORK/dropin.bak"
      had_dropin=1
    fi
    cp -p "$SSHD_CONFIG" "$WORK/sshd_config.orig"

    # Desired sshd_config: the original without an old inline block, plus (as needed) the Include line
    # or the inline block at the top. Rewritten only when that differs from what is there.
    local base=$WORK/sshd_config.base want=$WORK/sshd_config.new
    if [ "$bstate" = ok ]; then strip_block "$WORK/sshd_config.orig" >"$base"; else cp "$WORK/sshd_config.orig" "$base"; fi
    if [ "$INLINE" = 1 ]; then
      { sshd_inline_block; cat "$base"; } >"$want"
    elif [ "$need_include" = 1 ]; then
      { printf '%s\n' "# Added by the sshtrust installer: Include must precede every Match block." "$SSHD_INCLUDE_LINE"; cat "$base"; } >"$want"
    else
      cp "$base" "$want"
    fi
    SSHD_CHANGED=0
    if ! cmp -s "$want" "$SSHD_CONFIG"; then
      if [ "$INLINE" = 1 ]; then
        say "sshd không hiểu Include: sao lưu và chèn khối '# BEGIN sshtrust' ở đầu $SSHD_CONFIG."
      elif [ "$need_include" = 1 ]; then
        say "$SSHD_CONFIG chưa có Include cho sshd_config.d: sao lưu và chèn ở đầu file."
      fi
      if [ ! -e "$SSHD_BAK" ]; then cp -p "$SSHD_CONFIG" "$SSHD_BAK"; fi
      put_file "$want" "$SSHD_CONFIG" "$(stat -c %a "$SSHD_CONFIG")"
      had_include_change=1
      SSHD_CHANGED=1
    fi
    if [ "$INLINE" != 1 ]; then
      put_file "$new" "$SSHD_DROPIN" 0644
      if [ "$LAST_CHANGED" = 1 ]; then SSHD_CHANGED=1; fi
    fi

    # A renewed certificate file only reaches sshd through a reload, even when sshd_config did not change.
    if [ "$HC_DIRECTIVES" = 1 ] && [ "$HC_CHANGED" = 1 ]; then SSHD_CHANGED=1; fi

    if ! "$SSHD_BIN" -t 2>"$WORK/sshd-t.log"; then
      close_line; sed 's/^/    | /' "$WORK/sshd-t.log" >&2 || true
      rollback_sshd "$had_dropin" "$had_include_change"
      if [ "$HC_DIRECTIVES" = 1 ]; then
        # Maybe it is the host certificate directives (a broken certificate file, an sshd quirk). Do not
        # fail the whole install for an optional feature: the caller writes the config again without
        # them; if sshd -t still fails then, the die below fires as before.
        warn "'sshd -t' báo lỗi khi có HostCertificate (xem ở trên). Đã khôi phục cấu hình sshd và cài tiếp KHÔNG có HostCertificate/HostKey; chạy lại sau khi xem 'sshd -t' và file $HOST_CERT_FILE, hoặc SSHTRUST_HOST_CERT=0."
        HC_DETAIL="sshd -t báo lỗi khi bật HostCertificate"
        HC_RETRY=1
        return 0
      fi
      die "'sshd -t' báo lỗi (xem ở trên); đã khôi phục cấu hình sshd như cũ, sshd không bị reload. Nguyên nhân thường gặp: cấu hình sshd sẵn có đã lỗi (chạy 'sshd -t' để xem)." "sửa lỗi cấu hình sshd nêu ở trên rồi chạy lại (sshd chưa bị đổi, không bị reload)"
    fi
    say "Đã ghi $target; 'sshd -t' đạt."

    # sshd keeps the first value of single-valued directives: a setting earlier in sshd_config
    # (before the Include) or a Match block could still win over the drop-in. Verify the effective
    # config and roll back (not just warn) when it is not what sshtrust needs.
    local EFF='' d want vals bad_hard='' bad_soft=''
    if read_sshd_effective; then
      if [ "$HC_DIRECTIVES" = 1 ]; then
        # The certificate must be what sshd reports now, and no host key sshd offered before may be gone
        # (a stray HostKey line would switch the default keys off: clients would see a changed host key).
        local hc_eff hk_after hk_lost='' hk
        hc_eff=$(eff_values hostcertificate "$EFF")
        hk_after=$(eff_values hostkey "$EFF")
        while IFS= read -r hk; do
          [ -n "$hk" ] || continue
          printf '%s\n' "$hk_after" | grep -qxF -- "$hk" || hk_lost="$hk_lost $hk"
        done <<<"$HK_BEFORE"
        if ! printf '%s\n' "$hc_eff" | grep -qxF -- "$HOST_CERT_FILE" || [ -n "$hk_lost" ]; then
          warn "Cấu hình sshd hiệu lực không như mong đợi với host certificate (hostcertificate='$(printf '%s' "$hc_eff" | tr '\n' ' ')', khóa host mất:${hk_lost:- không}). Đã khôi phục cấu hình sshd và cài tiếp KHÔNG có HostCertificate; chạy lại sau khi xem 'sshd -T | grep -i -E \"hostkey|hostcertificate\"', hoặc SSHTRUST_HOST_CERT=0."
          HC_DETAIL="sshd -T không cho thấy HostCertificate/khóa host như mong đợi"
          rollback_sshd "$had_dropin" "$had_include_change"
          HC_RETRY=1
          return 0
        fi
        say "HostCertificate $HOST_CERT_FILE có hiệu lực (sshd -T); mọi khóa host trước đó vẫn còn."
      fi
      for d in trustedusercakeys revokedkeys authorizedprincipalsfile; do
        want=$(expect_of "$d")
        vals=$(eff_values "$d" "$EFF")
        [ "$vals" = "$want" ] && continue
        warn "Cấu hình sshd hiệu lực: $d = '$(printf '%s' "$vals" | tr '\n' ' ')', mong đợi '$want'. Có thể một thiết lập cùng tên nằm trước Include trong $SSHD_CONFIG (sshd lấy giá trị đầu tiên) hoặc trong khối Match."
        if [ "$d" = authorizedprincipalsfile ]; then bad_soft=$d; else bad_hard="$bad_hard $d"; fi
      done
      if [ -n "$bad_hard" ]; then
        rollback_sshd "$had_dropin" "$had_include_change"
        die "Cấu hình sshd hiệu lực sai cho:$bad_hard. Nếu giữ, server sẽ không nhận khóa CA/KRL của sshtrust. Đã khôi phục cấu hình sshd như cũ, sshd không bị reload. Chạy 'sshd -T | grep -i -E \"trustedusercakeys|authorizedprincipalsfile|revokedkeys\"' và xử lý thiết lập đứng trước (gộp tay vào $target), rồi chạy lại." "xử lý thiết lập sshd đứng trước (xem lệnh gợi ý ở trên) rồi chạy lại"
      fi
      if [ -n "$bad_soft" ]; then
        if [ "$FORCE" = 1 ]; then
          warn "!!! AuthorizedPrincipalsFile hiệu lực KHÁC sshtrust (SSHTRUST_FORCE=1 nên vẫn tiếp tục): principals do node đồng bộ có thể KHÔNG được dùng, cấp quyền ở CA sẽ không có tác dụng với tài khoản/Match bị ảnh hưởng. !!!"
        else
          rollback_sshd "$had_dropin" "$had_include_change"
          die "AuthorizedPrincipalsFile hiệu lực khác sshtrust (xem trên): grant ở CA sẽ không áp xuống server. Đã khôi phục cấu hình sshd như cũ, sshd không bị reload. Xử lý thiết lập đứng trước rồi chạy lại, hoặc SSHTRUST_FORCE=1 để tiếp tục kèm cảnh báo." "xử lý AuthorizedPrincipalsFile đứng trước (hoặc SSHTRUST_FORCE=1) rồi chạy lại"
        fi
      fi
      if [ -z "$bad_hard$bad_soft" ]; then CHK_CA=ok; say "Cấu hình hiệu lực (sshd -T, kết nối mẫu) đúng như mong đợi."; else CHK_CA=bad; fi

      # Match scopes: evaluate the effective config for a connection matching each Match line found
      # in the text (user/address/host/laddr/lport; Group and negations cannot be reproduced).
      scan_sshd_config
      local ml where crit ctx out nctx=0 partial_msg='' match_bad=''
      while IFS= read -r ml; do
        [ -n "$ml" ] || continue
        nctx=$((nctx + 1))
        if [ "$nctx" -gt 30 ]; then partial_msg="$partial_msg (còn thêm khối Match, chỉ kiểm 30 khối đầu)"; break; fi
        where=${ml%%|*}
        crit=${ml#*|}
        ctx=$(match_ctx "$crit") || partial_msg="$partial_msg $where"
        if ! out=$("$SSHD_BIN" -T -C "$ctx" 2>/dev/null); then partial_msg="$partial_msg $where"; continue; fi
        for d in trustedusercakeys revokedkeys authorizedprincipalsfile; do
          want=$(expect_of "$d")
          vals=$(eff_values "$d" "$out")
          [ "$vals" = "$want" ] || match_bad="$match_bad $where:$d='$(printf '%s' "$vals" | tr '\n' ' ')'"
        done
      done <<<"$MATCH_TXT"
      if [ -n "$match_bad" ]; then
        if [ "$FORCE" = 1 ]; then
          CHK_CA=bad
          warn "!!! SSHTRUST_FORCE=1: khối Match GHI ĐÈ drop-in sshtrust với các kết nối khớp:$match_bad. KRL/User CA/principals của sshtrust KHÔNG áp dụng cho những kết nối đó (khóa đã thu hồi có thể dùng được, grant bị bỏ qua). !!!"
        else
          rollback_sshd "$had_dropin" "$had_include_change"
          die "Khối Match ghi đè chỉ thị của sshtrust với một số kết nối:$match_bad. Đã khôi phục cấu hình sshd như cũ, sshd không bị reload. Xóa 3 chỉ thị đó khỏi khối Match rồi chạy lại." "xóa 3 chỉ thị đó khỏi khối Match trong cấu hình sshd rồi chạy lại"
        fi
      fi
      if [ -n "$SCAN_INCOMPLETE" ]; then partial_msg="$partial_msg (quét Include chưa hết)"; fi
      if [ -n "$partial_msg" ]; then
        warn "CHƯA kiểm hết khối Match (không dựng được ngữ cảnh 'sshd -T -C' đầy đủ cho:$partial_msg; ví dụ điều kiện Group hoặc phủ định). Hãy tự chạy 'sshd -T -C user=...,host=...,addr=...' cho các ngữ cảnh đó."
      fi
    else
      CHK_CA=skip
      say "Không chạy được 'sshd -T' (thiếu host key?): bỏ qua bước kiểm tra cấu hình hiệu lực."
    fi
  }

  node_unit_content() {
    # Keep in sync with deploy/sshtrust-node.service (checked by deploy/check-install.sh).
    cat <<'EOF'
[Unit]
Description=SSHTrust node agent (sync user CA, KRL, principals; ship login events)
After=network-online.target
Wants=network-online.target

[Service]
# Written by install-node.sh. Non-secret settings live in sshtrust-node.service.d/10-config.conf.
# The client secret lives in a file (root:root 0600); never put it in this unit or on a command line.
ExecStartPre=+/usr/bin/install -d -m 0755 /etc/ssh/sshtrust
ExecStartPre=+/usr/bin/install -d -m 0755 /etc/sshtrust/exec.d
ExecStart=/usr/local/bin/sshtrust-node
Restart=always
RestartSec=5
ProtectSystem=strict
ReadWritePaths=/etc/ssh/sshtrust
ReadWritePaths=/etc/sshtrust/exec.d
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true

[Install]
WantedBy=multi-user.target
EOF
  }

  # write_unit_dropin: the node's environment as a systemd drop-in (sets LAST_CHANGED via put_file).
  write_unit_dropin() {
    install -d -m 0755 -o 0 -g 0 "$UNIT_DIR"
    {
      echo "# Written by install-node.sh; re-running the installer overwrites this file. No secrets here."
      echo "[Service]"
      local line
      while IFS= read -r line; do printf 'Environment="%s"\n' "$line"; done < <(
        node_env_lines
        printf '%s\n' "SSHTRUST_SHIP_LOGINS=$SHIP" "SSHTRUST_JOURNAL_UNIT=$SSHD_UNIT"
      )
    } >"$WORK/dropin-systemd.conf"
    put_file "$WORK/dropin-systemd.conf" "$UNIT_DROPIN" 0644
  }

  install_node_service() {
    step "Cài và bật dịch vụ sshtrust-node"
    if [ "$DRY" = 1 ]; then
      plan "ghi $UNIT (0644)"
      plan "ghi $UNIT_DROPIN (0644) với:"
      { node_env_lines; printf '%s\n' "SSHTRUST_SHIP_LOGINS=$SHIP" "SSHTRUST_JOURNAL_UNIT=$SSHD_UNIT"; } | sed 's/^/        Environment=/'
      plan "systemctl daemon-reload; systemctl enable sshtrust-node; systemctl restart sshtrust-node"
      return 0
    fi
    node_unit_content >"$WORK/unit"
    put_file "$WORK/unit" "$UNIT" 0644
    write_unit_dropin
    selinux_relabel
    systemctl daemon-reload
    systemctl enable sshtrust-node >/dev/null 2>&1
    SERVICE_START=$(date '+%Y-%m-%d %H:%M:%S')
    # restart (not just start): an upgrade must pick up the new binary and configuration.
    if ! systemctl restart sshtrust-node; then
      die "Không khởi động được sshtrust-node. Xem: journalctl -u sshtrust-node -n 50 --no-pager" "xem journalctl -u sshtrust-node -n 50 --no-pager, sửa rồi chạy lại đúng lệnh cài"
    fi
    say "Đã bật và khởi động sshtrust-node."
  }

  # The node reads the secret lazily, so the unit can be "active" while every sync fails.
  # Wait a few seconds, then check the unit state and its own log for those failures.
  verify_node_service() {
    step "Kiểm tra dịch vụ sau khi khởi động"
    if [ "$DRY" = 1 ]; then plan "chờ ~5 giây rồi kiểm tra sshtrust-node active và log không có lỗi đồng bộ"; return 0; fi
    sleep 5
    local bad='' logs=''
    systemctl is-active --quiet sshtrust-node || bad="dịch vụ sshtrust-node không ở trạng thái active ($(systemctl is-active sshtrust-node 2>&1 || true))"
    if have journalctl && [ -n "$SERVICE_START" ]; then
      logs=$(journalctl -u sshtrust-node --since "$SERVICE_START" --no-pager -o cat 2>/dev/null |
        grep -E 'reading client secret file|principals sync failed|"msg":"sync failed"' | tail -n 5 || true)
      if [ -n "$logs" ]; then bad=${bad:+$bad; }"log của dịch vụ báo lỗi đồng bộ"; fi
    else
      say "Không có journald: chỉ kiểm được trạng thái active, không đọc được log lỗi của dịch vụ."
    fi
    if [ -n "$bad" ]; then
      close_line
      [ -z "$logs" ] || printf '%s\n' "$logs" | sed 's/^/    | /' >&2
      cat >&2 <<MSG

LỖI: $bad. KHÔNG coi là cài xong. Cấu hình sshd CHƯA bị đổi (bước này chạy trước khi sshd được cấu hình để sshd không tin CA khi KRL chưa được cập nhật); node và unit đã được cài.
Cách khắc phục:
  - Xem log:  journalctl -u sshtrust-node -n 50 --no-pager
  - "reading client secret file": dịch vụ không đọc được $SECRET_PATH. Kiểm tra: ls -l $SECRET_PATH (root:root 0600, không rỗng).
  - "principals sync failed": xem hướng dẫn trong README-node.md (mục Xử lý sự cố) và cấu hình server/node_client ở CA.
Sửa xong $RERUN_HINT; gỡ hẳn: --uninstall.
MSG
      fail "$bad; sshd chưa bị đổi" "xem journalctl -u sshtrust-node -n 50 --no-pager (secret/server/mạng), sửa rồi chạy lại đúng lệnh cài"
    fi
    say "sshtrust-node đang chạy, chưa thấy lỗi đồng bộ trong log."
  }

  # SELinux (Rocky/RHEL): files this installer wrote get the default label of their location, so
  # a re-label is normally a no-op; run it anyway so a file moved in from elsewhere cannot keep a
  # wrong type. A real policy denial would show up as an AVC (see post_checks).
  selinux_relabel() {
    have getenforce || return 0
    local mode p done_any=0
    mode=$(getenforce 2>/dev/null || true)
    case $mode in Enforcing | Permissive) ;; *) return 0 ;; esac
    if [ "$DRY" = 1 ]; then plan "SELinux $mode: restorecon -R cho $ETC_SSHTRUST, $SECRET_DIR, $BIN, unit, $SSHD_DROPIN_DIR"; return 0; fi
    have restorecon || { say "SELinux $mode nhưng không có restorecon: bỏ qua gắn nhãn lại."; return 0; }
    for p in "$ETC_SSHTRUST" "$SECRET_DIR" "$BIN" "$UNIT" "$UNIT_DIR" "$SSHD_DROPIN_DIR" "$SSHD_CONFIG"; do
      if [ -e "$p" ]; then
        restorecon -R "$p" >/dev/null 2>&1 || warn "restorecon -R $p lỗi (SELinux $mode)."
        done_any=1
      fi
    done
    if [ "$done_any" = 1 ]; then say "SELinux $mode: đã chạy restorecon trên file sshtrust vừa ghi."; fi
  }

  # selinux_avc: recent AVC denials that mention sshd/sshtrust (audit log, else the kernel journal).
  selinux_avc() {
    local mode out=''
    have getenforce || return 0
    mode=$(getenforce 2>/dev/null || true)
    [ "$mode" = Enforcing ] || return 0
    if have ausearch; then
      out=$(ausearch -m avc,user_avc -ts recent 2>/dev/null | grep -E 'sshd|sshtrust' | head -n 3 || true)
    elif have journalctl && [ -n "$SERVICE_START" ]; then
      out=$(journalctl -k --since "$SERVICE_START" --no-pager -o cat 2>/dev/null | grep -E 'avc: +denied.*(sshd|sshtrust)' | head -n 3 || true)
    fi
    if [ -n "$out" ]; then
      SELINUX_NOTE=1
      warn "SELinux (Enforcing) vừa chặn thao tác liên quan sshd/sshtrust (AVC). Xem: ausearch -m avc -ts recent | audit2why ; sửa nhãn: restorecon -R $ETC_SSHTRUST $SECRET_DIR $BIN"
      printf '%s\n' "$out" | sed 's/^/    | /' >&2
    fi
  }

  # post_checks: facts for the result block. A missing Unix account is a warning, never a failure:
  # the node only writes principals files, it does not create users.
  post_checks() {
    step "Kiểm tra cuối"
    if [ "$DRY" = 1 ]; then plan "kiểm tra node active, KRL hợp lệ, tài khoản Unix của từng file principals"; return 0; fi
    CHK_NODE=bad
    systemctl is-active --quiet sshtrust-node && CHK_NODE=ok
    CHK_KRL=bad
    if [ -s "$ETC_SSHTRUST/revoked.krl" ]; then
      # ssh-keygen -Q: 0 = key not revoked, 1 = revoked, 255 = KRL unreadable.
      local qrc=0
      ssh-keygen -Q -f "$ETC_SSHTRUST/revoked.krl" "$ETC_SSHTRUST/user_ca.pub" >/dev/null 2>&1 || qrc=$?
      if [ "$qrc" != 255 ]; then CHK_KRL=ok; fi
    fi
    local f name
    PR_TOTAL=0 PR_MISSING='' PR_NAMES=''
    for f in "$ETC_SSHTRUST/principals"/*; do
      [ -f "$f" ] || continue
      name=${f##*/}
      PR_TOTAL=$((PR_TOTAL + 1))
      if { have getent && getent passwd "$name" >/dev/null 2>&1; } || { ! have getent && id -u "$name" >/dev/null 2>&1; }; then
        PR_NAMES="${PR_NAMES:+$PR_NAMES, }$name"
      else
        PR_MISSING="${PR_MISSING:+$PR_MISSING, }$name"
      fi
    done
    if [ -n "$PR_MISSING" ]; then
      warn "Chưa có tài khoản Unix cho: $PR_MISSING (CA đã cấp quyền vào các tài khoản này nhưng người dùng không đăng nhập được cho tới khi tạo tài khoản, ví dụ: useradd -m <tên>)."
    fi
    selinux_avc
    # Does sshd really present the host certificate now? Best effort, never a failure: sshd may listen
    # elsewhere or not have been reloaded (socket activation, stopped service).
    HC_LIVE=''
    # (ssh-keyscan cannot do this: it does not know certificate key types. A client that accepts only
    # the certificate algorithm prints "Server host certificate" with -v, or fails to negotiate. With
    # StrictHostKeyChecking=yes and an empty known_hosts it stops at host key verification, i.e. before
    # any login attempt: no failed-login noise in sshd's log.)
    if [ "$HC_STATE" = ok ] && have ssh; then
      local port runner=() out
      port=$("$SSHD_BIN" -T 2>/dev/null | awk 'tolower($1) == "port" { print $2; exit }') || true
      case $port in '' | *[!0-9]*) port=22 ;; esac
      if have timeout; then runner=(timeout 20); fi
      # Captured first, then matched: "ssh | grep -q" would die of SIGPIPE under pipefail.
      out=$(${runner[@]+"${runner[@]}"} ssh -v -p "$port" -o HostKeyAlgorithms=ecdsa-sha2-nistp256-cert-v01@openssh.com -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile=/dev/null -o GlobalKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=5 \
        nobody@127.0.0.1 true 2>&1 || true)
      case $out in
        *'Server host certificate'*) HC_LIVE=ok ;;
        *) HC_LIVE=unknown ;;
      esac
    fi
  }

  # The closing block of a successful run: result line, short checklist, and only what is still to do.
  summary() {
    end_step
    if [ "$DRY" = 1 ]; then
      printf '\n✔ DRY-RUN XONG: không có gì được ghi vào hệ thống (chỉ tải file vào thư mục tạm để kiểm tra).\n'
      return 0
    fi
    local label=$CLIENT_ID
    if [ -n "$SERVER" ]; then label="$SERVER ($CLIENT_ID)"; fi
    printf '\n✔ CÀI XONG: %s\n' "$label"
    if [ "$CHK_NODE" = ok ]; then printf '  ✔ sshtrust-node đang chạy (active)\n'; else printf '  ✘ sshtrust-node KHÔNG active: systemctl status sshtrust-node\n'; fi
    printf '  ✔ đồng bộ với CA ok (User CA, KRL, principals)\n'
    case $CHK_CA in
      ok) printf '  ✔ sshd tin User CA (TrustedUserCAKeys, RevokedKeys, AuthorizedPrincipalsFile hiệu lực đúng)\n' ;;
      bad) printf '  ! sshd KHÔNG áp dụng đúng cấu hình sshtrust (đã ép bằng SSHTRUST_FORCE=1): xem cảnh báo ở trên\n' ;;
      *) printf "  ! chưa kiểm được sshd tin User CA (sshd -T không chạy được): chạy 'sshd -T | grep -i -E \"trustedusercakeys|revokedkeys\"'\n" ;;
    esac
    if [ "$CHK_KRL" = ok ]; then printf '  ✔ KRL hợp lệ (%s)\n' "$ETC_SSHTRUST/revoked.krl"; else printf '  ✘ KRL thiếu hoặc hỏng: %s\n' "$ETC_SSHTRUST/revoked.krl"; fi
    if [ "$PR_TOTAL" = 0 ]; then
      printf '  ! principals: chưa có tài khoản nào được cấp quyền cho server này\n'
    else
      printf '  ✔ principals: %s tài khoản đã nhận%s\n' "$PR_TOTAL" "$([ -n "$PR_NAMES" ] && echo " (có tài khoản Unix: $PR_NAMES)")"
    fi
    # Workload access: check-sshd tìm thiết lập sshd làm yếu cô lập workload: ForceCommand (ghi đè force-command
    # của chứng chỉ), PermitUserRC/PermitUserEnvironment yes, AcceptEnv ngoài LANG/LC_*. Không đọc được cấu hình cũng báo.
    if ! "$BIN" check-sshd -config "$SSHD_CONFIG" >/dev/null 2>&1; then
      printf '  ! sshd có thiết lập làm yếu cô lập workload (hoặc không đọc được cấu hình). Xem: %s check-sshd -config %s\n' "$BIN" "$SSHD_CONFIG"
    fi
    if [ "$INLINE" = 1 ]; then printf '  i sshd cũ không có Include: cấu hình nằm trong khối "# BEGIN sshtrust" ở đầu %s\n' "$SSHD_CONFIG"; fi
    case $HC_STATE in
      ok)
        printf '  ✔ host certificate P-256 đã cấp và bật trong sshd (HostCertificate %s; %s); node tự gia hạn khi còn dưới 1/3 thời hạn\n' "$HOST_CERT_FILE" "$HC_DETAIL"
        if [ "$HC_LIVE" = ok ]; then
          printf '  ✔ sshd đang trình chứng chỉ host (ssh -v 127.0.0.1)\n'
        else
          printf '  ! chưa xác nhận được sshd trình chứng chỉ host (sshd chưa reload, nghe cổng/địa chỉ khác?): ssh -v -o HostKeyAlgorithms=ecdsa-sha2-nistp256-cert-v01@openssh.com -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/dev/null -o BatchMode=yes <host> true 2>&1 | grep "Server host certificate"\n'
        fi ;;
      off) printf '  i host certificate tắt (SSHTRUST_HOST_CERT=0): app iOS sẽ không kết nối được tới server này\n' ;;
      *) printf '  ! host certificate CHƯA bật (%s): sshd không trình chứng chỉ host, app iOS sẽ báo "máy chủ không có chứng chỉ host P-256"\n' "$HC_DETAIL" ;;
    esac
    if [ "$HC_CREATED" = 1 ]; then printf '  i đã tạo khóa host ECDSA P-256 mới %s (khóa host có sẵn khác của sshd không bị đụng tới; máy khách chưa biết khóa này, họ tin qua host CA)\n' "$HOST_KEY"; fi
    local todo=0
    printf '\nViệc cần làm tiếp:\n'
    if [ -n "$PR_MISSING" ]; then todo=$((todo + 1)); printf '  %s. Tạo tài khoản Unix còn thiếu: %s\n' "$todo" "$PR_MISSING"; fi
    if [ "$PR_TOTAL" = 0 ]; then todo=$((todo + 1)); printf '  %s. Cấp quyền (grant) cho server này trong admin portal; node nhận sau tối đa ~1 phút.\n' "$todo"; fi
    if [ "$CHK_CA" != ok ]; then todo=$((todo + 1)); printf '  %s. Kiểm tra tay sshd có áp dụng cấu hình sshtrust (xem dòng ! ở trên).\n' "$todo"; fi
    if [ -n "$SELINUX_NOTE" ]; then todo=$((todo + 1)); printf '  %s. Xử lý các AVC của SELinux đã nêu ở trên.\n' "$todo"; fi
    if [ "$HARDEN" = 1 ]; then todo=$((todo + 1)); printf '  %s. Đã bật cứng hóa (mật khẩu/authorized_keys bị tắt): thử đăng nhập bằng chứng chỉ ở phiên MỚI trước khi đóng phiên này.\n' "$todo"; fi
    case $HC_STATE in
      denied) todo=$((todo + 1)); printf '  %s. Host certificate: trong admin portal, hostname của server (node_client %s) phải bằng tên xin được và khớp một mẫu hostname được phép (thêm ở admin portal, mục hostname được phép, hoặc trong policy.host_allow của YAML CA), hoặc đặt SSHTRUST_HOST_NAMES đúng hostname đó; rồi chạy lại installer.\n' "$todo" "$CLIENT_ID" ;;
      failed | nokey | foreign) todo=$((todo + 1)); printf '  %s. Host certificate: xử lý nguyên nhân nêu ở trên (%s) rồi chạy lại installer.\n' "$todo" "$HC_DETAIL" ;;
    esac
    todo=$((todo + 1))
    printf '  %s. Thử đăng nhập từ máy client: sshtrust connect %s\n' "$todo" "${SERVER:-<server>}"
    printf 'Gỡ cài đặt: curl -fsSL %s/install.sh | sudo bash -s -- --uninstall\n' "$CA_URL"
    if [ "$VERBOSE" = 1 ]; then
      printf '\nChi tiết: binary %s (%s); User CA %s (ghim %s); sshd %s; cấu hình dịch vụ %s; secret %s; cứng hóa sshd: %s\n' \
        "$BIN" "$SUMS_NOTE" "$ETC_SSHTRUST/user_ca.pub" "$USER_CA_FP" "$target_desc" "$UNIT_DROPIN" "$SECRET_PATH" "$([ "$HARDEN" = 1 ] && echo bật || echo tắt)"
    fi
  }

  # ---- run -------------------------------------------------------------------------------
  # Session mode guards, before anything reads the embedded secret.
  if [ "$SESSION" = 1 ]; then
    if [ "$XTRACE_ON" = 1 ]; then
      SECRET_EMBED=''
      die "Script đang chạy với xtrace (bash -x, set -x hoặc SHELLOPTS=xtrace): giá trị secret sẽ bị in ra log. Dừng trước khi đọc secret nhúng." "chạy lại không có xtrace"
    fi
    if [ "$DRY" = 1 ] || [ "$UNINSTALL" = 1 ]; then
      SECRET_EMBED=''
      die "Link /i/<token> chỉ dùng để cài thật, không dùng cho --dry-run hay --uninstall: dùng /install.sh cho dry-run/gỡ (script này mang secret dùng một lần; dừng trước khi đọc nó)." "dùng /install.sh cho dry-run hoặc gỡ: curl -fsSL <ca>/install.sh | sudo bash -s -- --dry-run|--uninstall"
    fi
  fi
  detect_os # the first output line
  if [ "$SESSION" = 1 ]; then
    local src=${BASH_SOURCE[0]:-}
    if [ -n "$src" ] && [ -f "$src" ]; then
      warn "Script này CHỨA SECRET của node và đang chạy từ file $src (không phải từ stdin). Xóa file ngay sau khi chạy xong (rm -f $src), đừng lưu, chép hay chia sẻ nó."
    fi
  fi
  if [ "$DRY" = 1 ]; then printf 'CHẾ ĐỘ DRY-RUN: chỉ in việc sẽ làm; không ghi gì vào hệ thống.\n'; fi
  # Private work directory (0700, owned by the invoking user): downloads and checksums live here
  # and never in a directory another group could write to.
  WORK=$(umask 077 && mktemp -d)
  [ "$(stat -c '%a %u' "$WORK")" = "700 $(id -u)" ] || die "Thư mục tạm $WORK không phải 0700 của người chạy: từ chối." "kiểm tra TMPDIR/quyền thư mục tạm rồi chạy lại"
  if [ "$UNINSTALL" = 1 ]; then
    do_uninstall
    return 0
  fi
  preflight
  resolve_config
  check_existing_sshd
  check_host_key
  download_binary
  fetch_user_ca
  resolve_secret
  install_binary
  install_user_ca
  trial_sync
  obtain_host_cert
  # The node runs (and is verified) BEFORE sshd is told to trust the CA: if it cannot sync, sshd
  # must not end up trusting a CA whose KRL is never refreshed.
  install_node_service
  verify_node_service
  configure_sshd
  selinux_relabel
  reload_sshd || true
  post_checks
  summary
}

usage() {
  cat <<'EOF'
Cài sshtrust-node và cấu hình sshd (chạy bằng root). Hỗ trợ: Ubuntu 20.04+, Rocky Linux 8/9.

  curl -fsSL https://<ca>/i/<token> | sudo bash        # MỘT lệnh, link một lần lấy từ admin portal
  curl -fsSL https://<ca>/install.sh | sudo [BIẾN=giá_trị ...] bash [-s -- --dry-run|--uninstall]

Với link /i/<token> không cần tham số, biến hay nhập gì (client, server, secret đã nhúng sẵn).
Với /install.sh (cài thủ công, --dry-run, --uninstall) đặt các biến sau:

Biến môi trường:
  SSHTRUST_CLIENT_ID            client Keycloak của node (bắt buộc với /install.sh)
  SSHTRUST_CLIENT_SECRET_FILE   file chứa secret, chủ root (khuyến nghị); luôn được chép sang /etc/sshtrust/node-client-secret
  SSHTRUST_CLIENT_SECRET        secret trực tiếp; KHÔNG khuyến nghị: qua 'sudo VAR=... bash' nó lộ trong ps/log sudo
  (không đặt secret)            chạy trong terminal để nhập, không hiển thị
  SSHTRUST_USER_CA_FINGERPRINT  ghim User CA, nhiều vân tay ngăn bằng dấu phẩy (xoay khóa); mặc định lấy từ CA
  SSHTRUST_SERVER               tên server trong CA (khi CA liệt kê nhiều server cho client)
  SSHTRUST_SHIP_LOGINS          1 (mặc định) gửi log đăng nhập về CA, 0 để tắt
  SSHTRUST_NODE_SHA256          ghim sha256 của binary (lấy qua kênh khác)
  SSHTRUST_HARDEN               1 = tắt mật khẩu/authorized_keys (mặc định 0)
  SSHTRUST_HOST_CERT            1 (mặc định) cấp và tự gia hạn host certificate P-256 (app iOS cần); 0 để tắt.
                                CA chỉ cấp cho hostname của server trong registry (khớp mẫu hostname được phép: admin portal hoặc
                                policy.host_allow của YAML CA; CA cũ: mục policy.hosts); CA từ chối thì sshd KHÔNG bị bật HostCertificate
  SSHTRUST_HOST_NAMES           tên host để chứng nhận, ngăn bằng dấu phẩy. Mặc định: hostname của server trong CA (node tự lấy
                                từ CA), CA cũ không trả thì hostname máy. Đặt khi CA dùng tên khác; phải đúng bằng hostname của
                                server trong CA
  SSHTRUST_HOST_CA_FINGERPRINT  ghim host CA (SHA256:..., nhiều vân tay ngăn bằng dấu phẩy khi xoay khóa); không đặt = chỉ cảnh báo
  SSHTRUST_FORCE                1 = bỏ qua chặn an toàn (sshd có RevokedKeys/TrustedUserCAKeys sẵn; sshd -t lỗi khi --uninstall)
  SSHTRUST_NO_DEPS              1 = không tự cài curl/ssh-keygen/... thiếu bằng apt/dnf (thiếu thì dừng)
  SSHTRUST_VERBOSE              1 = in chi tiết từng bước (mặc định chỉ một dòng mỗi bước, chi tiết khi lỗi)
  SSHTRUST_INSECURE_DEV         1 = cho phép CA http:// (CHỈ dev)
Cờ: --dry-run, --uninstall
EOF
}

main "$@"

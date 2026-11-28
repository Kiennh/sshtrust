#!/usr/bin/env bash
# Runs the installer scenarios in Docker (real sshd, faked systemd). Not part of `make lint test`
# (needs Docker and, for the dependency scenarios, network access to the distro's package mirror).
#
#   deploy/installtest/run.sh [scenario ...]          default distro (debian), all scenarios
#   DISTRO=ubuntu|debian|rocky9|rocky8|all deploy/installtest/run.sh [scenario ...]
#   IMAGE=ubuntu:24.04 DISTRO=ubuntu deploy/installtest/run.sh baseline    # another base image
#
# DISTRO picks the Dockerfile (debian/ubuntu: Dockerfile, rocky*: Dockerfile.rocky) and the default
# base image (debian:12, ubuntu:22.04, rockylinux:9, rockylinux:8). Rocky 8 has OpenSSH 8.0, which
# has no "Include": there the installer runs in inline mode, so only the scenarios in `rocky8`
# (below) apply by default; the others assume the drop-in layout.
set -euo pipefail
cd "$(dirname "$0")/../.."
make node-dist >/dev/null
all=(baseline dryrun m1_conflict m1_force m1_postcheck_rollback m2_tmp_secret m2_dotdot_symlink m2_rerun_default
  m2_service_fails l2_owner_mode l1_env_secret m3_foreign_appended m3_two_pins m3_bad_pin m3_garbage
  l3_uninstall_order l3_uninstall_broken_sshd la_uninstall_reload_fail dl_429
  ld_env_and_file m3_dup_and_cap h1_match_none h1_match_force h1_match_in_include h1_match_case_equals
  h1_match_include_inside_match h1_match_other_directives h1_match_group_partial mb_stale_dropin mb_no_stale_ok binary_restore
  m1q_quoted_match m1q_quoted_value_and_key m1q_quote_inside_keyword m1q_include_depth m1q_include_with_spaces
  l3_env_o_blocks l3_exec_o_blocks l3_exec_f_blocks l3_env_harmless_o_warns
  l4_trial_rollback l4_fresh_fail l5_prev_cases l5_backup_failure_dies
  hostcert_ok hostcert_denied hostcert_denied_ca_name hostcert_name_from_ca hostcert_ca_fail hostcert_pin_mismatch hostcert_creates_key hostcert_wrong_key
  hostcert_explicit_hostkeys hostcert_explicit_has_ecdsa hostcert_foreign hostcert_rerun hostcert_uninstall hostcert_dry
  hostcert_bad_names hostcert_default_name_and_pin_warning hostcert_inline hostcert_sshd_t_fails)
# Scenarios that make sense on a sshd without Include (Rocky 8): the generic ones plus the new
# distro/session/inline ones. The Include-specific legacy scenarios are skipped there.
rocky8=(baseline dryrun os_line os_release_variants concise_output fail_block fail_no_sshd deps_autoinstall deps_no_deps
  session_ok session_secret_leak session_dry_run session_xtrace session_file_warn session_trial_fail session_override acct_missing_warn acct_present_ok
  systemd239 socket_activation selinux inline_mode inline_dry inline_rollback inline_bad_block inline_migrate dl_429
  hostcert_denied hostcert_inline)
# New scenarios that run on every distro (appended to the default list).
extra=(os_line os_release_variants concise_output fail_block fail_no_sshd deps_autoinstall deps_no_deps
  session_ok session_secret_leak session_dry_run session_xtrace session_file_warn session_trial_fail session_override acct_missing_warn acct_present_ok
  systemd239 socket_activation selinux inline_mode inline_dry inline_rollback inline_bad_block inline_migrate)

run_distro() { # run_distro <distro>
  local distro=$1 file=Dockerfile base list=()
  case $distro in
    debian) base=${IMAGE:-debian:12} ;;
    ubuntu) base=${IMAGE:-ubuntu:22.04} ;;
    rocky9) file=Dockerfile.rocky; base=${IMAGE:-rockylinux:9} ;;
    rocky8) file=Dockerfile.rocky; base=${IMAGE:-rockylinux:8} ;;
    *) echo "DISTRO không hợp lệ: $distro (debian|ubuntu|rocky9|rocky8|all)" >&2; return 2 ;;
  esac
  if [ "$#" -gt 1 ]; then
    shift
    list=("$@")
  elif [ "$distro" = rocky8 ]; then
    list=("${rocky8[@]}")
  else
    list=("${all[@]}" "${extra[@]}")
  fi
  local tag=sshtrust-installtest-$distro
  echo "#### $distro ($base)"
  docker build -q -f "deploy/installtest/$file" --build-arg "BASE=$base" -t "$tag" deploy/installtest >/dev/null
  local s rc=0
  for s in "${list[@]}"; do
    echo "== $distro/$s"
    docker run --rm -v "$PWD/bin/dist:/d:ro" -v "$PWD/deploy/install-node.sh:/t/install-node.sh:ro" \
      -v "$PWD/deploy/installtest/scenarios.sh:/t/scenarios.sh:ro" "$tag" bash /t/scenarios.sh "$s" || rc=1
  done
  return $rc
}

rc=0
case ${DISTRO:-debian} in
  all) for d in debian ubuntu rocky9 rocky8; do run_distro "$d" || rc=1; done ;;
  *) run_distro "${DISTRO:-debian}" "$@" || rc=1 ;;
esac
exit $rc

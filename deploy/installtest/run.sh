#!/usr/bin/env bash
# Runs the installer scenarios in Docker (real sshd, faked systemd). Not part of `make lint test`
# (needs Docker). Usage: deploy/installtest/run.sh [scenario ...]   (default: all)
set -euo pipefail
cd "$(dirname "$0")/../.."
make node-dist >/dev/null
docker build -q -t sshtrust-installtest deploy/installtest >/dev/null
all=(baseline dryrun m1_conflict m1_force m1_postcheck_rollback m2_tmp_secret m2_dotdot_symlink m2_rerun_default
  m2_service_fails l2_owner_mode l1_env_secret m3_foreign_appended m3_two_pins m3_bad_pin m3_garbage
  l3_uninstall_order l3_uninstall_broken_sshd la_uninstall_reload_fail dl_429
  ld_env_and_file m3_dup_and_cap h1_match_none h1_match_force h1_match_in_include h1_match_case_equals
  h1_match_include_inside_match h1_match_other_directives h1_match_group_partial mb_stale_dropin mb_no_stale_ok binary_restore
  m1q_quoted_match m1q_quoted_value_and_key m1q_quote_inside_keyword m1q_include_depth m1q_include_with_spaces
  l3_env_o_blocks l3_exec_o_blocks l3_exec_f_blocks l3_env_harmless_o_warns
  l4_trial_rollback l4_fresh_fail)
rc=0
for s in "${@:-${all[@]}}"; do
  echo "== $s"
  docker run --rm -v "$PWD/bin/dist:/d:ro" -v "$PWD/deploy/install-node.sh:/t/install-node.sh:ro" \
    -v "$PWD/deploy/installtest/scenarios.sh:/t/scenarios.sh:ro" sshtrust-installtest bash /t/scenarios.sh "$s" || rc=1
done
exit $rc

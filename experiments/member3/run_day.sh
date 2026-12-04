#!/bin/bash
# experiments/member3/run_day.sh — the day's live experiments back to back, unattended:
#   E7 (N_E7 trials per class, default 10) then E10 (N_E10 per delay, default 5).
#   sudo bash experiments/member3/run_day.sh
[ "$(id -u)" = 0 ] || exec sudo -E bash "$0" "$@"
D="$(cd "$(dirname "$0")" && pwd)"
bash "$D/e7_live_trials.sh" "${N_E7:-10}"
bash "$D/e10_reattack.sh" "${N_E10:-5}"

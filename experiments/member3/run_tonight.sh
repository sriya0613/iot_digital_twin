#!/bin/bash
# experiments/member3/run_tonight.sh — review follow-ups, back to back:
#   1. quarantine bypass + controller failure on the final system (Member 1 scripts, current code)
#   2. controller retry x5 (Member 2 script)
#   3. re-attack trials with the twin kept isolated through the grace period (ISOLATE_GRACE=1)
#   4. rate-limit meter vs legitimate client traffic
#   5. capture rate of the monitor's Scapy collector
#   sudo bash experiments/member3/run_tonight.sh
[ "$(id -u)" = 0 ] || exec sudo -E bash "$0" "$@"
D="$(cd "$(dirname "$0")" && pwd)"; R="$(cd "$D/../.." && pwd)"
L="$R/reports/member3/TONIGHT_$(date +%Y%m%dT%H%M%S).log"; mkdir -p "$(dirname "$L")"
step() { echo "[$(date '+%F %T')] === $*" | tee -a "$L"; }
step "1 bypass (E13) + controller failure (E11) on the final 12-rule system"; NOWATCHDOG=1 bash "$R/experiments/member1/run_member1.sh" e13 2>&1 | tail -15 | tee -a "$L"
NOWATCHDOG=1 bash "$R/experiments/member1/run_member1.sh" e11 2>&1 | tail -15 | tee -a "$L"
step "2 controller retry x5"; for i in 1 2 3 4 5; do NOWATCHDOG=1 bash "$R/experiments/member2/isolate_retry_check.sh" 2>&1 | grep -A6 RESULT | tee -a "$L"; done
step "3 re-attack, isolated through grace"; ISOLATE_GRACE=1 bash "$D/e10_reattack.sh" 5 2>&1 | tail -20 | tee -a "$L"
step "4 meter vs client"; bash "$D/meter_client.sh" 3 2>&1 | tail -4 | tee -a "$L"
step "5 collector capture"; bash "$D/collector_capture.sh" 3 2>&1 | tail -12 | tee -a "$L"
step "all done"

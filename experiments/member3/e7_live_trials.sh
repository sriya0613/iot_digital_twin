#!/bin/bash
# experiments/member3/e7_live_trials.sh — SYS-02 / E7 live response trials, unattended.
#
#   sudo bash experiments/member3/e7_live_trials.sh 10                 # 10 trials per class (default)
#   sudo bash experiments/member3/e7_live_trials.sh 1                  # smoke test: 1 per class (~25 min)
#   CLASSES="scan dos" sudo -E bash experiments/member3/e7_live_trials.sh 3
#
# Classes: scan, scan-slow, bruteforce, dos, beacon (attacks from atk) and benign (cli traffic only).
# Order is shuffled (seed = start time, logged). Each trial is independent:
#   twin ready (ALL OK, web UI 200, no rules) -> fresh engine + fresh threat.db -> 30 s quiet ->
#   traffic (attacks capped: scan/bruteforce 180 s, dos 20 s, beacon 60 s; stopped early once the twin is
#   quarantined) -> wait for the outcome (heal verified/failed/held, or nothing within 120 s after the
#   traffic) -> engine stopped, leftover rules released.
# The detector (frozen model) runs for the whole experiment. Every 2 s: our rule count and whether the
# attacker reaches the twin -> samples.csv.
# Output: reports/member3/E7_<time>/ (trials.csv, samples.csv, alerts.jsonl, trial_<n>.db, run.log)
# Analyse: python3 -I experiments/member3/analyze.py e7 reports/member3/E7_<time>
[ "$(id -u)" = 0 ] || exec sudo -E bash "$0" "$@"
set -u
source "$(dirname "$0")/lib.sh"; cd "$ROOT"
N=${1:-10}; CLASSES=${CLASSES:-"scan scan-slow bruteforce dos beacon benign"}
OUT="$ROOT/reports/member3/E7_$(date +%Y%m%dT%H%M%S)"; mkdir -p "$OUT"; LOG="$OUT/run.log"
ALERTS="$OUT/alerts.jsonl"; : >"$ALERTS"
preflight
SEED=$(date +%s)
PLAN=(); for c in $CLASSES; do for i in $(seq 1 "$N"); do PLAN+=("$c"); done; done
mapfile -t PLAN < <(printf '%s\n' "${PLAN[@]}" | shuf --random-source=<(yes "$SEED"))
cleanup() { kill $SAMPLER $TRAFFIC 2>/dev/null; stop_engine; stop_detector; release_all >/dev/null 2>&1; log "stopped"; chown -R "${SUDO_USER:-vboxuser}" "$OUT"; }
SAMPLER=""; TRAFFIC=""; trap cleanup EXIT

log "E7 start: ${#PLAN[@]} trials ($N x {$CLASSES}), seed $SEED, model $MODEL_DIR, reinfect>$REINFECT, git $(git rev-parse --short HEAD)"
wait_ready || { log "twin not ready - abort"; exit 1; }
start_detector "$ALERTS" || exit 1
echo "trial,t,rules,atk" >"$OUT/samples.csv"
echo "trial,class,t_traffic_start,t_traffic_end,stopped_early,outcome,heal_ok,verify,held,db" >"$OUT/trials.csv"

held_reason() { python3 -I -c "import sqlite3;r=sqlite3.connect('$1').execute(\"select reason from device_state where status='held'\").fetchone();print(r[0] if r else '')" 2>/dev/null; }
heal_row() { python3 -I -c "import sqlite3;r=sqlite3.connect('$1').execute('select ok, verify_status from heals order by id desc limit 1').fetchone();print('%s %s' % r if r else '')" 2>/dev/null; }

n=0
for cls in "${PLAN[@]}"; do
  n=$((n + 1)); DB="$OUT/trial_$n.db"
  wait_ready || { log "trial $n: twin not ready - abort"; exit 1; }
  detector_alive "$ALERTS" || { log "detector silent - restarting"; start_detector "$ALERTS"; }
  start_engine "$ALERTS" "$DB"
  sleep 30
  ( while true; do echo "$n,$(date +%s.%N),$(rules),$(reach atk)" >>"$OUT/samples.csv"; sleep 2; done ) & SAMPLER=$!
  if [ "$cls" = benign ]; then
    CMD="( ip netns exec cli $(benign_cmd burst); ip netns exec cli $(benign_cmd http) )"
  else
    CMD="ip netns exec atk $(attack_cmd "$cls")"
  fi
  T0=$(date +%s.%N); eval "$CMD" >/dev/null 2>&1 & TRAFFIC=$!
  EARLY=0
  while kill -0 $TRAFFIC 2>/dev/null; do
    if [ "$cls" != benign ] && [ "$(rules)" -ge 12 ]; then sleep 5; EARLY=1; pkill -P $TRAFFIC 2>/dev/null; kill $TRAFFIC 2>/dev/null; break; fi
    sleep 2
  done
  wait $TRAFFIC 2>/dev/null; TRAFFIC=""; T1=$(date +%s.%N)
  # outcome: a verdict on the heal, a hold, or nothing 120 s after the traffic stopped
  OUTCOME=none; t0=$SECONDS
  while [ $((SECONDS - t0)) -lt 900 ]; do
    HR=$(held_reason "$DB"); HEAL=$(heal_row "$DB")
    if [ -n "$HR" ]; then OUTCOME=held; break; fi
    case "$HEAL" in *verified*|*unverified*|*reinfected*) OUTCOME=healed; break ;; "0 "*) OUTCOME=heal_failed; break ;; esac
    if [ -z "$HEAL" ] && [ "$(rules)" = 0 ] && [ $((SECONDS - t0)) -ge 120 ]; then
      # nothing started; a rate-limit may have come and gone
      OUTCOME=$(python3 -I -c "import sqlite3;r=sqlite3.connect('$DB').execute(\"select group_concat(distinct action) from actions where action not in ('observe','ignored','watch')\").fetchone()[0];print(r or 'no_action')")
      break
    fi
    sleep 5
  done
  kill $SAMPLER 2>/dev/null; SAMPLER=""
  stop_engine
  read -r HOK HVER <<<"$(heal_row "$DB")"
  echo "$n,$cls,$T0,$T1,$EARLY,$OUTCOME,${HOK:-},${HVER:-},\"$(held_reason "$DB")\",trial_$n.db" >>"$OUT/trials.csv"
  log "trial $n/${#PLAN[@]} $cls: outcome $OUTCOME heal_ok=${HOK:-} verify=${HVER:-} $( [ "$EARLY" = 1 ] && echo '(traffic stopped at quarantine)')"
  [ "$(rules)" -gt 0 ] && release_all >>"$LOG" 2>&1
done
log "E7 done: $n trials"

#!/bin/bash
# experiments/member3/e10_reattack.sh — E10 re-attack after a heal (with IMP-07 rule / SYS-06 verification).
#
#   sudo bash experiments/member3/e10_reattack.sh 5            # 5 trials per delay (default), delays 10 30 60 s
#
# One trial: DoS (20 s SYN flood) -> the engine quarantines and restores the twin -> DELAY s after the restore
# finished, the attacker comes back with a persistent DoS (REATTACK_S, default 150 s, so it outlasts the 90 s
# grace period). DELAY is counted from the moment the quarantine is lifted. Measured: is the re-attack caught (reinfection -> isolate + hold, or a new heal), and how long
# after the re-attack started the twin was quarantined again; attacker reachability every 2 s.
# Output: reports/member3/E10_<time>/ (trials.csv, samples.csv, alerts.jsonl, trial_<n>.db, run.log)
[ "$(id -u)" = 0 ] || exec sudo -E bash "$0" "$@"
set -u
source "$(dirname "$0")/lib.sh"; cd "$ROOT"
N=${1:-5}; DELAYS=${DELAYS:-"10 30 60"}; REATTACK_S=${REATTACK_S:-150}
OUT="$ROOT/reports/member3/E10$( [ "${ISOLATE_GRACE:-0}" = 1 ] && echo G)_$(date +%Y%m%dT%H%M%S)"; mkdir -p "$OUT"; LOG="$OUT/run.log"
ALERTS="$OUT/alerts.jsonl"; : >"$ALERTS"
preflight
PLAN=(); for d in $DELAYS; do for i in $(seq 1 "$N"); do PLAN+=("$d"); done; done
mapfile -t PLAN < <(printf '%s\n' "${PLAN[@]}" | shuf)
cleanup() { kill $SAMPLER 2>/dev/null; pkill -f "hping3 -S --flood" 2>/dev/null; stop_engine; stop_detector; release_all >/dev/null 2>&1; log "stopped"; chown -R "${SUDO_USER:-vboxuser}" "$OUT"; }
SAMPLER=""; trap cleanup EXIT

log "E10 start: delays {$DELAYS} x $N, re-attack ${REATTACK_S}s DoS, model $MODEL_DIR, reinfect>$REINFECT, isolate-through-grace=${ISOLATE_GRACE:-0}, git $(git rev-parse --short HEAD)"
wait_ready || exit 1
start_detector "$ALERTS" || exit 1
echo "trial,t,rules,atk" >"$OUT/samples.csv"
echo "trial,delay_s,t_first_attack,t_heal_done,t_reattack,t_recontained,caught_by,verify,held,db" >"$OUT/trials.csv"
q() { python3 -I -c "import sqlite3,sys;r=sqlite3.connect('$1').execute(sys.argv[1]).fetchone();print('' if r is None or r[0] is None else r[0])" "$2" 2>/dev/null; }

n=0
for d in "${PLAN[@]}"; do
  n=$((n + 1)); DB="$OUT/trial_$n.db"
  wait_ready || exit 1
  detector_alive "$ALERTS" || start_detector "$ALERTS"
  start_engine "$ALERTS" "$DB"; sleep 30
  ( while true; do echo "$n,$(date +%s.%N),$(rules),$(reach atk)" >>"$OUT/samples.csv"; sleep 2; done ) & SAMPLER=$!
  TA=$(date +%s.%N); ip netns exec atk timeout 20 hping3 -S --flood -p 80 $DEV >/dev/null 2>&1
  # wait for the heal of the first attack (heals row written when the restore finished)
  t0=$SECONDS; while [ -z "$(q "$DB" 'select id from heals limit 1')" ] && [ $((SECONDS - t0)) -lt 600 ]; do sleep 1; done
  # "after the heal" = after the quarantine is lifted (the checks while isolated can take minutes)
  t0=$SECONDS; while [ "$(rules)" -gt 0 ] && [ $((SECONDS - t0)) -lt 420 ]; do sleep 1; done
  TH=$(date +%s.%N)
  if [ -z "$(q "$DB" 'select id from heals limit 1')" ] || [ "$(rules)" -gt 0 ]; then
    log "trial $n: first attack not healed within 10 min - skipped"
    echo "$n,$d,$TA,,,,first_attack_not_healed,,,trial_$n.db" >>"$OUT/trials.csv"
    kill $SAMPLER; stop_engine; continue
  fi
  sleep "$d"
  TR=$(date +%s.%N); ip netns exec atk timeout "$REATTACK_S" hping3 -S --flood -p 80 $DEV >/dev/null 2>&1 &
  RE=$!
  TC=""; t0=$SECONDS
  while [ $((SECONDS - t0)) -lt $((REATTACK_S + 240)) ]; do
    if [ "$(rules)" -ge 12 ] && [ -z "$TC" ]; then TC=$(date +%s.%N); fi
    [ -n "$TC" ] && ! kill -0 $RE 2>/dev/null && break
    [ -n "$TC" ] && { sleep 5; kill $RE 2>/dev/null; pkill -f "hping3 -S --flood" 2>/dev/null; }
    sleep 2
  done
  kill $RE 2>/dev/null; pkill -f "hping3 -S --flood" 2>/dev/null; wait $RE 2>/dev/null
  sleep 20
  V1=$(q "$DB" 'select verify_status from heals order by id limit 1')
  NH=$(q "$DB" 'select count(*) from heals')
  HR=$(q "$DB" "select reason from device_state where status='held'")
  if [ "$V1" = reinfected ]; then BY=reinfection_rule; elif [ "${NH:-1}" -gt 1 ]; then BY=new_heal; elif [ -n "$TC" ]; then BY=other_quarantine; else BY=missed; fi
  kill $SAMPLER 2>/dev/null; SAMPLER=""; stop_engine
  echo "$n,$d,$TA,$TH,$TR,${TC:-},$BY,$V1,\"$HR\",trial_$n.db" >>"$OUT/trials.csv"
  log "trial $n/${#PLAN[@]} delay ${d}s: $BY (first heal verify=$V1) recontained $( [ -n "$TC" ] && awk -v a="$TR" -v b="$TC" 'BEGIN{printf "%.1f s after re-attack", b-a}' || echo never)"
  [ "$(rules)" -gt 0 ] && release_all >>"$LOG" 2>&1
done
log "E10 done: $n trials"

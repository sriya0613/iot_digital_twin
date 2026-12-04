#!/bin/bash
# experiments/member3/e9_benign_long.sh — SYS-05 / E9 long benign run + SYS-11 / E14 overhead, unattended.
#
#   sudo bash experiments/member3/e9_benign_long.sh 10          # hours (default 10)
#
# The full live system runs (frozen model, alerts-only detector -> engine with Ryu containment and real
# restores) while the cli namespace sends only benign traffic: a random mix of the collection protocol's
# benign episodes (http, burst, ping, idle). NO attack is sent. Every response the engine takes is a false
# action. If the engine holds the device for a human, the hold is cleared after 5 min (logged, counted).
# E14: every 30 s, CPU % and RSS of detector, capture stream, engine and QEMU, and host load -> overhead.csv.
# Output: reports/member3/E9_<time>/ (alerts.jsonl, threat.db, benign.csv, overhead.csv, run.log)
# Analyse: python3 -I experiments/member3/analyze.py e9 reports/member3/E9_<time>
[ "$(id -u)" = 0 ] || exec sudo -E bash "$0" "$@"
set -u
source "$(dirname "$0")/lib.sh"; cd "$ROOT"
HOURS=${1:-10}
OUT="$ROOT/reports/member3/E9_$(date +%Y%m%dT%H%M%S)"; mkdir -p "$OUT"; LOG="$OUT/run.log"
ALERTS="$OUT/alerts.jsonl"; DB="$OUT/threat.db"; : >"$ALERTS"
preflight
END=$(( $(date +%s) + HOURS * 3600 ))
cleanup() { kill $SAMPLER 2>/dev/null; stop_engine; stop_detector; log "stopped"; chown -R "${SUDO_USER:-vboxuser}" "$OUT"; }
trap cleanup EXIT

log "E9 start: $HOURS h benign, model $MODEL_DIR ($(python3 -c "import json;print(json.load(open('$MODEL_DIR/model_card.json')).get('frozen_at_utc','?'))")), reinfect>$REINFECT, git $(git rev-parse --short HEAD)"
wait_ready || { log "twin not ready - abort"; exit 1; }
start_detector "$ALERTS" || exit 1
start_engine "$ALERTS" "$DB"

# E14 sampler
echo "t,cpu_detector,rss_detector_kb,cpu_stream,rss_stream_kb,cpu_engine,rss_engine_kb,cpu_qemu,rss_qemu_kb,load1,mem_avail_kb" >"$OUT/overhead.csv"
psum() { ps -eo pcpu=,rss=,args= | awk -v pat="$1" '$0 ~ pat && $0 !~ /awk/ {c+=$1; r+=$2} END {printf "%.1f,%d", c, r}'; }
( while true; do
    echo "$(date +%s),$(psum 'live_detector.py'),$(psum 'run.py stream'),$(psum 'run_pipeline.py'),$(psum 'qemu-system-arm'),$(cut -d' ' -f1 /proc/loadavg),$(awk '/MemAvailable/ {print $2}' /proc/meminfo)" >>"$OUT/overhead.csv"
    sleep 30; done ) & SAMPLER=$!

echo "t_start,t_end,kind" >"$OUT/benign.csv"
HOLDS=0
while [ "$(date +%s)" -lt "$END" ]; do
  # keep the detector alive (a restore can stop the stream; run_live restarts it, this is the backstop)
  detector_alive "$ALERTS" || { log "detector silent - restarting it"; start_detector "$ALERTS"; }
  # a hold for a human: clear it after 5 min (the 'human'), count it
  H=$(python3 -I -c "import sqlite3;r=sqlite3.connect('$DB').execute(\"select since_epoch from device_state where device_ip='$DEV' and status='held'\").fetchone();print(int(r[0]) if r else 0)" 2>/dev/null || echo 0)
  if [ "$H" -gt 0 ] && [ $(( $(date +%s) - H )) -gt 300 ]; then
    python3 -I -c "import sys;sys.path.insert(0,'persond');from threat_db import ThreatDatabase;ThreatDatabase('$DB').clear('$DEV',by='e9-auto')"
    HOLDS=$((HOLDS + 1)); log "hold cleared after 5 min (#$HOLDS)"
  fi
  if twin_ok; then
    K=$(shuf -n1 -e http burst ping idle)
    T0=$(date +%s.%N); eval "ip netns exec cli $(benign_cmd "$K")" >/dev/null 2>&1; echo "$T0,$(date +%s.%N),$K" >>"$OUT/benign.csv"
    sleep $((20 + RANDOM % 40))
  else
    sleep 30          # restoring (a false action) - wait
  fi
done
log "E9 done: $(wc -l <"$ALERTS") alerts, holds cleared: $HOLDS"

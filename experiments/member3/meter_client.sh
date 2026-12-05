#!/bin/bash
# experiments/member3/meter_client.sh — effect of the rate-limit meter on LEGITIMATE client traffic (review item 7).
#   sudo bash experiments/member3/meter_client.sh 3        # trials per condition (default 3), ~10 min
# Per trial and condition (meter off / on, alternating): from cli, 20 pings (RTT, loss) and 20 page loads of the
# twin's web UI (time, HTTP code, bytes). No attack. Output: reports/member3/METER_<time>/client.csv
[ "$(id -u)" = 0 ] || exec sudo -E bash "$0" "$@"
set -u
source "$(dirname "$0")/lib.sh"; cd "$ROOT"
N=${1:-3}; OUT="$ROOT/reports/member3/METER_$(date +%Y%m%dT%H%M%S)"; mkdir -p "$OUT"; LOG="$OUT/run.log"
twin_ok && http_ok || { echo "twin not ready"; exit 1; }
trap 'python3 persond/containment.py --mode ryu unlimit $DEV >/dev/null 2>&1; chown -R "${SUDO_USER:-vboxuser}" "$OUT"' EXIT
echo "trial,meter,metric,i,value" >"$OUT/client.csv"
for t in $(seq 1 "$N"); do
  for m in off on; do
    if [ $m = on ]; then python3 persond/containment.py --mode ryu rate_limit $DEV >>"$LOG" 2>&1; else python3 persond/containment.py --mode ryu unlimit $DEV >>"$LOG" 2>&1; fi
    sleep 2
    ip netns exec cli ping -c 20 -i 0.2 $DEV 2>/dev/null | grep -o "time=[0-9.]*" | cut -d= -f2 | nl -v1 | while read i v; do echo "$t,$m,rtt_ms,$i,$v" >>"$OUT/client.csv"; done
    for i in $(seq 1 20); do
      r=$(ip netns exec cli curl -s -o /dev/null -m 10 -w '%{time_total} %{http_code} %{size_download}' http://$DEV/)
      set -- $r; echo "$t,$m,page_s,$i,$1" >>"$OUT/client.csv"; echo "$t,$m,page_code,$i,$2" >>"$OUT/client.csv"; echo "$t,$m,page_bytes,$i,$3" >>"$OUT/client.csv"
    done
    log "trial $t meter $m done"
  done
done
python3 -I - "$OUT/client.csv" <<'PY' | tee -a "$LOG"
import csv, sys, statistics as s
rows = list(csv.DictReader(open(sys.argv[1])))
for m in ("off", "on"):
    rtt = [float(r["value"]) for r in rows if r["meter"] == m and r["metric"] == "rtt_ms"]
    pg = [float(r["value"]) for r in rows if r["meter"] == m and r["metric"] == "page_s"]
    ok = sum(r["value"] == "200" for r in rows if r["meter"] == m and r["metric"] == "page_code")
    print("meter %-3s: ping %d replies, median RTT %.2f ms | page loads %d x HTTP 200 of %d, median %.3f s, p95 %.3f s"
          % (m, len(rtt), s.median(rtt) if rtt else -1, ok, len(pg), s.median(pg), sorted(pg)[int(0.95 * (len(pg) - 1))]))
PY
log "done"

#!/bin/bash
# experiments/member3/collector_capture.sh — capture rate of the MONITOR's own Scapy collector (review item 6).
#   sudo bash experiments/member3/collector_capture.sh 3     # trials per rate (default 3), ~10 min
# The detector must be stopped (one capture of twin-mon only). Per trial: the monitor's recorder
# (stream/run.py record on twin-mon) and tcpdump run side by side for 25 s; hping3 sends SYNs from atk for 10 s
# at ~570/s (-i u1000), ~2,500/s (-i u100) or --flood. Compared: packets counted by the recorder's windows
# (sum of pkt_count), packets captured by tcpdump, and the OVS rx counter of the attacker's port.
# Output: reports/member3/CAPTURE_<time>/capture.csv
[ "$(id -u)" = 0 ] || exec sudo -E bash "$0" "$@"
set -u
source "$(dirname "$0")/lib.sh"; cd "$ROOT"
N=${1:-3}; OUT="$ROOT/reports/member3/CAPTURE_$(date +%Y%m%dT%H%M%S)"; mkdir -p "$OUT"; LOG="$OUT/run.log"
pgrep -f "run.py (stream|record)" >/dev/null && { echo "stop the detector/recorder first"; exit 1; }
twin_ok || { echo "twin not ready"; exit 1; }
trap 'pkill -f "hping3 -S" 2>/dev/null; pkill -f "tcpdump -i twin-mon" 2>/dev/null; chown -R "${SUDO_USER:-vboxuser}" "$OUT"' EXIT
ATKPORT=v-atk
rx() { ovs-ofctl -O OpenFlow13 dump-ports $BR $ATKPORT 2>/dev/null | grep -o "rx pkts=[0-9]*" | cut -d= -f2; }
echo "rate,trial,ovs_rx_atk,tcpdump_pkts,collector_pkts" >"$OUT/capture.csv"
for rate in u1000 u100 flood; do for t in $(seq 1 "$N"); do
  RAW="$OUT/raw_${rate}_$t.jsonl"; PC="$OUT/cap_${rate}_$t.pcap"
  ( cd stream && python3 run.py record --iface twin-mon --window 5 --emulator-pid none --duration 25 --out "$RAW" >>"$LOG" 2>&1 ) &
  REC=$!
  tcpdump -i twin-mon -B 65536 -w "$PC" -U >/dev/null 2>&1 & TD=$!
  sleep 5; r0=$(rx)
  if [ $rate = flood ]; then ip netns exec atk timeout 10 hping3 -S --flood -p 80 $DEV >/dev/null 2>&1
  else ip netns exec atk timeout 10 hping3 -S -i $rate -p 80 $DEV >/dev/null 2>&1; fi
  r1=$(rx); wait $REC; kill -INT $TD; sleep 2
  TCP=$(tcpdump -r "$PC" 2>/dev/null | wc -l)
  COL=$(python3 -I -c "import json,sys;print(int(sum(json.loads(l)['features']['pkt_count'] for l in open(sys.argv[1]) if l.strip())))" "$RAW" 2>/dev/null || echo NA)
  echo "$rate,$t,$((r1 - r0)),$TCP,$COL" >>"$OUT/capture.csv"
  log "$rate trial $t: OVS rx(atk) $((r1 - r0)) | tcpdump $TCP | collector $COL"
  rm -f "$PC"; sleep 15
done; done
log "done (collector and tcpdump count all packets on the mirror in the 25 s, including the twin's replies)"

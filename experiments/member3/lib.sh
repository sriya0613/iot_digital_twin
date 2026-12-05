#!/bin/bash
# experiments/member3/lib.sh — shared helpers for the live experiments (E7, E9/E14, E10). Sourced, not run.
# The live system = run_live.sh --alerts-only (detector, frozen model) -> persond/run_pipeline.py (policy,
# containment through Ryu, real restore through twin_net.sh heal, full verification).
DEV=192.168.0.1; BR=br-twin
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MODEL_DIR="${MODEL_DIR:-models_v4}"

log() { echo "[$(date '+%F %T')] $*" | tee -a "$LOG"; }
rules() { ovs-ofctl -O OpenFlow13 dump-flows $BR 2>/dev/null | grep -c 'cookie=0xd000000[12]'; }
reach() { ip netns exec "$1" ping -c 1 -W 1 $DEV >/dev/null 2>&1 && echo 1 || echo 0; }
http_ok() { [ "$(ip netns exec cli curl -s -o /dev/null -m 5 -w '%{http_code}' http://$DEV/ 2>/dev/null)" = 200 ]; }
twin_ok() { bash "$ROOT/network/twin_net.sh" status 2>/dev/null | grep -q '^ALL OK'; }

# IMP-07: reinfection threshold from the frozen model's benign post-heal risk (model_card.json, MOD-01):
# p99 of post-grace healing windows (and benign after a heal), rounded up to 5, kept within [60, 95]. Default rule 80 if absent.
reinfect_threshold() {
  python3 -I - "$ROOT/$MODEL_DIR/model_card.json" <<'EOF'
import json, math, sys
try:
    ph = json.load(open(sys.argv[1])).get("post_heal_risk", {})
    # what the rule sees on a clean twin: after the grace period (post_grace), else benign after a heal
    src = [ph[k] for k in ("post_grace", "benign_after_heal") if k in ph] or list(ph.values())
    p = max(v["p99"] for v in src)
    print(int(min(95, max(60, 5 * math.ceil((p + 0.01) / 5)))))
except Exception:
    print(80)
EOF
}

start_detector() {   # start_detector <alerts file>
  tmux kill-session -t det 2>/dev/null
  tmux new-session -d -s det "cd '$ROOT' && BRIDGED=1 MODEL_DIR='$MODEL_DIR' ALERTS='$1' bash run_live.sh --alerts-only 2>&1 | tee -a '$OUT/detector.log'"
  for _ in $(seq 1 30); do [ -s "$1" ] && return 0; sleep 2; done
  log "WARNING: detector wrote no alert in 60 s (see $OUT/detector.log)"; return 1
}
detector_alive() { pgrep -f live_detector.py >/dev/null && [ -n "$(find "$1" -mmin -1 2>/dev/null)" ]; }
stop_detector() { tmux send-keys -t det C-c 2>/dev/null; sleep 3; pkill -INT -f live_detector.py 2>/dev/null; sleep 2; tmux kill-session -t det 2>/dev/null; }

start_engine() {     # start_engine <alerts file> <db> [extra args]
  local feed=$1 db=$2; shift 2
  tmux kill-session -t eng 2>/dev/null
  tmux new-session -d -s eng "cd '$ROOT' && HEAL_REINFECT_ABOVE=$REINFECT HEAL_ISOLATE_GRACE=${ISOLATE_GRACE:-0} python3 -u persond/run_pipeline.py --follow '$feed' --db '$db' \
      --containment ryu --verify full --restore-cmd 'bash network/twin_net.sh heal' --service-timeout 300 \
      --client-cmd 'ip netns exec cli ping -c1 -W1 $DEV' $* 2>&1 | tee -a '$OUT/engine.log'"
  sleep 3
}
stop_engine() { tmux send-keys -t eng C-c 2>/dev/null; sleep 3; tmux kill-session -t eng 2>/dev/null; }

release_all() {      # lift any quarantine/rate-limit left by an engine (end of a trial)
  python3 -I - <<EOF
import sys; sys.path.insert(0, "$ROOT/persond")
from containment import Containment
c = Containment("ryu")
c.release("$DEV"); c.unlimit("$DEV")
EOF
}

wait_ready() {       # twin answers, web UI 200, no rules of ours; restarts the twin once if needed
  local t0=$SECONDS
  [ "$(rules)" -gt 0 ] && release_all >>"$LOG" 2>&1
  while [ $((SECONDS - t0)) -lt 600 ]; do twin_ok && http_ok && return 0; sleep 10; done
  log "twin not ready after 10 min - restarting it"
  bash "$ROOT/network/twin_net.sh" heal >>"$LOG" 2>&1
  t0=$SECONDS; while [ $((SECONDS - t0)) -lt 420 ]; do twin_ok && http_ok && return 0; sleep 10; done
  return 1
}

# attacks from the isolated atk namespace (same commands as scripts/collect_session.sh), each capped
attack_cmd() {
  case "$1" in
    scan)       echo "timeout 180 nmap -T4 -p 1-65535 $DEV" ;;
    scan-slow)  echo "timeout 180 nmap -T2 --top-ports 100 $DEV" ;;
    bruteforce) echo "timeout 180 bash -c 'for i in \$(seq 1 1500); do curl -s -m 0.3 -u admin:wrong\$i http://$DEV/ >/dev/null; done'" ;;
    dos)        echo "timeout 20 hping3 -S --flood -p 80 $DEV" ;;
    beacon)     echo "timeout 60 bash -c 'while true; do curl -s -m 2 http://$DEV/ >/dev/null; sleep 5; done'" ;;
    # unseen variants (never in training data): different protocol / scan technique
    udpflood)   echo "timeout 20 hping3 --udp --flood -p 53 $DEV" ;;
    finscan)    echo "timeout 180 nmap -sF -T4 --top-ports 1000 $DEV" ;;
    *) return 1 ;;
  esac
}
# benign traffic from the cli namespace (same as the benign episodes)
benign_cmd() {
  case "$1" in
    http)  echo "bash -c 'for i in \$(seq 1 40); do curl -s -m 2 http://$DEV/ >/dev/null; sleep 3; done'" ;;
    burst) echo "bash -c 'end=\$((SECONDS+120)); while [ \$SECONDS -lt \$end ]; do n=\$((10 + RANDOM % 11)); for i in \$(seq 1 \$n); do curl -s -m 2 http://$DEV/ >/dev/null & done; wait; sleep \$((15 + RANDOM % 16)); done'" ;;
    ping)  echo "ping -c 60 -i 1 $DEV" ;;
    idle)  echo "sleep 120" ;;
  esac
}

preflight() {
  [ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
  [ -f "$ROOT/$MODEL_DIR/xgboost.json" ] || { echo "no frozen model in $MODEL_DIR (MOD-01)"; exit 1; }
  tmux has-session -t watchdog 2>/dev/null && { echo "the healing watchdog is running - start the twin with NOWATCHDOG=1"; exit 1; }
  ip netns exec atk ip route | grep -q default && { echo "atk namespace has a default route - refusing"; exit 1; }
  twin_ok || { echo "twin not ALL OK - sudo NOWATCHDOG=1 bash network/twin_net.sh up"; exit 1; }
  command -v nmap >/dev/null && command -v hping3 >/dev/null || { echo "nmap/hping3 missing"; exit 1; }
  # the detector and engine run as root: root's python must have the model's packages and load the model
  ( cd "$ROOT" && python3 -c "import sys; sys.path.insert(0,'.'); from threat_model_v3 import HybridModel; HybridModel.load('$MODEL_DIR')" ) >/dev/null 2>&1 \
    || { echo "root's python3 cannot load $MODEL_DIR (missing package or version mismatch):"; ( cd "$ROOT" && python3 -c "import sys; sys.path.insert(0,'.'); from threat_model_v3 import HybridModel; HybridModel.load('$MODEL_DIR')" 2>&1 | tail -2 ); exit 1; }
  REINFECT=$(reinfect_threshold)
}

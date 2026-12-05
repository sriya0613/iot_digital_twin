#!/bin/bash
# experiments/member3/srcblock_baseline.sh — baseline: block the attacker's SOURCE instead of quarantining the twin.
#
#   sudo bash experiments/member3/srcblock_baseline.sh 5      # 5 trials (default)
#
# Per trial: a high-priority OVS drop rule on the attacker's IP 192.168.0.10 (what a source-blocking IPS installs),
# then 25 pings each for: A same IP, B new IP (same MAC), C new IP + new MAC; plus a legitimate client (cli)
# ping + 10 web requests. Compare with the device quarantine bypass results (all 0/25).
# No detector/engine needed. Output: reports/member3/SRCBLOCK_<time>/ (results.csv, run.log)
[ "$(id -u)" = 0 ] || exec sudo -E bash "$0" "$@"
set -u
source "$(dirname "$0")/lib.sh"; cd "$ROOT"
N=${1:-5}; ATK=192.168.0.10; COOKIE=0xd0000009
OUT="$ROOT/reports/member3/SRCBLOCK_$(date +%Y%m%dT%H%M%S)"; mkdir -p "$OUT"; LOG="$OUT/run.log"
reset_atk() {
  ip -n atk addr flush dev e-atk; ip -n atk link set e-atk address 02:00:00:00:00:10
  ip -n atk addr add $ATK/24 dev e-atk; ip netns exec atk ip neigh flush all 2>/dev/null
}
cleanup() { ovs-ofctl -O OpenFlow13 del-flows $BR "cookie=$COOKIE/-1" 2>/dev/null; reset_atk; log "stopped"; chown -R "${SUDO_USER:-vboxuser}" "$OUT"; }
trap cleanup EXIT
pings() { ip netns exec atk ping -c 25 -i 0.2 -W 1 $DEV 2>/dev/null | awk '/received/{print $4}'; }
log "source-block baseline: $N trials, git $(git rev-parse --short HEAD)"
wait_ready || exit 1
echo "trial,A_same_ip,B_new_ip,C_new_ip_mac,cli_ping,cli_http_ok_of_10" >"$OUT/results.csv"
for n in $(seq 1 "$N"); do
  reset_atk; sleep 2
  ovs-ofctl -O OpenFlow13 add-flow $BR "cookie=$COOKIE,priority=65000,ip,nw_src=$ATK,actions=drop"
  ovs-ofctl -O OpenFlow13 add-flow $BR "cookie=$COOKIE,priority=65000,arp,arp_spa=$ATK,actions=drop"
  sleep 1
  A=$(pings)
  NEWIP=192.168.0.$((50 + n)); ip -n atk addr flush dev e-atk; ip -n atk addr add $NEWIP/24 dev e-atk
  ip netns exec atk ip neigh flush all 2>/dev/null; sleep 1
  B=$(pings)
  ip -n atk link set e-atk address 02:00:00:00:01:$(printf %02x $n); ip netns exec atk ip neigh flush all 2>/dev/null; sleep 1
  C=$(pings)
  CP=$(ip netns exec cli ping -c 10 -i 0.2 -W 1 $DEV 2>/dev/null | awk '/received/{print $4}')
  H=0; for i in $(seq 1 10); do http_ok && H=$((H + 1)); done
  ovs-ofctl -O OpenFlow13 del-flows $BR "cookie=$COOKIE/-1"
  echo "$n,$A,$B,$C,$CP,$H" >>"$OUT/results.csv"
  log "trial $n: same IP $A/25, new IP $B/25, new IP+MAC $C/25, client ping $CP/10, client web $H/10"
done
reset_atk; wait_ready
log "done"

#!/bin/bash
# scripts/auto_sessions.sh — run collection sessions unattended, one after another, within the protocol's
# independence rules (COLLECTION_PROTOCOL.md: at most MAX_PER_DAY sessions per calendar day, at least
# MIN_GAP_H hours between the end of one session and the start of the next).
#
#   sudo OPERATOR=arshia bash scripts/auto_sessions.sh S02-S16        # a range
#   sudo OPERATOR=arshia bash scripts/auto_sessions.sh S02 S03        # or a list
#   sudo OPERATOR=arshia NOW=1 bash scripts/auto_sessions.sh S02      # first session immediately
#   CONTINUE=1: log a failed session and go on with the next (default: stop)
#   MAX_PER_DAY / MIN_GAP_H override the spacing - any override is a protocol deviation and must be reported
#
# For every session it does exactly the manual steps:
#   1. twin_net.sh down; NOWATCHDOG=1 twin_net.sh up; wait for ALL OK; wait 2 min for the web server
#   2. start 'IFACE=twin-mon ./record.sh' in tmux session 'rec'
#   3. SESSION_ID=<id> SESSION_TAG="operator=<name>" scripts/run_protocol.sh
#   4. stop the recorder (Ctrl-C into 'rec')
#   5. check the data: build + merge + validate into a scratch folder (the real dataset is not touched)
#   6. pack data/sessions/<id>.json, data/run_manifest.jsonl and the session's raw files into
#      ~/session_backups/<id>.tar.gz
# It STOPS (and does not start the next session) if a session is not 'complete', has no windows, or fails
# validation: the next ID is not burnt, and a spare (S17, S18) can take the failed one's place.
# Between sessions it waits; the laptop must stay on, plugged in and awake. Progress: ~/session_backups/auto.log
# Watch a running session: sudo tmux attach -t rec  (recorder; detach Ctrl-b d)
[ "$(id -u)" = 0 ] || exec sudo -E bash "$0" "$@"
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
USR="${SUDO_USER:-vboxuser}"; UHOME=$(getent passwd "$USR" | cut -d: -f6)
OPERATOR="${OPERATOR:?set OPERATOR=<your name>}"
MAX_PER_DAY="${MAX_PER_DAY:-2}"; MIN_GAP_H="${MIN_GAP_H:-4}"; GAP_S=$(( ${MIN_GAP_MIN:-$((MIN_GAP_H*60))} * 60 ))   # MIN_GAP_MIN overrides MIN_GAP_H
OUT="$UHOME/session_backups"; mkdir -p "$OUT"; LOG="$OUT/auto.log"; STATEF="$OUT/.ended"   # "<epoch> <id>" per finished session
WORK=$(mktemp -d)

log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*" | tee -a "$LOG"; }
die() { log "STOPPED: $*"; chown -R "$USR:$USR" "$OUT" 2>/dev/null; exit 1; }
REC_OURS=0
trap '[ "$REC_OURS" = 1 ] && tmux kill-session -t rec 2>/dev/null; rm -rf "$WORK"' EXIT
# only one copy at a time (a second copy must never touch the first one's recorder)
exec 9>/run/auto_sessions.lock
flock -n 9 || { echo "auto_sessions.sh is already running (see $LOG) - not starting a second copy"; rm -rf "$WORK"; exit 1; }

# ---- session list: "S02-S16" or "S02 S03 ..."
IDS=(); FAILED=(); STARTED=0
for a in "$@"; do
  if [[ "$a" =~ ^S([0-9]{2})-S([0-9]{2})$ ]]; then
    for n in $(seq $((10#${BASH_REMATCH[1]})) $((10#${BASH_REMATCH[2]}))); do IDS+=("$(printf 'S%02d' "$n")"); done
  elif [[ "$a" =~ ^[SP][0-9]{2}$ ]]; then IDS+=("$a"); else die "bad session id '$a' (use S02-S16 or S02 S03 ...)"; fi
done
[ ${#IDS[@]} -gt 0 ] || die "no sessions given"
for id in "${IDS[@]}"; do [ -e "data/sessions/$id.json" ] && die "$id already exists (data/sessions/$id.json) - sessions are never re-used"; done

# ---- spacing: at most MAX_PER_DAY per calendar day, MIN_GAP_H hours after the previous session ended
wait_for_slot() {
  local first=1
  while true; do
    local now today ended_today last_end next=0 why=""
    now=$(date +%s); today=$(date +%F)
    ended_today=$(awk -v d="$today" '{ if (strftime("%F", $1) == d) n++ } END { print n+0 }' "$STATEF" 2>/dev/null || echo 0)
    last_end=$(tail -n1 "$STATEF" 2>/dev/null | cut -d' ' -f1); last_end=${last_end:-0}
    if [ "$ended_today" -ge "$MAX_PER_DAY" ]; then
      next=$(date -d "tomorrow 00:05" +%s); why="$ended_today sessions already today"
    fi
    local gap_ok=$(( last_end + GAP_S ))
    if [ "${NOW:-0}" != 1 ] || [ "$STARTED" = 1 ]; then
      [ "$gap_ok" -gt "$next" ] && [ "$gap_ok" -gt "$now" ] && { next=$gap_ok; why="${why:+$why, }$((GAP_S/60)) min gap after the last session"; }
    fi
    [ "$next" -le "$now" ] && return 0
    [ "$first" = 1 ] && log "waiting until $(date -d @"$next" '+%a %d %b %H:%M') ($why)"
    first=0; sleep $(( next - now > 600 ? 600 : next - now ))
  done
}

twin_up() {
  for attempt in 1 2; do
    bash network/twin_net.sh down >>"$LOG" 2>&1
    [ "$attempt" = 2 ] && bash network/twin_net.sh clean >>"$LOG" 2>&1
    NOWATCHDOG=1 bash network/twin_net.sh up >>"$LOG" 2>&1
    for _ in $(seq 1 60); do bash network/twin_net.sh status 2>/dev/null | grep -q '^ALL OK' && return 0; sleep 5; done
    log "  twin not ALL OK (attempt $attempt)"
  done
  return 1
}

run_one() {
  local id=$1 t0; t0=$(date +%s); touch -d @"$t0" "$WORK/start.$id"
  log "$id: starting (operator=$OPERATOR)"
  twin_up || die "$id: twin did not come up (ALL OK) - check 'bash network/twin_net.sh status'"
  log "$id: twin ALL OK; waiting 120 s for the web server"; sleep 120

  tmux kill-session -t rec 2>/dev/null
  REC_OURS=1; tmux new-session -d -s rec "cd '$ROOT' && IFACE=twin-mon ./record.sh 2>&1 | tee -a '$OUT/$id.record.log'"
  for _ in $(seq 1 30); do pgrep -af 'run.py record' | grep -q twin-mon && break; sleep 2; done
  pgrep -af 'run.py record' | grep -q twin-mon || die "$id: recorder did not start on twin-mon (see $OUT/$id.record.log)"
  log "$id: recorder running on twin-mon; running the protocol (~45 min)"

  SESSION_ID="$id" SESSION_TAG="operator=$OPERATOR" OPERATOR="$OPERATOR" \
    bash scripts/run_protocol.sh >"$OUT/$id.protocol.log" 2>&1
  local rc=$?
  tmux send-keys -t rec C-c 2>/dev/null
  for _ in $(seq 1 30); do pgrep -f 'run.py record' >/dev/null || break; sleep 2; done
  pkill -INT -f 'run.py record' 2>/dev/null; sleep 2; tmux kill-session -t rec 2>/dev/null
  local status; status=$(python3 -I -c "import json,sys; print(json.load(open(sys.argv[1])).get('status','?'))" "data/sessions/$id.json" 2>/dev/null || echo missing)
  log "$id: protocol exit $rc, session status: $status"

  # data check in a scratch folder (does not touch data/dataset_*)
  ./scripts/build_dataset.sh "$WORK/c.jsonl" >"$WORK/build.log" 2>&1
  python3 -I scripts/merge_sessions.py "$WORK/c.jsonl" >"$WORK/merge.log" 2>&1
  python3 -I scripts/validate_session.py "$WORK/c_sessions.jsonl" --min-episodes 1 >"$WORK/val.log" 2>&1
  local counts result; counts=$(grep -E "^ +$id " "$WORK/merge.log" | sed 's/^ *//'); result=$(grep -E '^RESULT' "$WORK/val.log" | tail -1)
  log "$id: windows: ${counts:-none} | validator: ${result:-?}"

  # backup archive (session file, label file, raw files written during this session)
  local raws; raws=$(find data/raw -maxdepth 1 -name 'session_*.jsonl' -size +1k -newer "$WORK/start.$id" | sort)
  tar czf "$OUT/$id.tar.gz" "data/sessions/$id.json" data/run_manifest.jsonl $raws "$OUT/$id.protocol.log" 2>>"$LOG" \
    && log "$id: backup $OUT/$id.tar.gz ($(du -h "$OUT/$id.tar.gz" | cut -f1); raw files: $(echo $raws | wc -w))"
  chown -R "$USR:$USR" "$OUT" data/sessions 2>/dev/null
  echo "$(date +%s) $id" >>"$STATEF"

  local bad=""
  [ "$status" = complete ] || bad="session status '$status' (not complete) - see $OUT/$id.protocol.log"
  [ -z "$bad" ] && [ -z "$counts" ] && bad="no windows found - see $OUT/$id.record.log"
  [ -z "$bad" ] && ! echo "$result" | grep -q PASS && bad="validation did not pass: $result"
  if [ -n "$bad" ]; then
    [ "${CONTINUE:-0}" = 1 ] || die "$id: $bad; use a spare ID for it"
    log "$id: FAILED ($bad) - continuing (CONTINUE=1); replace it with a spare"; FAILED+=("$id"); return 0
  fi
  log "$id: OK"
}

log "auto_sessions: ${IDS[*]} | operator=$OPERATOR | max $MAX_PER_DAY/day, >= $((GAP_S/60)) min apart | git $(git rev-parse --short HEAD)"
sudo -v
for id in "${IDS[@]}"; do
  wait_for_slot
  STARTED=1
  run_one "$id"
done
log "all done: ${IDS[*]} - archives in $OUT${FAILED[*]:+ | FAILED: ${FAILED[*]}}"

#!/bin/bash
# Live honeypot monitor. Run it in an SSH session; it notifies in that shell.
#   ./watch.sh          follow alerts (terminal bell on high-signal events)
#   ./watch.sh status   one-shot summary, no follow
set -uo pipefail
NS=honeypot
DEPLOY=deploy/honeypot

C_RST=$'\e[0m'; C_DIM=$'\e[2m'; C_RED=$'\e[1;31m'; C_YEL=$'\e[1;33m'
C_CYN=$'\e[36m'; C_GRN=$'\e[32m'; C_MAG=$'\e[1;35m'

hp() { kubectl -n "$NS" exec "$DEPLOY" -- "$@" 2>/dev/null; }

if ! kubectl -n "$NS" get "$DEPLOY" >/dev/null 2>&1; then
  echo "honeypot is not deployed (namespace '$NS' missing). Run ./deploy.sh"; exit 1
fi
PHASE=$(kubectl -n "$NS" get pod -l app=honeypot -o jsonpath='{.items[0].status.phase}' 2>/dev/null)
[ "$PHASE" = "Running" ] || { echo "pod is '$PHASE', not Running:"; kubectl -n "$NS" get pod -l app=honeypot; exit 1; }

# ./watch.sh clear — archive the current alert log and start a fresh one.
# Evidence is never destroyed: the old log is copied to alerts-archive-<ts>.log
# on the PVC, and verbatim request dumps under requests/ are untouched.
if [ "${1:-}" = "clear" ]; then
  hp sh -c '
    ts=$(date -u +%Y%m%dT%H%M%SZ)
    cp /evidence/alerts.log /evidence/alerts-archive-$ts.log 2>/dev/null
    n=$(wc -l < /evidence/alerts.log)
    : > /evidence/alerts.log
    echo "$(date -Is) INFO    alerts cleared ($n lines archived -> alerts-archive-$ts.log)" >> /evidence/alerts.log
    echo "archived $n lines -> alerts-archive-$ts.log"'
  exit 0
fi

status() {
  echo "${C_CYN}── honeypot status ─────────────────────────────${C_RST}"
  kubectl -n "$NS" get pod -l app=honeypot \
    -o custom-columns=POD:.metadata.name,STATUS:.status.phase,RESTARTS:.status.containerStatuses[0].restartCount,AGE:.metadata.creationTimestamp --no-headers
  echo
  echo "${C_DIM}evidence:${C_RST}"
  # A zero count here is the signature of a dead collector. It read as an
  # ordinary "0" for 17.5 h during the 2026-08-13 incident, so say it outright.
  hp sh -c '
    warn() { [ "$1" -eq 0 ] && printf "  <-- NONE COLLECTED"; }
    du -sh /evidence 2>/dev/null
    p=$(ls /evidence/pcap 2>/dev/null | wc -l)
    m=$(ls /evidence/mem 2>/dev/null | wc -l)
    s=$(ls /evidence/live-*.qcow2 2>/dev/null | wc -l)
    echo "  pcap  : $p files$(warn $p)"
    echo "  mem   : $m dumps$(warn $m)"
    echo "  snaps : $s frozen layers$(warn $s)"' \
    | sed -e "s/<-- NONE COLLECTED/${C_RED}<-- NONE COLLECTED${C_RST}/"
  echo
  # Patterns are bracketed ("[p]ython3") so they cannot match the text of this
  # very command in `ps` output. Without that, the old check greped for names
  # that appear in its own argv and reported every detector UP unconditionally
  # — including ones that were dead. Do not un-bracket these.
  #
  # Presence still is not health: on 2026-08-13 collector.py was genuinely
  # running while wedged on a blocked socket, producing nothing for 17.5 h.
  # The artifact counts above are the real check.
  echo "${C_DIM}detectors: ${C_RST}${C_DIM}(process present — cross-check the counts above)${C_RST}"
  hp sh -c '
    check() {
      if [ "$(ps -eo args 2>/dev/null | grep -c "$2")" -gt 0 ]
        then echo "  UP   $1"
        else echo "  DOWN $1  <-- $3"
      fi
    }
    check reqtap.py    "[p]ython3 /config/reqtap.py"    "exploit detection blind"
    check sentinel.sh  "[b]ash /config/sentinel.sh"     "no alerts at all"
    check tcpdump      "[t]cpdump -i tap0"              "no pcap"
    check collector.py "[p]ython3 /config/collector.py" "no RAM dumps or snapshots"
  ' | sed -e "s/^  UP  /  ${C_GRN}UP${C_RST}  /" -e "s/^  DOWN/  ${C_RED}DOWN${C_RST}/"
  echo
  echo "${C_DIM}alert tally:${C_RST}"
  hp sh -c "awk '{print \$2}' /evidence/alerts.log 2>/dev/null | sort | uniq -c | sort -rn" | sed 's/^/  /'
  echo
  # Set HONEYPOT_HOST to check reachability from outside. Not hardcoded: the
  # hostname is the one piece of this repo that identifies a real target.
  if [ -n "${HONEYPOT_HOST:-}" ]; then
    echo "${C_DIM}app reachable from outside?${C_RST}"
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "https://${HONEYPOT_HOST}/" 2>/dev/null)
    if [ "$code" = "200" ]; then echo "  ${C_GRN}HTTP $code — live${C_RST}"; else echo "  ${C_YEL}HTTP ${code:-no answer}${C_RST}"; fi
  fi
  echo "${C_CYN}────────────────────────────────────────────────${C_RST}"
}

status
[ "${1:-}" = "status" ] && exit 0

echo
echo "following alerts — Ctrl-C to stop. ${C_DIM}(bell on EXPLOIT/BINARY/CANARY; PROBE = scanner noise, dimmed)${C_RST}"
echo

kubectl -n "$NS" exec "$DEPLOY" -- tail -n 40 -F /evidence/alerts.log 2>/dev/null |
while IFS= read -r line; do
  sev=$(echo "$line" | awk '{print $2}')
  case "$sev" in
    EXPLOIT) printf '\a%s%s%s\n' "$C_RED" "$line" "$C_RST" ;;
    BINARY)  printf '\a%s%s%s\n' "$C_MAG" "$line" "$C_RST" ;;
    CANARY)  printf '\a%s%s%s\n' "$C_MAG" "$line" "$C_RST" ;;
    EGRESS)  printf '%s%s%s\n'   "$C_YEL" "$line" "$C_RST" ;;
    PROBE)   printf '%s%s%s\n'   "$C_DIM" "$line" "$C_RST" ;;
    EXEC)    printf '%s%s%s\n'   "$C_CYN" "$line" "$C_RST" ;;
    *)       printf '%s%s%s\n'   "$C_DIM" "$line" "$C_RST" ;;
  esac
done

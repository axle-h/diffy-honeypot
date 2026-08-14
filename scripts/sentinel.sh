#!/bin/bash
# Container-side detector. Runs continuously and appends structured, one-line
# alerts to /evidence/alerts.log so history survives whether or not anyone is
# watching. `watch.sh` streams and colourises this.
#
# Severity prefixes:  EXPLOIT  BINARY  EXEC  EGRESS  CANARY  INFO
set -uo pipefail

EVID=/evidence
ALERTS="$EVID/alerts.log"
VM_NET_RE='^192\.168\.77\.'
mkdir -p "$EVID"
touch "$ALERTS"

note() { printf '%s %-7s %s\n' "$(date -Is)" "$1" "$2" >> "$ALERTS"; }
note INFO "sentinel started"

# --- 1. exploit attempts against the app -------------------------------------
# Delegated to reqtap.py, which reassembles whole requests so it can tell the
# CVE signature (Next-Action / __proto__ -> EXPLOIT, dumped verbatim) apart from
# generic WordPress scanners (-> PROBE). Alerting on every POST buries the
# request that matters under internet background noise.
# Respawn loop: if reqtap dies (or /config/reqtap.py is missing), keep retrying
# and record it, rather than losing exploit detection silently — which is
# exactly how a stale ConfigMap dropped this file once.
(
  while :; do
    if [ -f /config/reqtap.py ]; then
      python3 /config/reqtap.py || note ERROR "reqtap exited ($?), respawning in 10s"
    else
      note ERROR "reqtap.py missing from /config — exploit detection DOWN"
    fi
    sleep 10
  done
) &

# --- 2. new outbound destinations (mining pool / C2 / payload host) ----------
# First SYN to any destination the VM hasn't contacted before. This is how you
# find the pool; the Stratum login frame in the pcap then carries the wallet.
tcpdump -i tap0 -l -nn \
  "tcp[tcpflags] & tcp-syn != 0 and tcp[tcpflags] & tcp-ack = 0 and src net 192.168.77.0/24" \
  2>/dev/null |
  while IFS= read -r line; do
    dst=$(echo "$line" | awk '{for(i=1;i<=NF;i++) if($i==">"){print $(i+1); exit}}' | sed 's/:$//')
    [ -z "$dst" ] && continue
    echo "$dst" | grep -qE "$VM_NET_RE" && continue
    grep -qF " EGRESS  $dst" "$ALERTS" 2>/dev/null && continue
    note EGRESS "$dst"
  done &

# --- 3. guest process activity (mirrored to serial by procwatch) ------------
tail -F "$EVID/logs/guest-console.log" 2>/dev/null |
  while IFS= read -r line; do
    case "$line" in
      *" saved="*)                      note BINARY "$line" ;;
      */tmp/*|*/dev/shm/*|*/var/tmp/*)  note EXEC   "$line" ;;
      *base64*|*"| sh"*|*"|sh"*)        note EXEC   "$line" ;;
    esac
  done &

# --- 4. new evidence artefacts ----------------------------------------------
(
  declare -A seen
  while :; do
    for f in "$EVID"/mem/*.raw "$EVID"/live-*.qcow2; do
      [ -e "$f" ] || continue
      [ -n "${seen[$f]:-}" ] && continue
      seen[$f]=1
      note INFO "new artefact $(basename "$f") ($(du -h "$f" 2>/dev/null | cut -f1))"
    done
    sleep 30
  done
) &

wait

#!/bin/bash
# Pull the evidence off the PVC, then delete everything.
#
#   ./teardown.sh [OUTDIR]
#   ./teardown.sh --no-final   skip the final RAM/disk capture
#
# --------------------------------------------------------------------------
# 2026-08-13: reworked after a live incident exposed three ways this script
# would have failed at exactly the moment it mattered. See
# incidents/2026-08-13T0837Z/INCIDENT.md section 3.
#
#   1. It scaled the deployment to 0 BEFORE copying. Guest RAM does not
#      survive that, so the single most valuable artifact was destroyed by
#      the tool meant to preserve it. The final capture now runs first,
#      while the pod is still up.
#   2. It shelled out to `rsync`, which is not installed on the host. Every
#      copy step would have printed "command not found" and continued,
#      because the failure was never checked. Now: cp, and failures are hard.
#   3. It excluded 'base-fedora*.qcow2'. The base image is the BACKING FILE
#      of live.qcow2 — without it the qcow2 chain is unreadable. (The glob
#      never matched the Debian base anyway, so this was luck, not design.)
#      The chain is now also flattened to a raw image inside the pod, because
#      qemu-img does not exist on the host and cannot be run after teardown.
# --------------------------------------------------------------------------
set -euo pipefail
cd "$(dirname "$0")"

FINAL=1
ARGS=()
for a in "$@"; do
  case "$a" in
    --no-final) FINAL=0 ;;
    *) ARGS+=("$a") ;;
  esac
done
OUT="${ARGS[0]:-$HOME/diffy-honeypot-evidence-$(date +%Y%m%d)}"
STAMP=$(date -u +%Y%m%dT%H%M%SZ)

POD_UP=0
kubectl -n honeypot get deploy honeypot >/dev/null 2>&1 &&
  [ "$(kubectl -n honeypot get pod -l app=honeypot --no-headers 2>/dev/null | grep -c Running)" -gt 0 ] &&
  POD_UP=1

# --- 1. final capture, while the guest is still alive -----------------------
if [ "$POD_UP" = 1 ] && [ "$FINAL" = 1 ]; then
  echo "[1/6] final capture (RAM + snapshot) — pod still running"
  # Piped via stdin, not /config: guarantees the FIXED collector runs even if
  # the pod is still serving an older ConfigMap.
  kubectl -n honeypot exec -i deploy/honeypot -- python3 - --once \
    < scripts/collector.py 2>&1 | sed 's/^/    /' || echo "    WARNING: final capture failed"

  echo "[2/6] flattening qcow2 chain -> raw (qemu-img exists only in the pod)"
  FROZEN=$(kubectl -n honeypot exec deploy/honeypot -- sh -c \
    'ls -1t /evidence/index-final-*.json 2>/dev/null | head -1 | xargs -r cat' 2>/dev/null |
    python3 -c 'import json,sys
try:
    d=json.load(sys.stdin); print(d["snapshots"][0]["frozen_layer"])
except Exception:
    print("")' 2>/dev/null || echo "")
  if [ -n "$FROZEN" ]; then
    kubectl -n honeypot exec deploy/honeypot -- sh -c \
      "qemu-img convert -O raw '$FROZEN' /evidence/guest-disk-$STAMP.raw" 2>&1 | sed 's/^/    /' &&
      echo "    flattened $FROZEN -> guest-disk-$STAMP.raw"
  else
    echo "    WARNING: could not identify frozen layer; skipping flatten"
  fi
else
  echo "[1/6] skipping final capture (pod down, or --no-final)"
  echo "[2/6] skipping flatten"
fi

# --- 3. stop the VM ---------------------------------------------------------
if kubectl -n honeypot get deploy honeypot >/dev/null 2>&1; then
  echo "[3/6] stopping the VM (evidence stays on the PVC)"
  kubectl -n honeypot scale deploy/honeypot --replicas=0
  kubectl -n honeypot wait --for=delete pod -l app=honeypot --timeout=120s || true
fi

# --- 4. copy off the PVC ----------------------------------------------------
echo "[4/6] copying evidence -> $OUT"
mkdir -p "$OUT"
# local-path PVCs live on the host disk; copy directly rather than via a pod.
SRC=$(sudo find /var/lib/rancher/k3s/storage -maxdepth 1 -name '*evidence*' -type d 2>/dev/null | head -1)
if [ -n "$SRC" ]; then
  # cp, not rsync: rsync is not installed on this host. Globs are expanded by
  # root inside sh -c, because the invoking user cannot read the PVC.
  # --sparse=always keeps the 20 GB raw image at its true ~2 GB on disk.
  sudo sh -c "cp -a --sparse=always '$SRC'/. '$OUT'/"
  sudo chown -R "$(id -u):$(id -g)" "$OUT"
  echo "    copied: $(du -sh "$OUT" | cut -f1)"
else
  echo "    ERROR: PVC directory not found; copy manually before deleting." >&2
  exit 1
fi

# --- 5. triage + integrity --------------------------------------------------
echo "[5/6] triage + hashing"
{
  echo "## collected $(date -Is)"
  echo; echo "## pcap";                    ls -la "$OUT/pcap" 2>/dev/null | tail -n +2
  echo; echo "## memory dumps";            ls -la "$OUT/mem" 2>/dev/null | tail -n +2
  echo; echo "## snapshot chain (frozen)"; ls -la "$OUT"/live*.qcow2 2>/dev/null
  echo; echo "## flattened raw";           ls -la "$OUT"/guest-disk-*.raw 2>/dev/null
  echo; echo "## exploit requests";        ls -la "$OUT/requests" 2>/dev/null | tail -n +2
  echo; echo "## alert tally";             awk '{print $2}' "$OUT/alerts.log" 2>/dev/null | sort | uniq -c | sort -rn
  echo; echo "## index";                   cat "$OUT"/index*.json 2>/dev/null
} > "$OUT/MANIFEST.txt" 2>&1
( cd "$OUT" && find . -type f ! -name 'MANIFEST.*' -print0 | sort -z |
    xargs -0 sha256sum > MANIFEST.sha256 ) || true
echo "    wrote MANIFEST.txt and MANIFEST.sha256 ($(wc -l < "$OUT/MANIFEST.sha256") files)"

# --- 6. delete ---------------------------------------------------------------
echo "[6/6] deleting namespace (removes pod, PVC and all traces)"
# `|| true`: read returns non-zero on EOF, which under `set -e` would abort the
# script here — after the copy, but before the closing summary. Non-interactive
# runs must fall through to the safe default (keep the namespace), not die.
ok=""
read -r -p "    delete namespace honeypot? [y/N] " ok || true
if [ "$ok" = "y" ]; then
  kubectl delete namespace honeypot --wait=true
else
  echo "    skipped — delete later with: kubectl delete namespace honeypot"
fi

echo
echo "done. Nothing was ever installed on the host."
echo "Analysis hints:"
echo "  verify integrity : (cd $OUT && sha256sum -c MANIFEST.sha256)"
echo "  exploit requests : less $OUT/requests/*.http"
echo "  mount guest fs   : sudo losetup -f --show -r -o 134217728 $OUT/guest-disk-*.raw"
echo "                     sudo mount -o ro,norecovery,noexec,nodev,nosuid /dev/loopN /mnt/x"
echo "                     ('norecovery' is required: live capture => dirty journal)"
echo "  wallet / pool    : strings $OUT/mem/*.raw | grep -iE 'stratum\+tcp|xmrig'"
echo "  stratum in pcap  : tcpdump -r $OUT/pcap/*.pcap -A | grep -i -A3 '\"login\"'"

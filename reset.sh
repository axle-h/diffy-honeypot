#!/bin/bash
# Rebuild the guest from a clean overlay. Keeps the downloaded base image and
# all collected evidence; discards only the VM's disk state and cloud-init seed.
# Needed whenever guest provisioning changes: cloud-init keys off instance-id
# and will SKIP every module if the old overlay survives.
set -euo pipefail
cd "$(dirname "$0")"
D=$(sudo find /var/lib/rancher/k3s/storage -maxdepth 1 -type d -name '*honeypot_evidence*' | head -1)
[ -n "$D" ] || { echo "evidence PVC not found"; exit 1; }

kubectl -n honeypot scale deploy/honeypot --replicas=0 >/dev/null
echo "waiting for pod to fully terminate (rm during termination silently fails)..."
for _ in $(seq 1 36); do
  [ "$(kubectl -n honeypot get pod -l app=honeypot --no-headers 2>/dev/null | wc -l)" = "0" ] && break
  sleep 5
done
[ "$(kubectl -n honeypot get pod -l app=honeypot --no-headers 2>/dev/null | wc -l)" = "0" ] \
  || { echo "pod still running — aborting"; exit 1; }

sudo rm -fv "$D"/live.qcow2 "$D"/live-*.qcow2 "$D"/seed.iso 2>/dev/null | sed 's/^/  /'
sudo ls "$D" | grep -qE '^(live|seed)' && { echo "reset FAILED"; exit 1; } || echo "  guest state clean"

kubectl create configmap honeypot-scripts -n honeypot \
  --from-file=entrypoint.sh=scripts/entrypoint.sh \
  --from-file=net-setup.sh=scripts/net-setup.sh \
  --from-file=collector.py=scripts/collector.py \
  --from-file=reqtap.py=scripts/reqtap.py \
  --from-file=sentinel.sh=scripts/sentinel.sh \
  --from-file=guest-cloud-init.yaml=scripts/guest-cloud-init.yaml \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n honeypot scale deploy/honeypot --replicas=1 >/dev/null
kubectl -n honeypot rollout status deploy/honeypot --timeout=300s

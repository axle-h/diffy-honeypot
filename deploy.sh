#!/bin/bash
# Stand up the honeypot. Nothing is installed on the host: the container pulls
# its own runtime, and `./teardown.sh` removes every trace.
#
#   HONEYPOT_HOST=honeypot.example.com ./deploy.sh
#
# The hostname is supplied at deploy time and substituted into the Ingress. It
# is deliberately NOT committed: the repo describes a deliberately exploitable
# service, so publishing the hostname publishes the address of a target — and
# its A record is the public IP of whatever else that box serves.
set -euo pipefail
cd "$(dirname "$0")"

if [ -z "${HONEYPOT_HOST:-}" ]; then
  echo "REFUSING TO DEPLOY: HONEYPOT_HOST is not set."
  echo "  export HONEYPOT_HOST=honeypot.example.com   (must already resolve here)"
  exit 1
fi

if grep -q "REPLACE-ME" k8s/honeypot.yaml; then
  echo "REFUSING TO DEPLOY: decoy Gemini key not set (Secret 'canary', key gemini-key)."
  echo "  It must LOOK real and BE dead. Never a working key."
  exit 1
fi
if grep -q "OPTIONAL-CANARYTOKEN" k8s/honeypot.yaml; then
  echo "NOTE: AWS canarytoken not set — you will capture credential THEFT in the"
  echo "      pcap, but get no alert when the attacker USES it later."
  echo "      Generate a free 'AWS credentials' token at https://canarytokens.org"
  echo "      and put it in the 'canary' Secret. Continuing without it."
  echo
fi

echo "[1/3] scripts -> ConfigMap"
kubectl create namespace honeypot --dry-run=client -o yaml | kubectl apply -f -
kubectl create configmap honeypot-scripts -n honeypot \
  --from-file=entrypoint.sh=scripts/entrypoint.sh \
  --from-file=net-setup.sh=scripts/net-setup.sh \
  --from-file=collector.py=scripts/collector.py \
  --from-file=reqtap.py=scripts/reqtap.py \
  --from-file=sentinel.sh=scripts/sentinel.sh \
  --from-file=guest-cloud-init.yaml=scripts/guest-cloud-init.yaml \
  --dry-run=client -o yaml | kubectl apply -f -

echo "[2/3] applying manifests (host: $HONEYPOT_HOST)"
sed "s|__HONEYPOT_HOST__|${HONEYPOT_HOST}|g" k8s/honeypot.yaml | kubectl apply -f -

echo "[3/3] waiting for pod"
kubectl -n honeypot rollout status deploy/honeypot --timeout=300s || true
echo
echo "follow boot:   kubectl -n honeypot logs -f deploy/honeypot"
echo "guest console: kubectl -n honeypot exec deploy/honeypot -- tail -f /evidence/logs/guest-console.log"
echo "evidence:      kubectl -n honeypot exec deploy/honeypot -- ls -la /evidence"
echo
echo "REMINDER: time-box this. Run ./teardown.sh when done."

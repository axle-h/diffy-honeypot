#!/bin/bash
# Container entrypoint. Everything is installed at runtime into the container's
# ephemeral filesystem — nothing is ever installed on the host.
set -euo pipefail

EVID=/evidence
DEBIAN_RELEASE="${DEBIAN_RELEASE:-trixie}"
# The observed miner used 2.4 GB RSS. Anything less than ~3 GB and the payload
# OOMs instead of reproducing faithfully.
VM_MEM="${VM_MEM:-3072}"
VM_CPUS="${VM_CPUS:-2}"
APP_PORT="${APP_PORT:-3000}"
SNAP_INTERVAL="${SNAP_INTERVAL:-1800}"

mkdir -p "$EVID"/{pcap,mem,snapshots,logs,guest,requests}
exec > >(tee -a "$EVID/logs/container.log") 2>&1
echo "=== honeypot start $(date -Is) ==="

# ---------------------------------------------------------------- packages ---
if ! command -v qemu-system-x86_64 >/dev/null; then
  echo "[pkg] installing runtime (container-local)"
  dnf -y install --setopt=install_weak_deps=False \
      qemu-kvm qemu-img nftables iproute iputils tcpdump \
      python3 xorriso curl jq procps-ng >/dev/null
fi
QEMU=$(command -v qemu-system-x86_64 || echo /usr/libexec/qemu-kvm)

[ -e /dev/kvm ] || { echo "FATAL: /dev/kvm not present — pod needs the device"; exit 1; }

# ------------------------------------------------------------- base image ---
# Debian genericcloud: ~250 MB, idles around 200 MB RAM, leaving the bulk of
# the guest's 3 GB free for whatever the attacker drops. Stable URL, so no
# mirror-scraping needed.
BASE="$EVID/base-debian-${DEBIAN_RELEASE}.qcow2"
if [ ! -f "$BASE" ]; then
  URL="${GUEST_IMAGE_URL:-https://cloud.debian.org/images/cloud/${DEBIAN_RELEASE}/latest/debian-13-genericcloud-amd64.qcow2}"
  echo "[img] downloading $URL"
  curl -sL --fail -o "$BASE.part" "$URL" || { echo "FATAL: image download failed; set GUEST_IMAGE_URL"; exit 1; }
  mv "$BASE.part" "$BASE"
  echo "[img] sha256 $(sha256sum "$BASE" | cut -d' ' -f1)"
fi

# Base stays pristine; the VM only ever writes to an overlay. That overlay is
# the complete record of every file the attacker touches.
OVERLAY="$EVID/live.qcow2"
if [ ! -f "$OVERLAY" ]; then
  echo "[img] creating overlay"
  qemu-img create -q -f qcow2 -F qcow2 -b "$BASE" "$OVERLAY" 20G
fi

# --------------------------------------------------------------- guest init ---
SEED="$EVID/seed.iso"
if [ ! -f "$SEED" ]; then
  echo "[cloud-init] building seed"
  workdir=$(mktemp -d)
  # `head -c N` exits early and SIGPIPEs `tr`, which under `set -o pipefail` is
  # status 141. Harmless inside a sed argument (status ignored) but FATAL in a
  # variable assignment, where set -e sees it. The trailing `|| true` is what
  # keeps these usable in both positions.
  rnd()  { tr -dc 'A-Za-z0-9'   </dev/urandom 2>/dev/null | head -c "$1" || true; }
  rndu() { tr -dc 'A-Z0-9'      </dev/urandom 2>/dev/null | head -c "$1" || true; }
  rnds() { tr -dc 'A-Za-z0-9/+' </dev/urandom 2>/dev/null | head -c "$1" || true; }

  # Bait credentials must never carry a placeholder that screams "instrumented".
  # An unset canarytoken falls back to a randomly generated but *plausible*
  # value, so the bait still reads as real; it simply won't alert on use.
  AWS_ID="${CANARY_AWS_ID:-}";     case "$AWS_ID"     in ""|OPTIONAL-*) AWS_ID="AKIA$(rndu 16)";;              esac
  AWS_SEC="${CANARY_AWS_SECRET:-}";case "$AWS_SEC"    in ""|OPTIONAL-*) AWS_SEC="$(rnds 40)";;                 esac
  # Fallback bait host is deliberately generic: pointing it at a domain you own
  # would teach the attacker your real domain via the bait itself.
  HOOK="${CANARY_URL:-}";          case "$HOOK"       in ""|OPTIONAL-*) HOOK="https://hooks.internal/services/$(rnd 24)";; esac
  GEM="${CANARY_GEMINI_KEY:-}";    case "$GEM"        in ""|OPTIONAL-*) GEM="AIzaSy$(rnd 33)";;                esac

  sed -e "s|__GEMINI_KEY__|${GEM}|g" \
      -e "s|__AWS_ID__|${AWS_ID}|g" \
      -e "s|__AWS_SECRET__|${AWS_SEC}|g" \
      -e "s|__WEBHOOK__|${HOOK}|g" \
      -e "s|__DB_PASS__|$(rnd 20)|g" \
      -e "s|__SESSION_SECRET__|$(rnd 48)|g" \
      /config/guest-cloud-init.yaml > "$workdir/user-data"
  printf 'instance-id: iid-diffy-prod-01\nlocal-hostname: diffy\n' > "$workdir/meta-data"
  # The guest MUST match the tap's MTU. flannel's overlay is 1450; a 1500-byte
  # guest NIC behind a 1450 tap blackholes large responses (TLS handshakes hang,
  # small requests succeed) — the same trap as the bridge, one hop deeper.
  GUEST_MTU="$(cat /sys/class/net/eth0/mtu 2>/dev/null || echo 1450)"
  cat > "$workdir/network-config" <<NET
version: 2
ethernets:
  primary:
    match: {name: "en*"}
    dhcp4: false
    mtu: ${GUEST_MTU}
    addresses: [192.168.77.10/24]
    routes:
      - to: default
        via: 192.168.77.1
    nameservers: {addresses: [1.1.1.1, 9.9.9.9]}
NET
  xorriso -as mkisofs -quiet -o "$SEED" -V cidata -J -r \
          "$workdir/user-data" "$workdir/meta-data" "$workdir/network-config"
  rm -rf "$workdir"
fi

# ------------------------------------------------------------------ network ---
APP_PORT="$APP_PORT" /config/net-setup.sh

# ------------------------------------------------------------------ capture ---
# PCAP runs on the container side of tap0. The guest cannot see it, cannot
# tamper with it, and cannot delete it. Traefik terminates TLS upstream, so
# what lands here is cleartext HTTP: full exploit bodies, and Stratum login
# frames containing the miner's wallet address.
echo "[cap] starting pcap on tap0"
tcpdump -i tap0 -s 0 -U -w "$EVID/pcap/hp-%Y%m%d-%H%M%S.pcap" -G 3600 -Z root &
echo $! > /run/tcpdump.pid

echo "[cap] starting sentinel (alerts -> /evidence/alerts.log)"
/config/sentinel.sh &

# ---------------------------------------------------------------------- vm ---
echo "[vm] booting (${VM_CPUS} vcpu, ${VM_MEM}MB)"
"$QEMU" \
  -name diffy-honeypot -enable-kvm -cpu host \
  -m "$VM_MEM" -smp "$VM_CPUS" \
  -drive file="$OVERLAY",if=virtio,cache=writeback \
  -drive file="$SEED",if=virtio,media=cdrom,readonly=on \
  -netdev tap,id=n0,ifname=tap0,script=no,downscript=no \
  -device virtio-net-pci,netdev=n0,mac=52:54:00:be:ef:01 \
  -chardev socket,id=qmp,path=/run/qmp.sock,server=on,wait=off \
  -mon chardev=qmp,mode=control \
  -chardev file,id=serlog,path="$EVID/logs/guest-console.log",append=on \
  -serial chardev:serlog \
  -display none -no-reboot &
QEMU_PID=$!
echo "$QEMU_PID" > /run/qemu.pid

# Give QMP a moment, then hand off to the collector.
# Respawn loop, mirroring sentinel.sh's for reqtap: a collector that stops must
# never do so quietly. On 2026-08-13 it wedged for 17.5 h — alive, holding the
# QMP socket, producing nothing — while watch.sh still showed the pod healthy.
for _ in $(seq 30); do [ -S /run/qmp.sock ] && break; sleep 1; done
(
  while :; do
    SNAP_INTERVAL="$SNAP_INTERVAL" python3 /config/collector.py
    printf '%s %-7s %s\n' "$(date -Is)" "ERROR" \
      "collector exited (rc=$?) — RAM/snapshot collection DOWN, respawning in 30s" \
      >> "$EVID/alerts.log"
    sleep 30
  done
) &

trap 'echo "[stop] shutting down"; kill $QEMU_PID 2>/dev/null; kill $(cat /run/tcpdump.pid) 2>/dev/null' TERM INT
wait "$QEMU_PID"
echo "=== vm exited $(date -Is) ==="

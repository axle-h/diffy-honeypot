#!/bin/bash
# Build the VM's only network path, inside the container's netns, and fence it.
# The VM has no other exit: br0/tap0 live here, and every packet it sends
# traverses the nftables `forward` chain below.
set -euo pipefail

VM_NET="192.168.77.0/24"
VM_IP="192.168.77.10"
BR_IP="192.168.77.1"
APP_PORT="${APP_PORT:-3000}"
# The LAN the honeypot must never reach. Defaults to the whole of 10/8 rather
# than a specific site prefix: broader is safer, and it keeps the deployed
# topology out of the repo. Override if your LAN is in 172.16/12 or 192.168/16
# — both are already dropped below regardless.
LAN_NET="${LAN_NET:-10.0.0.0/8}"

# Kubernetes keeps the pod sandbox (and its netns) across container restarts,
# so these can survive a crash. Make setup idempotent or the retry dies here.
echo "[net] clearing any previous state"
ip link del tap0 2>/dev/null || true
ip link del br0  2>/dev/null || true
nft delete table inet hp 2>/dev/null || true

# Inherit the pod interface's MTU. flannel's VXLAN overlay is 1450, and a
# 1500-byte bridge behind it silently blackholes any large response — TLS
# handshakes hang on the certificate flight while small requests succeed.
MTU="$(cat /sys/class/net/eth0/mtu 2>/dev/null || echo 1450)"
echo "[net] creating br0 + tap0 (mtu ${MTU}, inherited from eth0)"
ip link add br0 type bridge
ip link set br0 mtu "$MTU"
ip addr add "${BR_IP}/24" dev br0
ip link set br0 up
ip tuntap add dev tap0 mode tap
ip link set tap0 master br0
ip link set tap0 mtu "$MTU"
ip link set tap0 up

sysctl -qw net.ipv4.ip_forward=1
sysctl -qw net.ipv6.conf.all.disable_ipv6=1
sysctl -qw net.ipv6.conf.default.disable_ipv6=1

POD_IP="$(ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1)"
echo "[net] pod ip=${POD_IP}  vm ip=${VM_IP}  app port=${APP_PORT}"

# Everything the VM must never reach. Ordered deny-first, then a narrow allow.
nft -f - <<EOF
table inet hp {
  chain input {
    type filter hook input priority 0; policy accept;
    # The VM never needs to talk to the container itself (static IP, external DNS).
    iifname "br0" ct state established,related accept
    iifname "br0" drop
  }

  chain forward {
    type filter hook forward priority 0; policy drop;
    ct state established,related accept

    # --- your infrastructure: hard deny ---
    ip saddr ${VM_NET} ip daddr {
      ${LAN_NET},         # LAN (host, router, peers)
      10.42.0.0/16,       # k3s pod network
      10.43.0.0/16,       # k3s service network (incl. API server)
      192.168.0.0/16,
      172.16.0.0/12,
      169.254.0.0/16,     # link-local / cloud metadata
      127.0.0.0/8,
      100.64.0.0/10
    } drop
    ip saddr ${VM_NET} ip daddr ${POD_IP} drop

    # --- abuse ports: keeps this from becoming someone else's incident ---
    ip saddr ${VM_NET} tcp dport {
      22,23,25,110,111,135,139,143,445,465,587,
      993,995,1433,3306,3389,5432,6379
    } drop
    ip saddr ${VM_NET} udp dport { 137,138,161,1900,5353 } drop

    # --- blunt scanning without stopping normal C2/pool traffic ---
    ip saddr ${VM_NET} ct state new limit rate over 60/second drop

    ip saddr ${VM_NET} accept
    ip daddr ${VM_NET} accept
  }

  chain prerouting {
    type nat hook prerouting priority -100; policy accept;
    # Ingress -> Service -> pod:APP_PORT -> the VM.
    # `dnat ip to` (not bare `dnat to`): in an inet table the family is
    # ambiguous and nft rejects the ruleset outright.
    iifname "eth0" tcp dport ${APP_PORT} dnat ip to ${VM_IP}:${APP_PORT}
  }

  chain postrouting {
    type nat hook postrouting priority 100; policy accept;
    ip saddr ${VM_NET} oifname "eth0" masquerade
  }
}
EOF

echo "[net] ruleset active:"
nft list table inet hp | sed 's/^/    /'

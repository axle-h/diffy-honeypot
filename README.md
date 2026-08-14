# diffy honeypot

Re-runs the exact artifact that was compromised (`ghcr.io/axle-h/diffy`, pinned by digest,
`next@15.3.0`) inside a KVM guest, inside a k3s pod, with every collection gap from the
original incident closed.

## Shape

```
internet → Traefik (TLS terminated) → Service → pod ──┐
                                                       │  container netns
                             ┌─────────────────────────┴──────────────────────────┐
                             │  nftables: DNAT in, hard-deny egress to your stuff  │
                             │  tcpdump on tap0  ── cleartext HTTP + Stratum       │
                             │  collector.py via QMP ── RAM dumps + disk snapshots │
                             │                                                     │
                             │      ┌─────── KVM guest (Debian 13) ───────┐         │
                             │      │  podman → diffy@sha256:3b8d3d96…   │         │
                             │      │  auditd execve + procwatch          │         │
                             │      └─────────────────────────────────────┘         │
                             └─────────────────────────────────────────────────────┘
```

The attacker lands as root in a container inside the VM — faithful to the original, where
they landed as root in a k3s pod.

## Nothing touches the host

If the host already has the `kvm` modules loaded, no host packages are needed. QEMU,
nftables and tcpdump are installed at runtime into the container's ephemeral filesystem.
The only host-side footprint is the evidence PVC under
`/var/lib/rancher/k3s/storage`, which is data. `./teardown.sh` copies it off and deletes
the namespace.

## Isolation

The VM's only route out is `tap0` in the container's netns, so every packet crosses the
`forward` chain in `scripts/net-setup.sh`, which drops traffic to your LAN range (set
`LAN_NET`, default `10.0.0.0/8`), `10.42.0.0/16` and `10.43.0.0/16` (k3s pod + service
nets, including the API server), all other RFC1918, link-local, and the container's own
IP. Abuse ports (SMTP, SSH, SMB, RDP, Redis,
databases) are dropped outright and new connections are rate-limited, so this can't become
someone else's incident.

A NetworkPolicy applies the same carve-outs to the **container**, which is what stands up
if someone escapes QEMU. The pod has `automountServiceAccountToken: false`.

**Accepted limitation:** the egress rules live on the far side of the VM boundary. Escape
QEMU into the container and they can be flushed. That's the trade this design makes
knowingly — the VM is the security boundary, the container is packaging.

Escape resistance depends on the **host kernel's KVM** and the **QEMU in the container** —
not on the guest OS. Run it on a current kernel. The container deliberately stays on `fedora:44`
because Fedora ships a much newer `qemu-kvm` than Debian stable, and QEMU is the actual
boundary here. Rebuild the pod periodically to pick up its fixes.

## Guest OS choice

The guest is **Debian 13 genericcloud**, picked on footprint rather than realism. The
attacker exploits Next.js inside the podman container and lands in **Alpine 3.23 /
busybox** — the diffy image's own base — so they never see the guest OS unless they break
out of podman, which the original attacker never did.

What the guest OS does affect is how much RAM is left for the payload. The miner in the
real incident used **2.4 GB RSS**, and the pod is capped at 3840 Mi:

| Guest | Idle RAM | Left for payload (3 GB VM) |
|---|---|---|
| Debian 13 genericcloud | ~150-250 MB | **~2.8 GB** |
| Ubuntu LTS cloud | ~300-400 MB | ~2.6 GB |
| Fedora (systemd + SELinux) | ~600-700 MB | ~2.3 GB — below what the miner wanted |

Avoid Alpine as the *guest*: musl breaks glibc-only droppers, which would filter out
payloads you want to observe.

## Collection — mapped to what we lost last time

| Lost in the real incident | Closed by |
|---|---|
| Original HTTP request (no Traefik access log) | `tcpdump` on `tap0`. TLS terminates at Traefik, so pod→VM traffic is **cleartext** — full exploit bodies, `Next-Action` headers and all. |
| Miner memory: pool, wallet, config | `dump-guest-memory` over QMP every 6 h, from outside the guest. |
| The self-deleting binary | In-guest `procwatch` copies `/proc/<pid>/exe` the moment an unknown or already-unlinked binary appears. |
| Attacker's patches to the running app | qcow2 snapshot chain every 30 min. Each frozen layer holds exactly the blocks written in that window. |
| Every command they ran (we only saw failures) | auditd `execve` rules, mirrored to serial → `/evidence/logs/guest-console.log`. |
| Where stolen credentials go | Canarytoken in place of the Gemini key — you get alerted when it's *used*, with the source IP. |

PCAP, RAM dumps and snapshots are all taken from the container side: the guest cannot see,
tamper with, or delete them. Last time the evidence lived inside the thing that got deleted.

## Monitoring

`./watch.sh` streams alerts into whatever shell you run it in — no external service.

```bash
./watch.sh          # status header, then follow (terminal bell on high-signal events)
./watch.sh status   # one-shot summary, no follow
```

Detection runs container-side in `scripts/sentinel.sh` and appends to
`/evidence/alerts.log`, so history accumulates whether or not anyone is watching.
`watch.sh` just tails and colourises it.

| Alert | Fires on | Bell |
|---|---|---|
| `EXPLOIT` | `Next-Action:` header, `__proto__`, or any POST — cleartext on tap0 | yes |
| `BINARY` | procwatch recovered a binary from `/proc/<pid>/exe` | yes |
| `CANARY` | bait credential touched | yes |
| `EGRESS` | first SYN to a destination the VM has never contacted — **this is how you find the mining pool** | no |
| `EXEC` | execution from `/tmp`, `/dev/shm`, `/var/tmp`, or a `base64 \| sh` pipeline | no |
| `INFO` | new memory dump or frozen snapshot layer | no |

`EGRESS` is the one to watch. A new outbound destination is the pool or the payload host;
the Stratum login frame in the pcap for that IP then carries the wallet address.

## Credentials: decoy vs canarytoken

Two different things, and only one of them alerts.

**`GEMINI_API_KEY` is a decoy** — right shape (`AIza…`, 39 chars), completely dead. A Google
API key *cannot* be a canarytoken: detection requires the provider to report use back to
Thinkst, which exists for AWS (they own the account and see CloudTrail) but not for Google
API keys. So this one proves **theft**, via the pcap — the same channel that leaked the real
key through the error `digest` field.

**The bait `/app/.env` holds real canarytokens** — planted at exactly the path the attacker's
recon probed (`ls -la /app/.env*`). Generate free "AWS credentials" and "Web bug / URL"
tokens at [canarytokens.org](https://canarytokens.org) and drop them into the `canary`
Secret. The AWS one is the highest-signal: attacker tooling such as TruffleHog validates
harvested keys automatically, so it fires on capture, not just on use. Left unset they are
inert bait — harmless, just no alert.

## Run it

```bash
# 1. Generate a "Google API Key" token at canarytokens.org, put it in
#    k8s/honeypot.yaml (Secret 'canary'). deploy.sh refuses to run otherwise.
# 2. Set the hostname the ingress should answer on. Nothing is committed with a
#    real hostname in it — deploy.sh substitutes this at apply time.
export HONEYPOT_HOST=honeypot.example.com
./deploy.sh
kubectl -n honeypot logs -f deploy/honeypot
```

Point DNS for `$HONEYPOT_HOST` at the cluster before deploying. If you are reproducing a
specific incident, reusing the hostname the attacker already probed is what gets you
repeat visits — but see **Before you start** on what that hostname then discloses.

```bash
./teardown.sh                    # copies evidence out, then deletes everything
```

## Analysis

```bash
# exploit requests, in the clear
tcpdump -r pcap/*.pcap -A 'tcp port 3000' | less

# wallet / pool from guest RAM (Monero addresses are 95 chars, start with 4)
strings mem/*.raw | grep -iE 'stratum\+tcp|pool|xmrig|^4[0-9AB][0-9A-Za-z]{93}'

# Stratum login frame in the capture — often the wallet, in plaintext
tcpdump -r pcap/*.pcap -A | grep -i -A3 '"login"'

# what the attacker changed, per 30-minute window
modprobe nbd max_part=8
qemu-nbd -c /dev/nbd0 -r live-<TIMESTAMP>.qcow2
mount /dev/nbd0p1 /mnt && find /mnt -newer /mnt/etc/hostname
```

`index.json` maps each frozen layer to the window it covers.

## Before you start

- **Time-box it.** A week or two. Set a reminder to run `./teardown.sh`.
- **Don't run this at home.** The hostname you expose resolves to the host's public IP,
  and this design advertises that IP as running a deliberately unpatched, deliberately
  exploitable app. On a residential line that IP is your house, and it is very likely
  shared with everything else you host. Put it on a VPS you can burn, on its own address,
  and keep no other service on the same name.
- Miner CPU is capped at 2.5 cores by `resources.limits` so it cannot starve co-tenants.
  Better: don't give it co-tenants.
- Memory dumps rotate at 8 (~24 GB at a 3 GB guest); PCAP rotates hourly, into a 100 Gi PVC.
- If diffy is ever rebuilt on a patched Next.js, the **digest pin** is what keeps this
  exploitable. Don't switch it back to a tag — and keep that image's registry package
  **private**, or you are publishing a pullable known-vulnerable build.
- Evidence is not redacted. It carries attacker IPs and whatever credentials the payload
  handled. `.gitignore` keeps it out of the repo; keep it out of anything you publish too.

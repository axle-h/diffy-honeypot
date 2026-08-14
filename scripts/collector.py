#!/usr/bin/env python3
"""
Evidence collector. Talks to QEMU's QMP socket from the container side, so
every artifact is taken from *outside* the guest: the attacker cannot see the
collection happening, cannot tamper with it, and cannot delete it.

Two artifact streams:

  snapshots  Chains a fresh qcow2 overlay onto the live disk. The layer that
             was active until that moment becomes read-only and now holds
             exactly the blocks written during that interval — i.e. a precise,
             timestamped record of every file the attacker changed, including
             any patch they apply to the running app.

  memory     Full guest RAM dump. This is the artifact we lost last time:
             miner config, pool address, wallet id and any in-memory implant
             live here even when the on-disk binary has been unlinked.

--------------------------------------------------------------------------
2026-08-13: rewritten after this collector silently produced ZERO artifacts
across 17.5 h of a live compromise. Three defects, all fixed below. See
incidents/2026-08-13T0837Z/INCIDENT.md section 3 for the full post-mortem.

  1. QMP argument names are hyphenated. The old code passed **kwargs, so
     `snapshot_file=` went out as `snapshot_file` and QEMU rejected every
     call with "Parameter 'snapshot-file' is missing". Arguments are now
     built as explicit dicts and never touch Python keyword syntax.

  2. The error handler reconnected WITHOUT closing the dead socket. QEMU
     serves one QMP client at a time, so the second connection was accepted
     at the socket layer but never got a greeting, and the collector blocked
     forever in readline(). Now: always close first, and every socket carries
     a timeout so no read can block indefinitely.

  3. Snapshot and memory shared one try block, so the failing snapshot
     starved the memory dump that would have run milliseconds later. The two
     streams now fail independently.
--------------------------------------------------------------------------
"""
import json
import os
import socket
import time
from datetime import datetime, timezone

EVID = "/evidence"
QMP = "/run/qmp.sock"
SNAP_INTERVAL = int(os.environ.get("SNAP_INTERVAL", 1800))     # 30 min
MEM_INTERVAL = int(os.environ.get("MEM_INTERVAL", 21600))      # 6 h
MEM_KEEP = int(os.environ.get("MEM_KEEP", 8))                  # ~16 GB ceiling
SOCK_TIMEOUT = int(os.environ.get("QMP_TIMEOUT", 120))         # never block forever
DUMP_POLL = 5                                                  # query-dump cadence


def ts():
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def log(msg):
    line = f"{datetime.now(timezone.utc).isoformat()} {msg}"
    print(f"[collector] {msg}", flush=True)
    try:
        with open(f"{EVID}/logs/collector.log", "a") as fh:
            fh.write(line + "\n")
    except OSError:
        pass                                    # never let logging kill collection


class Qmp:
    def __init__(self, path):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(SOCK_TIMEOUT)      # defect 2: no unbounded blocking
        self.sock.connect(path)
        self.fh = self.sock.makefile("rwb")
        self.fh.readline()                      # greeting
        self.cmd("qmp_capabilities")

    def cmd(self, execute, arguments=None):
        """Send one QMP command.

        `arguments` is an explicit dict, NOT **kwargs — QMP parameter names
        contain hyphens ('snapshot-file') which are not valid Python
        identifiers. Passing them as keywords is what broke this collector.
        """
        payload = {"execute": execute}
        if arguments:
            payload["arguments"] = arguments
        self.fh.write((json.dumps(payload) + "\n").encode())
        self.fh.flush()
        while True:
            line = self.fh.readline()
            if not line:
                raise RuntimeError("QMP closed")
            msg = json.loads(line)
            if "event" in msg:                  # async event, keep reading
                continue
            if "error" in msg:
                raise RuntimeError(msg["error"].get("desc", str(msg["error"])))
            return msg.get("return")

    def close(self):
        for obj in (getattr(self, "fh", None), getattr(self, "sock", None)):
            try:
                if obj:
                    obj.close()
            except OSError:
                pass


def connect(retries=30, delay=2):
    """Open a QMP session, retrying while QEMU comes up."""
    last = None
    for _ in range(retries):
        try:
            return Qmp(QMP)
        except (OSError, RuntimeError, ValueError) as exc:
            last = exc
            time.sleep(delay)
    raise RuntimeError(f"could not reach QMP: {last}")


def active_disk(q):
    """Find the writable virtio disk (not the cloud-init cdrom)."""
    for dev in q.cmd("query-block"):
        ins = dev.get("inserted") or {}
        if ins.get("ro") or dev.get("removable"):
            continue
        if ins.get("drv") == "qcow2":
            return dev["device"], ins.get("file")
    raise RuntimeError("no writable qcow2 disk found")


def snapshot(q, index):
    dev, current = active_disk(q)
    new = f"{EVID}/live-{ts()}.qcow2"
    q.cmd("blockdev-snapshot-sync",
          {"device": dev, "snapshot-file": new, "format": "qcow2"})
    if not os.path.exists(new):
        raise RuntimeError(f"QMP reported success but {new} is missing")
    log(f"snapshot: froze {current} -> writes now go to {new}")
    index["snapshots"].append({"at": ts(), "frozen_layer": current, "new_active": new})
    return index


def memdump(q, index):
    out = f"{EVID}/mem/mem-{ts()}.raw"
    # detach + poll: a multi-GB dump must not sit on the socket read timeout.
    q.cmd("dump-guest-memory",
          {"paging": False, "protocol": f"file:{out}", "detach": True})
    while True:
        st = q.cmd("query-dump") or {}
        status = st.get("status")
        if status in ("completed", "failed", None):
            break
        time.sleep(DUMP_POLL)
    if status != "completed":
        raise RuntimeError(f"dump-guest-memory status={status}")

    size = os.path.getsize(out) if os.path.exists(out) else 0
    if not size:
        raise RuntimeError(f"dump completed but {out} is empty")
    log(f"memory dump: {out} ({size/1e9:.2f} GB)")
    index["memory"].append({"at": ts(), "file": out, "bytes": size})

    dumps = sorted(f for f in os.listdir(f"{EVID}/mem") if f.endswith(".raw"))
    for old in dumps[:-MEM_KEEP]:
        os.remove(f"{EVID}/mem/{old}")
        log(f"pruned old dump {old}")
    return index


def once():
    """Single snapshot + memory dump, then exit.

    Used by teardown.sh to take a final capture while the pod is still UP.
    RAM does not survive `kubectl scale --replicas=0`, so this must run
    before the VM is stopped, not after.
    """
    os.makedirs(f"{EVID}/mem", exist_ok=True)
    os.makedirs(f"{EVID}/logs", exist_ok=True)
    try:
        q = connect()
    except RuntimeError as exc:
        log(f"FATAL: {exc}")
        return 1

    index = {"started": ts(), "snapshots": [], "memory": []}
    rc = 0
    for name, fn in (("memory", memdump), ("snapshot", snapshot)):
        try:
            index = fn(q, index)
        except Exception as exc:
            log(f"ERROR: final {name} failed: {exc!r}")
            rc = 1
    try:
        with open(f"{EVID}/index-final-{ts()}.json", "w") as fh:
            json.dump(index, fh, indent=2)
    except OSError as exc:
        log(f"ERROR: could not write final index: {exc!r}")
    q.close()
    log("final capture complete")
    return rc


def main():
    os.makedirs(f"{EVID}/mem", exist_ok=True)
    os.makedirs(f"{EVID}/logs", exist_ok=True)

    try:
        q = connect()
    except RuntimeError as exc:
        log(f"FATAL: {exc}")
        return

    log(f"connected; snapshot every {SNAP_INTERVAL}s, memory every {MEM_INTERVAL}s")
    index = {"started": ts(), "snapshots": [], "memory": []}
    last_snap = last_mem = 0.0
    consecutive_failures = 0

    while True:
        now = time.monotonic()

        # Defect 3: the two streams get independent error handling, so a
        # broken snapshot can never starve the memory dump (or vice versa).
        for name, due, interval, fn in (
            ("snapshot", now - last_snap >= SNAP_INTERVAL, SNAP_INTERVAL, snapshot),
            ("memory", now - last_mem >= MEM_INTERVAL, MEM_INTERVAL, memdump),
        ):
            if not due:
                continue
            try:
                index = fn(q, index)
                consecutive_failures = 0
            except Exception as exc:            # QEMU gone, disk full, bad args
                consecutive_failures += 1
                log(f"ERROR: {name} failed: {exc!r}")
                q.close()                       # defect 2: ALWAYS close first
                try:
                    q = connect(retries=3)
                    log("reconnected to QMP")
                except RuntimeError as exc2:
                    log(f"QEMU unreachable — collector exiting: {exc2}")
                    return
            # advance the clock either way; a permanently failing stream must
            # not spin the loop, it should keep failing loudly on schedule.
            if name == "snapshot":
                last_snap = now
            else:
                last_mem = now

        if consecutive_failures and consecutive_failures % 10 == 0:
            log(f"WARNING: {consecutive_failures} consecutive failures — "
                f"collection is DOWN, not merely slow")

        try:
            with open(f"{EVID}/index.json", "w") as fh:
                json.dump(index, fh, indent=2)
        except OSError as exc:
            log(f"ERROR: could not write index.json: {exc!r}")

        time.sleep(10)


if __name__ == "__main__":
    import sys
    raise SystemExit(once() if "--once" in sys.argv else main())

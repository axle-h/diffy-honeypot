#!/usr/bin/env python3
"""
HTTP request tap. Reassembles requests from tcpdump's ASCII output and writes a
verbatim copy of anything carrying the CVE-2025-55182 / CVE-2025-66478
signature to /evidence/requests/.

Traefik terminates TLS upstream, so what crosses tap0 is cleartext — headers and
body exactly as the attacker sent them.

Severity:
  EXPLOIT  Next-Action header or __proto__ in the body -> full request dumped
  PROBE    any other POST (WordPress scanners etc.) -> counted, not dumped

The split matters: alerting EXPLOIT on every POST buries the one request you
actually care about under internet background noise.
"""
import os
import re
import subprocess
import sys
from datetime import datetime, timezone

EVID = "/evidence"
OUT = f"{EVID}/requests"
ALERTS = f"{EVID}/alerts.log"

PKT_HDR = re.compile(r"^\d{2}:\d{2}:\d{2}\.\d+ IP (\S+) > (\S+):")
# tcpdump -A renders the whole packet, so the first payload line carries the
# binary header bytes as dots: "E..(..@.@....*...POST / HTTP/1.1". Anchoring at
# line start silently misses every real request — search and trim instead.
REQ_LINE = re.compile(r"(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) \S+ HTTP/\d")
RESP_LINE = re.compile(r"HTTP/\d\.\d \d{3}")
SIGNATURE = re.compile(r"next-action|__proto__", re.I)
MAX_BYTES = 256 * 1024


def note(sev, msg):
    line = f"{datetime.now(timezone.utc).isoformat()} {sev:<7} {msg}\n"
    with open(ALERTS, "a") as fh:
        fh.write(line)
    print(f"[reqtap] {sev} {msg}", flush=True)


def flush(block, flow):
    """Decide what a completed request block was, and act on it."""
    if not block:
        return
    text = "\n".join(block)
    first = block[0][:200]

    if SIGNATURE.search(text):
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
        path = f"{OUT}/exploit-{ts}.http"
        with open(path, "w") as fh:
            fh.write(f"# captured {ts}\n# flow {flow}\n")
            fh.write("# VERBATIM REQUEST AS RECEIVED (TLS terminated upstream)\n")
            fh.write("#" + "-" * 70 + "\n")
            fh.write(text[:MAX_BYTES])
        note("EXPLOIT", f"CVE signature -> {os.path.basename(path)} | {first}")
    elif block[0].startswith("POST"):
        note("PROBE", first)


def main():
    os.makedirs(OUT, exist_ok=True)
    # REQTAP_STDIN lets the parser be exercised offline against captured text.
    if os.environ.get("REQTAP_STDIN"):
        stream = sys.stdin
    else:
        cmd = ["tcpdump", "-i", "tap0", "-l", "-A", "-nn", "-s", "0", "tcp port 3000"]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                text=True, errors="replace", bufsize=1)
        stream = proc.stdout
        note("INFO", "reqtap started (verbatim dump on CVE signature)")

    block, flow, cur_flow = [], None, None
    for line in stream:
        line = line.rstrip("\n").rstrip("\r")
        m = PKT_HDR.match(line)
        if m:
            cur_flow = f"{m.group(1)} > {m.group(2)}"
            continue
        # tcpdump indents payload; strip the leading tab/spaces it adds.
        payload = line.lstrip("\t")
        if not payload:
            # Keep blank lines once a request is open — the header/body
            # separator is part of what "verbatim" means.
            if block:
                block.append("")
            continue
        mreq = REQ_LINE.search(payload)
        mresp = RESP_LINE.search(payload)
        if mreq:
            flush(block, flow)              # previous request ends here
            # Drop the packet-header noise preceding the method.
            block, flow = [payload[mreq.start():]], cur_flow
        elif mresp:
            flush(block, flow)              # response means the request is done
            block, flow = [], None
        elif block:
            block.append(payload)
            if sum(len(x) for x in block) > MAX_BYTES:
                flush(block, flow)
                block, flow = [], None
    flush(block, flow)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)

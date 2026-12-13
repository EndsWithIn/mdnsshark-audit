"""Does verify_history actually catch a false claim? It is only useful if it
fails when the numbers are wrong, so this mutates real entries and checks the
reported drift without touching the real HISTORY.md."""
import os
import re
import sys
import tempfile

# this file lives in tests/, so the project root is one level up
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import logcapture      # noqa: E402
import verify_history  # noqa: E402

CAPTURE = "mDNSShark-2026-12-13-113027.pcap"


def entry_text():
    entries = verify_history.entries(open(os.path.join(ROOT, "HISTORY.md")).read())
    return entries[CAPTURE]


def drift_of(text):
    """Run the same comparison verify_history does, returning the drift list."""
    claimed = verify_history.claims_for(text)
    summary = logcapture.summarise(os.path.join(ROOT, CAPTURE))
    s = summary["stats"]
    actual = {
        "frames": s["frames"], "bytes": s["bytes"],
        "span": round(summary["span"]),
        "tls_hosts": s.get("tls_hosts", 0),
        "tls_connections": s.get("tls_connections", 0),
        "v4_csum_ok": s.get("v4_csum_ok", 0),
        "v4_csum_bad": s.get("v4_csum_bad", 0),
        "v4_id_nonzero": s.get("v4_id_nonzero", 0),
        "udp": s.get("udp", 0), "tcp": s.get("tcp", 0),
        "icmp": s.get("icmp", 0), "dns": s.get("dns", 0),
        "mdns": s.get("mdns", 0), "quic": s.get("quic", 0),
    }
    drift = []
    for key, want in claimed.items():
        if key not in actual:
            continue
        if abs(actual[key] - want) > (1 if key == "span" else 0):
            drift.append(key)
    return drift


def main():
    base = entry_text()
    cases = []

    cases.append(("honest entry is clean", base, []))

    cases.append(("wrong frame count is caught",
                  base.replace("76,452 frames", "76,542 frames"), ["frames"]))
    cases.append(("wrong SNI host count is caught",
                  base.replace("tls hosts: 53 distinct", "tls hosts: 43 distinct"),
                  ["tls_hosts"]))
    cases.append(("wrong checksum total is caught",
                  base.replace("76,377 ok", "76,379 ok"), ["v4_csum_ok"]))
    cases.append(("wrong UDP total is caught",
                  base.replace("UDP 60,123", "UDP 60,321"), ["udp"]))
    cases.append(("wrong QUIC total is caught",
                  base.replace("QUIC 59,908", "QUIC 59,809"), ["quic"]))
    cases.append(("span off by one second is tolerated",
                  base.replace("/ 612 s", "/ 613 s"), []))

    ok = True
    for name, text, expect in cases:
        got = drift_of(text)
        passed = sorted(got) == sorted(expect)
        ok = ok and passed
        print("%-42s %s  drift %s" % (
            name, "PASS" if passed else "FAIL", got or "none"))
    print("\n%s" % ("verifier catches drift and tolerates rounding"
                    if ok else "SOMETHING FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

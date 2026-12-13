"""Compare what HISTORY.md claims against a fresh parse of each capture.

    python -m verify_history            # report drift
    python -m verify_history --quiet    # only print problems

Read-only. Exit status 1 when a claim no longer matches the file, which is the
signal that a capture was replaced or a parser changed.
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

import logcapture  # noqa: E402

NUM = r"[\d,]+"


def claims_for(entry):
    """Pull the figures a HISTORY.md entry asserts out of its own text."""
    out = {}
    m = re.search(r"(%s) frames / (%s) bytes / ([\d.]+) s" % (NUM, NUM), entry)
    if m:
        out["frames"] = int(m.group(1).replace(",", ""))
        out["bytes"] = int(m.group(2).replace(",", ""))
        out["span"] = float(m.group(3))
    m = re.search(r"tls hosts: (\d+) distinct over (\d+) connections", entry)
    if m:
        out["tls_hosts"] = int(m.group(1))
        out["tls_connections"] = int(m.group(2))
    m = re.search(r"ipv4 csum (%s) ok / (%s) bad" % (NUM, NUM), entry)
    if m:
        out["v4_csum_ok"] = int(m.group(1).replace(",", ""))
        out["v4_csum_bad"] = int(m.group(2).replace(",", ""))
    m = re.search(r"distinct ports: (%s) TCP [^0-9]*(%s) UDP" % (NUM, NUM), entry)
    if m:
        out["tcp_ports"] = int(m.group(1).replace(",", ""))
        out["udp_ports"] = int(m.group(2).replace(",", ""))
    m = re.search(r"ipv4 id nonzero in (%s)" % NUM, entry)
    if m:
        out["v4_id_nonzero"] = int(m.group(1).replace(",", ""))
    m = re.search(r"local: (\S+) \(", entry)
    if m:
        out["local_ip"] = m.group(1)
    # the mix line lists several protocols; read each one it actually names
    for label, key in (("UDP", "udp"), ("TCP", "tcp"), ("ICMP", "icmp"),
                       ("DNS", "dns"), ("MDNS", "mdns"), ("QUIC", "quic")):
        m = re.search(r"(?:^|[ ·])%s (%s)" % (label, NUM), entry, re.M)
        if m:
            out[key] = int(m.group(1).replace(",", ""))
    return out


def entries(text):
    """The auto section's entries, keyed by their capture file name."""
    if logcapture.MARK not in text:
        return {}
    body = text.partition(logcapture.MARK)[2]
    out = {}
    for chunk in body.split("\n### "):
        chunk = chunk.strip()
        if not chunk:
            continue
        chunk = chunk if chunk.startswith("### ") else "### " + chunk
        title = chunk.split("\n", 1)[0]
        m = re.search(r"— (.+)$", title)
        if m:
            out[m.group(1).strip()] = chunk
    return out


def main(argv):
    quiet = "--quiet" in argv
    path = os.path.join(ROOT, "HISTORY.md")
    if not os.path.exists(path):
        print("no HISTORY.md")
        return 1
    logged = entries(open(path).read())
    if not logged:
        print("HISTORY.md has no auto section")
        return 1

    problems = 0
    checked = 0
    if not quiet:
        print("verifying HISTORY.md against a fresh parse\n")

    for name, entry in sorted(logged.items()):
        capture = os.path.join(ROOT, name)
        if not os.path.exists(capture) or name.lower().endswith(".json"):
            if not quiet:
                print("%-46s skipped (no pcap)" % name)
            continue
        claimed = claims_for(entry)
        if not claimed:
            if not quiet:
                print("%-46s skipped (no figures written)" % name)
            continue
        checked += 1
        try:
            summary = logcapture.summarise(capture)
        except Exception as e:
            print("%-46s CANNOT PARSE: %r" % (name, e))
            problems += 1
            continue
        s = summary["stats"]
        actual = {
            "frames": s["frames"],
            "bytes": s["bytes"],
            "span": round(summary["span"]),
            "tls_hosts": s.get("tls_hosts", 0),
            "tls_connections": s.get("tls_connections", 0),
            "v4_csum_ok": s.get("v4_csum_ok", 0),
            "v4_csum_bad": s.get("v4_csum_bad", 0),
            "v4_id_nonzero": s.get("v4_id_nonzero", 0),
            "udp": s.get("udp", 0),
            "tcp": s.get("tcp", 0),
            "icmp": s.get("icmp", 0),
            "dns": s.get("dns", 0),
            "mdns": s.get("mdns", 0),
            "quic": s.get("quic", 0),
            "tcp_ports": s.get("tcp_ports", 0),
            "udp_ports": s.get("udp_ports", 0),
        }
        drift = []
        for key, want in claimed.items():
            if key == "local_ip":
                local = [ip for ip, _b in summary["talkers"].items()
                         if logcapture._private(ip)]
                if want not in local:
                    drift.append("%s: claimed %s, not present" % (key, want))
                continue
            if key not in actual:
                continue
            got = actual[key]
            # the span is written rounded to whole seconds
            tolerates = 1 if key == "span" else 0
            if abs(got - want) > tolerates:
                drift.append("%s: claimed %s, parsed %s" % (
                    key, "{:,}".format(want), "{:,}".format(got)))
        if drift:
            problems += 1
            print("%-46s DRIFT" % name)
            for d in drift:
                print("    %s" % d)
        elif not quiet:
            print("%-46s ok (%d figures match)" % (name, len(claimed)))

    print("\n%d capture(s) verified, %d with drift" % (checked, problems))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

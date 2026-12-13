"""Audit connection keep-alives in the capture: TCP zero-payload ACK probes,
QUIC idle/ping cadence, and per-flow regular heartbeat intervals."""
import collections
import os
import statistics
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from logcapture import frames, _ip_at

TCP = collections.defaultdict(lambda: {"ts": [], "ka": [], "bytes": 0, "pkts": 0,
                                       "syn": 0, "fin": 0, "rst": 0})
UDP = collections.defaultdict(lambda: {"ts": [], "bytes": 0, "pkts": 0})
tcp_lens = collections.Counter()


def flow_name(a, b):
    return a + " | " + b


for path in sorted(f for f in os.listdir(".") if f.endswith(".pcap")):
    for ts, lt, pkt in frames(path):
        ip = _ip_at(pkt, lt)
        if not ip or len(ip) < 20 or ip[0] >> 4 != 4:
            continue
        ihl = (ip[0] & 0xF) * 4
        tot = struct.unpack("!H", ip[2:4])[0]
        pr = ip[9]
        src = ".".join(str(x) for x in ip[12:16])
        dst = ".".join(str(x) for x in ip[16:20])
        l4 = ip[ihl:tot] if ihl <= tot <= len(ip) else ip[ihl:]
        if pr == 6 and len(l4) >= 20:
            sp, dp = struct.unpack("!HH", l4[:4])
            doff = ((l4[12] >> 4) & 0xF) * 4
            flags = l4[13]
            plen = len(l4) - doff if len(l4) > doff else 0
            # canonical direction-independent key, keep both endpoints named
            a, b = src + ":" + str(sp), dst + ":" + str(dp)
            key = (min(a, b), max(a, b))
            f = TCP[key]
            f["ts"].append(ts)
            f["pkts"] += 1
            f["bytes"] += tot
            if flags & 0x02:
                f["syn"] += 1
            if flags & 0x01:
                f["fin"] += 1
            if flags & 0x04:
                f["rst"] += 1
            tcp_lens[plen] += 1
            # a keep-alive probe: no payload, ACK only, not SYN/FIN/RST
            if plen == 0 and (flags & 0x10) and not (flags & 0x07):
                f["ka"].append(ts)
        elif pr == 17 and len(l4) >= 8:
            sp, dp, ulen = struct.unpack("!HHH", l4[:6])
            a, b = src + ":" + str(sp), dst + ":" + str(dp)
            key = (min(a, b), max(a, b))
            f = UDP[key]
            f["ts"].append(ts)
            f["pkts"] += 1
            f["bytes"] += tot


def cadence(stamps):
    """Most common gap (rounded to 0.1 s) and how regular it is."""
    if len(stamps) < 3:
        return None
    gaps = [b - a for a, b in zip(stamps, stamps[1:]) if b > a]
    if not gaps:
        return None
    hist = collections.Counter(round(g, 1) for g in gaps)
    mode, count = hist.most_common(1)[0]
    return {"n": len(gaps), "mode": mode, "count": count,
            "share": count / len(gaps),
            "median": statistics.median(gaps),
            "min": min(gaps), "max": max(gaps)}


print("=== TCP flows with zero-payload ACK runs (keep-alive candidates) ===")
rows = []
for key, f in TCP.items():
    if len(f["ka"]) < 5:
        continue
    c = cadence(f["ka"])
    if not c:
        continue
    rows.append((c["count"], key, f, c))
rows.sort(key=lambda r: -r[3]["share"] * r[3]["n"])
for _c, key, f, c in rows[:20]:
    print("\n%s" % key[0])
    print("  <-> %s" % key[1])
    print("  %d pkts, %.1f KB, syn %d fin %d rst %d" %
          (f["pkts"], f["bytes"] / 1024, f["syn"], f["fin"], f["rst"]))
    print("  zero-payload ACKs: %d, gaps n=%d mode %.1fs (%.0f%% of gaps), median %.1fs, range %.1f–%.1f s"
          % (len(f["ka"]), c["n"], c["mode"], 100 * c["share"], c["median"],
             c["min"], c["max"]))
if not rows:
    print("  none: no TCP flow carries a repeating empty-ACK pattern")

print("\n=== TCP payload length distribution (top) ===")
for ln, c in tcp_lens.most_common(10):
    print("  payload %3d B  x%d" % (ln, c))

print("\n=== QUIC / UDP flows, longest-lived, with gap character ===")
quic = []
for key, f in UDP.items():
    if f["pkts"] < 50:
        continue
    c = cadence(f["ts"])
    if not c:
        continue
    quic.append((c["median"], key, f, c))
quic.sort(key=lambda r: r[3]["n"], reverse=True)
for _m, key, f, c in quic[:15]:
    print("\n%s  <->  %s" % (key[0], key[1]))
    print("  %d pkts, %.1f KB, gaps n=%d median %.2fs mode %.1fs, longest idle %.1fs"
          % (f["pkts"], f["bytes"] / 1024, c["n"], c["median"], c["mode"], c["max"]))

print("\n=== idle-time histogram across all flows ===")
allgaps = collections.Counter()
for f in list(TCP.values()) + list(UDP.values()):
    for a, b in zip(f["ts"], f["ts"][1:]):
        g = b - a
        if g >= 5:
            allgaps[int(g // 5) * 5] += 1
for bucket, c in sorted(allgaps.items()):
    print("  %3d–%3d s idle: %d occurrences" % (bucket, bucket + 5, c))

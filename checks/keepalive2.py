"""Isolated empty-ACK probes: a keep-alive is an ACK that stands alone, not one
of the thousands of ACKs following data. Keep only empty ACKs with no neighbour
within 1 s, then test the remaining stamps for a period."""
import collections, os, struct, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from logcapture import frames, _ip_at

flows = collections.defaultdict(list)   # key -> [(ts, dir, flags, plen, tot)]
FORWARD = 0

for path in sorted(f for f in os.listdir(".") if f.endswith(".pcap")):
    for ts, lt, pkt in frames(path):
        ip = _ip_at(pkt, lt)
        if not ip or len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 6:
            continue
        ihl = (ip[0] & 0xF) * 4
        tot = struct.unpack("!H", ip[2:4])[0]
        src = ".".join(str(x) for x in ip[12:16])
        dst = ".".join(str(x) for x in ip[16:20])
        l4 = ip[ihl:tot] if ihl <= tot <= len(ip) else ip[ihl:]
        if len(l4) < 20:
            continue
        sp, dp = struct.unpack("!HH", l4[:4])
        doff = ((l4[12] >> 4) & 0xF) * 4
        flags = l4[13]
        plen = max(0, len(l4) - doff)
        a, b = src + ":" + str(sp), dst + ":" + str(dp)
        key = (min(a, b), max(a, b))
        flows[key].append((ts, src, a, b, flags, plen, tot))

print("=== isolated empty-ACK keep-alive probes (no neighbour within 1.0 s) ===")
hits = 0
for key, pk in flows.items():
    pk.sort()
    stamps = [p[0] for p in pk]
    iso = []
    for i, p in enumerate(pk):
        if p[5] != 0 or not (p[4] & 0x10) or (p[4] & 0x07):
            continue
        prev_gap = p[0] - stamps[i - 1] if i else 1e9
        next_gap = stamps[i + 1] - p[0] if i + 1 < len(stamps) else 1e9
        if prev_gap >= 1.0 and next_gap >= 1.0:
            iso.append(p)
    if len(iso) < 2:
        continue
    hits += 1
    gaps = [round(b[0] - a[0], 1) for a, b in zip(iso, iso[1:])]
    hist = collections.Counter(gaps)
    mode, cnt = hist.most_common(1)[0]
    print("\n%s  <->  %s" % (key[0], key[1]))
    print("  %d isolated empty ACKs; gaps %s" % (len(iso), gaps[:14]))
    print("  modal gap %.1fs (%d of %d) -> %s" % (
        mode, cnt, len(gaps),
        "periodic keep-alive" if cnt >= max(2, len(gaps) * 0.5) else "irregular, not a keep-alive"))
if not hits:
    print("  none: no TCP flow sends a repeating standalone empty ACK")

print("\n=== long-idle flows (the ones a NAT or tunnel would expire) ===")
for key, pk in sorted(flows.items(), key=lambda kv: -(kv[1][-1][0] - kv[1][0][0])):
    span = pk[-1][0] - pk[0][0]
    if span < 200:
        continue
    gaps = [b[0] - a[0] for a, b in zip(pk, pk[1:])]
    print("  %-26s %-26s lifespan %5.0fs, %4d pkts, longest silence %5.1fs"
          % (key[0], key[1], span, len(pk), max(gaps) if gaps else 0))

print("\n=== non-443 TCP ports (anything unexpected) ===")
svc = collections.Counter()
for key in flows:
    svc[key[1].rsplit(":", 1)[-1]] += 1
for port, n in svc.most_common():
    if port not in ("443", "80"):
        print("  port %-6s %d flow(s)" % (port, n))

"""Everything the capture knows about 202.241.206.201: its flows, timing,
what shared the wire with it, and whether its traffic pattern is SNI-carrying
or something else."""
import collections, os, struct, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from logcapture import frames, _ip_at

TARGET = "202.241.206.201"
rows = []
all_ts = []

for path in sorted(f for f in os.listdir(".") if f.endswith(".pcap")):
    for ts, lt, pkt in frames(path):
        all_ts.append(ts)
        ip = _ip_at(pkt, lt)
        if not ip or len(ip) < 20 or ip[0] >> 4 != 4:
            continue
        src = ".".join(str(x) for x in ip[12:16])
        dst = ".".join(str(x) for x in ip[16:20])
        if TARGET not in (src, dst):
            continue
        ihl = (ip[0] & 0xF) * 4
        tot = struct.unpack("!H", ip[2:4])[0]
        pr = ip[9]
        ttl = ip[8]
        l4 = ip[ihl:tot] if ihl <= tot <= len(ip) else ip[ihl:]
        sp = dp = None
        flags = 0
        plen = 0
        if pr == 6 and len(l4) >= 20:
            sp, dp = struct.unpack("!HH", l4[:4])
            flags = l4[13]
            doff = ((l4[12] >> 4) & 0xF) * 4
            plen = max(0, len(l4) - doff)
        elif pr == 17 and len(l4) >= 8:
            sp, dp, ulen = struct.unpack("!HHH", l4[:6])
            plen = ulen - 8
        rows.append((ts, src, sp, dst, dp, pr, flags, plen, tot, ttl))

base = all_ts[0]
print("packets involving %s: %d" % (TARGET, len(rows)))
if rows:
    print("first at +%.1fs, last at +%.1fs, span %.0fs" %
          (rows[0][0] - base, rows[-1][0] - base, rows[-1][0] - rows[0][0]))
    print("\n t(s)   src             -> dst             proto flags  payload ttl")
    for r in rows[:60]:
        ts, src, sp, dst, dp, pr, flags, plen, tot, ttl = r
        fn = ""
        if pr == 6:
            for bit, nm in ((2, "S"), (16, "A"), (1, "F"), (4, "R"), (8, "P")):
                if flags & bit:
                    fn += nm
        print("%6.1f  %-15s:%-5s -> %-15s:%-5s %-5s %-5s %5d %5d %3d" %
              (ts - base, src, sp, dst, dp, "TCP" if pr == 6 else ("UDP" if pr == 17 else pr),
               fn, plen, tot, ttl))
    # gaps between connection attempts
    syns = [r for r in rows if r[5] == 6 and (r[6] & 0x02) and not (r[6] & 0x10)
            and r[1] != TARGET]
    if len(syns) > 1:
        print("\nconnection attempts (SYN from device), %d:" % len(syns))
        prev = None
        for s in syns:
            gap = "" if prev is None else "  (+%.1fs)" % (s[0] - prev)
            print("  +%.1fs  port %s%s" % (s[0] - base, s[2], gap))
            prev = s[0]
    # what ports did we use
    print("\nsource ports used toward it: %s" % sorted({r[2] for r in rows if r[1] != TARGET and r[2]}))
    ttls = collections.Counter(r[9] for r in rows if r[1] == TARGET)
    print("TTL on its replies: %s (a lower value than 64 means extra hops)" % dict(ttls))
    mine = collections.Counter(r[9] for r in rows if r[1] != TARGET)
    print("TTL we sent: %s" % dict(mine))

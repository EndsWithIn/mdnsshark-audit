"""Is anything actually offered *to* this device? Look for SYNs that arrive
rather than leave, and for peers that are not answering one of our own ports."""
import collections, os, struct, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from logcapture import frames, _ip_at

DEVICE = ("100.64.0.1", "192.168.1.78")
arriving_syn = []
leaving_syn = collections.Counter()
peer_ports = collections.Counter()

for path in sorted(f for f in os.listdir(".") if f.endswith(".pcap")):
    for ts, lt, pkt in frames(path):
        ip = _ip_at(pkt, lt)
        if not ip or len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 6:
            continue
        ihl = (ip[0] & 0xF) * 4
        src = ".".join(str(x) for x in ip[12:16])
        dst = ".".join(str(x) for x in ip[16:20])
        l4 = ip[ihl:]
        if len(l4) < 20:
            continue
        sp, dp = struct.unpack("!HH", l4[:4])
        flags = l4[13]
        if not (flags & 0x02) or (flags & 0x10):
            continue          # not a bare SYN
        if src in DEVICE:
            leaving_syn[(dst, dp)] += 1
        else:
            arriving_syn.append((round(ts), src, sp, dst, dp))

print("SYNs leaving the device: %d" % sum(leaving_syn.values()))
print("SYNs arriving at the device: %d" % len(arriving_syn))
if arriving_syn:
    for r in arriving_syn[:40]:
        print("  t=%s FROM %s:%s -> %s:%s" % r)
else:
    print("  none — every TCP connection was opened by the device itself.")
print("\ndistinct remote services the device opened:")
for (ip, port), n in leaving_syn.most_common(12):
    print("  %-22s:%-6d x%d" % (ip, port, n))

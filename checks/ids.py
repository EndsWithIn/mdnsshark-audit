"""Which packets carry a nonzero IPv4 identification, contrary to the
capture's 'ipv4.identification is synthesized as 0' disclaimer."""
import struct, collections

data = open("mDNSShark-2026-12-13-113027.pcap", "rb").read()
end = "<" if data[:4] == b"\xd4\xc3\xb2\xa1" else ">"
off, n, hits = 24, len(data), []
by_proto = collections.Counter()
vals = collections.Counter()
while off + 16 <= n:
    ts, tus, incl, orig = struct.unpack(end + "IIII", data[off:off+16])
    off += 16
    pkt = data[off:off+incl]
    off += incl
    if len(pkt) < 20 or pkt[0] >> 4 != 4:
        continue
    ident = struct.unpack("!H", pkt[4:6])[0]
    if ident:
        proto = pkt[9]
        src = ".".join(str(x) for x in pkt[12:16])
        dst = ".".join(str(x) for x in pkt[16:20])
        ihl = (pkt[0] & 0xF) * 4
        sp = dp = "-"
        if proto == 17 and len(pkt) >= ihl + 4:
            sp, dp = struct.unpack("!HH", pkt[ihl:ihl+4])
        elif proto == 6 and len(pkt) >= ihl + 4:
            sp, dp = struct.unpack("!HH", pkt[ihl:ihl+4])
        hits.append((ts, ident, proto, src, sp, dst, dp, orig))
        by_proto[proto] += 1
        vals[ident] += 1

print("nonzero-ID IPv4 packets: %d" % len(hits))
print("by IP protocol: " + ", ".join("%d x%d" % kv for kv in by_proto.most_common()))
print("distinct ID values: %d, most common %s" % (len(vals), vals.most_common(5)))
print("\nfirst 25:")
for ts, ident, proto, src, sp, dst, dp, orig in hits[:25]:
    print("  id=%-6d proto=%-3d %s:%-5s -> %s:%-5s %5dB" % (ident, proto, src, sp, dst, dp, orig))

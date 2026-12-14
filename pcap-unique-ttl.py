import struct, collections

data = open("mDNSShark-2026-12-13-234521.pcap", "rb").read()
off, n = 24, 0
rows = []
while off + 16 <= len(data):
    s, us, incl, orig = struct.unpack("<IIII", data[off:off+16]); off += 16
    p = data[off:off+incl]; off += incl; n += 1
    if p[0] >> 4 != 4: continue
    ihl = (p[0] & 0xf) * 4
    ttl = p[8]
    if ttl in (64, 255): continue
    src = ".".join(map(str, p[12:16])); dst = ".".join(map(str, p[16:20]))
    rows.append((n, s + us/1e6, ttl, p[9], src, dst, ihl))

for r in rows:
    n_, ts, ttl, pr, src, dst, ihl = r
    # TCP header for same packet
    print(n_, "%.3f" % ts, "ttl=%d proto=%d" % (ttl, pr), src, "->", dst)

# also: does any source address appear with more than one TTL?

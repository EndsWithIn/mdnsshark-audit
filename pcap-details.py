import struct, collections

data = open("mDNSShark-2026-12-13-234521.pcap", "rb").read()
off, n = 24, 0
ipid = collections.Counter(); fl = collections.Counter(); ttl = collections.Counter()
tos = collections.Counter(); dnsq = collections.Counter(); itype = collections.Counter()
p128 = collections.Counter(); tcpsyn = 0; tcp_ports = collections.Counter()
while off + 16 <= len(data):
    s, us, incl, orig = struct.unpack("<IIII", data[off:off+16]); off += 16
    p = data[off:off+incl]; off += incl
    v = p[0] >> 4
    if v == 4:
        ihl = (p[0] & 0xf) * 4
        ipid[struct.unpack(">H", p[4:6])[0]] += 1
        fl[struct.unpack(">H", p[6:8])[0]] += 1
        ttl[p[8]] += 1; tos[p[1]] += 1
        pr = p[9]; l4 = p[ihl:]
        if pr == 17 and len(l4) >= 8:
            sp, dp = struct.unpack(">HH", l4[:4])
            if dp == 53 or sp == 53:
                b = l4[8:]
                # crude: find qname
                try:
                    i = 12; lbl = []
                    while b[i]:
                        l = b[i]; lbl.append(b[i+1:i+1+l].decode()); i += 1 + l
                    dnsq[".".join(lbl)] += 1
                except Exception as e:
                    dnsq["<unparsed>"] += 1
        if pr == 6 and len(l4) >= 20:
            sp, dp = struct.unpack(">HH", l4[:4])
            f = l4[13]
            tcp_ports[(sp, dp)] += 1
    elif v == 6:
        nh = p[6]; pl = struct.unpack(">H", p[4:6])[0]
        p128["nexthdr=%d payloadlen=%d" % (nh, pl)] += 1
    n += 1

print("first N identifiers:", list(ipid.most_common(6)))
print("flags/DF values:", dict(fl))
print("TTL:", dict(ttl))
print("TOS:", dict(tos))
print("IPv6 next-header/payloadlen top:", p128.most_common(6), "total v6:", sum(p128.values()))
print("DNS queries:")
for k, v in dnsq.most_common(20): print("  ", k, v)
print("TCP port pairs top:")
for k, v in tcp_ports.most_common(12): print("  ", k, v)

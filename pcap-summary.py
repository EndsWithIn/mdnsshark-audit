import struct, collections, sys

def read_name(buf, i):
    parts, hops = [], 0
    while i < len(buf):
        l = buf[i]
        if l == 0:
            i += 1; break
        if l & 0xc0 == 0xc0:
            ptr = ((l & 0x3f) << 8) | buf[i+1]
            sub, _ = read_name(buf, ptr)
            parts.append(sub)
            i += 2
            hops += 1
            if hops > 10: break
            break
        parts.append(buf[i+1:i+1+l].decode("utf-8", "replace"))
        i += 1 + l
    return ".".join(p for p in parts if p), i

def fmt6(p, off):
    return ":".join("%02x%02x" % (p[off + i], p[off + i + 1]) for i in range(0, 16, 2))


def parse_mdns(buf):
    if len(buf) < 12: return [], []
    qd, an, ns, ar = struct.unpack(">HHHH", buf[4:12])
    i = 12
    names, qtypes = [], []
    for _ in range(qd):
        nm, i = read_name(buf, i)
        qt, qc = struct.unpack(">HH", buf[i:i+4]); i += 4
        names.append(nm); qtypes.append(qt)
    for _ in range(an + ns + ar):
        if i >= len(buf): break
        nm, i = read_name(buf, i)
        if i + 10 > len(buf): break
        t, c, ttl, rdl = struct.unpack(">HHIH", buf[i:i+10]); i += 10
        rd = buf[i:i+rdl]; i += rdl
        names.append(nm)
        # encode service context from PTR target
        if t == 12 and rdl:
            tgt, _ = read_name(buf, i - rdl)
            names.append("PTR->" + tgt)
    return [x for x in names if x], qtypes

with open("mDNSShark-2026-12-13-234521.pcap", "rb") as f:
    data = f.read()

magic = struct.unpack("<I", data[:4])[0]
assert magic == 0xa1b2c3d4
le = True
major, minor, thiszone, sigfigs, snaplen, network = struct.unpack("<HHiIII", data[4:24])
print("pcap v%d.%d snaplen=%d linktype=%d" % (major, minor, snaplen, network))

off = 24
n = 0
ts_first = ts_last = None
proto = collections.Counter()
talkers = collections.Counter()
sport = collections.Counter()
clamped = 0
first_ts = None
with open("packets.tsv", "w") as out:
    out.write("idx\tts\tlen\tproto\tsrc\tsport\tdst\tdport\tinfo\n")
    while off + 16 <= len(data):
        s, us, incl, orig = struct.unpack("<IIII", data[off:off+16])
        off += 16
        pkt = data[off:off+incl]
        off += incl
        if len(pkt) < incl:
            print("truncated packet at", n); break
        ts = s + us / 1e6
        if first_ts is None: first_ts = ts
        if ts < first_ts - 1: clamped += 1
        ts_first = ts if ts_first is None else ts_first
        ts_last = ts
        n += 1
        # linktype 101 is raw IP, so the version nibble decides the header layout.
        # Reading the protocol from byte 9 is correct only for IPv4: on an IPv6
        # packet that byte sits inside the source address, which is how this script
        # used to report its 21 IPv6 packets as "proto128". Branch on the version
        # first, and let both families share the transport block below.
        p = pkt[14:] if network == 1 else pkt
        ver = p[0] >> 4
        info = ""
        sp = dp = None
        if ver == 6:
            src, dst, pr, ihl = fmt6(p, 8), fmt6(p, 24), p[6], 40
        elif ver == 4:
            ihl = (p[0] & 0xf) * 4
            src = ".".join(map(str, p[12:16]))
            dst = ".".join(map(str, p[16:20]))
            pr = p[9]
        else:
            src = dst = "?"
            pr = None
            ihl = 0
            info = "unparsed IP version %d" % ver
            proto["ipv%d" % ver] += 1
        if pr is None:
            pass
        elif pr == 17:
            sp, dp = struct.unpack(">HH", p[ihl:ihl+4])
            payload = p[ihl+8:]
            if dp == 5353 or sp == 5353:
                names, qtypes = parse_mdns(payload)
                info = "mDNS " + ",".join(names[:6])
                for nm in names: talkers[nm] += 1
            proto["UDP" if ver == 4 else "IPv6/UDP"] += 1
        elif pr == 6:
            sp, dp = struct.unpack(">HH", p[ihl:ihl+4])
            tcpflags = p[ihl+13]
            doff = (p[ihl+12] >> 4) * 4
            info = "TCP flags=%02x" % tcpflags
            proto["TCP" if ver == 4 else "IPv6/TCP"] += 1
        elif pr == 1:
            info = "ICMP type=%d" % p[ihl]
            proto["ICMP" if ver == 4 else "IPv6/ICMP"] += 1
        else:
            proto["proto%d" % pr if ver == 4 else "IPv6/proto%d" % pr] += 1
        if sp is not None:
            sport["%s:%s" % (src, sp)] += 1
            sport["%s:%s" % (dst, dp)] += 1
        out.write("%d\t%.6f\t%d\t%s\t%s\t%s\t%s\t%s\t%s\n" % (n, ts, orig, pr, src, sp, dst, dp, info))

print("packets:", n, "duration %.1fs" % (ts_last - ts_first), "clamped(<first):", clamped)
print("protocols (IPv4 first, then IPv6 by next-header):", dict(proto))
print("top ports:")
for k, v in sport.most_common(15): print("  ", k, v)
print("mDNS names:")
for k, v in talkers.most_common(40): print("  ", k, v)

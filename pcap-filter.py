import struct, sys

# usage: run with args ["192.168.1.246"] or ["192.168.1.246:5353"] or ["192.168.1.246", "5353"]
target = sys.argv[1] if len(sys.argv) > 1 else "192.168.1.246"
port = sys.argv[2] if len(sys.argv) > 2 else None
if ":" in target:
    target, port = target.rsplit(":", 1)

data = open("mDNSShark-2026-12-13-234521.pcap", "rb").read()


def read_name(buf, i):
    parts = []
    while i < len(buf):
        l = buf[i]
        if l == 0:
            break
        if l & 0xc0 == 0xc0:
            sub, _ = read_name(buf, ((l & 0x3f) << 8) | buf[i + 1])
            parts.append(sub)
            break
        parts.append(buf[i + 1:i + 1 + l].decode("utf-8", "replace"))
        i += 1 + l
    return ".".join(p for p in parts if p), i


def rr_list(buf, i, qd, an, ns, ar):
    out = []
    for _ in range(qd):
        nm, i = read_name(buf, i)
        qt, qc = struct.unpack(">HH", buf[i:i + 4]); i += 4
        out.append("Q %s type=%d" % (nm, qt))
    for _ in range(an + ns + ar):
        if i >= len(buf):
            break
        nm, i = read_name(buf, i)
        if i + 10 > len(buf):
            break
        t, c, ttl, rdl = struct.unpack(">HHIH", buf[i:i + 10]); i += 10
        rd_start = i; rd = buf[i:i + rdl]; i += rdl
        detail = ""
        if t == 1 and rdl == 4:
            detail = ".".join(map(str, rd))
        elif t in (12, 2, 5):
            detail, _ = read_name(buf, rd_start)
        elif t == 16:
            detail = rd.decode("utf-8", "replace").replace("\x00", " ")
        elif t == 33 and rdl >= 6:
            pri, wt, pt = struct.unpack(">HHH", rd[:6])
            h, _ = read_name(buf, rd_start + 6)
            detail = "pri=%d wt=%d port=%d %s" % (pri, wt, pt, h)
        elif t == 28 and rdl == 16:
            detail = ":".join("%x" % x for x in [rd[i:i+2].hex() for i in range(0, 16, 2)])
        elif t in (26, 47) and rdl >= 3:
            h, _ = read_name(buf, rd_start + 3)
            detail = h
        out.append("  RR %s type=%d ttl=%d %s" % (nm, t, ttl, detail))
    return out


off, n = 24, 0
hits = []
while off + 16 <= len(data):
    s, us, incl, orig = struct.unpack("<IIII", data[off:off + 16]); off += 16
    p = data[off:off + incl]; off += incl; n += 1
    if p[0] >> 4 != 4:
        continue
    ihl = (p[0] & 0xf) * 4
    src = ".".join(map(str, p[12:16])); dst = ".".join(map(str, p[16:20]))
    pr = p[9]; l4 = p[ihl:]
    sp = dp = None
    if pr in (6, 17) and len(l4) >= 4:
        sp, dp = struct.unpack(">HH", l4[:4])
    match = target in (src, dst)
    if port is not None:
        match = match and str(port) in (str(sp), str(dp))
    if not match:
        continue
    ts = s + us / 1e6
    lines = ["#%d %.6f %s -> %s proto=%d sport=%s dport=%s ttl=%d tos=%d len=%d"
             % (n, ts, src, dst, pr, sp, dp, p[8], p[1], orig)]
    if pr == 17:
        mdns = l4[8:]
        if sp == 5353 or dp == 5353:
            qd, an, ns, ar = struct.unpack(">HHHH", mdns[4:12])
            lines.append("  mDNS flags=0x%04x qd=%d an=%d ns=%d ar=%d" % (struct.unpack(">H", mdns[2:4])[0], qd, an, ns, ar))
            lines += rr_list(mdns, 12, qd, an, ns, ar)
        lines.append("  payload(%d bytes): %s" % (len(mdns), mdns[:96].hex()))
        lines.append("  full hex: " + l4.hex())
    elif pr == 6:
        flags = l4[13]
        lines.append("  TCP flags=0x%02x win=%d payload=%d" % (flags, struct.unpack(">H", l4[14:16])[0], len(l4) - (l4[12] >> 4) * 4))
        lines.append("  full hex: " + l4.hex())
    hits.append("\n".join(lines))

print("target=%s port=%s hits=%d" % (target, port, len(hits)))
print("\n\n".join(hits[:40]))
left = len(hits) - 40
print("\n... %d more hits appended to matches.txt" % left if left > 0 else "")
open("matches.txt", "w").write("\n\n".join(hits) + "\n")

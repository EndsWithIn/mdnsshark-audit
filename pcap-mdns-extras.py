import struct

data = open("mDNSShark-2026-12-13-234521.pcap", "rb").read()
T = {1: "A", 2: "NS", 5: "CNAME", 12: "PTR", 16: "TXT", 28: "AAAA", 33: "SRV", 47: "NSEC"}


def rn(buf, i):
    out, g = [], 0
    while i < len(buf) and g < 40:
        g += 1
        l = buf[i]
        if l == 0:
            i += 1
            break
        if l & 0xC0 == 0xC0:
            if i + 1 < len(buf):
                s, _ = rn(buf, ((l & 0x3F) << 8) | buf[i + 1])
                out.append(s)
            i += 2
            break
        out.append(buf[i + 1:i + 1 + l].decode("utf-8", "replace"))
        i += 1 + l
    return ".".join(x for x in out if x), min(i, len(buf))


def name_or_ip(buf, i, rd, t):
    if t == 1 and len(rd) == 4:
        return ".".join(map(str, rd))
    if t == 28 and len(rd) == 16:
        return ":".join(rd[j:j + 2].hex() for j in range(0, 16, 2))
    if t in (2, 5, 12):
        v, _ = rn(buf, i)
        return v
    if t == 33 and len(rd) >= 6:
        pr, wt, pt = struct.unpack(">HHH", rd[:6])
        h, _ = rn(buf, i + 6)
        return "port=%d target=%s" % (pt, h)
    if t == 16:
        ps, j = [], 0
        while j < len(rd):
            ln = rd[j]
            ps.append(rd[j + 1:j + 1 + ln].decode("utf-8", "replace"))
            j += 1 + ln
        return " | ".join(ps)
    return rd.hex()


off = 24
pn = 0
while off + 16 <= len(data):
    s, us = struct.unpack("<II", data[off:off + 8])
    incl = struct.unpack("<I", data[off + 8:off + 12])[0]
    off += 16
    pkt = data[off:off + incl]
    off += incl
    pn += 1
    ip = pkt[14:] if len(pkt) > 34 and pkt[12:14] in (b"\x08\x00", b"\x86\xdd") else pkt
    if len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 17:
        continue
    ihl = (ip[0] & 0xF) * 4
    tot = min(struct.unpack(">H", ip[2:4])[0], len(ip))
    if tot < ihl + 8:
        continue
    udp = ip[ihl:tot]
    sp, dp = struct.unpack(">HH", udp[:4])
    if 5353 not in (sp, dp):
        continue
    d = udp[8:] + b"\x00" * 64
    src = ".".join(map(str, ip[12:16]))
    fl = struct.unpack(">H", d[2:4])[0]
    qd, an, ns, ar = struct.unpack(">HHHH", d[4:12])
    i = 12
    for _ in range(qd):
        _, i = rn(d, i)
        i += 4
    secs = [("AN", an), ("NS", ns), ("AR", ar)]
    printed_header = False
    for label, cnt in secs:
        for _ in range(cnt):
            nm, i = rn(d, i)
            if i + 10 > len(d):
                break
            t, c, ttl, rdl = struct.unpack(">HHIH", d[i:i + 10])
            rdi = i + 10
            rd = d[rdi:rdi + rdl]
            i = rdi + rdl
            if not printed_header:
                print("== #%d %.3f %s:%d qr=%d an=%d ns=%d ar=%d ttl=%d" % (
                    pn, s + us / 1e6, src, sp, fl >> 15, an, ns, ar, ip[8]))
                printed_header = True
            print("   %s %-50s %-5s ttl=%-6d %s" % (
                label, nm, T.get(t, t), ttl, name_or_ip(d, rdi, rd, t)))

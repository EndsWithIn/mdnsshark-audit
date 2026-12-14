import struct

data = open("mDNSShark-2026-12-13-234521.pcap", "rb").read()
off, n = 24, 0
out = []
while off + 16 <= len(data):
    s, us, incl, orig = struct.unpack("<IIII", data[off:off+16]); off += 16
    p = data[off:off+incl]; off += incl; n += 1
    if n <= 483 or p[0] >> 4 != 4: continue
    ihl = (p[0] & 0xf) * 4
    src = ".".join(map(str, p[12:16])); dst = ".".join(map(str, p[16:20]))
    if "192.168.1.246" not in (src, dst): continue
    pr = p[9]; l4 = p[ihl:]
    sp = dp = None
    if pr in (6, 17) and len(l4) >= 4:
        sp, dp = struct.unpack(">HH", l4[:4])
    payload = b""
    if pr == 6:
        payload = l4[(l4[12] >> 4) * 4:]
    elif pr == 17:
        payload = l4[8:]
    ascii_ = "".join(chr(c) if 32 <= c < 127 else "." for c in payload[:200])
    out.append("#%d %.6f %s:%s -> %s:%s proto=%d len=%d flags=0x%02x\n  ascii: %s" % (
        n, s + us/1e6, src, sp, dst, dp, pr, orig,
        l4[13] if pr == 6 else 0, ascii_))
print("\n\n".join(out))
print("\nhits:", len(out))

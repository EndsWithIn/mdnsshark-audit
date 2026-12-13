"""Identify the protocol on 202.241.206.201:443 — dump the first payload of
each connection and test for a TLS ClientHello / SNI."""
import os, struct, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from logcapture import frames, _ip_at

TARGET = "202.241.206.201"
seen = 0
for path in sorted(f for f in os.listdir(".") if f.endswith(".pcap")):
    for ts, lt, pkt in frames(path):
        ip = _ip_at(pkt, lt)
        if not ip or len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 6:
            continue
        src = ".".join(str(x) for x in ip[12:16])
        dst = ".".join(str(x) for x in ip[16:20])
        if TARGET not in (src, dst):
            continue
        ihl = (ip[0] & 0xF) * 4
        tot = struct.unpack("!H", ip[2:4])[0]
        l4 = ip[ihl:tot] if ihl <= tot <= len(ip) else ip[ihl:]
        if len(l4) < 20:
            continue
        sp, dp = struct.unpack("!HH", l4[:4])
        doff = ((l4[12] >> 4) & 0xF) * 4
        payload = l4[doff:]
        if not payload:
            continue
        if src != TARGET:
            seen += 1
            if seen > 3:
                break
            print("=== device -> peer, payload %d bytes ===" % len(payload))
            print(payload[:64].hex(" "))
            print(repr(payload[:64]))
            # TLS record header check
            if payload[0] == 0x16:
                print("TLS record: type=handshake ver=%02x%02x len=%d" %
                      (payload[1], payload[2], struct.unpack("!H", payload[3:5])[0]))
                if payload[5] == 1:
                    p = 5 + 4 + 2
                    ver = payload[p:p+2]
                    p += 2
                    p += 32
                    sl = payload[p]; p += 1 + sl
                    cl = struct.unpack("!H", payload[p:p+2])[0]; p += 2 + cl
                    dl = payload[p]; p += 1 + dl
                    end = p + 2 + struct.unpack("!H", payload[p:p+2])[0]
                    p += 2
                    print("  cipher suites: %d, compression: %d, SNI search..." %
                          (cl // 2, dl))
                    while p + 4 <= min(len(payload), end):
                        et, el = struct.unpack("!HH", payload[p:p+4])
                        if et == 0:
                            seg = payload[p+4:p+4+el]
                            q = 2
                            while q + 3 <= len(seg):
                                nt = seg[q]
                                nlen = struct.unpack("!H", seg[q+1:q+3])[0]
                                if nt == 0:
                                    print("  SNI = %s" % seg[q+3:q+3+nlen].decode("latin-1"))
                                q += 3 + nlen
                        p += 4 + el
            elif payload[:1] == b"\x17":
                print("TLS application-data record directly (session resumption)")
            else:
                print("not a TLS ClientHello")
    if seen > 3:
        break

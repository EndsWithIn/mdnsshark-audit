"""Every TLS SNI in the capture, using stream reassembly. The earlier audit
reported 0 SNI because it only looked inside single segments; hellos here are
1.5 KB and always span several. This is the real host list."""
import collections, os, struct, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from logcapture import frames, _ip_at


def stitch(chunks):
    chunks = sorted(chunks)
    out = bytearray()
    for seq, p in chunks:
        if out and p[:8] and bytes(out[-8:]) == p[:8]:
            out += p[8:]
        else:
            out += p
    return bytes(out)


def find_sni(b):
    i = b.find(b"\x16\x03")
    while i >= 0 and i + 6 < len(b):
        try:
            if b[i + 5] != 1:
                i = b.find(b"\x16\x03", i + 1)
                continue
            p = i + 9 + 2 + 32
            sl = b[p]; p += 1 + sl
            cl = struct.unpack("!H", b[p:p+2])[0]; p += 2 + cl
            dl = b[p]; p += 1 + dl
            elen = struct.unpack("!H", b[p:p+2])[0]; p += 2
            end = min(len(b), p + elen)
            while p + 4 <= end:
                et, el = struct.unpack("!HH", b[p:p+4])
                if et == 0:
                    seg = b[p+4:p+4+el]
                    q = 2
                    while q + 3 <= len(seg):
                        nt = seg[q]
                        nlen = struct.unpack("!H", seg[q+1:q+3])[0]
                        return seg[q+3:q+3+nlen].decode("latin-1")
                p += 4 + el
        except Exception:
            pass
        i = b.find(b"\x16\x03", i + 1)
    return None


streams = collections.defaultdict(lambda: {"chunks": [], "peer": None, "resumed": 0})
resumed = 0
for path in sorted(f for f in os.listdir(".") if f.endswith(".pcap")):
    for ts, lt, pkt in frames(path):
        ip = _ip_at(pkt, lt)
        if not ip or len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 6:
            continue
        src = ".".join(str(x) for x in ip[12:16])
        dst = ".".join(str(x) for x in ip[16:20])
        ihl = (ip[0] & 0xF) * 4
        tot = struct.unpack("!H", ip[2:4])[0]
        l4 = ip[ihl:tot] if ihl <= tot <= len(ip) else ip[ihl:]
        if len(l4) < 20:
            continue
        sport, dport = struct.unpack("!HH", l4[:4])
        doff = ((l4[12] >> 4) & 0xF) * 4
        payload = l4[doff:]
        if not payload:
            continue
        key = (src, sport, dst, dport)
        s = streams[key]
        s["chunks"].append((struct.unpack("!I", l4[4:8])[0], payload))
        s["peer"] = dst

hosts = collections.Counter()
unresolved = collections.Counter()
for key, s in streams.items():
    st = stitch(s["chunks"])
    n = find_sni(st)
    if n:
        hosts[n] += 1
    elif st[:1] == b"\x17":
        unresolved["session resumption (no hello in capture)"] += 1
    else:
        unresolved["no hello / not TLS"] += 1

print("TLS hosts recovered by SNI (%d distinct, %d connections):" % (len(hosts), sum(hosts.values())))
for h, c in hosts.most_common():
    print("  %-55s x%d" % (h, c))
print("\nunresolved streams: %s" % dict(unresolved))

"""Reassemble each TCP stream to 202.241.206.201:443 and parse the ClientHello
SNI out of it. The hello is 1,533 bytes and spans segments, so it has to be
stitched before the Server Name extension can be read."""
import collections, os, struct, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from logcapture import frames, _ip_at

TARGET = "202.241.206.201"
streams = collections.defaultdict(list)   # sport -> [(seq, payload)]

for path in sorted(f for f in os.listdir(".") if f.endswith(".pcap")):
    for ts, lt, pkt in frames(path):
        ip = _ip_at(pkt, lt)
        if not ip or len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 6:
            continue
        src = ".".join(str(x) for x in ip[12:16])
        dst = ".".join(str(x) for x in ip[16:20])
        if TARGET not in (src, dst) or src == TARGET:
            continue
        ihl = (ip[0] & 0xF) * 4
        tot = struct.unpack("!H", ip[2:4])[0]
        l4 = ip[ihl:tot] if ihl <= tot <= len(ip) else ip[ihl:]
        if len(l4) < 20:
            continue
        sport, dport = struct.unpack("!HH", l4[:4])
        seq = struct.unpack("!I", l4[4:8])[0]
        doff = ((l4[12] >> 4) & 0xF) * 4
        payload = l4[doff:]
        if payload:
            streams[sport].append((seq, payload))


def stitch(chunks):
    """Put payloads in sequence order and drop the overlap duplicates the
    stream proxy introduces."""
    chunks.sort()
    out = bytearray()
    for seq, p in chunks:
        if not out:
            out += p
            continue
        # assume the first chunk starts the stream
        if p[:8] and bytes(out[-8:]) == p[:8]:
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
                    names = []
                    while q + 3 <= len(seg):
                        nt = seg[q]
                        nlen = struct.unpack("!H", seg[q+1:q+3])[0]
                        names.append((nt, seg[q+3:q+3+nlen].decode("latin-1")))
                        q += 3 + nlen
                    return names
                p += 4 + el
        except Exception:
            pass
        i = b.find(b"\x16\x03", i + 1)
    return None


print("TCP streams to %s: %d" % (TARGET, len(streams)))
allnames = collections.Counter()
for sport, chunks in sorted(streams.items()):
    stream = stitch(chunks)
    names = find_sni(stream)
    shown = False
    if names:
        for nt, n in names:
            allnames[n] += 1
            print("  port %-6d stream %6d B  SNI(%d) = %s" % (sport, len(stream), nt, n))
        shown = True
    if not shown:
        head = stream[:40]
        kind = "app-data" if head[:1] == b"\x17" else (
            "handshake" if head[:1] == b"\x16" else "other")
        print("  port %-6d stream %6d B  %s  %s" % (sport, len(stream), kind,
                                                    head[:16].hex(" ")))

print("\nSNI summary:")
for n, c in allnames.most_common():
    print("  %-50s %d of %d connections" % (n, c, len(streams)))
if not allnames:
    print("  no SNI recovered from any stream")

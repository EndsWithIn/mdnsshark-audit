"""Count the mDNS frames in the mDNSShark capture, split every way the report tries to.

    pcap-mdns-count

Reads `mDNSShark-2026-12-13-234521.pcap` (linktype 101, raw IP) and prints:

  * every frame with UDP source or destination port 5353;
  * the same split by IP version, by sender, and by sender x version;
  * the multicast destinations seen (224.0.0.251 / ff02::fb);
  * queries vs responses (mDNS QR bit), because "own" may mean one of those.

Why it exists: `mDNSShark-report.md` says "45 mDNS frames — 38 own (24 IPv4 / 21
IPv6)", and 24 + 21 = 45. Two of those three numbers must be wrong. The script
that would settle it, `pcap-mdns-dump`, is not in this repository, so this counts
the same thing from the pcap directly, with no name parsing: only the header
fields that decide whether a frame is mDNS.

IPv6 matters here and the older `pcap-summary` mislabels it: that script reads
protocol from byte 9 of the raw IP packet, which is inside the IPv6 address for a
v6 packet, so its `proto128: 21` line is really "21 IPv6 packets", not a protocol.
This script branches on the version nibble first.
"""
import struct
import collections

PCAP = "mDNSShark-2026-12-13-234521.pcap"
MDNS = 5353
MCAST = {"224.0.0.251", "ff02:0000:0000:0000:0000:0000:0000:00fb"}
PHONE = {"192.168.1.63", "fe80:0000:0000:0000:0c8d:829b:6c81:f50f"}


def src4(b):
    return ".".join(str(x) for x in b)


def src6(b):
    return ":".join("%02x%02x" % (b[i], b[i + 1]) for i in range(0, 16, 2))


with open(PCAP, "rb") as f:
    data = f.read()

magic = struct.unpack("<I", data[:4])[0]
if magic != 0xa1b2c3d4:
    raise SystemExit("not a little-endian libpcap file: %08x" % magic)
snaplen, network = struct.unpack("<II", data[16:24])
if network != 101:
    raise SystemExit("expected linktype 101 (raw IP), got %d" % network)

off = 24
idx = 0
rows = []

while off + 16 <= len(data):
    s, us, incl, orig = struct.unpack("<IIII", data[off:off + 16])
    off += 16
    p = data[off:off + incl]
    off += incl
    idx += 1
    if len(p) < 20:
        continue

    ver = p[0] >> 4
    if ver == 4:
        if p[9] != 17:
            continue
        ihl = (p[0] & 0xF) * 4
        src, dst = src4(p[12:16]), src4(p[16:20])
        udp = ihl
        ver_s = "IPv4"
    elif ver == 6:
        if p[6] != 17:          # no extension headers in this capture
            continue
        src, dst = src6(p[8:24]), src6(p[24:40])
        udp = 40
        ver_s = "IPv6"
    else:
        continue

    if udp + 8 > len(p):
        continue
    sp, dp, ulen = struct.unpack(">HHH", p[udp:udp + 6])
    if sp != MDNS and dp != MDNS:
        continue

    payload = p[udp + 8:udp + ulen]
    qr = "resp" if len(payload) >= 3 and (payload[2] & 0x80) else "query"
    an = struct.unpack(">H", payload[6:8])[0] if len(payload) >= 12 else 0
    rows.append({
        "idx": idx, "ts": s + us / 1e6, "ver": ver_s, "src": src,
        "sport": sp, "dst": dst, "dport": dp, "qr": qr, "an": an,
        "len": orig,
    })

print("mDNS frames (udp sport or dport 5353): %d" % len(rows))
print("port 5353 as destination: %d, as source: %d"
      % (sum(1 for r in rows if r["dport"] == MDNS),
         sum(1 for r in rows if r["sport"] == MDNS)))

print("\nby IP version:")
for k, v in collections.Counter(r["ver"] for r in rows).most_common():
    print("   %-5s %d" % (k, v))

print("\nby sender:")
by_src = collections.Counter(r["src"] for r in rows)
for k, v in by_src.most_common():
    print("   %-40s %d" % (k, v))

print("\nby sender x version:")
for (src, ver), v in sorted(collections.Counter(
        (r["src"], r["ver"]) for r in rows).items(), key=lambda kv: -kv[1]):
    print("   %-40s %-5s %d" % (src, ver, v))

print("\nby query/response:")
for k, v in collections.Counter(r["qr"] for r in rows).most_common():
    print("   %-6s %d" % (k, v))

print("\nmulticast destinations seen:")
mc = collections.Counter(r["dst"] for r in rows if r["dst"] in MCAST)
for k, v in mc.most_common():
    print("   %-12s %d" % (k, v))
other = [r for r in rows if r["dst"] not in MCAST and r["dport"] == MDNS]
print("   unicast to 5353: %d" % len(other))
print("   (IPv6 multicast above is ff02::fb; it is a real v6 multicast address and is")
print("    counted as multicast, not as unicast — the v6 spelling just carries the zeros.)")

# The two readings the report could have meant by "own".
phone = [r for r in rows if r["src"] in PHONE]
print("\ncandidate readings of \"38 own\":")
print("   sent by the phone (192.168.1.63 / its v6 addrs): %d (IPv4 %d / IPv6 %d)"
      % (len(phone),
         sum(1 for r in phone if r["ver"] == "IPv4"),
         sum(1 for r in phone if r["ver"] == "IPv6")))
q = [r for r in rows if r["qr"] == "query"]
print("   queries: %d (IPv4 %d / IPv6 %d)"
      % (len(q), sum(1 for r in q if r["ver"] == "IPv4"),
         sum(1 for r in q if r["ver"] == "IPv6")))
resp = [r for r in rows if r["qr"] == "resp"]
print("   responses: %d (IPv4 %d / IPv6 %d)"
      % (len(resp),
         sum(1 for r in resp if r["ver"] == "IPv4"),
         sum(1 for r in resp if r["ver"] == "IPv6")))

print("\nall frames:")
for r in rows:
    print("   #%-5d %.3f %-5s %-40s:%-5d -> %-45s:%-5d %-6s an=%d len=%d"
          % (r["idx"], r["ts"], r["ver"], r["src"], r["sport"],
             r["dst"], r["dport"], r["qr"], r["an"], r["len"]))

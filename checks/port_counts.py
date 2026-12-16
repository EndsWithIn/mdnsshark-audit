"""How many distinct TCP and UDP ports does the capture contain?

Counts every port that appears on either side of a packet, both directions,
which is the figure HISTORY.md quotes. Prints only.

Run it by hand to see the numbers behind two figures `check` holds the
documents to: the 140 TCP / 207 UDP counts, and the exact list of ports below
1024 (53, 123, 443, 853, 993). It writes nothing, so a disagreement found here
is fixed in the documents, not here.
"""
import collections
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from logcapture import frames, _ip_at  # noqa: E402

tcp_ports = collections.Counter()
udp_ports = collections.Counter()
low = collections.Counter()

for name in sorted(f for f in os.listdir(".") if f.endswith(".pcap")):
    for _ts, lt, pkt in frames(name):
        ip = _ip_at(pkt, lt)
        if not ip or len(ip) < 20:
            continue
        ver = ip[0] >> 4
        if ver == 4:
            ihl = (ip[0] & 0xF) * 4
            if ihl < 20:
                continue
            tot = struct.unpack("!H", ip[2:4])[0]
            proto = ip[9]
            l4 = ip[ihl:tot] if ihl <= tot <= len(ip) else ip[ihl:]
        elif ver == 6:
            if len(ip) < 40:
                continue
            proto = ip[6]
            plen = struct.unpack("!H", ip[4:6])[0]
            l4 = ip[40:40 + plen] if plen else ip[40:]
        else:
            continue
        if proto == 6 and len(l4) >= 20:
            sp, dp = struct.unpack("!HH", l4[:4])
            tcp_ports[sp] += 1
            tcp_ports[dp] += 1
        elif proto == 17 and len(l4) >= 8:
            sp, dp = struct.unpack("!HH", l4[:4])
            udp_ports[sp] += 1
            udp_ports[dp] += 1

for port in set(tcp_ports) | set(udp_ports):
    if port < 1024:
        low[port] = tcp_ports[port] + udp_ports[port]

both = set(tcp_ports) & set(udp_ports)
union = set(tcp_ports) | set(udp_ports)

print("TCP ports: %d" % len(tcp_ports))
print("UDP ports: %d" % len(udp_ports))
print("in both protocols: %d %s" % (len(both), sorted(both)))
print("union, each port counted once: %d" % len(union))
print("arithmetic: %d + %d - %d = %d" % (
    len(tcp_ports), len(udp_ports), len(both),
    len(tcp_ports) + len(udp_ports) - len(both)))
print("privileged ports touched: %s" % sorted(low))
print("\nbusiest TCP ports: %s" % ", ".join(
    "%d (%d pkts)" % kv for kv in tcp_ports.most_common(8)))
print("busiest UDP ports: %s" % ", ".join(
    "%d (%d pkts)" % kv for kv in udp_ports.most_common(8)))

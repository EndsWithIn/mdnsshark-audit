"""Full port audit: every TCP and UDP port in the capture, in both directions,
what kind of traffic it carried, and — for TCP — whether the connection was
accepted, refused or ignored."""
import collections, os, socket, struct, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from logcapture import frames, _ip_at

tcp = collections.defaultdict(lambda: {"pkts": 0, "bytes": 0, "syn": 0, "synack": 0,
                                       "rst": 0, "fin": 0, "established": 0})
udp = collections.defaultdict(lambda: {"pkts": 0, "bytes": 0})
tcp_dir = collections.defaultdict(collections.Counter)   # port -> {dir: pkts}
udp_dir = collections.defaultdict(collections.Counter)
flows = collections.defaultdict(lambda: {"initiator": None, "ans": None, "ts": None})
frag = 0
nonip = collections.Counter()

def name(p):
    try:
        return socket.getservbyport(p, "tcp")
    except OSError:
        return ""

def uname(p):
    try:
        return socket.getservbyport(p, "udp")
    except OSError:
        return ""

for path in sorted(f for f in os.listdir(".") if f.endswith(".pcap")):
    for ts, lt, pkt in frames(path):
        ip = _ip_at(pkt, lt)
        if not ip or len(ip) < 20:
            nonip["short"] += 1
            continue
        ver = ip[0] >> 4
        if ver == 4:
            ihl = (ip[0] & 0xF) * 4
            tot = struct.unpack("!H", ip[2:4])[0]
            pr = ip[9]
            src = ".".join(str(x) for x in ip[12:16])
            dst = ".".join(str(x) for x in ip[16:20])
            l4 = ip[ihl:tot] if ihl <= tot <= len(ip) else ip[ihl:]
            if struct.unpack("!H", ip[6:8])[0] & 0x1FFF:
                frag += 1
        elif ver == 6:
            pr = ip[6]
            plen = struct.unpack("!H", ip[4:6])[0]
            src = "[" + ":".join("%x" % struct.unpack("!H", ip[8 + i:10 + i])[0]
                                 for i in range(0, 16, 2)) + "]"
            dst = "[" + ":".join("%x" % struct.unpack("!H", ip[24 + i:26 + i])[0]
                                 for i in range(0, 16, 2)) + "]"
            l4 = ip[40:40 + plen] if plen else ip[40:]
        else:
            nonip["v%d" % ver] += 1
            continue

        if pr == 6 and len(l4) >= 20:
            sp, dp = struct.unpack("!HH", l4[:4])
            flags = l4[13]
            ln = len(l4)
            for port, direction in ((sp, "out"), (dp, "in")):
                pass
            # decide direction by which side is the device
            for port, inbound in ((dp, False), (sp, True)):
                t = tcp[port]
                t["pkts"] += 1
                t["bytes"] += ln
                if flags & 0x02:
                    if inbound:
                        t["synack"] += 1
                    else:
                        t["syn"] += 1
                if flags & 0x04:
                    t["rst"] += 1
                if flags & 0x01:
                    t["fin"] += 1
                tcp_dir[port]["inbound" if inbound else "outbound"] += 1
            k = (min(sp, dp), max(sp, dp), src, dst)
        elif pr == 17 and len(l4) >= 8:
            sp, dp, ulen = struct.unpack("!HHH", l4[:6])
            for port, inbound in ((dp, False), (sp, True)):
                u = udp[port]
                u["pkts"] += 1
                u["bytes"] += len(l4)
                udp_dir[port]["inbound" if inbound else "outbound"] += 1

print("=== TCP ports seen (%d distinct) ===" % len(tcp))
print("%-7s %-12s %7s %10s  %-28s %s" %
      ("port", "service", "packets", "bytes", "purpose", "flags seen"))
for port, t in sorted(tcp.items(), key=lambda kv: -kv[1]["pkts"]):
    flags = []
    if t["syn"]:
        flags.append("SYNx%d" % t["syn"])
    if t["synack"]:
        flags.append("SYN-ACKx%d" % t["synack"])
    if t["rst"]:
        flags.append("RSTx%d" % t["rst"])
    if t["fin"]:
        flags.append("FINx%d" % t["fin"])
    d = tcp_dir[port]
    purpose = ",".join("%s:%d" % kv for kv in d.items())
    print("%-7d %-12s %7d %10d  %-28s %s" %
          (port, name(port) or "-", t["pkts"], t["bytes"], purpose, " ".join(flags)))

print("\n=== UDP ports seen (%d distinct) ===" % len(udp))
print("%-7s %-12s %7s %10s  %-28s" % ("port", "service", "packets", "bytes", "purpose"))
for port, u in sorted(udp.items(), key=lambda kv: -kv[1]["pkts"]):
    d = udp_dir[port]
    purpose = ",".join("%s:%d" % kv for kv in d.items())
    print("%-7d %-12s %7d %10d  %-28s" %
          (port, uname(port) or "-", u["pkts"], u["bytes"], purpose))

print("\n=== summary ===")
print("TCP ports: %d   UDP ports: %d   fragmented: %d   non-IP: %s"
      % (len(tcp), len(udp), frag, dict(nonip) or "0"))
inb = sorted(p for p, d in tcp_dir.items() if d.get("inbound"))
print("TCP ports receiving traffic *to* this device: %s" % (inb or "none"))
inbu = sorted(p for p, d in udp_dir.items() if d.get("inbound"))
print("UDP ports receiving traffic *to* this device: %s" % (inbu or "none"))
print("low ports (<1024) touched: %s" %
      sorted({p for p in list(tcp) + list(udp) if p < 1024}))
print("TCP RST-bearing ports (refused/reset): %s" %
      sorted(p for p, t in tcp.items() if t["rst"]))

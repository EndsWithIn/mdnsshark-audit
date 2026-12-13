"""Where exactly does _samsungmsf appear, and is it a question or a record?"""
import os, struct, sys, collections
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from logcapture import frames, _ip_at

for path in sorted(f for f in os.listdir(".") if f.endswith(".pcap")):
    for ts, lt, pkt in frames(path):
        i = pkt.find(b"msf")
        ip = _ip_at(pkt, lt)
        src = dst = "?"
        sp = dp = None
        if ip and ip[0] >> 4 == 4 and len(ip) >= 20:
            ihl = (ip[0] & 0xF) * 4
            src = ".".join(str(x) for x in ip[12:16])
            dst = ".".join(str(x) for x in ip[16:20])
            if ip[9] == 17 and len(ip) >= ihl + 4:
                sp, dp = struct.unpack("!HH", ip[ihl:ihl + 4])
        if i >= 0:
            print("+%ds %s:%s -> %s:%s  %r" % (round(ts), src, sp, dst, dp,
                                                pkt[max(0, i - 40):i + 60]))

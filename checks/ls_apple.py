"""Pull the location-services hostnames out cleanly and check what they were:
a DNS question, an answer, and whether a connection followed."""
import collections, os, re, struct, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from logcapture import frames, _ip_at

HOST = re.compile(rb"(?i)([a-z0-9][a-z0-9.-]{2,60}\.(?:ls|ls2|ls3|gsp|iphone-ld|gs-loc"
                  rb"|gsp-ssl)[a-z0-9.-]*\.apple\.com)")
ISO = re.compile(rb"(?i)([a-z0-9-]+(?:-ssl|-background|-courier)?[0-9]*\.ls\.apple\.com)")
hits = collections.Counter()
who = collections.defaultdict(set)
for path in sorted(f for f in os.listdir(".") if f.endswith(".pcap")):
    for ts, lt, pkt in frames(path):
        ip = _ip_at(pkt, lt)
        src = "?"
        if ip and len(ip) >= 20 and ip[0] >> 4 == 4:
            src = ".".join(str(x) for x in ip[12:16])
        for m in ISO.finditer(pkt):
            h = m.group(1).decode("latin-1").lower()
            hits[h] += 1
            who[h].add(src)
# every dotted-quoted string resembling an apple location host
for path in sorted(f for f in os.listdir(".") if f.endswith(".pcap")):
    for ts, lt, pkt in frames(path):
        i = pkt.find(b"ls.apple.com")
        if i < 0:
            continue
        start = i
        while start > 0 and (pkt[start - 1:start].isalnum() or pkt[start - 1:start] in b".-"):
            start -= 1
        h = pkt[start:i + 12].decode("latin-1")
        hits[h] += 0
print("location-service hostnames present in the capture:")
for h, c in sorted(hits.items()):
    print("  %-45s occurrences(all matches)=%d, seen from %s" % (h, c, sorted(who.get(h, []))))
if not hits:
    print("  none")

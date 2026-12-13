"""Look for Samsung-side identifiers and cross-platform pairing traffic in the
capture: Samsung/Tizen/AllShare/SmartThings/DLNA names in mDNS and payloads,
and Apple continuity services that a non-Apple device would have to use."""
import re, os, collections, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from logcapture import frames, _ip_at

SAMSUNG = re.compile(rb"(?i)(samsung|tizen|allshare|smartthings|smp-\w+|sm-[a-z]\d{3}"
                     rb"|samsungtv|sec_hub|diectv|levelextra|\bsb-?tv)")
APPLE_CROSS = re.compile(rb"(?i)(_airplay|_raop|_companion-link|_continuity|_handoff"
                         rb"|_googlecast|_spotify-connect|_linkplay|_amzn-wplay"
                         rb"|_mediaremotetv|_home-sharing|_nvstream|_stream-magic)")
STR = re.compile(rb"[\x20-\x7e]{5,200}")

hits = collections.Counter()
contexts = []
cross = collections.Counter()
total = 0
for path in sorted(f for f in os.listdir(".") if f.endswith(".pcap")):
    for ts, lt, pkt in frames(path):
        total += 1
        ip = _ip_at(pkt, lt)
        if not ip:
            continue
        for m in STR.finditer(pkt):
            seg = m.group(0)
            sm = SAMSUNG.search(seg)
            if sm:
                hits[sm.group(0).decode("latin-1").lower()] += 1
                if len(contexts) < 40:
                    contexts.append((round(ts), seg[:110].decode("latin-1")))
            for cm in APPLE_CROSS.finditer(seg):
                cross[cm.group(0).decode("latin-1").lower()] += 1

print("frames scanned: %d" % total)
print("\nSamsung/Tizen/AllShare/SmartThings markers: %d" % sum(hits.values()))
for k, v in hits.most_common(20):
    print("  %-30s x%d" % (k, v))
if not hits:
    print("  none — no Samsung identifier appears anywhere in the capture")
print("\nApple continuity / cross-platform service names present:")
for k, v in cross.most_common(30):
    print("  %-25s x%d" % (k, v))
print("\ncontext lines (first 40):")
for ts, c in contexts:
    print("  +%ss %s" % (ts, c))

"""Is there any trace of location services or satellite/GNSS in the capture?
Location lookups on iOS go to a small, well-known set of Apple hosts, and a
GNSS fix would show up as traffic to them or as CELL/LAC-ish mDNS entries."""
import collections, os, re, sys, struct
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from logcapture import frames, _ip_at, _dns_names

LOC = re.compile(rb"(?i)(gs-loc|gsp-ssl|gsp[0-9]|ls\.apple|locationd|lsd\.apple"
                 rb"|gps|gnss|glonass|galileo|beidou|navstar|ephemeris|almanac"
                 rb"|nmea|gpgga|gpgsa|rtcm|agps|supl|sar=|cellid|mcc|mnc"
                 rb"|geocode|reversegeocodecl|weather\.apple|maps\.apple"
                 rb"|_companion-link\._tcp)")

STR = re.compile(rb"[\x20-\x7e]{5,300}")
found = collections.Counter()
dnsnames = collections.Counter()
ctx = []
total = 0
for path in sorted(f for f in os.listdir(".") if f.endswith(".pcap")):
    for ts, lt, pkt in frames(path):
        total += 1
        ip = _ip_at(pkt, lt)
        if ip and len(ip) >= 20 and ip[0] >> 4 == 4 and ip[9] == 17:
            ihl = (ip[0] & 0xF) * 4
            l4 = ip[ihl:]
            if len(l4) >= 8:
                sp, dp = struct.unpack("!HH", l4[:4])
                if 53 in (sp, dp) or 5353 in (sp, dp):
                    for nm, _t in _dns_names(l4[8:]):
                        dnsnames[nm.lower()] += 1
        for m in STR.finditer(pkt):
            seg = m.group(0)
            for h in LOC.finditer(seg):
                w = h.group(0).decode("latin-1").lower()
                found[w] += 1
                if len(ctx) < 25:
                    ctx.append((round(ts), seg[:120].decode("latin-1")))

print("frames scanned: %d" % total)
print("\nlocation / GNSS markers: %d hits, %d distinct" % (sum(found.values()), len(found)))
for k, v in found.most_common(30):
    print("  %-22s x%d" % (k, v))
if not found:
    print("  none")
print("\ncontexts:")
for ts, c in ctx:
    print("  +%ss %s" % (ts, c))
print("\nApple hosts queried (all DNS names, for the record):")
for n, c in dnsnames.most_common(40):
    print("  %-55s x%d" % (n, c))

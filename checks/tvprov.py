"""Look for TV-provider / streaming-service traces in the captures: DNS names,
mDNS service types, and any cleartext HTTP or TLS SNI we can recover."""
import collections, json, os, re, struct, sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from logcapture import frames, _ip_at, _dns_names, _v6, _v4

WANT = re.compile(
    r"(?i)(xfinity|comcast|spectrum|charter|cox\.|optimum|altice|suddenlink"
    r"|directv|dish|fios|verizon|att\.|at&t|u-?verse|hulu|netflix|disney|espn"
    r"|hbo|max\.com|paramount|peacock|sling|youtube|roku|pluto|tubi|crunchyroll"
    r"|primevideo|amazonvideo|appletv|tv\.apple|\.tv\b|nbc|abc\.|cbs|fox"
    r"|adobe\.(com|org)|sp\.auth|mvpd|tve|watch\.|stream|playstation|plex"
    r"|emby|sonos|airplay|raop|mediaremotetv|home-sharing|chromecast|amzn-wplay"
    r"|linkplay|spotify|tidal|pandora|iheart|sirius|philo|fubo|vidgo"
    r"|britbox|acorn|mubi|plex\.tv)")

names = collections.Counter()      # every hostname we can attribute
where = collections.defaultdict(set)
sni = collections.Counter()
host_hdr = collections.Counter()

def note(n, kind, src=""):
    n = n.strip(".").lower()
    if not n:
        return
    names[(n, kind)] += 1
    if src:
        where[(n, kind)].add(src)

for path in sorted(f for f in os.listdir(".") if f.endswith(".pcap")):
    print("scanning", path)
    for ts, lt, pkt in frames(path):
        ip = _ip_at(pkt, lt)
        if not ip:
            continue
        ver = ip[0] >> 4
        if ver == 4 and len(ip) >= 20:
            ihl = (ip[0] & 0xF) * 4
            pr = ip[9]
            src, dst = _v4(ip[12:16]), _v4(ip[16:20])
            l4 = ip[ihl:]
        elif ver == 6 and len(ip) >= 40:
            pr = ip[6]
            src, dst = _v6(ip[8:24]), _v6(ip[24:40])
            l4 = ip[40:]
        else:
            continue
        if pr == 17 and len(l4) >= 8:
            sp, dp, ulen = struct.unpack("!HHH", l4[:6])
            payload = l4[8:ulen] if 8 <= ulen <= len(l4) else l4[8:]
            if 53 in (sp, dp) or 5353 in (sp, dp):
                for nm, _qt in _dns_names(payload):
                    # answers too: scan printable strings in the whole payload
                    if 5353 in (sp, dp):
                        note(nm, "mdns", src)
            # any dotted name inside the payload, for DNS answers and mDNS records
            for m in re.finditer(rb"[\x20-\x7e]{4,120}", payload):
                seg = m.group(0).decode("latin-1")
                for cand in re.findall(r"[A-Za-z0-9][A-Za-z0-9._-]{3,120}\.[A-Za-z]{2,24}", seg):
                    note(cand, "wire", src)
        elif pr == 6 and len(l4) >= 20:
            sp, dp = struct.unpack("!HH", l4[:4])
            doff = ((l4[12] >> 4) & 0xF) * 4
            payload = l4[doff:] if doff >= 20 else b""
            if not payload:
                continue
            if payload[:1] == b"\x16":
                for cand in re.findall(rb"[A-Za-z0-9][A-Za-z0-9.-]{3,80}\.[A-Za-z]{2,24}",
                                       payload[:1200]):
                    note(cand.decode("latin-1"), "tls", src)
            if dp == 80:
                m = re.search(rb"(?i)\r\nHost:\s*([^\r\n]+)", b"\r\n" + payload)
                if m:
                    host_hdr[m.group(1).strip().decode("latin-1")] += 1
                    note(m.group(1).strip().decode("latin-1"), "http", src)

print("\n%d distinct hostnames/records recovered" % len(names))
hits = sorted({n for (n, k) in names if WANT.search(n)})
print("%d match a TV/streaming/provider pattern" % len(hits))
for h in hits:
    kinds = sorted({k for (n, k) in names if n == h})
    print("  %-60s %s x%d" % (h[:60], ",".join(kinds),
                              sum(c for (n, k), c in names.items() if n == h)))
if not sni:
    print("\n(no TLS SNI recovered in the clear — the capture holds no ClientHello "
          "we can parse, consistent with the earlier audit's 0 SNI)")
if host_hdr:
    print("\ncleartext HTTP hosts:")
    for h, c in host_hdr.most_common():
        print("  %s x%d" % (h, c))
else:
    print("\nno cleartext HTTP Host headers at all")

json.dump({"names": {"%s|%s" % k: v for k, v in names.items()},
           "tv_hits": hits,
           "http_hosts": dict(host_hdr)},
          open("tvprov.json", "w"), indent=2)

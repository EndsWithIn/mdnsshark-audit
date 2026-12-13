"""Standalone reconnection-cadence check. Prints only; touches no history.

    python cadence.py                     # every pcap in this folder
    python cadence.py capture.pcap        # just this one
    python cadence.py a.pcap -v           # also list the clock each peer keeps

A peer counts as on a clock when it is dialled at least 4 times, the median gap
is at least 2 s, the attempts span at least 10 s, and at least 60% of the gaps
sit within 25% of that median. Sub-second medians are dropped on purpose: those
are parallel connection attempts or retransmits, not a timer. The regularity
floor is 75%: a peer with one odd gap out of four is a burst, not a clock.
"""
import collections
import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
from logcapture import frames, _ip_at, _stitch, _sni_of, _private  # noqa: E402

MIN_ATTEMPTS = 4
MIN_MEDIAN = 2.0
MIN_SPAN = 10.0
MIN_REGULARITY = 0.75


def scan(path, verbose=False):
    syns = collections.defaultdict(list)          # (src, dst) -> [ts]
    streams = collections.defaultdict(lambda: {"chunks": [], "peer": None,
                                               "start": None})

    for ts, lt, pkt in frames(path):
        ip = _ip_at(pkt, lt)
        if not ip or len(ip) < 20:
            continue
        if ip[0] >> 4 == 4:
            if ip[9] != 6:
                continue
            ihl = (ip[0] & 0xF) * 4
            tot = int.from_bytes(ip[2:4], "big")
            src = ".".join(str(b) for b in ip[12:16])
            dst = ".".join(str(b) for b in ip[16:20])
            l4 = ip[ihl:tot] if ihl <= tot <= len(ip) else ip[ihl:]
        elif ip[0] >> 4 == 6:
            if ip[6] != 6:
                continue
            plen = int.from_bytes(ip[4:6], "big")
            src = "[" + ":".join("%x" % int.from_bytes(ip[8 + i:10 + i], "big")
                                 for i in range(0, 16, 2)) + "]"
            dst = "[" + ":".join("%x" % int.from_bytes(ip[24 + i:26 + i], "big")
                                 for i in range(0, 16, 2)) + "]"
            l4 = ip[40:40 + plen] if plen else ip[40:]
        else:
            continue
        if len(l4) < 20:
            continue
        sport = int.from_bytes(l4[0:2], "big")
        dport = int.from_bytes(l4[2:4], "big")
        seq = int.from_bytes(l4[4:8], "big")
        doff = ((l4[12] >> 4) & 0xF) * 4
        flags = l4[13]
        payload = l4[doff:] if doff >= 20 else b""
        if payload:
            st = streams[(src, sport, dst, dport)]
            st["chunks"].append((seq, payload))
            st["peer"] = dst
            if st["start"] is None:
                st["start"] = ts
        if (flags & 0x02) and not (flags & 0x10):
            syns[(src, dst)].append(ts)

    by_peer = collections.defaultdict(list)
    for st in streams.values():
        if not st["chunks"] or st["start"] is None or not st["peer"]:
            continue
        name = _sni_of(_stitch(st["chunks"]))
        if name:
            by_peer[st["peer"]].append((st["start"], name))

    def host_for(peer, when):
        best, best_gap = None, 3.0
        for start, name in by_peer.get(peer, ()):
            gap = abs(when - start)
            if gap <= best_gap:
                best, best_gap = name, gap
        return best

    found, quiet = [], []
    for (src, dst), stamps in syns.items():
        stamps.sort()
        gaps = [b - a for a, b in zip(stamps, stamps[1:])]
        if len(stamps) < MIN_ATTEMPTS or not gaps:
            quiet.append((dst, len(stamps), None, "too few attempts"))
            continue
        med = sorted(gaps)[len(gaps) // 2]
        span = stamps[-1] - stamps[0]
        if med < MIN_MEDIAN:
            quiet.append((dst, len(stamps), med, "sub-second: retries, not a clock"))
            continue
        if span < MIN_SPAN:
            quiet.append((dst, len(stamps), med, "span under %.0fs" % MIN_SPAN))
            continue
        near = [g for g in gaps if abs(g - med) <= max(1.0, med * 0.25)]
        share = len(near) / len(gaps)
        if share < MIN_REGULARITY:
            quiet.append((dst, len(stamps), med, "irregular gaps (%.0f%%)" % (100 * share)))
            continue
        found.append({
            "peer": dst,
            "host": host_for(dst, stamps[0]) or host_for(dst, stamps[len(stamps) // 2]),
            "attempts": len(stamps),
            "interval": med,
            "jitter": (max(near) - min(near)) / 2 if len(near) > 1 else 0.0,
            "regularity": share,
            "span": span,
            "first": stamps[0],
            "gaps": [round(g, 1) for g in gaps],
        })
    found.sort(key=lambda b: -b["attempts"] * b["regularity"])
    return found, quiet


def main(argv):
    args = [a for a in argv[1:] if not a.startswith("-")]
    verbose = "-v" in argv or "--verbose" in argv
    if args:
        paths = [a if os.path.isabs(a) else os.path.join(ROOT, a) for a in args]
    else:
        paths = [os.path.join(ROOT, n) for n in sorted(os.listdir(ROOT))
                 if n.lower().endswith((".pcap", ".pcapng", ".cap"))]
    keep = []
    for p in paths:
        if p.lower().endswith(".json"):
            print("== %s\n   metadata only, no packets to test — nothing to do" %
                  os.path.basename(p))
            continue
        keep.append(p)
    paths = keep
    if not paths:
        print("no capture found")
        return 1 if not keep else 0

    for path in paths:
        found, quiet = scan(path, verbose)
        print("== %s" % os.path.basename(path))
        if not found:
            print("   no peer is re-dialled on a steady clock")
        for b in found:
            print("   %-16s %-42s %2d attempts, every %.1fs ±%.1fs over %.0fs, %.0f%% on-clock" % (
                b["peer"], b["host"] or "(no SNI)",
                b["attempts"], b["interval"], b["jitter"], b["span"],
                100 * b["regularity"]))
            if verbose:
                print("      gaps: %s" % b["gaps"][:20])
        if verbose and quiet:
            print("   -- not flagged:")
            for peer, n, med, why in quiet:
                print("      %-16s %2d attempts%s  %s" % (
                    peer, n, "" if med is None else ", median %.1fs" % med, why))
        print()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

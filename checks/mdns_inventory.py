"""Separate mDNS *questions* (what the device asked for) from *answers*
(devices actually present). Instance names that appear only as a query and
never in an answer response are not evidence of a device."""
import collections, struct, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from logcapture import frames, _ip_at, _dns_names

queries = collections.Counter()
answers = collections.Counter()
answer_types = collections.Counter()

for path in sorted(f for f in os.listdir(".") if f.endswith(".pcap")):
    for ts, lt, pkt in frames(path):
        ip = _ip_at(pkt, lt)
        if not ip or len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 17:
            continue
        ihl = (ip[0] & 0xF) * 4
        l4 = ip[ihl:]
        if len(l4) < 8:
            continue
        sp, dp, ulen = struct.unpack("!HHH", l4[:6])
        if 5353 not in (sp, dp):
            continue
        p = l4[8:ulen] if 8 <= ulen <= len(l4) else l4[8:]
        if len(p) < 12:
            continue
        flags, qd, an, ns, ar = struct.unpack("!HHHHH", p[2:12])
        for nm, _t in _dns_names(p):
            queries[nm] += 1
        # walk answers: skip questions, then read RRs
        pos = 12
        for _ in range(qd):
            while pos < len(p) and p[pos]:
                pos += 1 + p[pos] if not (p[pos] & 0xC0) else 0
                if pos < len(p) and p[pos - 1] == 0:
                    break
            pos += 4
        total = an + ns + ar
        for _ in range(total):
            if pos >= len(p):
                break
            labels = []
            while pos < len(p) and p[pos] != 0:
                ln = p[pos]
                if ln & 0xC0:
                    pos += 2
                    break
                labels.append(p[pos + 1:pos + 1 + ln].decode("latin-1"))
                pos += 1 + ln
            else:
                pos += 1
            if pos + 10 > len(p):
                break
            rtype, _cls, _ttl, rdlen = struct.unpack("!HHIH", p[pos:pos + 10])
            pos += 10
            rd = p[pos:pos + rdlen]
            pos += rdlen
            name = ".".join(labels)
            if name:
                answers[name] += 1
                answer_types[rtype] += 1
            if rtype == 33 and len(rd) > 6:          # SRV target
                t = []
                q = 6
                while q < len(rd) and rd[q]:
                    t.append(rd[q + 1:q + 1 + rd[q]].decode("latin-1"))
                    q += 1 + rd[q]
                if t:
                    answers["SRV target: " + ".".join(t)] += 1
            if rtype == 12:                           # PTR -> instance
                q = 0
                t = []
                while q < len(rd) and rd[q]:
                    t.append(rd[q + 1:q + 1 + rd[q]].decode("latin-1"))
                    q += 1 + rd[q]
                if t:
                    answers["PTR instance: " + ".".join(t)] += 1

print("mDNS questions asked: %d distinct" % len(queries))
print("mDNS records answered: %d distinct names, %d records" % (
    len([a for a in answers if not a.startswith(("SRV target", "PTR instance"))]),
    sum(answers.values())))
print("\nanswers, i.e. records actually on the wire:")
if answers:
    for a, c in answers.most_common(60):
        print("  %-70s x%d" % (a[:70], c))
else:
    print("  NONE — every mDNS frame is a query or a self-answer of the device's own")
    print("  services; there are no peer records in this capture.")
print("\nquestions that are not service types (_x._tcp/_udp.local):")
for q, c in queries.most_common():
    if not (q.endswith(".local") and q.lstrip("_").startswith(("_tcp", "_udp"))
            or "._tcp" in q or "._udp" in q):
        print("  %-70s x%d" % (q[:70], c))

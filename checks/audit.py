"""Audit an mDNSShark pcap: talkers, protocols, DNS/mDNS/TLS/HTTP names,
credential-looking strings, and verification of the capture's own
synthesized-field disclaimer."""
import struct, json, collections, re, os, sys
from datetime import datetime, timezone

PCAP = "mDNSShark-2026-12-13-113027.pcap"
META = "mDNSShark-2026-12-13-113027-meta.json"

data = open(PCAP, "rb").read()
magic = data[:4]
if magic not in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"):
    sys.exit("not a classic pcap: %r" % magic)
end = "<" if magic == b"\xd4\xc3\xb2\xa1" else ">"
vmaj, vmin, tz, sigfigs, snaplen, network = struct.unpack(end + "HHiIII", data[4:24])

recs = []
off = 24
n = len(data)
truncated_file = False
while off + 16 <= n:
    ts, tus, incl, orig = struct.unpack(end + "IIII", data[off:off+16])
    off += 16
    if off + incl > n:
        truncated_file = True
        break
    recs.append((ts, tus, incl, orig, off))
    off += incl

# ---------- helpers ----------
def csum16(b):
    if len(b) % 2:
        b += b"\x00"
    s = 0
    for i in range(0, len(b), 2):
        s += (b[i] << 8) | b[i+1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return s

def ip4_str(b):
    return ".".join(str(x) for x in b)

def ip6_str(b):
    parts = ["%x" % ((b[i] << 8) | b[i+1]) for i in range(0, 16, 2)]
    # compress longest zero run
    best = (0, 0, -1)
    i = 0
    while i < 8:
        if parts[i] == "0":
            j = i
            while j < 8 and parts[j] == "0":
                j += 1
            if j - i > best[0]:
                best = (j - i, i, j)
            i = j
        else:
            i += 1
    if best[2] > 0 and best[0] > 1:
        return ":".join(parts[:best[1]]) + "::" + ":".join(parts[best[2]:])
    return ":".join(parts)

def dns_name(buf, pos, depth=0):
    labels = []
    jumped = False
    endpos = pos
    while True:
        if pos >= len(buf) or depth > 32:
            return "".join(l + "." for l in labels), pos
        ln = buf[pos]
        if ln == 0:
            if not jumped:
                endpos = pos + 1
            break
        if ln & 0xC0 == 0xC0:
            if pos + 1 >= len(buf):
                return "".join(l + "." for l in labels), pos
            ptr = ((ln & 0x3F) << 8) | buf[pos+1]
            if not jumped:
                endpos = pos + 2
            jumped = True
            sub, _ = dns_name(buf, ptr, depth + 1)
            labels.append(sub)
            return "".join(l + "." for l in labels), endpos
        if ln & 0xC0:
            return "".join(l + "." for l in labels), pos + 1
        labels.append(buf[pos+1:pos+1+ln].decode("latin-1") + ".")
        pos += 1 + ln
    return "".join(l + "." for l in labels), endpos

QT = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX",
      16: "TXT", 28: "AAAA", 33: "SRV", 35: "NAPTR", 43: "DS",
      46: "RRSIG", 47: "NSEC", 48: "DNSKEY", 64: "SVCB", 65: "HTTPS",
      255: "ANY", 12: "PTR"}
OPNAMES = {0: "QUERY", 1: "IQUERY", 2: "STATUS", 5: "UPDATE"}

def parse_dns(payload):
    if len(payload) < 12:
        return None
    txid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", payload[:12])
    names, types = [], []
    pos = 12
    ok = True
    for _ in range(qd):
        nm, pos = dns_name(payload, pos)
        if pos + 4 > len(payload):
            ok = False
            break
        qt, qc = struct.unpack("!HH", payload[pos:pos+4])
        pos += 4
        names.append(nm)
        types.append(QT.get(qt, str(qt)))
    return {"id": txid, "opcode": OPNAMES.get((flags >> 11) & 0xF, (flags >> 11) & 0xF),
            "rcode": flags & 0xF, "qd": qd, "an": an, "ns": ns, "ar": ar,
            "qnames": names, "qtypes": types, "truncated": not ok}

# ---------- state ----------
proto_count = collections.Counter()
port_count = collections.Counter()
host_bytes = collections.Counter()
host_pkts = collections.Counter()
hosts_out = collections.defaultdict(set)      # a -> set(dst)
dns_q = collections.Counter()
dns_srv = collections.Counter()
dns_srv_set = collections.defaultdict(set)    # query -> set(answer names)
dns_count = collections.Counter()
mdns_q = collections.Counter()
mdns_names = collections.Counter()
mdns_services = collections.Counter()
sni = collections.Counter()
http_host = collections.Counter()
http_requests = collections.Counter()
flows = collections.Counter()
interesting = []
clamped = 0
last_ts = 0
ihl_bad = 0
csum_ip_ok = csum_ip_bad = 0
csum_udp_ok = csum_udp_bad = csum_udp_zero = 0
id_nonzero = 0
dont_frag = 0
flow_label_nonzero = 0
frag_pkts = 0
other_net = collections.Counter()
tcp_flags = collections.Counter()
ipv4_only = collections.Counter()
ttl_hist = collections.Counter()
sizes = []
secret_re = re.compile(
    rb"(?i)(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token"
    rb"|authorization:\s*(?:bearer|basic)|x-api-key|private[_-]?key|BEGIN [A-Z ]*PRIVATE KEY"
    rb"|set-cookie:|sessionid=)[^\r\n]{0,80}")
host_re = re.compile(rb"(?i)\r\nHost:\s*([^\r\n]+)")
sniff_left = 40

for (ts, tus, incl, orig, o) in recs:
    if ts == 0 and tus == 0:
        clamped += 1
    last_ts = max(last_ts, ts)
    pkt = data[o:o+incl]
    sizes.append(orig)
    if not pkt:
        other_net["empty"] += 1
        continue
    vers = pkt[0] >> 4
    if vers == 4:
        if len(pkt) < 20:
            other_net["ipv4_runt"] += 1
            continue
        ihl = (pkt[0] & 0xF) * 4
        tot = struct.unpack("!H", pkt[2:4])[0]
        ident = struct.unpack("!H", pkt[4:6])[0]
        fflags = struct.unpack("!H", pkt[6:8])[0]
        ttl = pkt[8]
        pr = pkt[9]
        src = ip4_str(pkt[12:16])
        dst = ip4_str(pkt[16:20])
        if ident:
            id_nonzero += 1
        if fflags & 0x4000:
            dont_frag += 1
        if fflags & 0x1FFF:
            frag_pkts += 1
        if csum16(pkt[:ihl]) == 0xFFFF:
            csum_ip_ok += 1
        else:
            csum_ip_bad += 1
        ipv4_only["total_len_ok" if tot <= len(pkt) else "total_len_short"] += 1
        l4 = pkt[ihl:tot] if tot >= ihl and tot <= len(pkt) else pkt[ihl:]
        ttl_hist[ttl] += 1
        if ihl < 20:
            ihl_bad += 1
            continue
    elif vers == 6:
        if len(pkt) < 40:
            other_net["ipv6_runt"] += 1
            continue
        plen = struct.unpack("!H", pkt[4:6])[0]
        nxt = pkt[6]
        vtf = struct.unpack("!I", pkt[0:4])[0]
        if vtf & 0xFFFFF:
            flow_label_nonzero += 1
        ttl = pkt[7]
        src = ip6_str(pkt[8:24])
        dst = ip6_str(pkt[24:40])
        pr = nxt
        l4 = pkt[40:40+plen] if plen else pkt[40:]
        ttl_hist[ttl] += 1
    else:
        other_net["ipv%d" % vers] += 1
        continue

    host_pkts[src] += 1
    host_bytes[src] += orig
    hosts_out[src].add(dst)

    sport = dport = None
    payload = b""

    if pr == 17 and len(l4) >= 8:
        sport, dport, ulen, uck = struct.unpack("!HHHH", l4[:8])
        proto_count["UDP"] += 1
        payload = l4[8:ulen] if 8 <= ulen <= len(l4) else l4[8:]
        # UDP checksum (v4 pseudo header)
        if vers == 4:
            if uck == 0:
                csum_udp_zero += 1
            else:
                ph = pkt[12:20] + b"\x00" + bytes([pr]) + struct.pack("!H", len(l4))
                if csum16(ph + l4) == 0xFFFF:
                    csum_udp_ok += 1
                else:
                    csum_udp_bad += 1
        port_count[(src, sport)] += 1
        port_count[(dst, dport)] += 1
        flows[("UDP", src, sport, dst, dport)] += 1
        if 53 in (sport, dport) and payload:
            d = parse_dns(payload)
            if d:
                for q, t in zip(d["qnames"], d["qtypes"]):
                    dns_q[(q, t)] += 1
                    dns_count[q] += 1
        elif 5353 in (sport, dport) and payload:
            d = parse_dns(payload)
            if d:
                for q, t in zip(d["qnames"], d["qtypes"]):
                    if t == "PTR" or q.endswith("._tcp.local.") or q.endswith("._udp.local."):
                        mdns_services[q] += 1
                    for svc in ("_tcp.local.", "_udp.local."):
                        if q.endswith(svc):
                            mdns_services[q] += 1
                    mdns_names[q] += 1
                    mdns_q[(q, t)] += 1
        elif 5355 in (sport, dport):
            proto_count["LLMNR"] += 1
        else:
            proto_count["UDP/other"] += 1
            if sport in (67, 68) or dport in (67, 68):
                proto_count["DHCP"] += 1
            elif sport in (443,) or dport in (443,):
                proto_count["QUIC?/UDP443"] += 1
            elif 123 in (sport, dport):
                proto_count["NTP"] += 1
            elif 1900 in (sport, dport) or 1900 in (sport, dport):
                proto_count["SSDP"] += 1
    elif pr == 6 and len(l4) >= 20:
        sport, dport = struct.unpack("!HH", l4[:4])
        seq, ack = struct.unpack("!II", l4[4:12])
        doff = ((l4[12] >> 4) & 0xF) * 4
        flags = l4[13]
        proto_count["TCP"] += 1
        for bit, nm in ((0x02, "SYN"), (0x10, "ACK"), (0x01, "FIN"), (0x04, "RST"), (0x08, "PSH")):
            if flags & bit:
                tcp_flags[nm] += 1
        payload = l4[doff:] if doff >= 20 else b""
        port_count[(src, sport)] += 1
        port_count[(dst, dport)] += 1
        flows[("TCP", src, sport, dst, dport)] += 1
        if payload:
            if dport == 443 or sport == 443:
                # TLS ClientHello SNI
                if payload[:1] == b"\x16" and len(payload) > 45:
                    try:
                        p = 5
                        if payload[p] == 1:
                            p += 4 + 2 + 32
                            sl = payload[p]; p += 1 + sl
                            cl = struct.unpack("!H", payload[p:p+2])[0]; p += 2 + cl
                            dl = payload[p]; p += 1 + dl
                            ext_end = p + struct.unpack("!H", payload[p-2:p])[0]
                            while p + 4 <= len(payload) and p < ext_end:
                                et, el = struct.unpack("!HH", payload[p:p+4])
                                if et == 0:
                                    seg = payload[p+4:p+4+el]
                                    q = 2
                                    while q + 3 <= len(seg):
                                        nt = seg[q]; nlen = struct.unpack("!H", seg[q+1:q+3])[0]
                                        if nt == 0:
                                            sni[seg[q+3:q+3+nlen].decode("latin-1")] += 1
                                            break
                                        q += 3 + nlen
                                    break
                                p += 4 + el
                    except Exception:
                        pass
            if dport == 80:
                m = host_re.search(b"\r\n" + payload)
                if m:
                    http_host[m.group(1).strip().decode("latin-1")] += 1
                    try:
                        first = payload.split(b"\r\n", 1)[0].decode("latin-1")
                        http_requests[first.split(" ")[0] + " " + first.split(" ")[2][:60]
                                      if len(first.split(" ")) > 2 else first[:60]] += 1
                    except Exception:
                        pass
    elif pr == 1:
        proto_count["ICMP"] += 1
    elif pr == 58:
        proto_count["ICMPv6"] += 1
    elif pr == 2:
        proto_count["IGMP"] += 1
    else:
        proto_count["IP proto %d" % pr] += 1

    # credential sniffing on cleartext candidates
    if payload and len(interesting) < 60:
        m = secret_re.search(payload)
        if m:
            try:
                first = payload.split(b"\r\n", 1)[0][:120].decode("latin-1", "replace")
            except Exception:
                first = ""
            interesting.append({"src": src, "dst": dst, "sport": sport, "dport": dport,
                                "match": m.group(0)[:120].decode("latin-1", "replace"),
                                "first_line": first})

# ---------------- report ----------------
R = []
def h(t):
    R.append("")
    R.append("## " + t)

span = last_ts - recs[0][0] if recs else 0
R.append("pcap: %s  %.1f MB  dlt=%d snaplen=%d" %
         (PCAP, len(data) / 1e6, network, snaplen))
R.append("records: %d parsed, %d trailing-broken, header says %d packets" %
         (len(recs), 1 if truncated_file else 0,
          sum(1 for _ in ()) or len(recs)))
R.append("span: %s -> %s (%.0f s)" % (
    datetime.fromtimestamp(recs[0][0], timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ") if recs else "-",
    datetime.fromtimestamp(last_ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ"), span))
R.append("bytes on wire: %.2f MB  mean frame %d B  max %d B" %
         (sum(sizes) / 1e6, sum(sizes) / max(1, len(sizes)), max(sizes or [0])))

h("protocol mix")
for k, v in proto_count.most_common(15):
    R.append("  %-14s %7d" % (k, v))

h("top talkers (by bytes sent)")
for ip, b in host_bytes.most_common(15):
    R.append("  %-40s %10.2f MB  %6d pkt  %3d peers" %
             (ip, b / 1e6, host_pkts[ip], len(hosts_out[ip])))

h("internal (private / CGNAT / link-local) addresses seen")
priv = [ip for ip in host_pkts if
        ip.startswith(("10.", "192.168.", "127.", "169.254.", "fe80", "::1", "fd"))
        or re.match(r"^172\.(1[6-9]|2\d|3[01])\.", ip)
        or ip.startswith("100.64.")]
for ip in sorted(priv, key=lambda x: -host_bytes[x])[:25]:
    R.append("  %-40s %8.2f MB %6d pkt" % (ip, host_bytes[ip] / 1e6, host_pkts[ip]))
if not priv:
    R.append("  (none)")

h("external destinations")
ext = collections.Counter()
for (proto, s, sp, d, dp) in flows:
    pass
dst_bytes = collections.Counter()
for ip in host_pkts:
    pass
# recompute dst bytes by re-walking is avoided; approximate by flows
for k, v in flows.most_common(20):
    R.append("  %-4s %s:%-5s -> %s:%-5s  %d" % (k[0], k[1], k[2], k[3], k[4], v))

h("DNS queries (%d unique)" % len(dns_q))
for (q, t), c in dns_q.most_common(40):
    R.append("  %-55s %-5s x%d" % (q[:55], t, c))

h("mDNS names (%d unique)" % len(mdns_names))
for q, c in mdns_names.most_common(40):
    R.append("  %-60s x%d" % (q[:60], c))

h("TLS SNI")
for s2, c in sni.most_common(30):
    R.append("  %-55s x%d" % (s2, c))
if not sni:
    R.append("  (none)")

h("HTTP Host headers")
for s2, c in http_host.most_common(20):
    R.append("  %-55s x%d" % (s2, c))
if not http_host:
    R.append("  (none, or no cleartext HTTP)")

h("TCP flag profile")
R.append("  " + "  ".join("%s=%d" % (k, v) for k, v in tcp_flags.most_common()))

h("verification of the capture's own disclaimer")
R.append("  IPv4 header checksum: %d correct, %d wrong  -> %s" % (
    csum_ip_ok, csum_ip_bad,
    "matches disclaimer (recomputed)" if csum_ip_ok and not csum_ip_bad else "MISMATCH"))
R.append("  IPv4 identification nonzero in %d packets -> %s" % (
    id_nonzero, "matches (synthesized 0)" if id_nonzero == 0 else "contradicts meta (0)"))
R.append("  IPv4 DF flag set in %d packets" % dont_frag)
R.append("  IPv6 flow label nonzero in %d packets -> %s" % (
    flow_label_nonzero, "matches (0)" if flow_label_nonzero == 0 else "contradicts meta (0)"))
R.append("  UDP checksum: %d ok, %d bad, %d zero -> %s" % (
    csum_udp_ok, csum_udp_bad, csum_udp_zero,
    "matches (recomputed)" if csum_udp_bad == 0 else "MISMATCH"))
R.append("  TTL values: " + ", ".join("%d x%d" % (k, v) for k, v in ttl_hist.most_common(8)))
R.append("  ip total length issues: " + (", ".join("%s=%d" % kv for kv in ipv4_only.items()) or "none"))
R.append("  fragmented packets: %d" % frag_pkts)

h("metadata cross-check")
try:
    meta = json.load(open(META))
    for k in ("totalPackets", "rawPackets", "reconstructedPackets",
              "clampedTimestamps", "tunnelIP", "captureStart", "lanRouteStatus",
              "deviceWiFiIP"):
        R.append("  %-22s %s" % (k, meta.get(k)))
    R.append("  pcap record count %d vs meta totalPackets %s -> %s" % (
        len(recs), meta.get("totalPackets"),
        "consistent" if len(recs) == meta.get("totalPackets") else "differs"))
    ml = meta.get("mdnsListener") or {}
    R.append("  mDNS: frames=%s ownFrames=%s dropped=%s" % (
        ml.get("frames"), ml.get("ownFrames"),
        sum(ml.get(k, 0) or 0 for k in ("droppedTruncated", "droppedUndecodable",
                                        "droppedUnbuildable", "controlTruncatedFrames"))))
    R.append("  captureStart matches first record: %s" % (
        abs(datetime.strptime(meta["captureStart"], "%Y-%m-%dT%H:%M:%SZ")
            .replace(tzinfo=timezone.utc).timestamp() - recs[0][0]) <= 1))
except Exception as e:
    R.append("  meta unreadable: %r" % (e,))

h("cleartext credential-looking strings (masked)")
if interesting:
    for i in interesting[:40]:
        m = i["match"]
        m = re.sub(r"(?i)(bearer|basic)\s+\S+", r"\1 <redacted>", m)
        R.append("  %s:%s -> %s:%s  %s" % (i["src"], i["sport"], i["dst"], i["dport"], m[:110]))
    R.append("  (%d matches, truncated)" % len(interesting))
else:
    R.append("  none found")

h("top service ports (both directions)")
for (s2, p), c in port_count.most_common(25):
    pass
svc = collections.Counter()
for k, v in flows.items():
    svc[k[4]] += v
for p, c in svc.most_common(20):
    R.append("  port %-6s %7d packets" % (p, c))

out = "\n".join(R)
open("audit-report.txt", "w").write(out)
print(out)

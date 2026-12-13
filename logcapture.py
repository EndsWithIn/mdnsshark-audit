"""Keep HISTORY.md in step with the captures in this folder.

    python logcapture.py              # every capture in the project root
    python logcapture.py a.pcap ...   # just these files

A capture already logged is skipped; logged.json remembers what has been done,
keyed by file name and size+mtime, so a re-captured file is logged again and an
untouched one is not. A pcap is paired with <stem>-meta.json when the mDNSShark
metadata sits beside it.
"""
import collections
import json
import os
import struct
import sys
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.abspath(__file__))
HISTORY = os.path.join(ROOT, "HISTORY.md")
LEDGER = os.path.join(ROOT, "logged.json")
MARK = "## Capture log (auto)"
EXTS = (".pcap", ".pcapng", ".cap")
SKIP = {".git", "__pycache__"}


# ---------------------------------------------------------------- pcap reading
def _records(f):
    """Yield (timestamp, linktype, frame) from a classic pcap or pcapng file."""
    magic = f.read(4)
    f.seek(0)
    if magic == b"\x0a\x0d\x0d\x0a":
        yield from _records_pcapng(f)
    else:
        yield from _records_pcap(f)


def _records_pcap(f):
    hdr = f.read(24)
    if len(hdr) < 24:
        return
    magic = hdr[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        end = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        end = ">"
    else:
        raise ValueError("not a pcap (magic %r)" % magic)
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    linktype = struct.unpack(end + "I", hdr[20:24])[0]
    while True:
        rh = f.read(16)
        if len(rh) < 16:
            return
        ts, frac, incl, _orig = struct.unpack(end + "IIII", rh)
        pkt = f.read(incl)
        if len(pkt) < incl:
            return
        if nano:
            frac = frac // 1000
        yield ts + frac / 1e6, linktype, pkt


def _records_pcapng(f):
    end = "<"
    while True:
        bh = f.read(8)
        if len(bh) < 8:
            return
        if bh[:4] == b"\x0a\x0d\x0d\x0a":
            bom = f.read(4)
            if len(bom) < 4:
                return
            end = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            rest = f.read(struct.unpack(end + "I", bh[4:8])[0] - 12)
            continue
        btype, blen = struct.unpack(end + "II", bh)
        if blen < 12:
            return
        body = f.read(blen - 8)
        if len(body) < blen - 12:
            return
        if btype == 1 and len(body) >= 8:                     # interface desc
            yield ("__idb__", struct.unpack(end + "H", body[0:2])[0], b"")
        elif btype == 6 and len(body) >= 20:                  # enhanced packet
            iface, tsh, tsl, caplen, _orig = struct.unpack(end + "IIIII", body[0:20])
            ts = ((tsh << 32) | tsl) / 1e6
            yield ts, iface, body[20:20 + caplen]


def frames(path):
    """Yield frames with their link type resolved, skipping non-packet output."""
    idb = {}
    linktype = 101
    for ts, lt, pkt in _records(open(path, "rb")):
        if ts == "__idb__":
            idb[len(idb)] = lt
            continue
        if lt in idb:
            linktype = idb[lt]
        elif isinstance(lt, int) and lt in (1, 101, 113, 228, 229):
            linktype = lt
        yield ts, linktype, pkt


def _ip_at(pkt, linktype):
    """Slice the packet down to its IP header, for the link types we meet."""
    if linktype in (101, 228):                                # raw IP
        return pkt
    if linktype in (113, 276):                                # linux cooked
        return pkt[16:]
    if linktype == 229:                                       # raw IPv6
        return pkt
    if linktype == 1:                                         # ethernet
        if len(pkt) < 14:
            return None
        off = 14
        etype = struct.unpack("!H", pkt[12:14])[0]
        if etype == 0x8100 and len(pkt) >= 18:
            etype = struct.unpack("!H", pkt[16:18])[0]
            off = 18
        if etype in (0x0800, 0x86DD):
            return pkt[off:]
        return None
    return pkt[20:] if len(pkt) > 20 else None


# ---------------------------------------------------------------- small helpers
def _csum_ok(buf):
    if len(buf) % 2:
        buf += b"\x00"
    s = 0
    for i in range(0, len(buf), 2):
        s += (buf[i] << 8) | buf[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return s == 0xFFFF


def _v4(b):
    return ".".join(str(x) for x in b)


def _v6(b):
    parts = ["%x" % ((b[i] << 8) | b[i + 1]) for i in range(0, 16, 2)]
    best, run, i = (1, -1, -1), 0, 0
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
    if best[1] >= 0 and best[0] > 1:
        return ":".join(parts[:best[1]]) + "::" + ":".join(parts[best[2]:])
    return ":".join(parts)


def _dns_names(buf):
    """Question names in a DNS payload."""
    out = []
    if len(buf) < 12:
        return out
    qd = struct.unpack("!H", buf[4:6])[0]
    pos = 12
    for _ in range(min(qd, 20)):
        labels = []
        while pos < len(buf) and buf[pos]:
            ln = buf[pos]
            if ln & 0xC0:
                pos += 2
                break
            labels.append(buf[pos + 1:pos + 1 + ln].decode("latin-1"))
            pos += 1 + ln
        else:
            pos += 1
        if pos + 4 > len(buf):
            break
        qt = struct.unpack("!H", buf[pos:pos + 2])[0]
        pos += 4
        name = ".".join(labels)
        if name:
            out.append((name, qt))
    return out


QT = {1: "A", 28: "AAAA", 12: "PTR", 16: "TXT", 33: "SRV", 64: "SVCB", 65: "HTTPS"}
PRIVATE = ("10.", "192.168.", "127.", "169.254.", "100.64.", "fe80", "::1", "fd")


def _private(ip):
    return ip.startswith(PRIVATE) or bool(
        __import__("re").match(r"^172\.(1[6-9]|2\d|3[01])\.", ip))


# ---------------------------------------------------------------- the summary
def _stitch(chunks):
    """Order a stream's payloads and drop the overlap the stream proxy repeats."""
    chunks.sort()
    out = bytearray()
    for _seq, p in chunks:
        if out and len(p) >= 8 and bytes(out[-8:]) == p[:8]:
            out += p[8:]
        else:
            out += p
    return bytes(out)


def _sni_of(stream):
    """TLS SNI from a reassembled stream, scanning past any records before it.
    A ClientHello is ~1.5 KB here and always spans segments, which is why
    per-packet scanning found none."""
    i = stream.find(b"\x16\x03")
    while i >= 0 and i + 6 < len(stream):
        try:
            if stream[i + 5] != 1:                      # not a ClientHello
                i = stream.find(b"\x16\x03", i + 1)
                continue
            p = i + 9 + 2 + 32
            sl = stream[p]
            p += 1 + sl
            cl = struct.unpack("!H", stream[p:p + 2])[0]
            p += 2 + cl
            dl = stream[p]
            p += 1 + dl
            elen = struct.unpack("!H", stream[p:p + 2])[0]
            p += 2
            end = min(len(stream), p + elen)
            while p + 4 <= end:
                et, el = struct.unpack("!HH", stream[p:p + 4])
                if et == 0:                              # server_name
                    seg = stream[p + 4:p + 4 + el]
                    q = 2
                    while q + 3 <= len(seg):
                        nlen = struct.unpack("!H", seg[q + 1:q + 3])[0]
                        return seg[q + 3:q + 3 + nlen].decode("latin-1").lower()
                p += 4 + el
        except Exception:
            pass
        i = stream.find(b"\x16\x03", i + 1)
    return None


def summarise(path):
    s = collections.Counter()
    streams = collections.defaultdict(
        lambda: {"chunks": [], "peer": None, "start": None})
    syns = collections.defaultdict(list)      # (src, dst) -> [SYN times]
    talkers = collections.Counter()
    peers = collections.defaultdict(set)
    ports = collections.Counter()
    # distinct ports on *either* side, which is what the port audit counts
    tcp_port_set = set()
    udp_port_set = set()
    dns = collections.Counter()
    mdns = collections.Counter()
    ttl = collections.Counter()
    remote_bytes = collections.Counter()
    first = last = None
    linktypes = collections.Counter()
    mtu = 0

    for ts, linktype, pkt in frames(path):
        if first is None or ts < first:
            first = ts if first is None else min(first, ts)
        last = ts if last is None else max(last, ts)
        linktypes[linktype] += 1
        mtu = max(mtu, len(pkt))
        s["frames"] += 1
        s["bytes"] += len(pkt)
        ip = _ip_at(pkt, linktype)
        if not ip:
            s["non_ip"] += 1
            continue
        ver = ip[0] >> 4
        if ver == 4:
            if len(ip) < 20:
                continue
            ihl = (ip[0] & 0xF) * 4
            if ihl < 20:
                continue
            tot = struct.unpack("!H", ip[2:4])[0]
            sport_proto = ip[9]
            s["v4"] += 1
            if struct.unpack("!H", ip[4:6])[0]:
                s["v4_id_nonzero"] += 1
            if _csum_ok(ip[:ihl]):
                s["v4_csum_ok"] += 1
            else:
                s["v4_csum_bad"] += 1
            if struct.unpack("!H", ip[6:8])[0] & 0x1FFF:
                s["frags"] += 1
            src, dst = _v4(ip[12:16]), _v4(ip[16:20])
            l4 = ip[ihl:tot] if ihl <= tot <= len(ip) else ip[ihl:]
            ttl[ip[8]] += 1
        elif ver == 6:
            if len(ip) < 40:
                continue
            s["v6"] += 1
            sport_proto = ip[6]
            plen = struct.unpack("!H", ip[4:6])[0]
            if struct.unpack("!I", ip[0:4])[0] & 0xFFFFF:
                s["v6_flowlabel"] += 1
            src, dst = _v6(ip[8:24]), _v6(ip[24:40])
            l4 = ip[40:40 + plen] if plen else ip[40:]
            ttl[ip[7]] += 1
        else:
            continue

        talkers[src] += len(pkt)
        peers[src].add(dst)
        if not _private(dst):
            remote_bytes[dst] += len(pkt)

        payload = b""
        sp = dp = None
        if sport_proto == 17 and len(l4) >= 8:
            s["udp"] += 1
            sp, dp, ulen = struct.unpack("!HHH", l4[:6])
            payload = l4[8:ulen] if 8 <= ulen <= len(l4) else l4[8:]
            ports[dp] += 1
            udp_port_set.add(sp)
            udp_port_set.add(dp)
            if 53 in (sp, dp) and payload:
                s["dns"] += 1
                for name, qt in _dns_names(payload):
                    dns[(name, QT.get(qt, str(qt)))] += 1
            elif 5353 in (sp, dp) and payload:
                s["mdns"] += 1
                for name, _qt in _dns_names(payload):
                    mdns[name] += 1
            elif 443 in (sp, dp):
                s["quic"] += 1
            elif 123 in (sp, dp):
                s["ntp"] += 1
            elif 1900 in (sp, dp):
                s["ssdp"] += 1
        elif sport_proto == 6 and len(l4) >= 20:
            s["tcp"] += 1
            sp, dp = struct.unpack("!HH", l4[:4])
            ports[dp] += 1
            tcp_port_set.add(sp)
            tcp_port_set.add(dp)
            flags = l4[13]
            if flags & 0x02:
                s["syn"] += 1
            if flags & 0x04:
                s["rst"] += 1
            doff = ((l4[12] >> 4) & 0xF) * 4
            payload = l4[doff:] if doff >= 20 else b""
            if payload and (dp == 443 or sp == 443) and payload[:1] == b"\x16":
                s["tls_records"] += 1
            if payload:
                key = (src, sp, dst, dp)
                st = streams[key]
                st["chunks"].append(
                    (struct.unpack("!I", l4[4:8])[0], payload))
                st["peer"] = dst
                if st["start"] is None:
                    st["start"] = ts
            # remember every connection attempt, for the cadence check
            if (flags & 0x02) and not (flags & 0x10):
                syns[(src, dst)].append(ts)
        elif sport_proto == 1:
            s["icmp"] += 1
        elif sport_proto == 58:
            s["icmpv6"] += 1
        # a Host header only ever appears in cleartext HTTP, worth counting
        if b"\r\nHost:" in payload[:2048]:
            s["cleartext_http"] += 1
        if _looks_secret(payload):
            s["secret_like"] += 1

    # TLS hostnames need whole streams, so this runs after the packet pass
    sni = collections.Counter()
    sni_peer = {}
    sni_start = {}
    unresolved = 0
    for _key, st in streams.items():
        name = _sni_of(_stitch(st["chunks"]))
        if name:
            sni[name] += 1
            sni_peer.setdefault(name, st["peer"])
            if st["start"] is not None:
                sni_start.setdefault(name, st["start"])
        else:
            unresolved += 1
    s["tcp_ports"] = len(tcp_port_set)
    s["udp_ports"] = len(udp_port_set)
    # kept as plain lists so the checks can ask "was this port really there?"
    s["tcp_port_list"] = sorted(tcp_port_set)
    s["udp_port_list"] = sorted(udp_port_set)
    s["tls_hosts"] = len(sni)
    s["tls_connections"] = sum(sni.values())
    s["tls_unresolved"] = unresolved

    beacon = _beacons(syns, sni, sni_start, sni_peer)
    s["beacons"] = len(beacon)

    s["img_bytes"] = 0
    return {
        "path": os.path.basename(path),
        "start": first, "end": last,
        "span": (last - first) if first and last else 0,
        "stats": s, "talkers": talkers, "peers": peers, "ports": ports,
        "dns": dns, "mdns": mdns, "ttl": ttl, "remote": remote_bytes,
        "linktypes": linktypes, "mtu": mtu,
        "sni": sni, "sni_peer": sni_peer, "sni_start": sni_start,
        "beacons": beacon,
    }


def _beacons(syns, sni, sni_start, sni_peer=None):
    """Peers the device reconnects to on a regular clock, and how close to that
    clock it kept. A mobile ad or analytics SDK is the usual cause."""
    # a stream's SNI belongs to the connection whose SYN came just before it,
    # so match on peer and time rather than on the timestamp being equal
    by_peer = collections.defaultdict(list)
    for name, start in sni_start.items():
        peer = sni_peer.get(name)
        if start is not None and peer:
            by_peer[peer].append((start, name))

    def host_for(peer, when):
        best, best_gap = None, 3.0
        for start, name in by_peer.get(peer, ()):
            gap = when - start
            if -3.0 <= gap <= best_gap:
                best, best_gap = name, abs(gap)
        return best

    out = []
    for (src, dst), stamps in syns.items():
        if len(stamps) < 4:
            continue
        stamps.sort()
        gaps = [b - a for a, b in zip(stamps, stamps[1:])]
        if not gaps:
            continue
        med = sorted(gaps)[len(gaps) // 2]
        # sub-second gaps are parallel connection attempts or retries, not a clock
        if med < 2.0 or stamps[-1] - stamps[0] < 10.0:
            continue
        near = [g for g in gaps if abs(g - med) <= max(1.0, med * 0.25)]
        share = len(near) / len(gaps)
        if share < 0.75:
            continue
        out.append({
            "peer": dst,
            "host": host_for(dst, stamps[0]) or host_for(dst, stamps[len(stamps) // 2]),
            "attempts": len(stamps),
            "interval": med,
            "spread": (max(near) - min(near)) if len(near) > 1 else 0.0,
            "regularity": share,
            "first": stamps[0],
            "last": stamps[-1],
        })
    out.sort(key=lambda b: -b["attempts"] * b["regularity"])
    return out


import re as _re
_SECRET = _re.compile(
    rb"(?i)(authorization:\s*(?:bearer|basic)\s+\S|x-api-key:\s*\S"
    rb"|password=[^&\s]{2,80}|BEGIN [A-Z ]*PRIVATE KEY"
    rb"|set-cookie:[^\r\n]{0,120})")


def _looks_secret(payload):
    return bool(payload and _SECRET.search(payload))


def _meta_for(pcap_path):
    stem = os.path.splitext(pcap_path)[0]
    p = stem + "-meta.json"
    return p if os.path.exists(p) else None


def _fmt_ts(ts):
    if not ts:
        return "?"
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")


def _n(x):
    return "{:,}".format(x)


def render(summary, meta=None):
    s = summary["stats"]
    L = []
    L.append("### %s — %s" % (_fmt_ts(summary["start"]), summary["path"]))
    L.append("- %s frames / %s bytes / %.0f s; link types %s" % (
        _n(s["frames"]), _n(s["bytes"]), summary["span"],
        ", ".join(str(k) for k in summary["linktypes"]) or "?"))
    mix = [("%s %s" % (k.upper(), _n(s[k]))) for k in
           ("udp", "tcp", "icmp", "icmpv6", "dns", "mdns", "quic", "ntp", "ssdp")
           if s.get(k)]
    L.append("- mix: " + " · ".join(mix) + (" · SYN %s · RST %s" % (
        _n(s["syn"]), _n(s["rst"])) if s.get("syn") or s.get("rst") else ""))
    if s.get("tcp_ports") or s.get("udp_ports"):
        L.append("- distinct ports: %s TCP · %s UDP" % (
            _n(s.get("tcp_ports", 0)), _n(s.get("udp_ports", 0))))
    local = [(ip, b) for ip, b in summary["talkers"].items() if _private(ip)]
    local.sort(key=lambda kv: -kv[1])
    if local:
        L.append("- local: " + ", ".join(
            "%s (%s, %d peers)" % (ip, _n(b), len(summary["peers"][ip]))
            for ip, b in local[:5]))
    rem = summary["remote"].most_common(6)
    if rem:
        L.append("- busiest remote: " + ", ".join("%s %s" % (ip, _n(b)) for ip, b in rem))
    if summary["dns"]:
        L.append("- dns: " + ", ".join(sorted({q for (q, _t) in summary["dns"]})[:10]) +
                 (" (+%d more)" % (len({q for (q, _t) in summary["dns"]}) - 10)
                  if len({q for (q, _t) in summary["dns"]}) > 10 else ""))
    if summary["mdns"]:
        L.append("- mdns: %d names over %d frames" % (
            len(summary["mdns"]), s.get("mdns", 0)))
    sni = summary.get("sni") or {}
    if sni:
        top = sni.most_common(12)
        L.append("- tls hosts: %d distinct over %d connections (%d streams carry "
                 "no hello — started mid-capture)" % (
                     s.get("tls_hosts", len(sni)), s.get("tls_connections", 0),
                     s.get("tls_unresolved", 0)))
        L.append("  " + ", ".join("%s ×%d" % (h, c) for h, c in top) +
                 (" (+%d more)" % (len(sni) - len(top)) if len(sni) > len(top) else ""))

    beacons = summary.get("beacons") or []
    if beacons:
        L.append("- reconnection cadence (≥4 attempts on a steady clock):")
        for b in beacons[:8]:
            L.append("  - %s%s: %d attempts every %.1fs ±%.1fs over %.0fs (%.0f%% on-clock)" % (
                b["peer"], (" / " + b["host"]) if b["host"] else " (no SNI)",
                b["attempts"], b["interval"], b["spread"] / 2,
                b["last"] - b["first"], 100 * b["regularity"]))
    else:
        L.append("- reconnection cadence: none — no peer is re-dialled on a fixed clock")

    integ = []
    if s.get("v4_csum_ok") or s.get("v4_csum_bad"):
        integ.append("ipv4 csum %s ok / %s bad" % (_n(s["v4_csum_ok"]), _n(s["v4_csum_bad"])))
    if s.get("v4_id_nonzero"):
        integ.append("ipv4 id nonzero in %s" % _n(s["v4_id_nonzero"]))
    if s.get("v6_flowlabel"):
        integ.append("ipv6 flowlabel nonzero in %s" % _n(s["v6_flowlabel"]))
    integ.append("fragments %s" % _n(s.get("frags", 0)))
    integ.append("ttl %s" % ", ".join("%d×%s" % (k, _n(v)) for k, v in
                                      summary["ttl"].most_common(3)))
    if s.get("cleartext_http"):
        integ.append("cleartext http %s" % _n(s["cleartext_http"]))
    L.append("- integrity: " + " · ".join(integ))
    if s.get("secret_like"):
        L.append("- **%d cleartext payloads matched a credential pattern — inspect**"
                 % s["secret_like"])

    if meta:
        rows = []
        for k in ("totalPackets", "rawPackets", "reconstructedPackets",
                  "clampedTimestamps", "tunnelIP", "deviceWiFiIP", "captureStart",
                  "lanRouteStatus"):
            if k in meta:
                rows.append("%s %s" % (k, meta[k]))
        ml = meta.get("mdnsListener") or {}
        if ml:
            rows.append("mdns %s/%s own" % (ml.get("ownFrames"), ml.get("frames")))
            rows.append("mdns iface %s" % ml.get("interfaceName"))
        L.append("- meta: " + " · ".join(rows))
        tp = meta.get("totalPackets")
        if tp and s["frames"]:
            L.append("- meta totalPackets %s vs %s frames read: %s" % (
                _n(tp), _n(s["frames"]),
                "consistent" if tp >= s["frames"] else "**meta claims fewer than the file holds**"))
    return "\n".join(L)


# ---------------------------------------------------------------- ledger + main
def _load_ledger():
    try:
        return json.load(open(LEDGER))
    except Exception:
        return {}


def _fingerprint(path):
    st = os.stat(path)
    return "%d:%d" % (st.st_size, int(st.st_mtime))


def _candidates(args, skip):
    root = ROOT if not args else None
    out = []
    if args:
        for a in args:
            p = a if os.path.isabs(a) else os.path.join(ROOT, a)
            if os.path.isdir(p):
                out += _scan(p, skip)
            elif os.path.exists(p):
                out.append(p)
            else:
                print("missing: %s" % a)
        return out
    return _scan(root, skip)


def _scan(folder, skip):
    out = []
    for name in sorted(os.listdir(folder)):
        if name in SKIP or name in skip:
            continue
        p = os.path.join(folder, name)
        low = name.lower()
        if os.path.isdir(p):
            continue
        # a capture, or the mDNSShark metadata that goes beside one
        if low.endswith(EXTS) or low.endswith("-meta.json"):
            out.append(p)
    return out


def main(argv):
    only = [a for a in argv[1:] if not a.startswith("-")]
    force = "--force" in argv
    ledger = _load_ledger()
    files = _candidates(only, {os.path.basename(HISTORY), "audit-report.txt"})

    # a meta with no pcap is worth a line of its own; a meta whose pcap is
    # here is already carried by that pcap's entry, so it is not logged again
    pcaps = [f for f in files if f.lower().endswith(EXTS)]
    pcap_stems = {os.path.splitext(f)[0] for f in pcaps}
    metas = []
    for f in files:
        if f in pcaps:
            continue
        stem = f[:-len("-meta.json")] if f.endswith("-meta.json") else None
        if stem and stem in pcap_stems:
            continue                      # superseded by its own pcap entry
        metas.append(f)
    entries, logged, skipped = [], [], []

    for p in sorted(pcaps) + sorted(metas):
        base = os.path.basename(p)
        fp = _fingerprint(p)
        if not force and ledger.get(base) == fp:
            skipped.append(base)
            continue
        meta = None
        if p.lower().endswith(EXTS):
            mp = _meta_for(p)
            if mp:
                try:
                    meta = json.load(open(mp))
                except Exception:
                    meta = None
        else:
            meta = None
            try:
                meta = json.load(open(p))
            except Exception:
                pass
        if p.lower().endswith(EXTS):
            try:
                summary = summarise(p)
            except Exception as e:
                print("could not parse %s: %r" % (base, e))
                continue
            entries.append(render(summary, meta))
        else:
            entries.append(render_meta_only(p, meta))
        ledger[base] = fp
        logged.append(base)

    if not entries:
        print("up to date: %d capture(s) already in HISTORY.md, nothing new" % len(skipped))
        return 0

    text = open(HISTORY).read() if os.path.exists(HISTORY) else "# mDNSShark capture log\n"
    note = ("Written by logcapture.py; one entry per capture. Re-running for a "
            "capture replaces its entry; it never appends a second copy.\n")
    if MARK not in text:
        text = text.rstrip() + "\n\n" + MARK + "\n\n" + note
    # split the auto section into per-capture entries, so a re-logged capture
    # replaces its own entry instead of piling up beside it
    head = text.partition(MARK)[0].rstrip() + "\n\n" + MARK + "\n\n" + note
    after = text.partition(MARK)[2]
    body = after.split("\n\n", 2)[-1] if "\n\n" in after else ""
    existing, order = {}, []
    for chunk in body.split("\n### "):
        chunk = chunk.strip()
        if not chunk:
            continue
        if not chunk.startswith("### "):
            chunk = "### " + chunk
        title = chunk.split("\n", 1)[0]
        if title not in existing:
            order.append(title)
        existing[title] = chunk + "\n"
    for e in entries:
        title = e.split("\n", 1)[0]
        if title not in existing:
            order.append(title)
        existing[title] = e + "\n"
    # drop entries that a pcap entry now carries (an older run logged the meta
    # separately before a pcap was paired with it)
    dropped = 0
    for title in list(existing):
        name = title.rsplit("— ", 1)[-1].strip()
        if name.endswith("-meta.json"):
            stem = name[:-len("-meta.json")]
            if any(os.path.splitext(os.path.basename(f))[0] == stem for f in pcaps):
                del existing[title]
                order.remove(title)
                dropped += 1
    open(HISTORY, "w").write(
        head + "\n" + "\n".join(existing[t] for t in order).rstrip() + "\n")
    if dropped:
        print("removed %d entry that its pcap now carries" % dropped)
    json.dump(ledger, open(LEDGER, "w"), indent=2, sort_keys=True)
    print("logged %d capture(s): %s" % (len(logged), ", ".join(logged)))
    if skipped:
        print("skipped %d already logged" % len(skipped))
    return 0


def render_meta_only(path, meta):
    L = ["### %s — %s" % (
        (meta or {}).get("captureStart", "?"), os.path.basename(path))]
    if not meta:
        L.append("- metadata unreadable")
        return "\n".join(L)
    L.append("- no pcap for this capture, metadata only: %s packets (%s raw + %s rebuilt), "
             "%s clamped timestamps" % (
                 _n(meta.get("totalPackets") or 0), _n(meta.get("rawPackets") or 0),
                 _n(meta.get("reconstructedPackets") or 0),
                 _n(meta.get("clampedTimestamps") or 0)))
    ml = meta.get("mdnsListener") or {}
    if ml:
        L.append("- mdns: %s frames, %s own, iface %s, changes %s" % (
            ml.get("frames"), ml.get("ownFrames"), ml.get("interfaceName"),
            ml.get("interfaceChanges")))
        for i in ml.get("interfaces") or []:
            L.append("  - %s (ifindex %s): %s" % (i.get("name"), i.get("index"), i.get("status")))
    L.append("- tunnel %s · lan %s · decrypted %s" % (
        meta.get("tunnelIP") or "-", meta.get("lanRouteStatus") or "-",
        meta.get("decryptedRequests")))
    return "\n".join(L)


if __name__ == "__main__":
    sys.exit(main(sys.argv))

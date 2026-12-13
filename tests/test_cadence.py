"""Does the cadence detector stay quiet on a handover-heavy session, and still
catch a real timer? Builds synthetic captures byte-for-byte and runs the same
scan() the CLI uses, so the thresholds are tested and not just asserted."""
import os
import struct
import sys
import time

# this file lives in tests/, so the project root is one level up
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import cadence


def pkt(ts, src, dst, sport, dport=443, flags=0x18, seq=1, payload=b""):
    """One TCP segment as (ts, linktype, frame)."""
    """A TCP segment as a pcap record tuple (ts, linktype, frame)."""
    l4 = struct.pack("!HHIIBBHHH", sport, dport, seq, 1, 5 << 4, flags, 65535, 0, 0)
    total = 20 + len(l4) + len(payload)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0x4000, 64, 6, 0,
                     bytes(int(x) for x in src.split(".")),
                     bytes(int(x) for x in dst.split(".")))
    return (ts, 101, ip + l4 + payload)


def write_pcap(path, records):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
        for ts, _lt, frame in records:
            f.write(struct.pack("<IIII", int(ts), int((ts % 1) * 1e6),
                                len(frame), len(frame)))
            f.write(frame)


BASE = 1797190000.0
DEV, LAN, TUN = "192.168.1.78", "192.168.1.78", "100.64.0.1"


def handover_session():
    """What a real network change looks like plus one honest timer:
       - a steady 10s advertiser (should be the only catch)
       - burst of 6 retries in 2s to one peer (must not be a clock)
       - a 3s-spaced address re-learn across the handover (too few, too short)
       - all-ephemeral ports, no two connections sharing a port"""
    recs, port = [], 50000
    # 1. the one real clock: 10s, 12 times
    peer = "203.0.113.10"
    for i in range(12):
        t = BASE + i * 10.0 + (0.1 if i % 4 == 0 else 0.0)
        recs.append(pkt(t, TUN, peer, port, flags=0x02))
        recs.append(pkt(t + 0.05, peer, TUN, 443, dport=port, flags=0x12))
        recs.append(pkt(t + 0.1, TUN, peer, port))
        port += 1
    # 2. a retry burst: 6 SYNs inside 2 s, then silence
    for i in range(6):
        recs.append(pkt(BASE + 100 + i * 0.4, TUN, "203.0.113.20", port + i,
                        flags=0x02))
    # 3. handover: 3 attempts around the interface change, 3 s apart
    for i in range(3):
        recs.append(pkt(BASE + 200 + i * 3.0, LAN, "203.0.113.30", port + 20 + i,
                        flags=0x02))
    return recs


def real_timer_with_jitter():
    """A timer that wanders 10.9s ±0.2s — the AmoAd shape."""
    recs, port = [], 52000
    for i in range(16):
        t = BASE + i * 10.9 + (0.2 if i % 2 else -0.2)
        recs.append(pkt(t, TUN, "202.241.206.201", port, flags=0x02))
        port += 1
    return recs


def run(name, records, expect):
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), name)
    write_pcap(path, records)
    found, _quiet = cadence.scan(path)
    got = sorted(b["peer"] for b in found)
    ok = got == sorted(expect)
    print("%-42s %s" % (name, "PASS" if ok else "FAIL"))
    print("   expected %s" % (expect or "no clock"))
    print("   detected %s" % (got or "no clock"))
    for b in found:
        print("      %s: %d attempts every %.1fs, %.0f%% on-clock" %
              (b["peer"], b["attempts"], b["interval"], 100 * b["regularity"]))
    os.remove(path)
    return ok


def main():
    a = run("t_handover.pcap", handover_session(), ["203.0.113.10"])
    b = run("t_timer.pcap", real_timer_with_jitter(), ["202.241.206.201"])
    c = run("t_quiet.pcap",
            [pkt(BASE + i * 17.3, TUN, "203.0.113.40", 53000 + i, flags=0x02)
             for i in range(2)], [])
    print("\n%s" % ("all three pass" if a and b and c else "SOMETHING FAILED"))
    return 0 if a and b and c else 1


if __name__ == "__main__":
    sys.exit(main())

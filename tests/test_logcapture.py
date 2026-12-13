"""Does logcapture stop at one entry per capture?

Builds a throwaway capture with its meta in an empty folder, runs the logger
twice, and checks that:
  - a meta whose pcap is present does not get an entry of its own,
  - a meta with no pcap does,
  - re-running does not append a second entry.
"""
import contextlib
import io
import json
import os
import shutil
import struct
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import logcapture  # noqa: E402


def tiny_pcap(path, base_ts=1797190000.0):
    def seg(ts, src, dst, sport, dport, flags, seq=1):
        l4 = struct.pack("!HHIIBBHHH", sport, dport, seq, 1, 5 << 4, flags,
                         65535, 0, 0)
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 0, 0x4000,
                         64, 6, 0, bytes(int(x) for x in src.split(".")),
                         bytes(int(x) for x in dst.split(".")))
        return ts, ip + l4

    recs = []
    for i in range(6):
        t = base_ts + i * 10.0
        recs.append(seg(t, "100.64.0.1", "203.0.113.9", 50000 + i, 443, 0x02))
        recs.append(seg(t + .05, "203.0.113.9", "100.64.0.1", 443, 50000 + i, 0x12))
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
        for ts, frame in recs:
            f.write(struct.pack("<IIII", int(ts), int((ts % 1) * 1e6),
                                len(frame), len(frame)))
            f.write(frame)
    return len(recs)


def run_logger():
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        logcapture.main(["logcapture.py"])
    return buf.getvalue()


def main():
    work = tempfile.mkdtemp(prefix="lc_")
    real_root, real_hist, real_ledger = (
        logcapture.ROOT, logcapture.HISTORY, logcapture.LEDGER)
    try:
        logcapture.ROOT = work
        logcapture.HISTORY = os.path.join(work, "HISTORY.md")
        logcapture.LEDGER = os.path.join(work, "logged.json")
        open(logcapture.HISTORY, "w").write("# test\n")

        # a capture with its meta, and a lone meta for a capture not present
        n = tiny_pcap(os.path.join(work, "cap-a.pcap"))
        json.dump({"captureStart": "2026-12-13T19:30:27Z", "totalPackets": n,
                   "tunnelIP": "100.64.0.1"},
                  open(os.path.join(work, "cap-a-meta.json"), "w"))
        json.dump({"captureStart": "2026-12-13T18:49:01Z", "totalPackets": 9788,
                   "tunnelIP": "100.64.0.1"},
                  open(os.path.join(work, "cap-b-meta.json"), "w"))

        print(run_logger().strip())
        text = open(logcapture.HISTORY).read()

        checks = []
        checks.append(("pcap is logged", "cap-a.pcap" in text))
        checks.append(("its meta is not logged separately",
                       "cap-a-meta.json" not in text))
        checks.append(("a lone meta is logged", "cap-b-meta.json" in text))
        first = text

        # second run, nothing changed
        print(run_logger().strip())
        text = open(logcapture.HISTORY).read()
        checks.append(("no entry is duplicated on re-run",
                       text.count("### ") == first.count("### ")))
        checks.append(("re-run leaves the file identical", text == first))

        ok = True
        for name, passed in checks:
            ok = ok and passed
            print("  [%s] %s" % ("pass" if passed else "FAIL", name))
        return 0 if ok else 1
    finally:
        logcapture.ROOT, logcapture.HISTORY, logcapture.LEDGER = (
            real_root, real_hist, real_ledger)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())

"""Prove the meta/pcap cross-check fails when a capture is truncated or
swapped. Works on a copy in a temp name, never the real pcap."""
import os
import shutil
import sys

# this file lives in tests/, so the project root is one level up
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import check  # noqa: E402
import logcapture  # noqa: E402

SRC = os.path.join(ROOT, "mDNSShark-2026-12-13-113027.pcap")
TMP = os.path.join(ROOT, "_prove_trunc.pcap")
META_TMP = os.path.join(ROOT, "_prove_trunc-meta.json")


def run(name, expect_ok):
    check.results.clear()
    check.check_meta(TMP)
    ok = all(r[2] for r in check.results)
    verdict = "pass" if ok else "FAIL"
    detail = "; ".join("%s: %s" % (r[1], r[3]) for r in check.results)
    good = ok == expect_ok
    print("%-38s %s  %s" % (name, "PASS" if good else "MISMATCH", verdict))
    print("   %s" % detail)
    return good


def main():
    results = []
    try:
        # 1. intact copy: everything should agree
        shutil.copyfile(SRC, TMP)
        shutil.copyfile(SRC.replace(".pcap", "-meta.json"), META_TMP)
        results.append(run("intact copy is accepted", True))

        # 2. cut the file in half: fewer records than the meta claims
        size = os.path.getsize(TMP)
        with open(TMP, "r+b") as f:
            f.truncate(size // 2)
        results.append(run("truncated capture is rejected", False))

        # 3. a meta that claims far more than the file holds
        shutil.copyfile(SRC, TMP)
        import json
        meta = json.load(open(META_TMP))
        meta["totalPackets"] = meta["totalPackets"] + 5000
        json.dump(meta, open(META_TMP, "w"))
        results.append(run("inflated meta is rejected", False))

        # 4. wrong start time
        meta["totalPackets"] = 76452
        meta["captureStart"] = "2026-12-13T20:30:27Z"
        json.dump(meta, open(META_TMP, "w"))
        results.append(run("wrong start time is rejected", False))
    finally:
        for p in (TMP, META_TMP):
            if os.path.exists(p):
                os.remove(p)
    ok = all(results)
    print("\n%s" % ("the cross-check bites in every case"
                    if ok else "SOMETHING DID NOT BEHAVE"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

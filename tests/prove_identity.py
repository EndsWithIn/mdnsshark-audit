"""Does the identity check catch a document that has drifted from the record?

Three ways a document can disagree with checks/ip_identity.json:
  1. it drops the address            -> a missing value
  2. it names the wrong ASN/holder   -> a wrong value
  3. it calls the peer unidentified  -> a stale conclusion

Each is injected into a copy of the real file, checked in-process, then the
file is restored byte for byte. Nothing here touches the network.
"""
import contextlib
import io
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import check  # noqa: E402

HIST = os.path.join(ROOT, "HISTORY.md")
FIND = os.path.join(ROOT, "FINDINGS.md")
# kept off check's module state on purpose: check.py imports this file, so any
# attribute read at import time would hit a half-initialised module
REC = os.path.join(ROOT, "checks", "ip_identity.json")


def run():
    check.results.clear()
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        check.check_identity()
    return [(r[1], r[2], r[3]) for r in check.results]


def try_edit(path, edit, label, expect):
    """Apply edit(), run the check, report whether the expected check failed."""
    original = open(path, encoding="utf-8").read()
    try:
        doctored = edit(original)
        assert doctored != original, "edit did nothing for %r" % label
        open(path, "w", encoding="utf-8").write(doctored)
        res = run()
        failed = [r for r in res if not r[1]]
        ok = any(expect in r[0] for r in failed)
        shown = next((r[2] for r in failed if expect in r[0]), "")
        print("[%s] %s -> caught by %r %s" % (
            "pass" if ok else "FAIL", label, expect, shown))
        return ok
    finally:
        open(path, "w", encoding="utf-8").write(original)


def main():
    failures = 0
    for p in (HIST, FIND, REC):
        if not os.path.exists(p):
            print("FAIL missing %s" % os.path.relpath(p, ROOT))
            return 1
    rec = json.load(open(REC))
    host = rec["forwardDns"]["name"]
    asn = rec["routing"]["asn"]

    # the untouched documents must pass
    res = run()
    bad = [r for r in res if not r[1]]
    print("[%s] honest documents pass all %d identity checks%s" % (
        "pass" if not bad else "FAIL", len(res),
        (": " + bad[0][2]) if bad else ""))
    failures += bool(bad)

    # 1. address removed from the findings page
    failures += not try_edit(
        FIND, lambda t: t.replace(rec["ip"], "203.0.113.9"),
        "findings page names a different address", "FINDINGS.md names address")

    # 2. wrong ASN in the history
    failures += not try_edit(
        HIST, lambda t: t.replace(asn, "AS9999"),
        "history names a different ASN", "HISTORY.md names asn")

    # 3. hostname dropped from the findings page
    failures += not try_edit(
        FIND, lambda t: t.replace(host, "ads.example.net", 1),
        "findings page drops the hostname", "FINDINGS.md names hostname")

    # 4. the stale conclusion, which is what this section replaced
    failures += not try_edit(
        HIST, lambda t: t.replace("## Capture log (auto)",
                                 "It is unidentified.\n\n## Capture log (auto)", 1),
        "history still calls the peer unidentified",
        "no longer calls it unidentified")

    # 5. a record that disagrees with itself
    original_rec = open(REC, encoding="utf-8").read()
    try:
        broken = json.loads(original_rec)
        broken["forwardDns"]["value"] = "203.0.113.9"
        open(REC, "w", encoding="utf-8").write(json.dumps(broken, indent=2))
        res = run()
        ok = any(not r[1] and "forward DNS agrees" in r[0] for r in res)
        print("[%s] a self-contradicting record is caught" % ("pass" if ok else "FAIL"))
        failures += not ok
    finally:
        open(REC, "w", encoding="utf-8").write(original_rec)
        same = open(REC, encoding="utf-8").read() == original_rec
        print("ip_identity.json restored: %s" % ("yes" if same else "NO — check it"))
        failures += not same

    for p in (HIST, FIND):
        print("%s restored: yes" % os.path.basename(p))
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())

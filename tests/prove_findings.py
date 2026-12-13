"""Does the findings check catch a stale front page? Doctors a quoted figure,
runs the check in-process, then restores FINDINGS.md byte for byte."""
import contextlib
import io
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import check  # noqa: E402

PAGE = os.path.join(ROOT, "FINDINGS.md")
original = open(PAGE, encoding="utf-8").read()

CASES = [
    ("76,452 packets /", "76,542 packets /", "packet count"),
    ("76,452 packets / 612 s", "76,452 packets / 620 s", "capture span"),
    ("53 hostnames were recovered", "50 hostnames were recovered", "hostname count"),
    ("195 packets carry real kernel IDs", "150 packets carry real kernel IDs", "ipv4 id count"),
    ("54.5 MB", "50.0 MB", "size in MB"),
    ("7 `ls.apple.com` hosts", "9 `ls.apple.com` hosts", "location host count"),
]


def run_check():
    check.results.clear()
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        check.check_findings()
    return [(r[1], r[2], r[3]) for r in check.results], buf.getvalue()


def main():
    failures = 0
    try:
        # the untouched page must pass every claim
        res, _ = run_check()
        bad = [r for r in res if not r[1]]
        print("[%s] honest page passes all %d claims" % (
            "pass" if not bad else "FAIL", len(res)))
        failures += bool(bad)

        for good, bad_text, label in CASES:
            doctored = original.replace(good, bad_text, 1)
            assert doctored != original, "cannot doctor %r" % label
            open(PAGE, "w", encoding="utf-8").write(doctored)
            res, _ = run_check()
            failed = [r for r in res if not r[1]]
            ok = bool(failed)
            print("[%s] a wrong %s is caught%s" % (
                "pass" if ok else "FAIL", label,
                (": " + failed[0][2]) if failed else ""))
            failures += not ok
    finally:
        open(PAGE, "w", encoding="utf-8").write(original)
        same = open(PAGE, encoding="utf-8").read() == original
        print("FINDINGS.md restored: %s" % ("yes" if same else "NO — check it"))
        failures += not same
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())

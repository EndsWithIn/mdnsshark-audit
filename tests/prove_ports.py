"""Prove the port-figure check bites: doctor the port counts in HISTORY.md and in
make_pdf.py's task log, confirm each is caught, restore both byte for byte."""
import contextlib
import io
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import check  # noqa: E402

CASES = [
    ("HISTORY.md", "140 TCP ports, 207 UDP ports", "137 TCP ports, 207 UDP ports",
     "HISTORY.md port audit line"),
    ("HISTORY.md", "140 TCP ports, 207 UDP ports", "140 TCP ports, 200 UDP ports",
     "HISTORY.md port audit line"),
    ("make_pdf.py", "140 TCP and 207 UDP ports", "150 TCP and 207 UDP ports",
     "make_pdf.py PDF task log"),
    # a listed low port dropped, and a port added that the capture never had
    ("HISTORY.md", "853, 993,\n53, 123.", "853, 993,\n53.",
     "HISTORY.md low ports"),
    ("FINDINGS.md", "53\n(DNS), 123 (NTP)", "53\n(DNS), 123 (NTP), 25 (SMTP)",
     "FINDINGS.md low ports"),
    ("make_pdf.py", "53, 123 (NTP)", "53 (NTP)",
     "make_pdf.py low ports"),
]


def run():
    check.results.clear()
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        check.check_port_figures()
    return [(r[1], r[2], r[3]) for r in check.results]


def main():
    failures = 0
    pages = {}
    try:
        res = run()
        bad = [r for r in res if not r[1]]
        print("[%s] honest figures pass all %d port checks" % (
            "pass" if not bad else "FAIL", len(res)))
        failures += bool(bad)

        for name, good, bad_text, want in CASES:
            path = os.path.join(ROOT, name)
            if name not in pages:
                pages[name] = open(path, encoding="utf-8").read()
            original = pages[name]
            doctored = original.replace(good, bad_text, 1)
            assert doctored != original, "cannot doctor %r in %s" % (bad_text, name)
            open(path, "w", encoding="utf-8").write(doctored)
            try:
                res = run()
                hit = [r for r in res if not r[1] and r[0] == want]
                ok = bool(hit)
                print("[%s] a wrong count in %s is caught%s" % (
                    "pass" if ok else "FAIL", name,
                    (": " + hit[0][2]) if hit else ""))
                failures += not ok
            finally:
                open(path, "w", encoding="utf-8").write(original)
    finally:
        for name, original in pages.items():
            path = os.path.join(ROOT, name)
            if open(path, encoding="utf-8").read() != original:
                open(path, "w", encoding="utf-8").write(original)
            same = open(path, encoding="utf-8").read() == original
            print("%s restored: %s" % (name, "yes" if same else "NO — check it"))
            failures += not same
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())

"""Prove the PDF section check bites: doctor the PDF's numbered headings and
NEXT-STEPS.md's, confirm each is caught, restore both byte for byte."""
import contextlib
import io
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import check  # noqa: E402

PDF = os.path.join(ROOT, "mDNSShark-catch-up.pdf")
MD = os.path.join(ROOT, "NEXT-STEPS.md")

# (file, good, replacement, must be reported as this check name). The PDF cases
# are marked pdf=True: the heading text also appears in prose, so the doctor
# must rewrite the wrapped heading line, not the first match in the bytes.
CASES = [
    # the exact drift that happened: the PDF's last section lost its number
    (True, PDF, "4. If you act on one thing", "Suggested next move",
     "same numbered sections"),
    (True, PDF, "4. If you act on one thing", "5. If you act on one thing",
     "same numbered sections"),
    (True, PDF, "2. Nothing else is open on the verified capture",
     "2. The identified ad host", "all four titles match"),
    # markdown side: a heading loses its number, then changes its wording
    (False, MD, "## 4. If you act on one thing", "## If you act on one thing",
     "same numbered sections"),
    (False, MD, "## 4. If you act on one thing", "## 4. Act on this",
     "all four titles match"),
]


def doctor(raw, is_pdf, good, replacement):
    """Swap the heading text itself, keeping the PDF line and font intact."""
    if is_pdf:
        import re
        g = re.escape(good.encode("latin-1"))
        pattern = re.compile(
            rb"BT /F2 (?:10\.5|12\.5) Tf [\d.]+ [\d.]+ Td \(" + g + rb"\) Tj ET")
        m = pattern.search(raw)
        if not m:
            return raw
        return raw[:m.start()] + m.group(0).replace(
            good.encode("latin-1"), replacement.encode("latin-1")) + raw[m.end():]
    return raw.replace(good.encode("latin-1"), replacement.encode("latin-1"), 1)


def run():
    check.results.clear()
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        check.check_pdf_sections()
    return [(r[1], r[2], r[3]) for r in check.results]


def main():
    failures = 0
    saved = {}
    try:
        res = run()
        bad = [r for r in res if not r[1]]
        print("[%s] honest documents pass all %d section checks" % (
            "pass" if not bad else "FAIL", len(res)))
        failures += bool(bad)

        for is_pdf, name, good, bad_text, want in CASES:
            if name not in saved:
                saved[name] = open(name, "rb").read()
            original = saved[name]
            doctored = doctor(original, is_pdf, good, bad_text)
            assert doctored != original, "cannot doctor %r in %s" % (good, name)
            open(name, "wb").write(doctored)
            try:
                res = run()
                hit = [r for r in res if not r[1] and r[0] == want]
                ok = bool(hit)
                print("[%s] a drifted heading in %s is caught%s" % (
                    "pass" if ok else "FAIL", os.path.basename(name),
                    (": " + hit[0][2]) if hit else ""))
                failures += not ok
            finally:
                open(name, "wb").write(original)
    finally:
        for name, original in saved.items():
            if open(name, "rb").read() != original:
                open(name, "wb").write(original)
            same = open(name, "rb").read() == original
            print("%s restored: %s" % (os.path.basename(name),
                                       "yes" if same else "NO - check it"))
            failures += not same
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())

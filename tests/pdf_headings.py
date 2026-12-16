"""Extract the numbered section headings from the catch-up PDF.

The PDF is written uncompressed, so a heading is a literal line in a text
stream. Two heading sizes carry a number: the four "1. ... 4." sections of
NEXT-STEPS.md, emitted in bold (F2) at 10.5pt. Prints them one per line; used
by check.py to compare with NEXT-STEPS.md.
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PDF = os.path.join(ROOT, "mDNSShark-catch-up.pdf")

# a bold line (F2, any size) whose text starts with a number and a dot
NUMBERED = re.compile(
    r"BT /F2 (?:10\.5|12\.5) Tf [\d.]+ [\d.]+ Td \((\d+\. .*?)\) Tj ET")


def headings(path=PDF):
    data = open(path, "rb").read().decode("latin-1", "replace")
    return [m.group(1).replace(r"\(", "(").replace(r"\)", ")")
            for m in NUMBERED.finditer(data)]


if __name__ == "__main__":
    for h in headings():
        print(h)
    sys.exit(0)

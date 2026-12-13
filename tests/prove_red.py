"""Prove the verifier reports drift: doctor HISTORY.md's frame count, run
verify_history.main() in-process, then put the file back exactly as it was."""
import contextlib
import io
import os
import sys

# this file lives in tests/, so the project root is one level up
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import verify_history  # noqa: E402

HIST = os.path.join(ROOT, "HISTORY.md")
original = open(HIST, encoding="utf-8").read()
# doctor only the auto-logged entry, not the prose above it
marker = "- 76,452 frames /"
doctored = original.replace(marker, "- 76,542 frames /", 1)
assert doctored != original, "nothing to doctor"

try:
    open(HIST, "w", encoding="utf-8").write(doctored)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = verify_history.main(["verify_history"])
    print(buf.getvalue().strip())
    print("exit status %d -> %s" % (
        rc, "drift reported, as it should be" if rc else "NOT CAUGHT, bad"))
finally:
    open(HIST, "w", encoding="utf-8").write(original)
    same = open(HIST, encoding="utf-8").read() == original
    print("HISTORY.md restored: %s" % ("yes" if same else "NO — check it"))

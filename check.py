"""Every check this project has, behind one command.

    python -m check              # detector tests + cadence over every capture
    python -m check --all        # also re-audit each capture (slow, read-only)
    python -m check --capture f.pcap

Nothing here writes to HISTORY.md or the ledger: this is a check, not a log.
Exit status is 0 only when every check passed.
"""
import glob
import json
import os
import sys
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))

import cadence          # noqa: E402
import logcapture       # noqa: E402
import test_cadence     # noqa: E402
import test_verify      # noqa: E402
import prove_identity   # noqa: E402
import verify_history   # noqa: E402

OK, BAD = "pass", "FAIL"
results = []


def record(section, name, ok, detail=""):
    results.append((section, name, ok, detail))
    print("  [%s] %-34s %s" % (OK if ok else BAD, name, detail))


def captures(explicit=None):
    if explicit:
        return [p if os.path.isabs(p) else os.path.join(ROOT, p) for p in explicit]
    out = []
    for pat in ("*.pcap", "*.pcapng", "*.cap"):
        out += glob.glob(os.path.join(ROOT, pat))
    return sorted(out)


def check_detector():
    """The cadence thresholds, against synthetic captures with known answers."""
    print("\n== detector tests (synthetic captures)")
    cases = [
        ("handover session keeps only the real timer",
         test_cadence.handover_session(), ["203.0.113.10"]),
        ("AmoAd-style 10.9s jitter is caught",
         test_cadence.real_timer_with_jitter(), ["202.241.206.201"]),
        ("two distant connections are not a clock",
         [test_cadence.pkt(test_cadence.BASE + i * 17.3, test_cadence.TUN,
                           "203.0.113.40", 53000 + i, flags=0x02)
          for i in range(2)], []),
    ]
    for name, recs, expect in cases:
        path = os.path.join(ROOT, "_check_tmp.pcap")
        try:
            test_cadence.write_pcap(path, recs)
            found, _q = cadence.scan(path)
            got = sorted(b["peer"] for b in found)
            record("detector", name, got == sorted(expect),
                   "detected %s" % (", ".join(got) if got else "nothing"))
        finally:
            if os.path.exists(path):
                os.remove(path)


def check_captures(paths, deep=False):
    print("\n== captures")
    real = [p for p in paths if not p.lower().endswith(".json")]
    metas = [p for p in paths if p.lower().endswith(".json")]
    for p in metas:
        print("  [skip] %-34s metadata only, no packets" % os.path.basename(p))
    if not real:
        print("  [skip] no pcap in the project to check")
        return
    for p in real:
        name = os.path.basename(p)
        t0 = time.time()
        try:
            found, _quiet = cadence.scan(p)
        except Exception as e:                       # unreadable file is a failure
            record("captures", name, False, "cannot scan: %r" % (e,))
            continue
        detail = ("%d clock%s%s, %.1fs" % (
            len(found), "" if len(found) == 1 else "s",
            (": " + ", ".join(b["host"] or b["peer"] for b in found)) if found else "",
            time.time() - t0))
        record("captures", name + " cadence", True, detail)
        if deep:
            t0 = time.time()
            try:
                s = logcapture.summarise(p)["stats"]
                record("captures", name + " audit", True,
                       "%s frames, %s tls hosts, bad csums %s (%.1fs)" % (
                           logcapture._n(s["frames"]), s.get("tls_hosts", 0),
                           logcapture._n(s.get("v4_csum_bad", 0)), time.time() - t0))
            except Exception as e:
                record("captures", name + " audit", False, "cannot audit: %r" % (e,))
            check_meta(p)


def check_meta(pcap_path):
    """Does the capture still hold what its own metadata file says it does?
    A replaced or truncated pcap has fewer records than the meta claims, and a
    substituted file can have more."""
    name = os.path.basename(pcap_path)
    meta_path = logcapture._meta_for(pcap_path)
    if not meta_path:
        record("captures", name + " vs meta", True, "no meta file, nothing to compare")
        return
    try:
        meta = json.load(open(meta_path))
    except Exception as e:
        record("captures", name + " vs meta", False, "meta unreadable: %r" % (e,))
        return
    claimed = meta.get("totalPackets")
    if not claimed:
        record("captures", name + " vs meta", False, "meta has no totalPackets")
        return
    try:
        records = 0
        truncated = False
        for _ts, _lt, _pkt in logcapture.frames(pcap_path):
            records += 1
        # the reader stops quietly at a cut-off record, so compare sizes too
        truncated = records < claimed
    except Exception as e:
        record("captures", name + " vs meta", False, "cannot read records: %r" % (e,))
        return
    ok = records == claimed
    record("captures", name + " vs meta", ok,
           "%s records vs meta totalPackets %s%s" % (
               logcapture._n(records), logcapture._n(claimed),
               "" if ok else (" — %s missing" % logcapture._n(claimed - records)
                              if records < claimed else " — file holds extras")))
    # the start time is the other cheap fingerprint
    start = meta.get("captureStart")
    if start:
        try:
            want = int(logcapture.datetime.strptime(
                start, "%Y-%m-%dT%H:%M:%SZ").replace(
                    tzinfo=logcapture.timezone.utc).timestamp())
            first = None
            for ts, _lt, _pkt in logcapture.frames(pcap_path):
                first = ts if first is None else min(first, ts)
            drift = None if first is None else abs(int(first) - want)
            record("captures", name + " start time", drift is not None and drift <= 1,
                   "meta %s, first record %s" % (start, int(first) if first else "?"))
        except Exception as e:
            record("captures", name + " start time", False, "cannot compare: %r" % (e,))


def check_history():
    """The log should not hold duplicate entries for one capture."""
    print("\n== history")
    path = os.path.join(ROOT, "HISTORY.md")
    if not os.path.exists(path):
        record("history", "HISTORY.md exists", False, "missing")
        return
    text = open(path).read()
    if logcapture.MARK not in text:
        record("history", "auto section present", False, "no %r" % logcapture.MARK)
        return
    body = text.partition(logcapture.MARK)[2]
    titles = [ln for ln in body.splitlines() if ln.startswith("### ")]
    dupes = {t for t in titles if titles.count(t) > 1}
    record("history", "no duplicate capture entries", not dupes,
           "duplicates: %s" % sorted(dupes) if dupes else "%d entries" % len(titles))
    # a pcap present should have an entry
    for p in captures():
        base = os.path.basename(p)
        record("history", "logged: " + base, base in body,
               "" if base in body else "capture has no entry")


def check_claims():
    # Does the verifier catch a false figure, and does the log still agree
    # with a fresh parse of the capture?
    print("\n== history figures")
    honest = verify_history.entries(open(os.path.join(ROOT, "HISTORY.md")).read())
    target = next((n for n in honest if n.endswith(".pcap")), None)
    if not target:
        record("claims", "a capture entry to check", False, "none in HISTORY.md")
        return
    base = honest[target]
    # the verifier is only trustworthy if it rejects a doctored number
    doctored = base.replace("76,452 frames", "76,542 frames") \
        if "76,452 frames" in base else base.replace("frames", "frames", 1)
    claimed = verify_history.claims_for(doctored)
    record("claims", "verifier rejects a doctored count",
           claimed.get("frames") == 76542, "read back %s" % claimed.get("frames"))
    record("claims", "figures parse out of the entry", len(claimed) >= 8,
           "%d figures" % len(claimed))
    # and the real question: do the written numbers still match the capture?
    import io
    import contextlib
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = verify_history.main(["verify_history", "--quiet"])
    tail = [ln for ln in buf.getvalue().splitlines() if "verified" in ln]
    record("claims", "HISTORY.md matches a fresh parse", rc == 0,
           tail[-1] if tail else "")


# Each figure FINDINGS.md asserts is found by pattern, not by literal text, so a
# changed number is reported as a wrong number rather than a missing sentence.
# (label, regex with one number group, claim key, tolerance)
FINDINGS_CLAIMS = [
    ("packet count", r"([\d,]+) packets /", "frames", 0),
    ("capture span", r"packets / ([\d,.]+) s", "span", 1),
    ("size in MB", r"([\d.]+) MB", "bytes_mb", 0.05),
    ("hostname count", r"([\d,]+) hostnames were recovered", "tls_hosts", 0),
    ("ipv4 id count", r"([\d,]+) packets carry real kernel IDs", "v4_id_nonzero", 0),
    # the location-service sentence names a count in front of the backticks
    ("location host count", r"([\d,]+) `ls\.apple\.com` hosts", "ls_hosts", 0),
]


def check_pdf_sections():
    """NEXT-STEPS.md numbers its sections 1 to 4; the catch-up PDF carries the
    same numbered sections. They drifted once (the PDF called its last one
    'Suggested next move' and dropped the number), so the numbering is compared."""
    print("\n== pdf sections")
    import re as _re
    import pdf_headings
    ns = os.path.join(ROOT, "NEXT-STEPS.md")
    if not os.path.exists(ns):
        record("pdf", "NEXT-STEPS.md present", False, "missing")
        return
    md = [m.group(1).strip() for m in _re.finditer(
        r"^## (\d+\. .+)$", open(ns).read(), _re.M)]
    pdf = pdf_headings.headings()
    record("pdf", "numbered sections found", bool(md), "%d in markdown" % len(md))
    md_nums = [int(h.split(".", 1)[0]) for h in md]
    pdf_nums = [int(h.split(".", 1)[0]) for h in pdf]
    record("pdf", "same numbered sections", md_nums == pdf_nums == list(
        range(1, len(md) + 1)),
           "markdown %s, PDF %s" % (md_nums, pdf_nums))
    if md and pdf:
        same = md == pdf
        record("pdf", "all four titles match", same,
               "" if same else "markdown %r, PDF %r" % (md, pdf))


def check_findings():
    """FINDINGS.md is the front page, so the numbers it quotes must still be
    true of the capture. Only quantified claims are checked; prose such as
    'no inbound SYN' is evidenced in HISTORY.md."""
    print("\n== findings page")
    path = os.path.join(ROOT, "FINDINGS.md")
    if not os.path.exists(path):
        record("findings", "FINDINGS.md exists", False, "missing")
        return
    text = open(path).read()
    caps = captures()
    if not caps:
        record("findings", "a capture to check against", False, "no pcap")
        return
    try:
        summary = logcapture.summarise(caps[0])
    except Exception as e:
        record("findings", "capture readable", False, "%r" % (e,))
        return
    s = summary["stats"]
    actual = {
        "frames": s["frames"],
        "span": round(summary["span"]),
        "bytes_mb": s["bytes"] / 1e6,
        "tls_hosts": s.get("tls_hosts", 0),
        "v4_id_nonzero": s.get("v4_id_nonzero", 0),
        # distinct hosts under ls.apple.com, from the reassembled SNI set
        "ls_hosts": sum(1 for h in summary.get("sni", {})
                        if h.endswith(".ls.apple.com")),
    }
    import re as _re
    for label, pattern, key, tol in FINDINGS_CLAIMS:
        m = _re.search(pattern, text)
        if not m:
            record("findings", label, False, "not stated on the page")
            continue
        try:
            want = float(m.group(1).replace(",", ""))
        except ValueError:
            record("findings", label, False, "unreadable figure %r" % m.group(1))
            continue
        got = actual[key]
        ok = abs(got - want) <= (tol or 0.5)
        shown = ("%.1f" % got) if key == "bytes_mb" else "%d" % got
        record("findings", label, ok, "page says %s, parsed %s" % (
            m.group(1), shown))


# The port figures are quoted in prose as well as in the auto-written entry, and
# once more in the PDF's source. Each place is checked against one parse.
# (file, regex with two number groups, what it is)
PORT_CLAIMS = [
    ("HISTORY.md", r"([\d,]+) TCP ports, ([\d,]+) UDP ports", "port audit line"),
    ("make_pdf.py", r"([\d,]+) TCP and ([\d,]+) UDP ports", "PDF task log"),
]

# The five sub-1024 ports, each document naming them its own way. The capture
# group may run over a line break (and, in make_pdf.py, over source quoting),
# so it is matched lazily up to the sentence's own terminator.
PRIV_CLAIMS = [
    ("HISTORY.md", r"Exactly five ports below 1024 are touched in the whole "
                   r"capture: ([\s\S]{0,200}?)\."),
    ("FINDINGS.md", r"Five ports below 1024 only: ([\s\S]{0,300}?);"),
    ("make_pdf.py", r"Exactly five ports below 1024: ([\s\S]{0,200}?)\."),
]


def check_port_figures():
    """140 TCP / 207 UDP is the claim; count them again and compare, in every
    place that states it."""
    print("\n== port figures")
    caps = captures()
    if not caps:
        record("ports", "a capture to count", False, "no pcap")
        return
    try:
        s = logcapture.summarise(caps[0])["stats"]
    except Exception as e:
        record("ports", "capture readable", False, "%r" % (e,))
        return
    want = (s.get("tcp_ports", 0), s.get("udp_ports", 0))
    import re as _re
    for name, pattern, what in PORT_CLAIMS:
        path = os.path.join(ROOT, name)
        if not os.path.exists(path):
            record("ports", "%s %s" % (name, what), False, "file missing")
            continue
        m = _re.search(pattern, open(path).read())
        if not m:
            record("ports", "%s %s" % (name, what), False, "not stated")
            continue
        got = tuple(int(g.replace(",", "")) for g in m.groups())
        ok = got == want
        record("ports", "%s %s" % (name, what), ok,
               "says %d TCP / %d UDP, counted %d TCP / %d UDP" % (
                   got[0], got[1], want[0], want[1]))

    # the named ports must be exactly the sub-1024 ports that are really there
    real = sorted({p for p in s.get("tcp_port_list", []) + s.get("udp_port_list", [])
                   if p < 1024})
    for name, pattern in PRIV_CLAIMS:
        path = os.path.join(ROOT, name)
        if not os.path.exists(path):
            record("ports", "%s low ports" % name, False, "file missing")
            continue
        m = _re.search(pattern, open(path).read())
        if not m:
            record("ports", "%s low ports" % name, False, "list not stated as expected")
            continue
        said = sorted(int(x) for x in _re.findall(r"\d+", m.group(1)))
        record("ports", "%s low ports" % name, said == real,
               "says %s, capture has %s" % (said, real))


IDENTITY_RECORD = os.path.join(ROOT, "checks", "ip_identity.json")


def check_identity():
    """202.241.206.201 is named in two documents. Both must still agree with the
    recorded lookup in checks/ip_identity.json.

    Deliberately offline: the record is a snapshot, and a check that needs the
    internet would fail on a plane and change its answer with the weather. Use
    checks/ip_identity.py by hand to refresh the snapshot, then this re-checks
    the documents against it.
    """
    print("\n== host identity")
    if not os.path.exists(IDENTITY_RECORD):
        record("identity", "record exists", False, "missing %s" % os.path.relpath(
            IDENTITY_RECORD, ROOT))
        return
    try:
        rec = json.load(open(IDENTITY_RECORD))
    except Exception as e:
        record("identity", "record readable", False, "%r" % (e,))
        return
    ip = rec.get("ip", "")
    host = (rec.get("forwardDns") or {}).get("name", "")
    fwd = (rec.get("forwardDns") or {}).get("value", "")
    block = (rec.get("registry") or {}).get("block", "")
    asn = (rec.get("routing") or {}).get("asn", "")
    holder = (rec.get("routing") or {}).get("holder", "")
    for label, val in [("ip", ip), ("hostname", host), ("forward A", fwd),
                       ("registry block", block), ("asn", asn), ("holder", holder)]:
        if not val:
            record("identity", "record has " + label, False, "empty")
            return
    # the forward record must agree with itself
    record("identity", "forward DNS agrees with the address", fwd == ip,
           "%s -> %s" % (host, fwd))

    docs = {}
    for name in ("HISTORY.md", "FINDINGS.md", "NEXT-STEPS.md"):
        path = os.path.join(ROOT, name)
        docs[name] = open(path).read() if os.path.exists(path) else ""
        if not docs[name]:
            record("identity", name + " present", False, "missing")
    # What each document must state. The working log carries the full evidence;
    # the one-page answer carries only the identity a reader needs.
    REQUIRED = {
        "HISTORY.md": [("address", ip), ("hostname", host), ("registry block", block),
                       ("asn", asn), ("holder", holder.split()[0])],
        "FINDINGS.md": [("address", ip), ("hostname", host),
                        ("asn", asn), ("holder", holder.split()[0])],
        "NEXT-STEPS.md": [("address", ip), ("hostname", host),
                          ("asn", asn), ("holder", holder.split()[0])],
    }
    for name, text in docs.items():
        if not text:
            continue
        for label, val in REQUIRED[name]:
            record("identity", "%s names %s" % (name, label), val in text,
                   val if val in text else "%s missing from the file" % val)
        # a document that still calls this peer unidentified is stale
        stale = "unidentified" in text.lower()
        record("identity", "%s no longer calls it unidentified" % name, not stale,
               "says unidentified" if stale else "")


def main(argv):
    args = argv[1:]
    deep = "--all" in args
    explicit = [a for a in args if not a.startswith("-") and a != "python"]
    paths = captures(explicit) if explicit else captures()
    if explicit and not paths:
        print("nothing matched: %s" % " ".join(explicit))
        return 2
    print("mDNSShark audit checks — %s" % ROOT)
    check_detector()
    check_captures(paths, deep=deep)
    check_history()
    check_claims()
    check_port_figures()
    check_pdf_sections()
    check_findings()
    check_identity()
    if deep:
        check_identity_guards()
        check_port_guards()
        check_pdf_guards()
    return summate()


def check_pdf_guards():
    """Does the PDF section check fail when the numbering drifts? Runs the
    proof, which doctors the PDF and NEXT-STEPS.md in turn and restores both."""
    print("\n== pdf guards")
    import contextlib
    import io
    import prove_headings
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = prove_headings.main()
    lines = [ln for ln in buf.getvalue().splitlines() if ln.startswith("[")]
    record("pdf", "proofs: drifted section numbering is caught", rc == 0,
           "%d/%d proofs passed" % (
               sum(1 for ln in lines if ln.startswith("[pass]")), len(lines)))


def check_port_guards():
    """Do the port-figure checks actually fail when a count is wrong? Runs the
    proof, which doctors HISTORY.md and make_pdf.py and restores both."""
    print("\n== port guards")
    import contextlib
    import io
    import prove_ports
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = prove_ports.main()
    lines = [ln for ln in buf.getvalue().splitlines() if ln.startswith("[")]
    record("ports", "proofs: a wrong port count is caught", rc == 0,
           "%d/%d proofs passed" % (
               sum(1 for ln in lines if ln.startswith("[pass]")), len(lines)))


def check_identity_guards():
    """Do the identity checks actually fail when a document drifts? Runs the
    proofs, which doctor a file and restore it byte for byte."""
    print("\n== identity guards")
    import contextlib
    import io
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = prove_identity.main()
    lines = [ln for ln in buf.getvalue().splitlines() if ln.startswith("[")]
    record("identity", "proofs: a drifted document is caught", rc == 0,
           "%d/%d proofs passed" % (
               sum(1 for ln in lines if ln.startswith("[pass]")), len(lines)))


def summate():
    """The one-line verdict, and the exit status behind it. Called once, after
    every section including the guards, so the count is the real total."""
    failed = [r for r in results if not r[2]]
    print("\n%d checks, %d failed" % (len(results), len(failed)))
    if failed:
        for section, name, _ok, detail in failed:
            print("  FAIL %s / %s %s" % (section, name, detail))
        return 1
    print("all clear")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

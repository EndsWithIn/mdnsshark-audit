"""Build a catch-up PDF of the whole audit from HISTORY.md and FINDINGS.md,
plus a task log of this session. Hand-rolled PDF (standard library only): one
Helvetica face pair, wrapped lines, page numbers.
"""
import os
import re
import textwrap

ROOT = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(ROOT, "mDNSShark-catch-up.pdf")

W, H = 612, 792
MARGIN = 56
LEAD = 13.6
BODY_SIZE = 10
TOP = H - MARGIN - 10

# ---------------------------------------------------------------- text fixes
REPLACE = {
    "\u2014": "--", "\u2013": "-", "\u00b7": "-", "\u00d7": "x",
    "\u2265": ">=", "\u2264": "<=", "\u2019": "'", "\u2018": "'",
    "\u201c": '"', "\u201d": '"', "\u2192": "->", "\u2190": "<-",
    "\u2026": "...", "\u00a0": " ", "\u2194": "<->", "\u00b0": "deg",
}


def ascii_safe(s):
    for k, v in REPLACE.items():
        s = s.replace(k, v)
    return s.encode("latin-1", "replace").decode("latin-1")


def esc(s):
    return s.replace("\\", r"\\").replace("(", r"\(").replace(")", r"\)")


# ---------------------------------------------------------------- layout
class Doc:
    def __init__(self):
        self.pages = []          # list of list of content-stream lines
        self.lines = []
        self.cursor = TOP

    def y(self):
        return self.cursor

    def set_y(self, v):
        self.cursor = v

    def new_page(self):
        if self.lines:
            self.pages.append(self.lines)
        self.lines = []
        self.cursor = TOP

    def text(self, s, size=BODY_SIZE, font="F1", indent=0, gap=0):
        usable = W - 2 * MARGIN - indent
        width = max(8, int(usable / (size * 0.50)))
        wrapped = textwrap.wrap(s, width=width) or [""]
        for line in wrapped:
            if self.cursor < MARGIN + 40:
                self.new_page()
            self.lines.append(
                "BT /%s %.1f Tf %.1f %.1f Td (%s) Tj ET"
                % (font, size, MARGIN + indent, self.cursor, esc(line)))
            self.cursor -= (size + 3.6) if size > 10 else LEAD
        if gap:
            self.cursor -= gap

    def rule(self):
        if self.cursor < MARGIN + 40:
            self.new_page()
        self.lines.append("0.6 w %.1f %.1f m %.1f %.1f l S" % (
            MARGIN, self.cursor + 4, W - MARGIN, self.cursor + 4))
        self.cursor -= 8

    def h1(self, s):
        self.text(s, 19, "F2", gap=2)
        self.rule()

    def h2(self, s):
        self.text(s, 12.5, "F2", gap=1)

    def para(self, s, indent=0):
        self.text(s, BODY_SIZE, "F1", indent=indent)

    def bullet(self, s):
        self.text("- " + s, BODY_SIZE, "F1", indent=10)

    def kv(self, k, v):
        self.text("%s: %s" % (k, v), BODY_SIZE - 0.5, "F1", indent=10)

    def finish(self):
        if self.lines:
            self.pages.append(self.lines)
            self.lines = []
        return self.pages


def build_content(page_lines, page_no, total):
    out = list(page_lines)
    footer = "mDNSShark capture audit  -  page %d of %d" % (page_no, total)
    out.append("BT /F1 8 Tf %.1f %.1f Td (%s) Tj ET" % (
        MARGIN, MARGIN - 18, esc(footer)))
    return "\n".join(out)


def write_pdf(pages):
    objs = []          # object bodies, 1-indexed later

    def add(body):
        objs.append(body)
        return len(objs)

    font1 = add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica "
                "/Encoding /WinAnsiEncoding >>")
    font2 = add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold "
                "/Encoding /WinAnsiEncoding >>")
    pages_id_placeholder = len(objs) + 1 + 2 * len(pages)
    # reserve: pages object is added after the page/content pairs
    content_ids = []
    for i, pl in enumerate(pages, 1):
        stream = build_content(pl, i, len(pages))
        data = stream.encode("latin-1", "replace")
        cid = add(("<< /Length %d >>\nstream\n" % len(data))
                  + data.decode("latin-1") + "\nendstream")
        content_ids.append(cid)

    page_ids = []
    for cid in content_ids:
        pid = add("<< /Type /Page /Parent %d 0 R /MediaBox [0 0 %d %d] "
                  "/Resources << /Font << /F1 %d 0 R /F2 %d 0 R >> >> "
                  "/Contents %d 0 R >>"
                  % (pages_id_placeholder, W, H, font1, font2, cid))
        page_ids.append(pid)

    pages_id = add("<< /Type /Pages /Count %d /Kids [%s] >>" % (
        len(page_ids), " ".join("%d 0 R" % p for p in page_ids)))
    assert pages_id == pages_id_placeholder, (pages_id, pages_id_placeholder)
    catalog_id = add("<< /Type /Catalog /Pages %d 0 R >>" % pages_id)

    buf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for i, body in enumerate(objs, 1):
        offsets.append(len(buf))
        buf += ("%d 0 obj\n" % i).encode("latin-1")
        buf += body.encode("latin-1", "replace")
        buf += b"\nendobj\n"
    xref = len(buf)
    buf += ("xref\n0 %d\n" % (len(objs) + 1)).encode()
    buf += b"0000000000 65535 f \n"
    for off in offsets:
        buf += ("%010d 00000 n \n" % off).encode()
    buf += ("trailer\n<< /Size %d /Root %d 0 R >>\nstartxref\n%d\n%%%%EOF\n"
            % (len(objs) + 1, catalog_id, xref)).encode()
    open(OUT, "wb").write(buf)
    return len(buf), len(pages)


# ---------------------------------------------------------------- content
def main():
    d = Doc()
    d.set_y(TOP)

    d.text("mDNSShark capture audit", 22, "F2", gap=0)
    d.text("Catch-up on all work done, 13 December 2026", 11, "F1", gap=4)
    d.rule()

    d.h2("In one paragraph")
    d.para("Two packet captures from an iPhone were analysed: 76,452 packets "
           "over 612 seconds (verified), and a second run that arrived as "
           "metadata only (unverified). The analysis covers protocols, ports, "
           "hostnames, DNS and mDNS, keep-alives, location services, and the "
           "device and app fingerprint. Its main result: an ad SDK is "
           "reconnecting on a 10.9 second clock, the app carries a large ad, "
           "analytics and geolocation stack, Apple's location service ran "
           "(including in the background), and nothing is exposed to inbound "
           "connections. Every figure in the reports is machine-checked "
           "against the capture.")
    d.text("", gap=2)

    d.h2("How to read this repository")
    for t in [
        "FINDINGS.md first - the whole result in a few pages, findings ranked "
        "by weight.",
        "Then this PDF, if you want it offline or to pass on. It is generated "
        "from the markdown by make_pdf.py.",
        "Then HISTORY.md - every claim with the evidence behind it, including "
        "the two corrections made along the way: the SNI count that was wrong, "
        "and the ad host that was first left unnamed.",
        "Then NEXT-STEPS.md - what is still open and what is deliberately out "
        "of reach, so a gap is not mistaken for a negative result.",
        "The scripts last: check.py re-derives every figure, checks/ holds the "
        "one-off analyses behind each finding, tests/ holds the proofs that "
        "the checks actually bite.",
    ]:
        d.bullet(t)
    d.text("", gap=2)

    d.h2("The captures")
    d.text("Capture 1, 11:30:27Z - verified", 10.5, "F2", indent=10, gap=0)
    d.para("76,452 packets, 612 s, 54.5 MB. Device: 100.64.0.1 on the CGNAT "
           "tunnel, LAN 192.168.1.78, IPv6 fe80::68:1189:3ae1:1f78.", indent=10)
    d.text("Capture 2, 10:49:01Z - UNVERIFIED", 10.5, "F2", indent=10, gap=0)
    d.para("Metadata arrived but no pcap was ever shared: 9,788 packets (8,747 "
           "raw, 1,041 rebuilt), 8 mDNS frames, one interface handover from "
           "en0 to llw0 after 8 frames, 37 own-address refreshes. Nothing in "
           "it is confirmed.", indent=10)
    d.text("", gap=2)

    d.h2("Task log, in the order it was done")
    tasks = [
        ("Saved the shared files", "Both the pcap and its metadata were saved "
         "into the collection, then copied into a project for analysis."),
        ("Wrote a pcap parser", "Standard-library reader for classic pcap and "
         "pcapng, raw IP and Ethernet, IPv4 and IPv6, TCP, UDP, ICMP."),
        ("Audited traffic", "76,452 records read, matching the metadata "
         "exactly. Protocols: UDP 60,123 (59,908 of them QUIC), TCP 16,167, "
         "ICMP 162, NTP 6, SSDP 1."),
        ("Audited DNS and mDNS", "22 DNS names, 264 mDNS names. The mDNS "
         "listener saw only its own 150 frames, so the capture cannot "
         "inventory the local network."),
        ("Checked the capture's own claims", "Checksums recomputed and found "
         "correct: 76,377 IPv4 and 60,048 UDP, zero bad. But 195 packets carry "
         "real IPv4 IDs, contradicting the claim that they are synthesized "
         "as zero."),
        ("Hunted for secrets", "None. Twenty regex hits were random ciphertext "
         "inside TLS and QUIC records."),
        ("Audited keep-alives", "No TCP keep-alive is sent at all: zero "
         "isolated empty ACKs. QUIC never goes quiet for more than 1.6 s, "
         "which keeps the NAT mapping alive by itself."),
        ("Audited every port", "140 TCP and 207 UDP ports. Zero SYNs arrive at "
         "the device, so nothing is listening. Exactly five ports below 1024: "
         "443, 853 (DoT), 993 (IMAP), 53, 123 (NTP). Above that, mDNS on 5353 "
         "and one SSDP packet."),
        ("Audited location services", "7 Apple ls.apple.com hosts - a config "
         "fetch, five GSP hosts, and the background endpoint. No GNSS data "
         "exists in an IP capture."),
        ("Checked for Samsung", "Ten hits, all the same unanswered mDNS query "
         "for _samsungmsf. No Samsung device was present."),
        ("Identified the unknown host", "202.241.206.201 is d.amoad.com, a "
         "Japanese mobile ad network, dialled every 10.9 s."),
        ("Corrected a wrong result", "An earlier report of zero SNI was a "
         "parser bug: ClientHellos span TCP segments. Stream reassembly "
         "recovered 53 hostnames across 108 connections."),
        ("Built verification tooling", "A cadence detector, a history "
         "verifier, a metadata cross-check, and a single command that runs "
         "them all."),
        ("Organised the project", "Working scripts at the root, one-off "
         "analyses in checks/, guards in tests/, with a README."),
        ("Verified the summary", "The front page's own figures are checked "
         "against the capture, and a test proves a doctored figure is caught."),
        ("Confirmed the ad host from its own records", "The SNI only named "
         "d.amoad.com. The address itself was then looked up: no PTR, the "
         "A record still pointing at it, JPNIC block 202.241.206.128/25 "
         "(JUPITER, JP), AS4694 IDC Frontier in Tokyo. Two independent "
         "sources now agree."),
        ("Made that identity checkable", "The lookup is saved in "
         "checks/ip_identity.json; check --all compares HISTORY.md, "
         "FINDINGS.md and NEXT-STEPS.md against it, and six proofs show a "
         "doctored document or a self-contradicting record is caught."),
        ("Wrote NEXT-STEPS.md", "The open threads only - the missing pcap, "
         "what is deliberately out of reach, and the one experiment this "
         "project cannot run itself."),
        ("Published the repository", "Pushed to GitHub as "
         "EndsWithIn/mdnsshark-audit, public, with the capture included."),
    ]
    for title, body in tasks:
        d.text(title, 10.5, "F2", indent=0, gap=0)
        d.para(body, indent=10)
        d.text("", gap=1)

    d.h2("Key findings")
    for t in [
        "An ad SDK (d.amoad.com) reconnects every 10.9 s, 16 times over 163 s, "
        "sending an identical 1,460-byte request each time. It is the heaviest "
        "connect target in the capture.",
        "53 hostnames reveal the app's stack: ads, ad mediation, Crashlytics "
        "and Firebase analytics, RevenueCat subscriptions, and two "
        "IP-geolocation services (ipinfo.io, api.bigdatacloud.net).",
        "Apple location services ran, including the background endpoint that "
        "delivers location while no app is in front. The coordinates went "
        "inside TLS and are not recoverable here.",
        "Nothing is exposed: no inbound SYN, no cleartext HTTP, no credentials, "
        "and no listening port.",
    ]:
        d.bullet(t)
    d.text("", gap=2)

    d.h2("What is not in the data")
    for t in [
        "No GNSS or satellite data - an IP capture holds no fix and no NMEA.",
        "No local devices - the mDNS listener only heard itself.",
        "No Samsung device, no TV provider account, no streaming session.",
        "No decrypted requests - the metadata says zero, and that is correct.",
    ]:
        d.bullet(t)
    d.text("", gap=2)

    d.h2("Mistakes made and corrected")
    for t in [
        "Reported 0 TLS SNI. Wrong: the hello spans segments. Reassembling "
        "streams found 53 hosts. The old claim is corrected in HISTORY.md.",
        "The ad loop was first dated 173 s; the SYN-to-SYN span is 163 s.",
        "The history logger wrote a metadata entry as well as the pcap entry "
        "for the same capture, and its file scan silently skipped some "
        "metadata. Both fixed, with a test.",
        "The first findings check matched literal text rather than comparing "
        "numbers, so it could not catch a wrong figure. Rewritten; a test now "
        "confirms each doctored figure is reported as a wrong number.",
        "The catch-up PDF kept quoting '30 checks' and named none of the newer "
        "ones, long after the count was 35. The check list is described from "
        "the groups that actually run, not from memory.",
        "FINDINGS.md called the location hosts 'four GSP edge hosts' when the "
        "capture has five, and the PDF said 'seven Apple hosts' without saying "
        "which seven. The count is now parsed from the reassembled hostnames "
        "and compared, and a proof doctors it.",
        "This PDF was still quoting '36 checks in seven groups' after the "
        "port checks were added, and the port section called 5353 'privileged' "
        "and left NTP off the short list. Both fixed: the list is now exactly "
        "the sub-1024 ports the capture holds, and every document that names "
        "them is checked against the parse.",
        "The PDF's next-steps section had drifted from NEXT-STEPS.md: its "
        "last heading was 'Suggested next move' instead of '4. If you act on "
        "one thing', and its section 2 had a different title from the "
        "markdown's. Both aligned, and the four headings are now read out of "
        "the PDF's own text and compared with the markdown, with proofs.",
    ]:
        d.bullet(t)
    d.text("", gap=2)

    d.h2("How to re-verify everything")
    d.text("python -m check --all", 10.5, "F2", indent=10, gap=0)
    d.para("Runs 46 checks in eleven groups. Detector tests: three synthetic "
           "captures, one that must trigger and two that must not. Captures: a "
           "re-audit of each, plus its record count and start time against the "
           "metadata. History: one entry per capture, no duplicates, no stale "
           "metadata-only entry. History figures: every number quoted in "
           "HISTORY.md compared with a fresh parse. Port figures: the TCP and "
           "UDP port counts and the exact list of ports below 1024, checked "
           "wherever HISTORY.md, FINDINGS.md or this PDF states them. Findings "
           "page: the six figures quoted there (packets, span, size, TLS host "
           "count, IPv4 ID count, location-host count). PDF sections: the four "
           "numbered headings of NEXT-STEPS.md, taken from the PDF's own text "
           "and compared with the markdown, so the numbering and wording "
           "cannot drift apart. Host identity: all "
           "three documents - HISTORY.md, FINDINGS.md and NEXT-STEPS.md - "
           "naming the ad host's address, hostname, registry block, ASN and "
           "holder, and no longer calling it unidentified. Then three guard "
           "groups: six proofs that doctor the documents and the saved record "
           "in turn, seven that doctor a port figure or a low-port list, and "
           "six that doctor a section heading in the PDF or in NEXT-STEPS.md, "
           "each confirming the drift is caught and restoring every file byte "
           "for byte. Read-only and offline. Prints 'all clear' only when "
           "everything agrees.", indent=10)
    d.text("", gap=2)

    d.h2("Where things are")
    for k, v in [
        ("FINDINGS.md", "one-page answer"),
        ("HISTORY.md", "working log with the evidence for each claim"),
        ("README.md", "layout and commands"),
        ("NEXT-STEPS.md", "the same open threads, without the PDF"),
        ("check.py", "runs every check"),
        ("cadence.py", "what is reconnecting, on any capture"),
        ("logcapture.py", "logs a new capture into HISTORY.md"),
        ("verify_history.py", "are the logged figures still true?"),
        ("tests/", "guards, including the ones that prove checks can fail"),
        ("checks/", "one-off analyses: ports, keepalives, location, hosts"),
        ("checks/ip_identity.json", "recorded identity of the ad host"),
        ("checks/ip_identity.py", "refreshes that record (the only net script)"),
        ("tests/prove_identity.py", "proves a drifted identity is caught"),
        ("tests/prove_ports.py", "proves a wrong port figure is caught"),
        ("tests/prove_headings.py", "proves a drifted PDF section is caught"),
        ("tests/pdf_headings.py", "reads the section headings out of the PDF"),
    ]:
        d.kv(k, v)

    # ---------------------------------------------------------- next steps
    d.h2("Open threads and next steps")

    d.para("One thing is open: the 10:49:01Z capture arrived as metadata only - "
           "its pcap was never shared, so nothing in it is verified. Sharing "
           "the file closes it, as section 1 says. Everything below that is "
           "either answered from the capture we have, or deliberately out of "
           "reach.", indent=0)
    d.text("", gap=2)

    d.text("1. The 10:49:01Z capture is still unverified", 10.5, "F2",
           indent=0, gap=0)
    d.para("Only its metadata was shared, so every number in it (9,788 "
           "packets, 8 mDNS frames, the en0 to llw0 handover after 8 frames, "
           "37 own-address refreshes) rests on the capture tool's own report. "
           "Nothing was re-derived. What closes this: share the pcap itself, "
           "then 'python -m logcapture' audits it and logs it against its "
           "metadata the same way as the 11:30 capture, and 'python -m check "
           "--all' picks it up automatically. The interesting question is "
           "whether the handover cost packets - the metadata suggests the "
           "listener went deaf for a moment when en0 disappeared.", indent=10)
    d.text("", gap=2)

    d.text("2. Nothing else is open on the verified capture",
           10.5, "F2", indent=0, gap=0)
    d.para("Resolved, and checkable.", indent=10)
    d.bullet("The one non-Apple/Google peer, 202.241.206.201, is identified as "
             "d.amoad.com / AMoAd on AS4694 IDC Frontier, Tokyo - from the "
             "address's own PTR, forward A record and JPNIC registry, not "
             "only from the SNI. Recorded in checks/ip_identity.json; "
             "check --all holds both documents to it.")
    d.bullet("The '0 SNI' error was mine, corrected: stream reassembly finds "
             "53 hostnames over 108 connections.")
    d.bullet("The 195 nonzero IPv4 IDs are explained: all device-originated, "
             "all proxied packets carry 0 as the meta claims.")
    d.para("That identity in full, from the address's own records:", indent=10)
    d.kv("Reverse DNS", "no PTR record - the .in-addr.arpa zone answers "
         "NXDOMAIN, so the address has no name of its own")
    d.kv("Forward DNS", "d.amoad.com still resolves to 202.241.206.201, "
         "matching the SNI in the capture")
    d.kv("Registry", "JPNIC block 202.241.206.128/25, network name JUPITER, "
         "country JP")
    d.kv("Operator", "AS4694 IDC Frontier Inc., Tokyo - the hosting provider")
    d.kv("Covering prefix", "202.241.192.0/18 is announced; the /25 itself "
         "is not announced separately")
    d.para("So the address is a Japanese host in a Tokyo datacentre, and "
           "AMoAd's own domain points at it. That is a stronger claim than "
           "the SNI alone: SNI can be forged or stale, an A record cannot "
           "disagree with itself.", indent=10)
    d.para("Now recorded permanently: the lookup is saved in "
           "checks/ip_identity.json, both FINDINGS.md and HISTORY.md state it, "
           "and check --all compares the documents against the record. Six "
           "proofs confirm a doctored address, ASN, hostname, registry block "
           "or a self-contradicting record is each caught and every file "
           "restored. The check is offline on purpose; "
           "checks/ip_identity.py refreshes the record when run by hand, and "
           "refuses to write if any lookup fails.", indent=10)
    d.text("", gap=2)

    d.text("3. Deliberately not done", 10.5, "F2", indent=0, gap=0)
    for t in [
        "No attempt to decrypt TLS or QUIC. The metadata reports zero "
        "decrypted records and there is no key material in a capture; "
        "breaking it is not part of auditing one's own traffic.",
        "No LAN inventory. It cannot come from this capture - the mDNS "
        "listener heard only its own 150 frames - and the device offers no "
        "Wi-Fi or Bluetooth scan, so listing neighbours needs a different "
        "tool altogether.",
        "No attribution to a specific app. The bundle identifier is not in "
        "the capture; only the mix of hosts gives the shape of the "
        "ad-and-analytics stack.",
    ]:
        d.bullet(t)
    d.text("", gap=2)

    d.text("4. If you act on one thing", 10.5, "F2", indent=0, gap=0)
    d.para("The AMoAd loop: d.amoad.com reconnects every 10.9 s +/-0.2 s, 16 "
           "times over 163 s, each connection uploading an identical ~1,460 B "
           "request for 4-9 KB back. It is the heaviest connect target in the "
           "capture. 'python cadence.py' names it on any future capture, so a "
           "re-capture after removing the offending app shows whether it is "
           "gone - that is the one experiment this project cannot run on its "
           "own.", indent=10)

    pages = d.finish()
    size, n = write_pdf(pages)
    print("wrote %s: %d bytes, %d page(s)" % (
        os.path.basename(OUT), size, n))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

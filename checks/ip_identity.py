"""Look up 202.241.206.201 (the only non-Apple/Google peer in the 11:30 capture)
and rewrite checks/ip_identity.json.

This is the one script here that uses the network, and it is deliberately NOT
part of `python -m check --all`: a check that needs the internet fails on a
plane, and a live answer is not a fact about the capture. Run it by hand when
you want to know whether the identity is still the same:

    python checks/ip_identity.py            # look up, report, rewrite the json
    python checks/ip_identity.py --dry-run  # look up and report only

It refuses to write anything if a lookup fails outright, so a broken network
cannot silently blank the record.
"""
import difflib
import json
import os
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "checks", "ip_identity.json")
IP = "202.241.206.201"
UA = {"User-Agent": "mDNSShark-audit/1.0 (one-off identity lookup)"}


def get_json(url, timeout=20):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def reverse_name(ip):
    return ".".join(reversed(ip.split("."))) + ".in-addr.arpa"


def main(argv):
    dry = "--dry-run" in argv[1:]
    facts = {}
    problems = []

    print("reverse DNS for %s" % IP)
    try:
        d = get_json("https://dns.google/resolve?name=%s&type=PTR" % reverse_name(IP))
        status = {0: "NOERROR", 3: "NXDOMAIN"}.get(d.get("Status"), str(d.get("Status")))
        answers = [a.get("data") for a in d.get("Answer", []) or []]
        facts.setdefault("reverseDns", {})["status"] = status
        print("  %s %s" % (status, answers or "no answer records"))
        if status == "NXDOMAIN":
            facts["reverseDns"]["detail"] = (
                "%s returns RCODE 3; the .in-addr.arpa zone is served by ns01.idc.jp, "
                "so the address has no PTR record of its own" % reverse_name(IP))
    except Exception as e:
        problems.append("reverse DNS: %r" % (e,))
        print("  lookup failed: %r" % (e,))

    print("forward DNS for d.amoad.com")
    try:
        d = get_json("https://dns.google/resolve?name=d.amoad.com&type=A")
        names = [a.get("data") for a in d.get("Answer", []) or [] if a.get("type") == 1]
        facts["forwardDns"] = {
            "name": "d.amoad.com", "type": "A",
            "value": names[0] if names else "",
            "detail": "the SNI seen in the capture resolves to this address, which "
                      "confirms the hostname independently of the SNI",
        }
        print("  d.amoad.com -> %s" % (names or "nothing"))
        if names and IP not in names:
            problems.append("d.amoad.com no longer points at %s" % IP)
    except Exception as e:
        problems.append("forward DNS: %r" % (e,))
        print("  lookup failed: %r" % (e,))

    print("registry (JPNIC via APNIC RDAP)")
    try:
        r = get_json("https://jpnic.rdap.apnic.net/ip/%s" % IP)
        facts["registry"] = {
            "source": "JPNIC via APNIC RDAP",
            "block": r.get("handle", ""),
            "netname": r.get("name", ""),
            "country": r.get("country", ""),
            "lastChanged": (r.get("events") or [{}])[0].get("eventDate", "")[:10],
            "detail": "PTR zone served by ns01.idc.jp / dns-support.idc.jp, consistent "
                      "with an IDC Frontier customer allocation",
        }
        print("  %s %s %s" % (r.get("handle"), r.get("name"), r.get("country")))
    except Exception as e:
        problems.append("registry: %r" % (e,))
        print("  lookup failed: %r" % (e,))

    print("routing")
    try:
        r = get_json("https://stat.ripe.net/data/prefix-overview/data.json?resource=%s" % IP)
        data = r.get("data", {})
        asns = data.get("asns") or [{}]
        facts["routing"] = {
            "announcedPrefix": data.get("resource", ""),
            "asn": "AS%s" % asns[0].get("asn", ""),
            "holder": asns[0].get("holder", ""),
            "city": "",
            "detail": "the /25 is not announced separately; it is covered by %s"
                      % data.get("resource", ""),
        }
        print("  %s %s" % (facts["routing"]["asn"], facts["routing"]["holder"]))
    except Exception as e:
        problems.append("routing: %r" % (e,))
        print("  lookup failed: %r" % (e,))

    print("geo / org")
    try:
        r = get_json("https://ipinfo.io/%s/json" % IP)
        facts.setdefault("routing", {})["city"] = r.get("city", "")
        org = r.get("org", "")
        if org and not facts.get("routing", {}).get("holder"):
            facts["routing"]["holder"] = org.rsplit(" ", 1)[-1]
        print("  %s %s" % (r.get("city", "?"), org))
    except Exception as e:
        problems.append("geo: %r" % (e,))
        print("  lookup failed: %r" % (e,))

    if problems:
        print("\n%d lookup problem(s); the record was NOT rewritten:" % len(problems))
        for p in problems:
            print("  %s" % p)
        return 1

    # keep the hand-written prose and note, refresh only the looked-up fields
    try:
        old = json.load(open(OUT))
    except Exception:
        old = {}
    merged = dict(old)
    for k, v in facts.items():
        merged.setdefault(k, {}).update(v) if isinstance(v, dict) else merged.__setitem__(k, v)
    merged.setdefault("ip", IP)
    merged.setdefault(
        "conclusion",
        "A Japanese host in a Tokyo datacentre operated by IDC Frontier, with AMoAd's "
        "own d.amoad.com pointing at it. Two independent routes to the same identity: "
        "the TLS SNI in the capture, and the address's own records.")

    if dry:
        print("\n--dry-run: not writing %s" % os.path.relpath(OUT, ROOT))
        return 0

    before = json.dumps(old, indent=2, sort_keys=True).splitlines(True)
    after = json.dumps(merged, indent=2, sort_keys=True).splitlines(True)
    diff = [ln for ln in difflib.unified_diff(before, after, "recorded", "fresh", n=0)
            if ln.startswith(("+", "-")) and not ln.startswith(("+++", "---"))]
    if not diff:
        print("\nrecord unchanged")
        return 0
    with open(OUT, "w") as f:
        f.write(json.dumps(merged, indent=2) + "\n")
    print("\nrewrote %s:" % os.path.relpath(OUT, ROOT))
    for ln in diff:
        print("  %s" % ln.rstrip())
    print("\nIf a value really changed, update HISTORY.md and FINDINGS.md to "
          "match, then run: python -m check --all")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

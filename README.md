# mDNSShark capture audit

Analysis of the mDNSShark captures, and the scripts that produced it.

**What this is.** Two packet captures taken from an iPhone on 13 Dec 2026 — one
of them 54.5 MB, 76,452 packets over 612 s — parsed offline with the standard
library only, to answer three questions: what the phone actually talks to, what
it sends at an interval regular enough to be a timer, and what the capture
cannot tell you. The headline answer is an ad SDK reconnecting to
`d.amoad.com` every 10.9 s; the rest is in `FINDINGS.md`. Every figure quoted
in these documents can be re-derived from the pcap, and `check.py` does exactly
that, so nothing here is a claim you have to take on trust.

**Remote:** https://github.com/EndsWithIn/mdnsshark-audit — public, branch `main`,
`git@github.com:EndsWithIn/mdnsshark-audit.git`. Everything in this directory is
there, including the 55.7 MB capture.

**Inside Tester** the working copy is the project named `mdnsshark-audit-2` — a
fresh clone made after the first project's local `main` forked from the remote;
its three unique commits were re-applied there and the old project deleted, so
this clone is now the only copy. Tester cannot rename a project, so the `-2`
suffix is only a display name: the repository, branch and remote are the ones
above.

## How to read this repository

1. **`FINDINGS.md`** — the one-page answer. Start here; it is the whole result
   in a few pages, with the findings ranked by weight.
2. **`mDNSShark-catch-up.pdf`** — the same story as a PDF, for reading offline
   or passing on. Generated from the markdown by `make_pdf.py`.
3. **`HISTORY.md`** — the working log: every claim with the evidence behind it,
   including the two corrections made along the way (the SNI count, and the
   `unidentified` host).
4. **`NEXT-STEPS.md`** — what is still open, and what is deliberately out of
   reach, so silence is not mistaken for a negative result.
5. **The scripts** — `check.py` re-derives every figure, including the port
   counts and the list of ports below 1024; `checks/` holds the one-off
   analyses behind each finding; `tests/` holds the proofs that the checks
   actually bite.

**Is everything still true?**

```
python -m check --all
```

One command: re-tests the detector, re-audits each capture, cross-checks it
against its metadata, and verifies every figure in `HISTORY.md` still matches a
fresh parse. Read-only, exits nonzero on any problem — `all clear` means the
analysis in this repository is sound.

## What is verified, and what is not

| capture | status |
|---|---|
| `mDNSShark-2026-12-13-113027` | **verified** — 76,452 records read, matching its meta; every figure in HISTORY.md checked against a fresh parse |
| `mDNSShark-2026-12-13-104901` | **unverified** — metadata only, the `.pcap` was never shared (9,788 packets, 8 mDNS frames, one interface handover: `en0` went away, listener moved to `llw0`) |

Nothing in HISTORY.md about the 10:49 run is inferred beyond what its meta states,
and `check` reports it as metadata-only rather than passing it silently. If the
pcap turns up, drop it beside the meta and run `python logcapture.py` then
`python -m check --all`.

## Layout

Root — the things you run or read:

| file | what it is |
|---|---|
| `FINDINGS.md` | one page: what the capture shows and what to do about it |
| `HISTORY.md` | the audit itself, plus an auto-written entry per capture |
| `logcapture.py` | scans a capture and appends/refreshes its entry in HISTORY.md |
| `cadence.py` | standalone reconnection-cadence check, prints only |
| `check.py` | runs every check in one go (`python -m check`) |
| `verify_history.py` | re-parses each capture, flags figures the log gets wrong |
| `NEXT-STEPS.md` | open threads only: the missing pcap, and what not to expect |
| `make_pdf.py` | builds `mDNSShark-catch-up.pdf` from the documents |
| `mDNSShark-*.pcap`, `-meta.json` | the captures and their metadata |

`tests/` — the checks that guard the analysis:

| file | what it is |
|---|---|
| `test_cadence.py` | the cadence thresholds, against synthetic captures |
| `test_verify.py` | the figure verifier, against doctored entries |
| `test_logcapture.py` | the logger: one entry per capture, no duplicate on re-run |
| `prove_findings.py` | doctors FINDINGS.md figures, shows the check catches each, restores it |
| `prove_red.py` | doctors HISTORY.md, shows the verifier fails, restores it |
| `prove_meta.py` | truncates and inflates a capture copy, shows the check bites |
| `prove_identity.py` | doctors the host identity in the docs and the record, shows each is caught, restores both |
| `prove_ports.py` | doctors the 140/207 port counts and the sub-1024 port list, shows each is caught, restores all three files |
| `prove_headings.py` | doctors a numbered section heading in the PDF or in NEXT-STEPS.md, shows each is caught, restores both |
| `pdf_headings.py` | reads the numbered section headings out of the PDF's text, for the check to compare |

`checks/` — one-off analyses, each self-contained: `ports.py` (full port
inventory), `keepalive*.py`, `location_check.py` + `ls_apple.py` (Apple
location service), `samsung_*.py`, `host_*.py` (the AMoAd host), `mdns_inventory.py`,
`all_sni.py`, `tvprov.py`, `audit.py`, `inbound_check.py`, `ids.py`, and
`port_counts.py` (the distinct TCP/UDP port counts and the sub-1024 list — the
figures `check` holds the documents to).
They print a report; some keep their output beside them.

One file in `checks/` is different: **`ip_identity.json`** records what
`202.241.206.201`'s own DNS and registry entries say, and `check --all` compares
both documents against it. **`ip_identity.py`** is the only script here that
uses the network — run it by hand (`python checks/ip_identity.py --dry-run`)
to see whether the identity still holds; it rewrites the json only if every
lookup succeeded. The check itself stays offline, so it cannot change its
answer with the weather.

## Running

```
python -m check --all        # the full sweep: "is everything still true?"
python -m check              # the fast version: skips the per-capture re-audit
python logcapture.py         # log any new capture into HISTORY.md
python cadence.py -v         # what is reconnecting, and what was ignored
python -m verify_history     # is HISTORY.md still true?

# the guards, individually
python tests/test_cadence.py    # -> all three pass
python tests/test_verify.py     # -> verifier catches drift
python tests/prove_red.py       # -> drift reported, file restored
python tests/prove_meta.py      # -> the cross-check bites
python tests/prove_identity.py  # -> a drifted identity is caught
python tests/prove_ports.py     # -> a wrong port count is caught
python tests/prove_headings.py  # -> a drifted PDF section is caught

# is the host identity still what the record says? (needs the network)
python checks/ip_identity.py --dry-run
```

The checks are read-only. `logcapture.py` is the only thing that writes
`HISTORY.md`, and it replaces a capture's entry rather than appending a second.

Requires only the Python standard library. The scripts expect to be run from
the project root, where the captures are; each one finds the root from its own
location, so the working directory only matters for where output lands.

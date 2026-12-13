# mDNSShark capture audit

Analysis of the mDNSShark captures, and the scripts that produced it.
Read `HISTORY.md` for the findings.

**Is everything still true?**

```
python -m check --all
```

One command: re-tests the detector, re-audits each capture, cross-checks it
against its metadata, and verifies every figure in `HISTORY.md` still matches a
fresh parse. Read-only, exits nonzero on any problem — `all clear` means the
analysis in this repository is sound.

## Layout

Root — the things you run or read:

| file | what it is |
|---|---|
| `HISTORY.md` | the audit itself, plus an auto-written entry per capture |
| `logcapture.py` | scans a capture and appends/refreshes its entry in HISTORY.md |
| `cadence.py` | standalone reconnection-cadence check, prints only |
| `check.py` | runs every check in one go (`python -m check`) |
| `verify_history.py` | re-parses each capture, flags figures the log gets wrong |
| `mDNSShark-*.pcap`, `-meta.json` | the captures and their metadata |

`tests/` — the checks that guard the analysis:

| file | what it is |
|---|---|
| `test_cadence.py` | the cadence thresholds, against synthetic captures |
| `test_verify.py` | the figure verifier, against doctored entries |
| `prove_red.py` | doctors HISTORY.md, shows the verifier fails, restores it |
| `prove_meta.py` | truncates and inflates a capture copy, shows the check bites |

`checks/` — one-off analyses, each self-contained: `ports.py` (full port
inventory), `keepalive*.py`, `location_check.py` + `ls_apple.py` (Apple
location service), `samsung_*.py`, `host_*.py` (the AMoAd host), `mdns_inventory.py`,
`all_sni.py`, `tvprov.py`, `audit.py`, `inbound_check.py`, `ids.py`.
They print a report; some keep their output beside them.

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
```

The checks are read-only. `logcapture.py` is the only thing that writes
`HISTORY.md`, and it replaces a capture's entry rather than appending a second.

Requires only the Python standard library. The scripts expect to be run from
the project root, where the captures are; each one finds the root from its own
location, so the working directory only matters for where output lands.

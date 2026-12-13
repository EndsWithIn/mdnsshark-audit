# mDNSShark capture audit

Analysis of the mDNSShark captures, and the scripts that produced it.
Read `HISTORY.md` for the findings.

## Layout

Root — the things you run or read:

| file | what it is |
|---|---|
| `HISTORY.md` | the audit itself, plus an auto-written entry per capture |
| `logcapture.py` | scans a capture and appends/refreshes its entry in HISTORY.md |
| `cadence.py` | standalone reconnection-cadence check, prints only |
| `check.py` | runs every check in one go (`python -m check`) |
| `verify_history.py` | re-parses each capture, flags figures the log gets wrong |
| `test_cadence.py`, `test_verify.py` | tests for the detector and the verifier |
| `prove_red.py`, `prove_meta.py` | prove the verifiers fail when they should |
| `mDNSShark-*.pcap`, `-meta.json` | the captures and their metadata |

`checks/` — one-off analyses, each self-contained: `ports.py` (full port
inventory), `keepalive*.py`, `location_check.py` + `ls_apple.py` (Apple
location service), `samsung_*.py`, `host_*.py` (the AMoAd host), `mdns_inventory.py`,
`all_sni.py`, `tvprov.py`, `audit.py`, `inbound_check.py`, `ids.py`.
They print a report; some keep their output beside them.

## Running

```
python -m check              # detector tests + cadence + history + figures
python -m check --all        # also re-audit each capture and check its meta
python logcapture.py         # log any new capture into HISTORY.md
python cadence.py -v         # what is reconnecting, and what was ignored
python -m verify_history     # is HISTORY.md still true?
```

The checks are read-only. `logcapture.py` is the only thing that writes
`HISTORY.md`, and it replaces a capture's entry rather than appending a second.

Requires only the Python standard library. The scripts expect to be run from
the project root, where the captures are.

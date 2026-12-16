# Next steps

What is still open in this audit, in priority order. `FINDINGS.md` is the answer,
`HISTORY.md` the evidence; this file is only what remains.

**One thing is open:** the 10:49:01Z capture arrived as metadata only — its
`.pcap` was never shared, so nothing in it is verified. Sharing the file closes
it; section 1 says how. Everything else below is either answerable from the
capture we have, or deliberately out of reach.

**Contents** — [1. the missing pcap](#1-the-104901z-capture-is-still-unverified) ·
[2. what is not open](#2-nothing-else-is-open-on-the-verified-capture) ·
[3. deliberately not done](#3-deliberately-not-done) ·
[4. if you act on one thing](#4-if-you-act-on-one-thing)

## 1. The 10:49:01Z capture is still unverified

Only its metadata was shared, so every number in it — 9,788 packets (8,747 raw
+ 1,041 rebuilt), 8 mDNS frames, the `en0`→`llw0` handover after 8 frames, 37
own-address refreshes — rests on the capture tool's own report. Nothing has been
re-derived independently.

**What closes it:** share the `.pcap` and drop it beside its meta, then

```
python -m logcapture      # audits it and logs it against its meta
python -m check --all     # picks it up automatically
```

**Why it is worth doing:** the metadata says the listener moved interfaces
mid-capture — `en0` removed, moved to `llw0` (ifindex 32) after 8 frames, with
IPv4 unavailable on `llw0`. That is the exact situation where a capture quietly
loses packets, and only the pcap can show whether it did. The 11:30 capture's
own `ownFrames 150/150` shows what a clean run looks like; the 10:49 run cannot
be compared to it without the file.

## 2. Nothing else is open on the verified capture

Resolved, and checkable:

- The one non-Apple/Google peer, `202.241.206.201`, is identified as
  `d.amoad.com` / AMoAd on AS4694 IDC Frontier, Tokyo — from the address's own
  PTR, forward A record and JPNIC registry, not only from the SNI. Recorded in
  `checks/ip_identity.json`; `check --all` holds both documents to it.
- The "0 SNI" error was mine, corrected: stream reassembly finds 53 hostnames
  over 108 connections.
- The 195 nonzero IPv4 IDs are explained: all device-originated, all proxied
  packets carry 0 as the meta claims.

## 3. Deliberately not done

- **No decryption of TLS or QUIC.** The metadata reports zero decrypted records,
  and a capture holds no key material. The hostnames, sizes and timing are the
  whole evidence base; content is out of reach by design, not by omission.
- **No LAN inventory.** It cannot come from these captures — the mDNS listener
  heard only its own 150 frames — so listing neighbours needs a different tool
  on the device, not more analysis of this file.
- **No attribution to a specific app.** The bundle identifier is not in the
  capture. The mix of hosts (AMoAd, app-ads-services, matialabs, ui-portal,
  DoubleClick/AdSense, Crashlytics, Firebase, RevenueCat, ipinfo.io,
  api.bigdatacloud.net) describes the stack, not which binary carries it.

## 4. If you act on one thing

The AMoAd loop: `d.amoad.com` reconnects every **10.9 s ±0.2 s**, 16 times over
163 s, each connection uploading an identical ~1,460 B request for 4–9 KB back.
It is the heaviest connect target in the capture. `python cadence.py` names it on
any future capture, so a re-capture after removing the offending app shows
whether it is gone — that is the one experiment this project cannot run on its
own.

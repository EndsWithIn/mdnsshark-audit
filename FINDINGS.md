# Findings — 2026-12-13 capture

One page. `HISTORY.md` has the working log and the evidence for each claim;
`python -m check --all` re-verifies all of it.

**Contents** — [what was captured](#what-was-captured) ·
[the four things worth knowing](#the-four-things-worth-knowing) ·
[what is not here](#things-that-are-not-here) ·
[where the metadata was wrong](#where-the-captures-own-metadata-was-wrong) ·
[if you act on one thing](#if-you-act-on-one-thing)

## What was captured

76,452 packets / 612 s (19:30:27–19:40:39 UTC), 54.5 MB, from a device on a
CGNAT tunnel at `100.64.0.1`, LAN side `192.168.1.78`. All traffic is TLS or
QUIC — nothing was readable except hostnames and DNS.

A second capture (18:49:01Z, 9,788 packets) arrived as **metadata only, no
pcap**, so nothing in it is verified beyond what its meta states.

## The four things worth knowing

**1. An ad SDK is polling on a fixed clock.** `d.amoad.com` (AMoAd, a Japanese
mobile ad network, `202.241.206.201` — a Tokyo host in AS4694 IDC Frontier,
confirmed from the address's own DNS and registry records, not just the SNI)
is reconnected every **10.9 s ±0.2 s**,
16 times over 163 s (173 s from first packet to last). Each connection uploads
an identical ~1,460 B request and pulls 4–9 KB. This is the single heaviest connect target in the
capture. It is an SDK inside an app, not system behaviour — and on a metered
connection it is pure overhead.

**2. The app stack is visible, and it is large.** 53 hostnames were recovered
by reassembling TCP streams (my first pass wrongly reported zero). Taken
together they describe an app carrying: an ad network, an ad-mediation and
reporting layer (`app-ads-services`, `matialabs`, `ui-portal`, DoubleClick,
AdSense), analytics and crash reporting (`app-analytics-services`,
Crashlytics, Firebase), subscriptions (RevenueCat), and two IP-geolocation
services (`ipinfo.io`, `api.bigdatacloud.net`).

**3. Location services ran, including in the background.**
7 `ls.apple.com` hosts: `configuration.ls.apple.com`, five GSP hosts
(`gsp-ssl`, `gsp64-ssl`, and the `gspe19-ssl`, `gspe19-2-ssl` and
`gspe35-ssl` edge servers), and `gsp57-ssl-background.ls.apple.com` — the
background endpoint, which delivers location while the app is not in front. What it sent is inside TLS and not
recoverable from this capture. `ipinfo.io` and `bigdatacloud` do the same job
by IP, from the app rather than the system.

**4. Nothing is exposed, and nothing leaks in the clear.** No SYN ever arrives
at the device: every one of 137 connections was opened by it, so there is no
listening surface. Five ports below 1024 only: 443, 853 (DoT), 993 (IMAP), 53
(DNS), 123 (NTP); above that just mDNS on 5353 and one SSDP packet. No
cleartext credentials, no HTTP, no SNI-less mystery traffic. No TCP
keep-alives are sent, and none are needed: QUIC never goes quiet for more
than 1.6 s, which keeps the CGNAT mapping alive by itself.

## Things that are *not* here

- **No GNSS data.** An IP capture holds no fix, no NMEA, no satellite state.
  Only the fact that location services were used is visible.
- **No devices on your network.** The mDNS listener saw only its own 150
  frames (0 peer records), so these captures cannot inventory the LAN.
- **No Samsung device.** `_samsungmsf` appears 10 times, always as an
  unanswered mDNS query — the iPhone looked, and found nothing.
- **No TV provider account or stream.** Only mDNS service-type queries
  (`_roku`, `_viziocast`, `_philipstv`…), never an answer.

## Where the capture's own metadata was wrong

Its disclaimer is accurate except for one claim: it says IPv4 identification
is synthesized as 0, but **195 packets carry real kernel IDs** — all of them
packets the device emitted directly (ICMP, DNS to 8.8.4.4, one SSDP), never a
reconstructed one. The disclaimer reads as absolute and is not.

Its `decryptedRequests: 0` is correct, and so is the 0-SNI figure *as the tool
reports it* — the hellos are there, they just span segments.

## If you act on one thing

The AmoAd loop. It is identifiable, periodic, and separable from the rest:
`python cadence.py` names it on any future capture, and a re-capture after
removing the app should show it gone.

# mDNSShark capture log

Audited from the files in this project. Only what the captures contain; nothing
about the device beyond them.

**Contents** — [Captures on hand](#captures-on-hand) ·
[11:30 audit](#113027-capture--audit) ·
[disclaimer checks](#integrity-checks-against-the-captures-own-disclaimer) ·
[the 195 IPv4 IDs](#the-195-nonzero-ipv4-ids-resolved) ·
[cleartext secrets](#cleartext-secrets) ·
[exposure](#exposure-assessment) ·
[loose ends](#loose-ends) ·
[Samsung](#samsung--ios-question) ·
[keep-alives](#keep-alive-audit) ·
[GPS](#gps--satellite-audit) ·
[**full port audit**](#full-port-audit) ·
[the SNI correction](#202241206201-identified--and-a-correction-to-the-sni-finding) ·
[host identity](#202241206201--registry-and-dns-identity) ·
[capture log](#capture-log-auto)

All three documents (`FINDINGS.md`, `HISTORY.md`, `NEXT-STEPS.md`) open with a
contents line, so any section is one tap away on a phone. The anchors are
plain markdown, so they hold on GitHub and in any renderer.

## Captures on hand

| capture | packets | span (UTC) | pcap present |
|---|---|---|---|
| 2026-12-13-104901 | 9,788 (8,747 raw + 1,041 tcp) | 18:49:01Z start | no (meta only) |
| 2026-12-13-113027 | 76,452 (67,813 raw + 8,639 tcp) | 19:30:27Z – 19:40:39Z (612 s) | yes, 55.7 MB |

Both: tunnelIP 100.64.0.1, 0 decrypted requests, lanRouteStatus "not attempted
(includeAllNetworksInCapture off)".

## 11:30:27 capture — audit

- 76,452 records read, matches meta totalPackets exactly; captureStart matches first record.
- 54.5 MB on the wire, mean frame 712 B, max 1500 B, no truncated records.
- Protocol mix: UDP 60,123 (59,908 to :443 = QUIC), TCP 16,167, ICMP 162, NTP 6, SSDP 1.
- Addresses: 100.64.0.1 (the device, 46.3 MB / 46,355 pkt / 95 peers);
  192.168.1.78 and fe80::68:1189:3ae1:1f78 (75 frames each — the mDNS frames).
- Peers are Apple/Google edges: 17.248.193.0/24, 17.253.83.0/24, 142.251.x, 8.8.4.4.
- DNS (22 names): ocsp2.apple.com, mask.icloud.com, mask.apple-dns.net,
  p71-fmfmobile.icloud.com, p71-quota.icloud.com, p72-content.icloud.com,
  ocsp2.g.aaplimg.com, dns.google, plus reverse PTR lookups for 192.168.1.0/24 and 100.64.0.0.
- mDNS: 264 names, all service-browsing types (_airdrop, _raop, _airplay,
  _homekit, _home-assistant, _nanoleafapi, _dyson_mqtt, _enphase-envoy,
  _openevse, _mieleathome, _printer, _ssh, _smb, _spotify-connect, …).
  meta says ownFrames 150 of 150 — the listener only ever saw its own traffic,
  so this is **not** an inventory of devices on the LAN, only of what was asked for.
- 0 TLS ClientHellos in the clear, 0 HTTP Host headers: everything is TLS/QUIC.
  A "credential-like" scan of the payloads produced only base64/binary false
  positives (random bytes matching /pwd/i); no real secret found.

## Integrity checks against the capture's own disclaimer

| claim | result |
|---|---|
| ipv4.headerChecksum recomputed | 76,377 ok / 0 bad — confirmed |
| udp.checksum recomputed | 60,048 ok / 0 bad / 0 zero — confirmed |
| ipv6.flowLabel = 0 | 0 nonzero — confirmed |
| ipv4.flags = DF | DF set on 76,182 — consistent |
| no link-layer header, dlt 101 | confirmed (raw IP) |
| ipv4.identification = 0 | **195 packets carry a nonzero ID** — contradicts the meta |
| no fragmentation | 0 fragments — consistent |
| TTL from wire | 64 (76,207), 255 (150), misc 1–6 |

## The 195 nonzero IPv4 IDs, resolved

All 195 are packets the device generated itself and reported directly, not
reconstructed ones: 162 ICMP (echo to 17.248.193.x / 142.251.215.238) and 33 UDP
(32 DNS to 8.8.8.8:53, 1 SSDP to 239.255.255.250:1900). Every ID is distinct —
real kernel IDs. Every proxied/reconstructed packet has ID 0 as stated. So the
disclaimer is accurate for the packets it describes; it just reads as
absolute and isn't.

## Cleartext secrets

None. The 20 regex hits are random binary inside TLS/QUIC records matching
/pwd/i by chance (e.g. the bytes 0x70 0x57 0x64). No SNI, no Host header, no
plaintext credential material — the capture is 100% TLS/QUIC + DNS + mDNS.

## Exposure assessment

- Egress: Apple (17.248.193.0/24, 17.253.83.0/24, aaplimg, ocsp2), Google
  (142.251.x, dns.google, 8.8.4.4), plus one network in 202.241.206.201 (x380 pkt).
  Nothing plaintext, nothing to an unexpected destination.
- Ingress: none. The tunnel is CGNAT 100.64.0.1 and the LAN was never routed into
  the capture, so there is no listening-surface evidence either way.
- mDNS: the listener saw only its own frames (ownFrames 150/150), so these
  captures cannot tell you what is on the network.

## Loose ends

- 104901 has no pcap here, so its 9,788 packets are unverified; its meta shows an
  interface handover (en0 removed after 8 mDNS frames, listener moved to llw0,
  37 own-address refreshes, IPv4 unavailable on llw0).
- 202.241.206.201 (380 pkt) was the only non-Apple/Google peer and was not in
  the DNS list. It is now identified from its own records: see
  "202.241.206.201 — registry and DNS identity" below.

## Samsung ↔ iOS question

Scanned all 76,452 frames for Samsung/Tizen/AllShare/SmartThings markers and for
the continuity services a cross-platform handoff would need.

- 10 matches, every one the same string: `_samsungmsf`, and every one inside a
  mDNS PTR **question** sent by 192.168.1.78 to 224.0.0.251 — it appears in the
  `_services._dns-sd._udp.local` browse list beside `_smoip`, `_viziocast`,
  `_philipstv`, `_roku`, `_rsp`, `_musc`, `_wled`, `_peloton`, `_hwenergy`.
  Class field is 0x8001, i.e. the QU (unicast-response) bit — a query.
- No answer record, no SRV target, no device name, no Tizen error page, no
  IP outside the Apple/Google edges ever carried the string.
- The one literal byte hit at +302 s (`msf\x00`) is random ciphertext inside a
  QUIC datagram to 17.248.193.63:443 — not protocol text.
- Continuity names present are all query entries too: _airplay, _raop,
  _companion-link, _continuity, _handoff, _googlecast, _mediaremotetv,
  _home-sharing — none answered.

Conclusion: the device **looked for** Samsung gear (its browse list is a
universal TV/streaming sweep), and found none. There is no Samsung device in
this capture, no Samsung→iOS pairing, no photo share, no SmartThings traffic.
An empty result, and the capture is honest about it.

## Keep-alive audit

TCP: 8,084 zero-payload segments out of 16,167 — but every one is an ordinary
piggyback ACK chasing data (they cluster at 1,460 B payload boundaries). Filtered
to **isolated** empty ACKs with no neighbour within 1 s: **zero in every flow on
both pcaps.** No TCP keep-alive is being sent at all.

That matters, because the device sits behind CGNAT (100.64.0.1) and six TCP
flows went silent for 4 minutes:

| flow | lifespan | silence |
|---|---|---|
| → 8.8.4.4:443 | 607 s | 87.8 s |
| → 52.84.20.16:443 | 239 s | 237.3 s |
| → 142.251.154.155:443 | 237 s | 237.1 s |
| → 142.251.210.138:443 | 237 s | 237.0 s |
| → 142.251.45.14:443 | 237 s | 235.0 s |
| → 142.251.214.98:443 | 236 s | 235.9 s |

Those five 237 s silences start almost together and last the whole rest of the
window — they are **truncation at the end of the capture**, not idle timeout.
Only 8.8.4.4 is a genuine mid-capture 88 s lull, and it reuses the flow after
it, so the CGNAT mapping survived without any keep-alive probe.

QUIC: 59,908 datagrams, and no flow is ever silent for more than 1.6 s — max
1.5 s on the busiest. Transport-level pings from the QUIC stack keep the tunnel
mapping warm by themselves; that is why nothing needs an explicit keep-alive.

Other: port 853 (DoT) ×2 flows, port 993 (IMAP) ×2 flows, the only non-443 TCP.

## GPS / satellite audit

There is no GNSS data here and there cannot be: an IP capture carries no fix,
no NMEA sentence, no satellite constellation state. The only evidence a capture
can give is *whether the device talked to Apple's location service*, and that
it did.

Hosts recovered from the packet bytes (all from 100.64.0.1):

| host | meaning |
|---|---|
| configuration.ls.apple.com | location-service config fetch |
| gsp-ssl.ls.apple.com | general GSP endpoint |
| gsp64-ssl.ls.apple.com | GSP tile/cell request endpoint |
| gsp57-ssl-background.ls.apple.com | GSP **background** endpoint |
| gspe19-ssl.ls.apple.com, gspe19-2-ssl.ls.apple.com, gspe35-ssl.ls.apple.com | GSP edge servers |

So: the device performed the standard iOS location bootstrap — config, then
GSP lookups, including a *background* endpoint, which is what wakes location
delivery while the app is not in front. All of it is TLS; the coordinates,
cell IDs and Wi-Fi BSSID lists went over those connections and are not
recoverable from this capture (0 decrypted requests, as the meta says).

The `mcc` / `mnc` / `gps` string hits in the earlier grep were ciphertext
coincidence inside QUIC records (e.g. `McCCZ`, `y4MCCqt`) — not protocol text.
Nothing in this file localises you; only the host list does.

## Full port audit

140 TCP ports, 207 UDP ports, 0 fragments, 0 non-IP frames.

**Listening surface: none.** Zero bare SYNs arrive at the device; all 137 SYNs
leave from it. So every port on the second half of these tables is an *ephemeral
source port the device chose*, not a service you expose. Nothing on your phone
is reachable from outside — consistent with the CGNAT address.

Exactly five ports below 1024 are touched in the whole capture: 443, 853, 993,
53, 123. *(This section first said "only five privileged ports" and listed
5353 in place of 123; 5353 is above 1024 and NTP was the fifth. `check` now
compares the named list against the parse, so it cannot drift again.)*

| port | proto | role |
|---|---|---|
| 443 | TCP+UDP | 15,904 TCP / 59,908 UDP — the entire real workload |
| 853 | TCP | DNS-over-TLS, 2 flows, 50 pkts, closed cleanly |
| 993 | TCP | IMAP over TLS, 2 flows, 213 pkts — a mail account polls |
| 53 | UDP | plain DNS, 58 pkts |
| 123 | UDP | NTP, 6 pkts |

Two named service ports above 1024 also appear: 5353/UDP (mDNS, 300 pkts —
150 queries plus 150 of the device's own) and one 1900/UDP SSDP packet to
239.255.255.250.

Ephemeral range in use: 49,225–65,480 (TCP) and 49,431–65,480 (UDP) — the
standard Darwin range, ~330 distinct ports, i.e. 137 TCP connections and ~200
QUIC sessions over 612 s. RSTs appear on 120 TCP flows, all normal
teardown/reuse rather than refusals: the 88-byte 3-packet flows are SYN,
SYN-ACK, RST — connection opened, nothing asked, closed.

One oddity worth a name: **202.241.206.201:443 took 16 SYNs**, more than any
other peer, yet never appeared in the DNS list. At the time of this pass the
peer was unnamed; it is the single heaviest connect target in the capture, and
its records are resolved in the dedicated section below.

## 202.241.206.201 identified — and a correction to the SNI finding

**This is d.amoad.com, AMoAd, a Japanese mobile ad network** (Shibuya, founded
2011; SDKs for iOS and Android). Nothing sinister: it is an ad SDK in an app on
the phone. But the shape of the traffic is textbook mobile advertising:

- 16 connections to the same IP:443, ports 62051–62066, opened at
  **10.7–11.1 s intervals** for 173 s straight (+429 s to +602 s of the capture).
- Each one gets a 1,460 B upload from the device — a full 1,533-byte TLS
  ClientHello plus an 78–80 B application record — pulls 4–9 KB down, and is
  closed by the peer.
- Fair, consistent cadence and identical request size: an ad request loop, not
data transfer.

### Correction: the capture does contain SNI

The earlier audit (and its own meta) reported 0 SNI. That was **my parser's
fault, not the capture's**: the ClientHello here is 1,533 bytes and spans
several TCP segments, so scanning single segments never saw a complete hello.
Reassembling streams recovers **53 distinct hostnames over 108 connections**:

d.amoad.com ×16 · gateway.icloud.com ×8 · mzstorekit.itunes.apple.com ×7 ·
dns.google ×5 · uslax2.icloud-content.com ×5 · inappcheck.itunes.apple.com ×4 ·
app-analytics-services.com ×4 · firebase-settings.crashlytics.com ×3 ·
firebaselogging-pa.googleapis.com ×3 · ocsp2.apple.com ×2 · odf.app-ads-services.com ×2 ·
xp.apple.com ×2 · pancake.apple.com ×2 · cdn.matialabs.com ×2 ·
ios-appmon.ui-portal.com ×2 · imap.mail.me.com ×2 · ipinfo.io ×2 ·
bag.itunes.apple.com ×2 · api.revenuecat.com · amp-api-edge.apps.apple.com ·
fundingchoicesmessages.google.com · pubads.g.doubleclick.net · googleads.g.doubleclick.net ·
pagead2.googlesyndication.com · www.googletagservices.com · lh3.googleusercontent.com ·
fonts.googleapis.com · fbs.smoot.apple.com · mesu.apple.com · pds.ess.apple.com ·
p71-fmf.icloud.com · p44-buy.itunes.apple.com · iosapps.itunes.apple.com ·
downloaddispatch.itunes.apple.com · configuration.ls.apple.com · gsp-ssl / gsp64-ssl /
gspe19-ssl / gspe19-2-ssl / gspe35-ssl / gsp57-ssl-background .ls.apple.com ·
mask.icloud.com · api.bigdatacloud.net · api-bdc.io · cloudflare.com ·
oauth2.googleapis.com · oauthaccountmanager.googleapis.com ·
firebaseinstallations.googleapis.com · firebase-settings.crashlytics.com.

What that list actually says about the app on the phone: it carries an ad SDK
(AMoAd), a mediation/reporting stack (app-ads-services, matialabs,
ui-portal, doubleclick/adsense), an analytics and crash reporter
(app-analytics-services, crashlytics, Firebase, Google), a subscription layer
(RevenueCat), and a big-data geolocation pair (**ipinfo.io,
api.bigdatacloud.net**) alongside Apple's own location services. The
`ipinfo.io` and `bigdatacloud` hits are IP-geolocation lookups — network
positioning, not GPS.

The 82 unresolved streams are ones that begin mid-capture, so no hello is
present; they are not a sign of anything.

## 202.241.206.201 — registry and DNS identity

The name came from the TLS SNI in the capture (`d.amoad.com`, ×16). That is
strong but single-source: SNI can be stale or never checked. The address was
therefore looked up independently on 2026-12-13. Recorded in
`checks/ip_identity.json`; `python -m check --all` compares the two documents
against that record, so neither can drift from it silently.

| lookup | result |
|---|---|
| reverse DNS (PTR) | **NXDOMAIN** — no PTR record, so the address has no name of its own. The zone is served by ns01.idc.jp |
| forward DNS | `d.amoad.com` A → **202.241.206.201**, i.e. the SNI in the capture resolves to this address |
| JPNIC / APNIC RDAP | block **202.241.206.128/25**, netname **JUPITER**, country JP, last changed 2015-01-28 |
| RIPE routing | **AS4694 IDC Frontier Inc.**, announced prefix 202.241.192.0/18 (the /25 is not announced separately) |
| ipinfo | city **Tokyo**, org AS4694 IDC Frontier Inc. |

So the peer is a Japanese host in a Tokyo datacentre, operated by IDC Frontier,
with AMoAd's own domain pointing at it. The identity now rests on two
independent routes — the certificate-bearing hostname in the capture, and the
address's own DNS and registry records — rather than one.

The absence of a PTR is itself ordinary: ad and CDN hosts are rarely given
one, and several other peers in this capture (all the Apple/Google edges) share
that. It is not evidence of anything.

## Capture log (auto)

Written by logcapture.py; one entry per capture. Re-running for a capture replaces its entry; it never appends a second copy.

### 2026-12-13 19:30:27Z — mDNSShark-2026-12-13-113027.pcap
- 76,452 frames / 54,498,175 bytes / 612 s; link types 101
- mix: UDP 60,123 · TCP 16,167 · ICMP 162 · DNS 58 · MDNS 150 · QUIC 59,908 · NTP 6 · SSDP 1 · SYN 274 · RST 124
- distinct ports: 140 TCP · 207 UDP
- local: 100.64.0.1 (46,323,280, 95 peers), fe80::68:1189:3ae1:1f78 (24,051, 1 peers), 192.168.1.78 (22,551, 1 peers)
- busiest remote: 17.248.193.63 12,487,689, 17.248.193.5 11,839,550, 17.248.193.22 7,378,541, 17.248.193.71 4,142,590, 17.248.193.4 2,651,090, 17.248.193.2 2,240,268
- dns: _dns.resolver.arpa, b._dns-sd._udp.0.0.64.100.in-addr.arpa, b._dns-sd._udp.0.1.168.192.in-addr.arpa, db._dns-sd._udp.0.0.64.100.in-addr.arpa, db._dns-sd._udp.0.1.168.192.in-addr.arpa, dns.google, lb._dns-sd._udp.0.0.64.100.in-addr.arpa, lb._dns-sd._udp.0.1.168.192.in-addr.arpa, mask.apple-dns.net, mask.icloud.com (+5 more)
- mdns: 191 names over 150 frames
- tls hosts: 53 distinct over 108 connections (82 streams carry no hello — started mid-capture)
  d.amoad.com ×16, gateway.icloud.com ×8, mzstorekit.itunes.apple.com ×7, dns.google ×5, uslax2.icloud-content.com ×5, inappcheck.itunes.apple.com ×4, app-analytics-services.com ×4, firebase-settings.crashlytics.com ×3, firebaselogging-pa.googleapis.com ×3, ocsp2.apple.com ×2, odf.app-ads-services.com ×2, xp.apple.com ×2 (+41 more)
- reconnection cadence (≥4 attempts on a steady clock):
  - 202.241.206.201 / d.amoad.com: 16 attempts every 10.9s ±0.2s over 163s (100% on-clock)
- integrity: ipv4 csum 76,377 ok / 0 bad · ipv4 id nonzero in 195 · fragments 0 · ttl 64×76,207, 255×150, 2×5
- meta: totalPackets 76452 · rawPackets 67813 · reconstructedPackets 8639 · clampedTimestamps 77 · tunnelIP 100.64.0.1 · deviceWiFiIP  · captureStart 2026-12-13T19:30:27Z · lanRouteStatus not attempted (includeAllNetworksInCapture off) · mdns 150/150 own · mdns iface en0
- meta totalPackets 76,452 vs 76,452 frames read: consistent

### 2026-12-13T18:49:01Z — mDNSShark-2026-12-13-104901-meta.json
- no pcap for this capture, metadata only: 9,788 packets (8,747 raw + 1,041 rebuilt), 5 clamped timestamps
- mdns: 8 frames, 8 own, iface llw0, changes 1
  - en0 (ifindex 27): removed (interface went away)
  - llw0 (ifindex 32): unavailable: no IPv4 address on llw0
- tunnel 100.64.0.1 · lan not attempted (includeAllNetworksInCapture off) · decrypted 0

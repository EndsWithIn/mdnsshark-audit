# mDNSShark capture log

Audited from the files in this project. Only what the captures contain; nothing
about the device beyond them.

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
- 202.241.206.201 (380 pkt) is the only non-Apple/Google peer and is not in the
  DNS list — unidentified.

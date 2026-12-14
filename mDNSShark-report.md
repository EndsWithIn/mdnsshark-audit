# mDNSShark capture report

Source: `mDNSShark-2026-12-13-234521.pcap` (raw IP, linktype 101), 3,019 packets,
62 s, capture start 2026-12-14 07:45:21Z. Device on Wi-Fi: 192.168.1.63 (en0);
tunnel address 100.64.0.1.

## Top findings

1. The capture comes from a device-discovery app: the phone (192.168.1.63) queries
   ~120 service types in four bursts and advertises itself as
   `_mdnssharklnp._tcp.local` (SRV port 60375 → OS.local).
2. Only one other host was resolved by name: the LG TV at 192.168.1.246, answering
   `_googlecast` with TXT, SRV (port 8009) and A. Its AirPlay/device name is `O$S`.
3. Two more service instances are advertised but never get an address: a Matter
   node and an OpenThread border router (`#97FA`).
4. The same phone, via its tunnel address 100.64.0.1, sent a 13-port TCP probe and
   UDP probes to that TV at 07:45:21; port 8080 answered and returned
   `403 Forbidden` to `GET /`.
5. The TV's mDNS answers arrive with IP TTL 1 and the SSDP M-SEARCH with
   TTL 2 — forwarded/rewritten paths, not plain link-local multicast.

## Traffic profile

- 2,096 TCP / 847 UDP / 55 ICMP / 21 IPv6.
- Gmail IMAP (993) with five parallel connections (49424–49428); Gmail sync /
  Google 443; 1.1.1.1:443; Apple 993/443.
- DNS: google.com, calendar.google.com, one.one.one.one, lb._dns-sd._udp,
  `_dns.resolver.arpa` (DNS-over-HTTPS resolver probe), mesu.apple.com.
- mDNS: 45 frames (24 IPv4 / 21 IPv6), of which 38 are the phone's own — 19 sent
  from 192.168.1.63 and 19 from its fe80:: link-local; the other 7 are the TV's
  (5 IPv4 / 2 IPv6). Split differently: 32 queries and 13 responses.

Note on the counts in `pcap-summary`'s output: its mDNS name census covers both IP
families. Until 2026-12-14 it did not — it read the protocol from byte 9 of the raw IP
packet, which is inside the source address for IPv6, so the v6 half of every burst was
counted as `proto128` and its names were never tallied. A doubled figure in that table
(`_googlecast._tcp.local` 11 → 19, the service types 4 → 8) is that fix landing, not a
change in what was on the wire. The 45-frame total, and every count in this section,
holds either way.

## The tracer is the phone

192.168.1.63 sends four multi-question PTR bursts, ~120 service types in total,
including _hap, _matter, _meshcop, _hue, _sonos, _esphomelib, _shelly, _ecobee,
_axis-video, _rtsp, _psia, _cctv, _vnc, _octoprint, _moonraker, _prusalink.
It advertises its own listener as `_mdnssharklnp._tcp.local` →
`2E45E517-942C-49E3-AD57-F6451FAF1414`, SRV port 60375, target `OS.local`.
This is a device-discovery scanner, not a browser or Finder.

## Devices seen

| Host | Address | Notes |
|---|---|---|
| iPhone (tracer) | 192.168.1.63, OS.local | _mdnssharklnp listener; airplay/apple-midi/spotify PTR answers |
| LG TV "LS03F_PM" | 192.168.1.246 | _googlecast PTR x3; SRV → `da2aee9a-973c-dadc-e075-32a2f39cd4db.local`:8009; A `da2aee9a-…local` and `hub-9cc04ab33b4146398c5ef3b8f0911466.local` both = 192.168.1.246; AirPlay name `O$S` |
| Matter device | address not resolved | `_matter._tcp` instance `26FE654A1832EEE9-562B5C821F00BBE5`, advertised in PTR answers; no A/AAAA for it captured |
| Thread border router | address not resolved | `_meshcop._udp` instance `OpenThread BorderRouter #97FA`, advertised in PTR answers |
| Spotify Connect | (advertised) | `b48e53f7…9f56._spotify-connect._tcp` |

The `O$S` name is genuine: it appears in the TV's own `_airplay._tcp` PTR, its
`_googlecast` TXT `fn=O$S`, and the phone's queries. The TV answers `_googlecast`
from IP TTL 1 with three additional records: TXT, SRV (port 8009) and A.

The TV's `_googlecast` answer carries SRV port 8009 to
`da2aee9a-973c-dadc-e075-32a2f39cd4db.local` = 192.168.1.246, and TXT
`id=da2aee9a… | fn=O$S | md=LS03F_PM | ic=/setup/icon.png | ve=05 | st=0 |
ca=5 | nf=1 | bs=7AE486943B43 | cd=823709BCD…`.

OS.local resolves to 192.168.1.63 plus four IPv6 addresses (fe80::c8d:829b:6c81:f50f,
2603:8001:2bf0:a4e0:148d:cb7:4179:95f3, fd00:3817:b155:a104:14:c563:6bdc:f1a5,
2603:8001:2bf0:a4e0::1541).

`_mdnssharklnp` is announced with SRV port 60375 target OS.local, an empty TXT,
and three PTR goodbye records at TTL 0 (frames #650, #1377, #1715).

Real record TTLs are 4500, 4479 and 120, with the cache-flush bit set
(class 0x8001). An earlier version of this report claimed "TTL 65536" and a
malformed TXT in frame #599; both were my parser's bug (class field read as part
of TTL), not capture data. The TXT record there is simply empty.

## Tunnel-side activity against the TV

All within 250 ms at 07:45:21, from 100.64.0.1 to 192.168.1.246:

1. TCP SYNs to 22, 23, 53, 80 (x3), 443, 554, 6789, 7442, 7447, 8000, 8080, 8443.
2. UDP to 10001 (`01000000`), UDP 9999 (512-byte `0c151f` + zero-fill), and two
   NetBIOS name-service queries to 137 (`20 CKAAAA…`).
3. TCP 8080 answered SYN-ACK; the tunnel sent
   `GET / HTTP/1.1` `Host: 192.168.1.246` `Connection: close`.
4. The TV replied `HTTP/1.1 403 Forbidden`, `Server: WebServer`,
   `Content-Length: 341`, body `<h1>403 Forbidden</h1>`, then FIN/ACK exchange.
5. Every other TCP port got RST or no answer; telnet (23) and 9999 did not reply.

Separately, packet #166 is an SSDP M-SEARCH from 100.64.0.1 to 239.255.255.250
with TTL 2. TTL 1 on the TV's mDNS frames shows they were forwarded/rewritten,
not sent at normal mDNS TTL 255.

## Synthesis flags (per capture meta, confirmed)

2,916 IPv4 packets carry identification 0 and DF set; IPv6 has next-header 17 and
flow label 0; both checksums are recomputed; 70 packets carry TOS 2 (CS1).

## Scripts

- `pcap-summary` — packet index, protocols, talkers; writes `packets.tsv`.
- `pcap-details` — IP ID/flags/TTL/TOS spread, DNS queries, TCP port pairs.
- `pcap-unique-ttl` — the four out-of-band TTL packets.
- `pcap-filter` — per-host/port filter with payload hex; args ["<ip>", "<port>"],
  writes `matches.txt`.
- `pcap-246-tail` — the 192.168.1.246 packets after frame 483, ASCII payloads.
- `pcap-mdns-dump` — every mDNS frame, all sections decoded. **Not kept:** the
  script file is not in this repository (only the `pcap-*` six above are), so this
  line records what the report's decoding was done with, not something runnable here.
- `pcap-mdns-extras` — mDNS answers/additionals only, with TTL and cache-flush
  class shown separately.
- `pcap-mdns-count` — the 45/38/24-21 figure above, counted from the pcap: every
  frame to or from UDP 5353, split by IP version, sender, query/response and
  multicast destination. Written because `pcap-mdns-dump` is not kept.

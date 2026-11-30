// The dns engine (§12): one zone per root, signed online and served from memory by the dns edges,
// with every record write one Postgres transaction that takes a serial and a journal row, which the
// edges follow. server hosts it: API blocks serve §12.8's routes and the feed, dnsedge answers UDP and
// TCP 53 in connect's blocks on every edge (owner decision 808), and each edge host's dnssigner alone
// holds the current ZSK and signs for its host's blocks (owner decision 809).
//
// Only server imports this package, so no client leg links miekg/dns. What lives where:
//
//   - settings.go, config/<env>/dns.yml.
//   - wire.go, what the journal, snapshots and the feed carry between the block and its edges.
//   - store.go, DnsStore and DnsFeed: the only ways an engine reaches §12.14's tables and an edge
//     reaches the block, so each part here runs on sidecartest's fakes before its real half exists.
//   - validate.go and copy_rows.go, what every writer runs before its transaction: §12.7's user table,
//     the zone lint and DMARC rule, and the copy rows that keep * answering at every owner with no
//     address or CNAME of its own, empty non-terminals among them.
//   - zone.go, zone_trie.go and answer.go, a root held at one serial and the unsigned answers it gives.
//   - keyset.go, sign.go, denial.go and selfcheck.go, online signing under DO: the ZSK and the released
//     DNSKEY window, signatures with their caches and cap, compact denial, and the check every zone
//     build and key set passes before it serves.
//   - zsk_local.go, signer_wire.go, signer_service.go and signer_client.go, the host's signer: the
//     DnsZskSigner an edge signs through, the ZSK in a process with its two buckets, the socket's
//     messages, dnssigner's service, and the client in connect's blocks, which answers from cached
//     signatures while the signer is down.
//   - edge.go and rrl.go, dnsedge: UDP and TCP 53 answered from the view FeedLoop publishes, with
//     response-rate limiting and no query log.
//   - probe.go and probe_tls.go, the lb interface probes and the healthy set edge rows answer from;
//     probe_route.go, the custom-host map's route probes on the same rounds, posted to the block.
//   - feed.go and snapshot_file.go, the edge's feed loop: rows applied and checked before they serve,
//     reloads and their diffs, and the local snapshot a restart serves from.
//   - api.go, api_feed.go and api_ready.go, the API block's internal routes: the feed, GET ready and
//     the bearer check; api_challenge.go, certs' DNS-01 writes through the host's DnsChallengeWriter;
//     feed_http.go, DnsFeed over HTTP for the edges.
//   - metrics.go, the metric families and their closed label values.
//
// This package never opens Postgres or Redis itself, and an edge holds neither, so with the core
// down it keeps serving and only writes wait (D-DNS-3, I-12).
package dnsservice

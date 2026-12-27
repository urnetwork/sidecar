## 14. The SMTP edge: outbound mail and abuse attribution

### 14.1 Purpose and scope

This section owns outbound mail: the path through `smtpedge`, the preamble and its proofs (X7), TLS policy, sending identity, quotas, abuse attribution, halts and report intake. §15 owns the local mail server, inbound mail and burners; §12 publishes DNS; §20 sets prices and numbers; §21 owns abuse policy.

X7 is decided (CONVENTIONS §0; owner decisions 35, 36, 38, 99, 125): TLS runs end to end from the sidecar to the destination MX, so `smtpedge` sees ciphertext plus proven header values.

### 14.2 Requirements

| id | requirement | source |
|---|---|---|
| R-SMTP-1 | "N outgoing connects per day for free", more for Pro; N small | PLAN.md:89 |
| R-SMTP-2 | Send emails/day by tier, as §20.4 gives them (PLAN.md: 5 / 200 / 20000) | PLAN.md:356; owner decision 911 |
| R-SMTP-3 | A PROXY-like plaintext header (routing path, Message-ID), ZK-verified against the first N buffered bytes | PLAN.md:90, :94 |
| R-SMTP-4 | Abuse reports against the Message-ID halt the network's sending for a day | PLAN.md:91 |
| R-SMTP-5 | The header holds every field reports need to join back | PLAN.md:97 |
| R-SMTP-6 | The local mail server sends through the edge | PLAN.md:104 |
| R-SMTP-7 | Mail infrastructure sees only encrypted bytes and small header values, except D-SMTP-19's report and role-mail intake (§2.8 mx-4; D-TRUST-4) | owner directive 2026-11-03 |
| R-SMTP-8 | Usage counts toward the transfer balance | PLAN.md:353; owner decision 10 |
| R-SMTP-9 | TCP/25 never crosses providers | connect/ip_smtp_policy.go:16-19 |
| R-SMTP-10 | URnetwork holds no DKIM key; logs hold no recipients or client IPs | §2.6, §2.8 EX2, I-13 |
| R-SMTP-11 | Gmail, Yahoo and Outlook.com sender and bulk rules | [R:ext-email-zk] §2.8 |
| R-SMTP-12 | Mail on verified custom domains on every plan | PLAN.md:364, amended by CO-130 |
| R-SMTP-13 | No outbound mail before sound, fast, interop-tested BDAT and DATA proofs | owner decisions 35, 99, 125 |
| R-SMTP-14 | Send from the shared lb addresses, with bringyour.com PTRs and HELO = PTR; no IP pools | owner decision 124 |
| R-SMTP-15 | On Community, the outbox, sent copies and send results live in the network's own stores, off URnetwork's servers, and the edge path is unchanged | owner decision 816 |

### 14.3 What exists today

- **connect.** TCP/25 stays local in both clients, "so an SMTP relay attempt can never reach a provider" (connect/ip.go:10694-10699; connect/ip_remote_multi_client.go:6705-6713), and providers check again (connect/ip.go:7869-7872). `DohCache.Forward` is exported (connect/net_http_doh.go:1111).
- **warp.** The lb carries ingress only, PROXY v1 on TCP streams (warp/warpctl/config.go:2477-2513), with no public TCP 25; hosts egress from their own addresses (warp/services/services.go:216-220) and can source-route by `--fwmark` (warp/warpctl/config.go:2686-2689).
- **Addresses (2026-11-03).** The 12 lb addresses are HE's (vault/main/services.yml:82-106, :338-461; §19.5), and none has a PTR. HE delegates classless reverse zones (https://faq.he.net/index.php/Reverse_DNS); its colocation port-25 policy is unknown.
- **Go; missing.** Go's `KeyLogWriter` exports TLS 1.2's master secret (Go 1.27.3 src/crypto/tls/handshake_client.go:785) but never TLS 1.3's HS (common.go:1605-1609; handshake_client_tls13.go:491). Missing: port-25 egress, PTRs, `smtpedge`, a prover, DKIM publishing, report ingestion, mail quotas.

### 14.4 Connection model

```text
MUA / agent --(submission or mail_send, §15)--> local mail server --> SmtpSender (sidecar)
  (the device it was written on; its outbox holds what waits for another, D-SMTP-18)
 1 §9 Find ur/smtpedge (resolves in urnetwork-edge) --> ticket
 2 §6 stream (Required, Service mode) --> smtpedge (platform client, sending IP)
     SmtpPreamble -->        gate, halt, quota, §8 send, From domain (14.5); MX (validating);
                               TCP/25 from the sending IP, banner, EHLO <PTR name>, STARTTLS, 220
     <-- SmtpPreambleResult  send_id, X-UR-Ref, Feedback-ID, MX host, DNSSEC chain, EHLO keywords
 3 sidecar applies §15.10's header rules (BURNER), adds headers, DKIM-signs,
   sends ClientHello (SNI = MX host)
 4 sidecar <====== TLS 1.2/1.3, spliced by the edge ======> destination MX
     TL4, or below the domain's pin on the host: no data; retry on the schedule below, then DSN
     SmtpHandshake (1.3), then SmtpProof parts: the key part, one an envelope group, one a header
       or DATA body record --> each verified before the records it releases (14.5)
     inside: EHLO, MAIL FROM:<..@b.<net>.<root>>, RCPT x R, BDAT n LAST or DATA .. CRLF.CRLF, QUIT
 5 SmtpOutcome --> (self-report, untrusted; a NO_REPLY envelope to the ticket's listener, 14.14)
```

- **Transport.** The sidecar's Required client Finds `ur/smtpedge` in `urnetwork-edge` (§9.4); the Find-recorded pair authorizes the Service-mode stream (§6.10.1; owner decision 11).
- **MX.** The edge resolves MX with a DNSSEC-validating resolver, honors null MX (RFC 7505), and dials only public unicast IPv4 addresses (owner decision 34). With no MX RRset and no null MX, RFC 5321 §5.1's fallback to the domain's address applies: `mx_host` is the domain, DANE uses that host, and NO_MX answers only when no address exists either. The sidecar never names an IP, so the edge is no port-25 proxy and the proofs keep ORIGO's no-MITM assumption. An MX on mxedge's router interfaces (§19.5) is spliced to mxedge over the host LAN, with a PROXY header naming the dialed address (D-SMTP-13).
- **Pre-TLS.** The edge runs the banner, `EHLO <PTR name>` and `STARTTLS` itself, in MX preference order, and answers NO_TLS or TRY_LATER before any sidecar byte if no MX offers STARTTLS. The sidecar's first bytes must be a ClientHello with SNI = MX host and no early data; inside TLS it re-sends EHLO, and only that reply's keywords count (RFC 3207 §4.2; Z8, Z9).
- **Shape.** One transaction to one recipient domain per connection, in BDAT mode if the MX offers CHUNKING after TLS, else DATA (14.5). The sidecar sends the envelope's commands in groups, MAIL and 12 RCPT, then 13 RCPT a group, under AES-128-GCM (18, then 19, under ChaCha20), settings with these defaults, and waits for each group's replies before the next, so each group's replies are proven with the group that follows (14.5); within a group it pipelines (RFC 2920 §3.1) only if the post-TLS EHLO reply offers PIPELINING, and otherwise each command, QUIT included, waits for the previous reply, still under the part that covers it. A send costs one unit and is one transaction at the MX whatever its recipients, each further 12 to 19 adding one proof part; `smtp_recipients_per_message` caps the connection, and the sender never splits a domain's recipients over connections (owner decision 434).
- **Retries.** A send that fails retries first at 30 min, doubling to 4 h, then every 4 h, with a DSN at 5 days; HALTED, QUOTA and TRY_LATER honor `retry_after_ms` and still end at 5 days. A message's retries that reach MAIL spend at most `SmtpSenderSettings.RetryUnitsPerMessagePerDay` connection units a UTC day, 2 by default, and past that it waits for the next UTC day. A connection that was lost says nothing of the MX, and a phone's app is put away in the middle of many a send (D-SMTP-18), so its retry comes sooner: 15 s after the loss, four times as long after each further loss, to 5 min, while no edge answers; and once 15 s after a loss that came later, since that attempt may have cost a unit. Idle limits are 10 min after a client record (RFC 5321 §4.5.3.2.6) and 5 min after a server record (§4.5.3.2.7), 30 min in all, 2 h in DATA mode; a 421 banner backs the destination off.
- **Memory (owner decision 815).** The sender takes a message as a reader over a Blob (§11.15) and assembles it, DKIM-signs it and runs its proof job from readers, never reading the message whole into memory; what the proof itself needs whole it holds whole: a BDAT body is never held, proven a part at a time as it streams, while DATA mode's prover, which plans every part before it proves the first, keeps holding the body, up to the host's `smtp_data_proof_bytes`, at most 102,400 octets on any device, past which no DATA send is made (14.5; D-SMTP-20; owner decision 815's follow-up 15).
- **Community (D-SMTP-24; owner decision 816).** A Community network's outbox (`o/`), sent copies, `or/` outcomes and `p/` records live with its mailbox in its current store, off URnetwork's servers (§15.4, §15.7), and the edge path above is unchanged. A device that does not hold the store reaches them through §11.11's cache and write queue: a desktop queues its own internet-only send while the holder is away, delivering its `o/`, sent copy and `or/` writes together (§14.5, QD-1897) and comparing its read-back against the cache's sealed copy, though a send that spends an I-8 decision, to a recipient with no approval record (§15.10's step 1), waits for the holder (§16.6's spend), and a prover host takes a phone's entry only as 14.5's hand-off lets it. Without a store indexer the receiver's device sends, and a device paired with it sends through it as remote mail (§15.4's D-MAIL-22): into the receiver's outbox, or, where the paired device proves, a desktop, as that desktop's own send, the receiver filing its sent copy and outcomes; a phone that is the receiver sends no internet mail of its own, since no prover host shares its island, but a desktop paired with it sends for it so; an unpaired device sends none (owner decision 816's answers 19 and 25). In a chosen downgrade's or a lapse's grace, until the mail repos move, their hosted outbox and sent copies take no writes, so internet mail waits for the move or, after a lapse, for the network to pay; a lapse's grace takes inbound deposits alone (§15's D-MAIL-20, D-MAIL-21; owner decision 816).

**TLS policy (D-SMTP-2; owner decision 38).** STARTTLS is mandatory: stripping it fails the send. The sidecar, as TLS client, authenticates the server and records each message's level (I-11).

| Level | Authenticated by |
|---|---|
| TL1 DANE | TLSA under DNSSEC (RFC 7672): the edge returns the MX and TLSA chain (`dnssec_chain`), which the sidecar validates to the root |
| TL2 MTA-STS | The HTTPS policy (RFC 8461), which the sidecar fetches and caches (below), plus PKIX for a listed MX |
| TL3 independent MX | The sidecar's own DoH MX lookup agrees with the edge, and PKIX is valid for that host |
| TL4 unauthenticated | Nothing |

TL1-TL3 exclude a malicious or compelled edge (D-TRUST-1), TL4 only a passive one, so the sidecar refuses TL4 with a DSN giving the reason unless the user allowed the recipient domain; such mail is labeled "readable by an active URnetwork edge" (§2.8 EX4). The allowance is an outward action of its own (I-8), `SidecarActionKind` 18, `mail_tls_unauthenticated`, whose action's `host` (5) holds the recipient domain, lowercase with no trailing dot, and whose `expires_millis` (8) ends an allowance that ends; approvers render it from daemon-built fields as `Send mail to <domain> through a mail server that cannot be authenticated: an active URnetwork edge could read it`, and no ordinary `mail_send` approval counts as TL4 consent (owner decision 436). On a computer its own unlock may approve one that the person started there and that has an end; one without an end needs another device or a presence key (§16.6; owner decision 1558). It is kept per recipient domain: the device on which the person allowed it, a computer or a phone, keeps the allowance in its `SidecarStore` until it ends or the person ends it, and each message written there carries those of its recipient domains that are allowed on its signed `o/` entry (`tl4_domains`, §15.7), since another of the member's devices may send it. A prover host honors them only if that entry's signature verifies and its signer is a consented device (§8.5) of the mailbox's owner, for that message only, never copying them to its own store. An entry keeps the domains it was written with when the allowance ends, and is given up 5 days after it was made at the latest, with its retries (**Retries** above). Each MX host's best level for each recipient domain is pinned for 90 days, and nothing goes below a pin. TL2 and TL1 are properties of the recipient domain, its own MTA-STS policy and its MX RRset validating under DNSSEC before the host's TLSA counts, so a shared MX host that reached TL2 or TL1 for one domain refuses no other domain that publishes less, while a send to a domain through a host below the level it reached there is refused as a downgrade, a malicious edge stripping TLSA for a domain that reached TL1 included; a domain never sent to carries no pin, even where its host holds one from another domain, and a TL4 allowance lifts no pin (owner decision 438). Until §13 issues a receiver's certificate (§15.5), mail to it authenticates only at TL1.

**Fetching a domain's MTA-STS policy.** A computer and a phone ask `https://mta-sts.<domain>/.well-known/mta-sts.txt` over their own HTTPS, so the domain's policy host sees the device's address. A page can't: a browser lets a site read another site's file only where that site allows it, which policy hosts don't. So ur.io's page Worker asks through the network's egress (§18.10), and ends the TLS itself with the roots its program carries: the provider at the exit learns the domain and can hold the file back, and can't change it, and the policy host sees the provider's address and not the person's. No server of URnetwork's fetches a policy for anyone. A page whose way failed asks once more by another exit. A policy a device can't fetch is no reason to give the mail back, on any device: a cached one that enforces stands, without one the mail goes under TL3's checks, and where those refuse a domain that names a policy, the send is `deferred` on the retry schedule until the policy is read or the 5 days are over, since whoever stands on the way could otherwise end a mail by holding one file back. A domain's allowance (TL4) still holds there: the person allowed its mail without an authenticated server.

### 14.5 The preamble and what makes it trustworthy (X7)

PLAN's byte header becomes protobuf frames ahead of the raw TLS bytes (D-SMTP-3), and nothing ships before the proofs below make every value proven (owner decision 35).

```proto
message SmtpPreamble {           // 0x1601, sidecar -> edge
  uint32 version = 1;
  string recipient_domain = 2;    // enforced: the edge resolves and dials it; every RCPT is at it (Z4)
  uint32 recipient_count = 3;     // proven (Z4); capped per message and per day (14.7)
  string message_id = 4;          // proven (Z5)
  string header_from_domain = 5;  // proven (Z5); in the network's zone (§15.9) or a verified custom domain (§7.6)
  string dkim_selector = 6;       // proven with d= (Z5)
  uint64 message_byte_count = 7;  // proven: BDAT's n, or DATA's octets before the end mark (Z4, Z6); declared
                                  //   for the expected mode (below)
  bytes retry_of_send_id = 8;
  uint32 flags = 9;               // 1 BULK, 2 REQUIRETLS, 4 BURNER
  bytes proof_key_set = 10;       // SHA-256 of the keyset.json every part of this connection is proven under
                                  //   (14.9)
}
message SmtpPreambleResult {     // 0x1602, edge -> sidecar
  uint32 code = 1;  // §6.11: 1 OK, 2 HALTED, 3 QUOTA, 4 DENIED, 5 NO_MX, 6 NO_TLS, 7 TRY_LATER,
                    //   8 KEYS (the edge does not accept proof_key_set: no MX is dialed, nothing is debited);
                    //   0 UNSPECIFIED, a protocol error
  uint32 retry_after_ms = 2;
  bytes send_id = 3;
  string x_ur_ref = 4;            // issued; proven present (Z5)
  string feedback_id = 5;         // issued; proven present (Z5)
  string helo_name = 6;           // the sending address's PTR name (14.6)
  string mx_host = 7;
  bytes dnssec_chain = 8;         // every cut's DS and DNSKEY, then the MX and TLSA RRsets, with RRSIGs, in
                                  //   RFC 9102's order (TL1)
  repeated string ehlo_keywords = 9;  // pre-TLS hints only; Z8 proves the post-TLS reply
  string envelope_domain = 10;    // OK only: the envelope the edge derived from the ticket's network, which Z4
                                  //   holds MAIL FROM to; the sidecar resets before any record where its own
                                  //   differs and never sends at this one (14.6; owner decision 655)
  string limit_key = 11;          // QUOTA only: the plan's limit it met (20.4), empty for any other hold; then the
  uint64 limit = 12;              //   most of it, what is used, and whether a bigger plan has more: what the sender
  uint64 used = 13;               //   reads of it (owner decision 1496)
  bool upgrade = 14;
}
message SmtpProof {              // 0x1605, a part's head, on the stream to the edge (M9)
  bytes send_id = 1;
  uint32 index = 2;               // the part's ordinal, from 1; part 1 is the key part
  uint32 mode = 3;                // 0 in part 1; 1 BDAT or 2 DATA from part 2 on, which fixes it (Z9)
  uint64 first_record = 4;        // client application records covered, by TLS sequence number;
  uint64 last_record = 5;         //   a part that opens none has last_record = first_record - 1
  bytes proof = 6;                // empty: the proof's octets follow the head on the stream, megabytes of them
  bool last = 7;                  // covers octet n, the end mark (DATA) and QUIT
  uint64 server_record_count = 8; // server records after Finished that this and earlier parts cover (0 in
                                  //   part 1); this part covers those past the previous part's count (Z7)
  repeated bytes records = 9;     // ciphertext of each client record the part opens, in sequence order
                                  //   (BDAT's last part: its header record from first_record, then QUIT at
                                  //   last_record)
  bytes key_commitment = 10;      // part 1 only: C, 64 octets (owner decision 433)
  uint32 reply_count = 11;        // the replies the server records it covers hold (Z8)
  uint32 header_record_count = 12;  // on the part that opens the header block's first record, and no other:
                                    //   how many client records hold the header block
  bytes carry = 13;               // on a part that opens a header or body record: the scan state after it,
                                  //   64 octets
  uint64 proof_byte_count = 14;   // the octets of proof that follow the head: the edge bounds and charges them before
                                  //   it reads one, and a proof of any other length than its statement's is a cut
}
message SmtpProofResult {        // 0x1606, edge -> sidecar
  uint32 code = 1;                // §6.11: 1 OK; 2 INVALID, and the edge cuts the connection (14.7);
                                  //   3 TRY_LATER, the edge could not check the part now, and 4 QUOTA, the day's
                                  //   proof octets are spent (14.7): it ends the connection, and no cut counts;
                                  //   0 UNSPECIFIED, a protocol error
  uint32 retry_after_ms = 2;      // TRY_LATER and QUOTA
}
message SmtpOutcome {            // 0x1603, a NO_REPLY envelope to the ticket's listener (14.14), self-reported:
                                 //   it only tightens (14.8) and never feeds attribution
  bytes send_id = 1;              // the edge takes it from the connection's dialer once, from the connection's start
                                  //   until 15 min after its end (owner decision 640)
  uint32 tls_level = 2;           // 1-4 for TL1-TL4, 0 if none was reached
  uint32 mode = 3;                // as SmtpProof.mode, 0 if the send ended before the mode was known
  repeated uint32 reply_codes = 4;  // the MX's reply codes, as the sidecar read them inside TLS
  uint32 dsn_count = 5;           // DSNs made or received since the last accepted outcome, so a late bounce
  uint32 hard_bounce_count = 6;   //   rides the next send
  bool downgrade_refused = 7;     // the send refused an MX below its pin, or TL4 without an allowance (14.4)
}
message SmtpStatus {             // 0x1604, in PushHint.hint on topic mail (14.14)
  uint32 kind = 1;                // SmtpStatusKind
  uint32 retry_after_ms = 2;      // when the queue may try again; GET /smtp/status gives a halt's scope
}
message SmtpHandshake {          // 0x1607, on the stream to the edge, TLS 1.3 only (the disclosed SHTS, below)
  bytes send_id = 1;
  bytes shts = 2;                 // the server handshake traffic secret, which the edge forgets after E2
}
message SmtpHandshakeResult {    // 0x1608, edge -> sidecar
  uint32 code = 1;                // SmtpHandshakeCode
}
// §6.11's edge codes, each 0 a protocol error that the receiver answers by resetting the stream or dropping the hint
enum SmtpPreambleCode {          // SmtpPreambleResult.code
  SMTP_PREAMBLE_CODE_UNSPECIFIED = 0; SMTP_PREAMBLE_OK = 1; SMTP_PREAMBLE_HALTED = 2; SMTP_PREAMBLE_QUOTA = 3;
  SMTP_PREAMBLE_DENIED = 4; SMTP_PREAMBLE_NO_MX = 5; SMTP_PREAMBLE_NO_TLS = 6; SMTP_PREAMBLE_TRY_LATER = 7;
  SMTP_PREAMBLE_KEYS = 8;
}
enum SmtpProofCode {
  SMTP_PROOF_CODE_UNSPECIFIED = 0; SMTP_PROOF_OK = 1; SMTP_PROOF_INVALID = 2; SMTP_PROOF_TRY_LATER = 3; SMTP_PROOF_QUOTA = 4;
}
enum SmtpStatusKind {
  SMTP_STATUS_KIND_UNSPECIFIED = 0; SMTP_STATUS_HALTED = 1; SMTP_STATUS_QUOTA = 2; SMTP_STATUS_CLEAR = 3;
}
enum SmtpHandshakeCode { SMTP_HANDSHAKE_CODE_UNSPECIFIED = 0; SMTP_HANDSHAKE_OK = 1; SMTP_HANDSHAKE_INVALID = 2; }
```

Recipient addresses, subjects, bodies and the MX's replies inside TLS stay private witnesses; §2.8 smtp-1 to smtp-6 list what the edge sees.

**Frames.** Only `SmtpPreamble` and `SmtpPreambleResult` travel as frames ahead of the raw TLS: u32be body length ‖ u16be `MessageType` ‖ body, the body at most 65,536 B. Raw TLS follows an OK result, any other result ends the stream after its frame, and a bad length or type resets it with PROTOCOL. A `dnssec_chain` that would pass the bound is sent empty, so TL1 is not available on that connection; the sidecar validates the chain to the keys of IANA's current root-anchors file, which it embeds, updated by release. `SmtpProof` and `SmtpHandshake` travel on the same stream after it, and `SmtpOutcome` is a NO_REPLY envelope to the ticket's listener (14.14).

**Proof records (owner decision 1214).** A part is megabytes, so it goes on the stream itself, between the TLS records, in records of their own: a TLS record's five-octet header with a content type TLS never assigns (0xf0 `SmtpHandshake`, 0xf1 a part's next octets, 0xf2 and 0xf3 their results from the edge), version 0x5552 and at most 16,384 octets. A part is u32be head length ‖ head ‖ proof, the head a `SmtpProof` of at most 65,536 B with no proof in it. The edge takes them out before its session sees a record, never writes one to an MX, and ends a connection whose MX sends one. Before it reads an octet of the proof it refuses a length past its limit, runs every check that needs no proof, charges the network's day for the length the head names (14.7) and waits for room in memory; an octet too many, a second part while one is checked, or a part that comes too slowly ends the connection. The check then runs in a process of its own, under limits of its own. Working out how long a statement's proof should be costs what the sender chose, so the edge doesn't do it before the charge: the check does, stops once the statement needs more than the named length paid for, and refuses the part, which is a cut.

**The disclosed SHTS.** In TLS 1.3 the sidecar sends `SmtpHandshake` (`SMTP_HANDSHAKE` 0x1607, above) as soon as the handshake ends, and the edge answers `SmtpHandshakeResult` (0x1608): 1 OK, 2 INVALID, on which the edge ends the connection, 0 a protocol error. TLS 1.2 sends none. The edge forgets the SHTS after E2 (D-SMTP-10).

**Declared bytes.** The preamble declares `message_byte_count` for the expected mode, the pin's (14.4), else BDAT's unstuffed form, and every issued header has a fixed length (14.6), so each length is known first. If the mode the post-TLS EHLO selects cannot meet the declared count, the sidecar ends the connection before MAIL and reconnects once with the other count and `retry_of_send_id` set, costing a burst token and no unit (14.7); a second mismatch is `deferred` on 14.4's retry schedule, so an MX that offers CHUNKING always gets BDAT.

**Authorization.** A Find for `ur/smtpedge` needs no §8 grant (§9.4); preambles failing the gate, quota or halts (14.7, 14.8), `mail_send` or the From-domain check (§8.10, `ScreenName` §21.6) get DENIED, HALTED or QUOTA before any byte reaches the MX. `SmtpGate` answers from memory only, fed by §8.9's internal gate surface; a miss answers TRY_LATER and starts a refresh. The sidecar `mail_send` is judged for is the one the stream's admitted `ur/` ticket names in `dialer_sidecar_id`, which sockets filled at Find from the `ur_sidecar_id` of the caller's authenticated service token and signed (§9.6's `ur/` tickets; owner decision 588), so the edge needs no client-to-sidecar lookup or cache, and a ticket naming none answers TRY_LATER, failing closed (owner decision 560). A preamble naming a key set the edge does not hold gets KEYS, before any MX is dialed or anything debited. A Community network has no projection, so the gate's `mail_send` check passes any of its clients, as for a network without a config repo (§8.10), while the From-domain check, quotas, halts and the send gate hold as on every tier; the sender holds itself to its store's `mail:<alias>#send` (§15.10; owner decision 816).

**Soundness.** PLAN's "first N bytes" proof is unsound: the client authors the ciphertext, and AES-GCM and ChaCha20-Poly1305 do not commit to keys, so the bytes can open to benign headers under one key and the real transaction under another (https://eprint.iacr.org/2024/733 Theorem 4; https://eprint.iacr.org/2019/016). Nor is a malicious sidecar's control flow evidence of the MX's state: STARTTLS voids the pre-TLS keywords (RFC 3207 §4.2), and an MX without CHUNKING, or one that refused the envelope, parses an alleged message body as commands (RFC 3030 §2). So the proofs bind the keys to the observed handshake, cover the whole client flow and prove the MX replies that interpret it; E1-E3 run at the edge, Z1-Z9 in the circuit.

| # | Check |
|---|---|
| E1 | No PSK or resumption, early data or renegotiation (1.2: each client record it forwards is application_data by its clear type); SHA-256 suites (1.3: AES-128-GCM, CHACHA20-POLY1305; 1.2: ECDHE AES-128-GCM) |
| E2 | The edge dialed the MX it resolved and checks the server's signature: 1.3's CertificateVerify and Finished with the disclosed SHTS, 1.2's ServerKeyExchange in clear |
| E3 | Client records go in sequence order, each once a verified part covers it: an opened one only if it equals the ciphertext the part proved, BDAT's unopened body only up to octet n by the edge's count; no message record (BDAT's command and chunk, DATA's octets) goes before verified parts cover every server record relayed before it and every reply the envelope's commands are owed, proving each MX reply (Z8); PLAN's "first N bytes buffer". On TLS 1.2 a server record whose number the edge has seen on this connection before is refused (owner decision 1328; being built, 2026-12-25) |
| Z1 | Under the edge's handshake inputs (below), in the connection's first part: 1.3: a private HS yields the disclosed SHTS, then MS and both directions' application keys and IVs (ORIGO); 1.2: a private master secret yields the key block, under which the relayed server Finished record decrypts to the verify_data that secret gives the relayed handshake (D-SMTP-21); and the public commitment C commits to those keys and IVs. In every later part: the keys and IVs it uses open C |
| Z2 | Each proven plaintext, client or server, is its ciphertext XOR the keystream at its sequence number (1.2: explicit nonce) |
| Z3 | Each client record the circuit opens is unpadded application_data, with no KeyUpdate, so lengths fix offsets; BDAT's unopened body rests on the relation's count bound |
| Z4 | `EHLO <helo_name>`, `MAIL FROM:<x@b.<net>.<root>>`, exactly R × `RCPT TO` at the recipient domain, then `BDAT n LAST` or `DATA`: one transaction |
| Z5 | Over the header block's records in order, the single fields and the fixed signature's line in the first, the header block holds, once each, a From in the declared domain, the declared Message-ID, the issued X-UR-Ref and Feedback-ID, and a DKIM-Signature with the declared d= and s= covering them; no bare CR or LF; List-Unsubscribe-Post if BULK |
| Z6 | BDAT: the chunk's n octets end at a record boundary, counted exactly over the opened head and by E3 over the unopened body, and the last client record, opened, is exactly `QUIT` CRLF. DATA: octets 1 to n, over the header and body records in order, end in CRLF, hold no bare CR or LF and no CRLF.CRLF, and exactly `.` CRLF `QUIT` CRLF follow |
| Z7 | The private server application key decrypts every server record the part covers (NewSessionTicket skipped; a KeyUpdate fails it); no key leaves the circuit |
| Z8 | Those replies are a valid SMTP exchange for the proven flow, part by part: the server records a part covers hold exactly its `reply_count` whole replies; the post-TLS EHLO reply advertises CHUNKING before a proven BDAT, MAIL and each RCPT get 2xx, DATA gets 354 before any message octet, and no message record is covered before all of them are proven |
| Z9 | `mode` is fixed from part 2 and matches Z8's post-TLS capabilities: BDAT to an MX whose EHLO reply lacks CHUNKING is unsatisfiable |

```text
Z1's handshake inputs (public; the edge computes each over the handshake it relayed, and uses the one prover
value, the disclosed SHTS, only once E2 has checked it)
1.3  H_shts = SHA-256(SHTS)
     H_sh   = Transcript-Hash(ClientHello .. ServerHello)       RFC 8446 §4.4.1, a HelloRetryRequest included
     H_sf   = Transcript-Hash(ClientHello .. server Finished)   the server's flight as E2 opened it
     Z1: SHA-256(HKDF-Expand-Label(HS, "s hs traffic", H_sh, 32)) = H_shts; MS from HS (RFC 8446 §7.1);
         each direction's key and IV (§7.3) from HKDF-Expand-Label(MS, "c ap traffic" | "s ap traffic", H_sf, 32)
1.2  r_c, r_s = the ClientHello and ServerHello randoms
     S_ckx  = the SHA-256 state (chaining value, unhashed tail, length) after ClientHello .. ClientKeyExchange,
              every handshake message before the client's Finished; the sidecar's client offers no SessionTicket,
              so the server's Finished is the next message after the client's; any other shape fails Z1
     SF     = the server Finished record as relayed: explicit nonce and ciphertext
     Z1: key_block = PRF(master_secret, "key expansion", r_s ‖ r_c), both directions' keys and IVs;
         cf = 14 00 00 0c ‖ PRF(master_secret, "client finished", SHA-256 finished from S_ckx)[0:12];
         SF opened under key_block's server key and IV = 14 00 00 0c ‖
           PRF(master_secret, "server finished", SHA-256 resumed from S_ckx over cf)[0:12]   RFC 5246 §6.3, §7.4.9
```

**How a part is proven (owner decisions 1214, 1215; written and joined, not all of its tests run yet, 2026-12-25).** Every part is proven with VOLE-in-the-head and QuickSilver over F2, the way FAEST signatures are made, on phones, in browsers and on computers alike (`zk/vole`, `zk/f2`, `smtpproof`). Asked, with what it costs, the owner chose "New method everywhere". It took the place of Groth16 over the curve BN254 in December 2026. What is proven is what it was: E1-E3 and Z1-Z9, the parts, their order and what each covers.
- *No setup.* There is no key set to make, publish, fetch or check, and no key ceremony. A device downloads nothing before its first mail. The preamble's `proof_key_set` names the version of the proof, and KEYS answers a version the edge doesn't take.
- *What it rests on.* SHA-256 and a pseudorandom generator, AES-128-CTR or ChaCha12, and no elliptic curve. That covers soundness and what the proof hides, so zero knowledge is computational.
- *The commitments.* C and each carry (below) are SHA-256 over an octet that names the kind, a fresh random blind of 32 octets and the value.
- *Settings (the lead's, 1215).* k = 8 and tau = 16. The generator is AES-CTR in native code. In a browser it is AES through WebCrypto if a measurement there shows that it isn't slower than ChaCha12, else ChaCha12. The edge takes both.
- *Suites.* An octet of AES keystream takes 67 witness bits and one of ChaCha20 157, so the client offers AES-128-GCM first. That is a setting.
- *Size.* About 2 octets for each witness bit: 3 to 5 MB a mail in BDAT mode, calculated. DATA mode adds about 230 octets for each octet of the body: a mail of 99 KB went out in 16 parts and 22.9 MB (measured 2026-12-24).
- *Time.* The owner was told 1 to 8 s on phones and 2 to 25 s in browsers, which is calculated. Nothing was measured on a phone or in a browser yet. A prototype proved 1.59 million bits, about the gate's send, in 1.7 s on one core of a computer from 2013, with 69 MB of memory, and in 6.3 s as wasm under Node.
- *The edge* checks a part in about the time it takes to prove it, so a send costs it seconds of one core. It reads a proof once, as a stream, with memory that doesn't grow with it, and knows the exact size before the first octet, so it refuses or charges first.
- *The limit in DATA mode (the lead's, 1215).* Every device, a computer as much as a phone or a browser, sends at most about 100 KB (102,400 octets, headers and attachments included) to an MX without CHUNKING. Above that the app shows the mail's size and that limit (§18.5's Send capability). It doesn't say to send it from a computer, since a computer has the same limit.
- *Review.* One step of the security argument, the bound on the hash at these lengths, isn't covered by published work. An outside review looks at it first, alongside the build (owner decision 1196).

**Relation (D-SMTP-22; owner decision 433).** Public inputs are values the edge holds anyway: Z1's handshake inputs (above), the client ciphertexts a part opens (`records`, which the stream must repeat, E3), the server records it covers, the preamble and issued values, the part's ranges and counts, and the commitments the sidecar publishes: C, in the connection's first part, and a carry on each part that opens a header or DATA body record. Both directions' keys, IVs and plaintext are private witnesses. The first part, the key part, proves Z1 once and that C commits to both directions' keys and IVs; every later part proves that the keys it uses open C, and holds no key schedule. C and each carry are SHA-256 commitments under a fresh random blind of 32 octets, whose hiding and binding rest on SHA-256 (above), so no public value tells of a key or an octet of plaintext, and every part is tied to the keys the first fixed. A part covers the client records `first_record` to `last_record`, or none, and the server records from the previous part's `server_record_count` up to its own, which hold exactly its `reply_count` replies, so prover and edge check the same records, and it can verify before its records are sent, so the sidecar paces them (14.4). The envelope takes one part a group of commands, the header block one part a record, and DATA's body one part a record; the state a scan carries from one record to the next is the carry, which the edge hands from each part to the next. An MX awaiting a command sends no reply, so a server record relayed past a part's count, such as a late NewSessionTicket, only holds message records (E3) until the next part, which may open no client record, covers it; once the MX closes, a 421 included, outstanding parts are moot. In TLS 1.2 a record brings its nonce with it, so the edge refuses a server record under a nonce that an earlier one had: repeated whole, it would open again in another reply's place. DATA opens every octet. BDAT's parts open the records through the header block and the final `QUIT`; the body between streams unopened once the last part verifies, and the edge counts each of its records as its length minus 17 octets, the most a 1.3 record carries (RFC 8446 §5.2; a 1.2 record, typed in clear by E1, carries exactly its length minus 24). So the MX never counts more chunk octets than the edge: it reaches octet n and the proven `QUIT` only if every body record is unpadded application data, and otherwise ends the chunk inside the `QUIT` record, or never. No client record reaches the MX after it (14.7), and 6 octets hold no transaction, so a malformed body alters only its own unproven content or fails the send. A part that cannot be proven, as after a refused MAIL or RCPT, ends the connection before any message octet, and the sidecar retries or returns a DSN per recipient; a part resent under its `send_id` and `index`, byte for byte, is idempotent, and a verified part is never replaced.

```text
sidecar                                   smtpedge                              MX
 |--SmtpPreamble, naming its key set-------->|--banner, EHLO, STARTTLS----------->|
 |==ClientHello .. Finished (spliced; 1.3 discloses SHTS, E2)====================>|
 |--part 1 (key): Z1 once, C, the EHLO record-->| verify: C is the connection's from here
 |==EHLO=========================================================================>|
 |<=EHLO reply====================================================================|
 |--part 2 (env): opens C; that reply: 1 reply, all 250, CHUNKING; MAIL, RCPT x g1-->| verify
 |==MAIL, RCPT x g1==============================================================>|
 |<=their replies=================================================================|
 |--part 3.. (env): opens C; 1 + g1 replies, each 2xx; RCPT x g2-->|   one part a group, while recipients remain
 |--part m (msg): opens C; the last group's replies; BDAT n LAST, header record 1; carry S1-->| verify
 |==BDAT n LAST, header record 1=================================================>|
 |--part m+1.. (hdr): opens C and S1; header record 2; carry S2-->|   one part a record
 |--the last part: the header block's last record and QUIT; last-->| verify
 |==that record, the body unopened to octet n, QUIT==============================>|
 DATA: the last env part opens DATA; msg proves the 354 and opens header record 1; a body part opens each
 body record, opening and publishing a carry; the last also opens ". CRLF" and "QUIT CRLF". Without
 PIPELINING each command, QUIT included, goes only after the previous reply.
```

**DATA mode (D-SMTP-20; owner decision 125).** An MX without CHUNKING after TLS gets DATA, which ends at the first CRLF.CRLF, or on some receivers at bare-LF forms (SMTP smuggling, CVE-2023-51764), so Z6 checks every message octet. The proving takes seconds, and the upload is the limit. Each part opens one or more records and carries the scan state to the next in a hiding commitment (D-SMTP-22). A larger message than the limit above to an MX without CHUNKING ends as `too_large` before MAIL, while other recipient domains and every CHUNKING MX are unaffected. The prover plans every part before it proves the first, so it holds a DATA-mode body in memory, up to that limit and never past it; a BDAT body, the common path, is never held, each part proven from the message's reader as it streams (owner decision 815's follow-up 15).

**Send capability and results (owner decision 125).** The cap stays; what a user needs is which recipient it stops, how large the message is and whether waiting helps, at composition when known and before MAIL otherwise.
- **Check.** `SmtpSender.Check(message)` reports, per recipient domain:
  - the mode: `bdat` or `data` from the post-TLS EHLO reply of this device's last session with that domain's MX, kept 90 days as its TLS pin is (14.4), or from a send outcome (`or/`, §15.7); else `unknown`;
  - the message's encoded bytes, headers, DKIM signatures and dot-stuffing included;
  - the cap: the `smtp_data_proof_bytes` of this device where it proves the send itself, else the largest its member's prover hosts record (`p/`, §15.7), read on Community from the current store or its cache (14.4);
  - the expected delay: BDAT's parts at that host's measured time a part, or a DATA send's parts at that host's measured rate, plus, where another device sends it, the wait for that device;
  - a prediction: `ok`, `too_large` (mode `data` and bytes over the cap) or `unknown` (mode `unknown` and bytes over the cap).
- **Outcomes.** Each send records, per recipient domain, one of: `sent`; `queued` (in the outbox for a prover host); `deferred` (TRY_LATER, QUOTA or HALTED, with `retry_after_ms`); `too_large` (bytes and cap); `refused` (the MX's reply code); `tls_refused` (TL4, below a pin, or a REQUIRETLS message without TL1 or TL2 and the post-TLS REQUIRETLS keyword, TL3 not qualifying, its DSN `5.7.30` for the missing keyword and `5.7.10` for missing TLS authentication); `failed`; or `unconfirmed` (9: the message's last record went to the MX and no answer to it came back, so it may or may not have arrived). An outbox entry that its own device doesn't send goes to the prover host the rendezvous hash of its `effect_key` picks among the consented hosts in `p/`, which writes `or/<h>/<effect_key>` with outcome `queued` as it starts and rewrites it at least every 5 min while the send runs; the next host takes over only after 10 min with no change to `or/`, so a crash can still send twice, which §22.7 allows. On Community a host starts an entry, or takes one over, only once its `queued` record has committed at the holder of the network's store, never on its cache alone, since a cache cannot show another host's progress while the holder is away; so a phone's entry waits for the holder, though a store indexer that proves reaches its own store at once (D-SMTP-24; owner decision 816). `too_large` is decided before MAIL, once the post-TLS EHLO reply lacks CHUNKING: a prover host whose cap is under the bytes leaves the message, as `deferred`, to one whose recorded cap fits, and records `too_large` when none does. The outcome and the mode go to the outbox entry's result (§15.7), so every device of the member learns the domain's mode. Each domain's outcome also carries `tls_level`, the TLS level the send reached (1-4 for TL1-TL4, 0 for none), its I-11 label, and a `deferred` by QUOTA the plan's limit it met with the most of it and what is used, which the sender's person reads (owner decision 1496), and `or/` holds one `MailOutcome` a domain in a `MailOutcomeRecord`, whose bytes, as `o/`'s `SmtpOutboxEntry`'s, are §15.7's (owner decision 445).
- **Copy.** Only `too_large` cites the DATA cap, naming that domain, the size and the cap. Other recipient domains keep their own outcomes, and no outcome points to an inbound indexer, receiver or coverage setting (§18.5).

**Never twice (owner decision 1214).** A part takes seconds to prove and megabytes to send, so a phone's app is put away and a page is closed in the middle of one. Until the message's last record goes, the MX holds nothing it may deliver: a connection that breaks is dropped, and the send starts again from nothing, on a new connection with new proofs, as `deferred` on 14.4's schedule. Just before that record goes, `or/` says so. From then on no device sends the message again of itself. In DATA mode the edge has that record already, with the part that proves it, and passes it on only after it accepted the part; an edge of URnetwork's that lied here, delivering the mail and reporting a break, would make the sender send it a second time. That is a limit of the design, which no proof covers, and it stays: closing it would call a mail unconfirmed whenever a phone loses its connection in the last part (owner decision 1369). If its answer is lost, the outcome is `unconfirmed`, which is final: a restart, a takeover and another device read it in `or/` and leave the message alone, and the person decides. "Send again" makes a new send with a Message-ID of its own, after the app has said that the mail could arrive twice. A device that starts again, or takes an entry over, and finds that note with no answer behind it writes `unconfirmed` too.

**Delivery after an absence (QD-1885, QD-1897).** For internet delivery alone a desktop's send stays `queued` until its change reaches the holder. Initial outcomes have no heartbeat. Only the prover claiming work sets one (QD-2010). The holder sees the copy, `o/` and matching `or/` together (§11.11). If the copy conflicts, the holder accepts none of them and no prover can take that entry. A watcher in `MailClient` keeps its progress beside the send checkpoint. On conflict it reads the current listing online, rebuilds the copy and queues the entry again under the same effect key, preserving the sealed message, signature and deadline. A prover host decides takeover only from committed state at the holder. A cached listing or a waiting outcome cannot authorize it.

**Finding the DKIM lines (owner decision 1254; not built yet, 2026-12-24).** The new proof may find them by a keyed hash in place of an exact comparison, about a sixth less work for each message. A cheater gains nothing by it. An honest message can be refused, with a chance of about one in a trillion for each header line, and is then proved again with a new key before anything is sent. This comes only once the exact form has passed everything end to end. It comes after the first release (owner decision 1313).

**No key sets (owner decision 1214, which ends owner decisions 266, 433 and 435 here).** The proof is VOLE in the head with QuickSilver over F2 (`zk/vole`; `smtpproof/SPEC.md`): it has no trusted setup, so no ceremony is run, nothing is fetched before the first send and ur.io serves no proving key. What a preamble names as its key set is the proof version, 32 octets that cover the proof's format, its parameters and the set of statements. The edge holds the versions its build knows, and answers any other as an unknown key set, on which a sender with none in common only queues. A new version is added to the edge before the first release that proves under it. A device that sends mail measures itself once at idle, by proving a part of a message it makes up, records the result in `p/` (§15.7) and takes it from there when it starts again, for up to 7 days.

**The M9 gate (D-SMTP-16)** turns owner decisions 35, 99 and 125 into tests, in both modes:
- **Soundness.** `smtpproof/SPEC.md`, frozen at M9's entry, states the relation (D-SMTP-22), public inputs, E1-E3, soundness against a malicious sidecar (a colluding MX gets only its own mail) and zero knowledge against a malicious edge, and names the sidecar's TLS client, whose TLS 1.3 handshake yields the HS that Go's `KeyLogWriter` never exports (14.3). Two engineers who did not write the circuits argue soundness in writing. Through that client, in both TLS versions and modes, §22's adversarial corpus must fail before any effect while honest controls pass: key substitution, record splits, replayed server replies, a pipelined second transaction, smuggled headers, an early or bare-LF DATA end, and scripted MXs with no CHUNKING, CHUNKING only before TLS, no PIPELINING, a refused MAIL or RCPT, mixed recipient outcomes, no 354, a late NewSessionTicket, or a second transaction in the alleged BDAT body; padded or KeyUpdate BDAT body records may fail the send but smuggle nothing.
- **Speed** (p95). Not set yet: it is set once the proof is measured on a phone, in a browser and on a computer, against what the owner was told: 1 to 8 s on phones and 2 to 25 s in browsers for a mail in BDAT mode with a 4 KiB header block and 10 recipients (owner decision 1214).
- **Coverage.** The M7 census (D-MAIL-9) probes the Tranco top 10,000's MXs (EHLO, STARTTLS, a handshake and the EHLO inside it, no mail); Gmail, Outlook.com, Exchange Online, Yahoo, AOL, iCloud and ≥ 95% of its MX domains offer a covered TLS version and suite.
- **Interop.** Through the same client, strict DMARC passes at those providers in both modes (DATA forced where CHUNKING is offered), TLS 1.2 to Exchange Online included.

### 14.6 Sending identity

§12.7 is the only record table; this subsection sets the rules for its rows marked §14.6 and lists the rest:

```text
_spf.<root>                    TXT  "v=spf1 ip4:<sending addresses> -all" ; b.<net>.<root>'s SPF includes it
o<k>.out.bringyour.com         A    <sending address>, whose PTR is this name ; warpctl (§19 W11); HELO, FCrDNS
o<k>.out.bringyour.com         TXT  "v=spf1 a -all"                     ; warpctl (§19 W11); HELO's SPF (RFC 7208 §2.3)
rpt.bringyour.com              MX   itself; A the report address         ; warpctl (§19); RUA, ARF, TLS-RPT, role mail
*._report._dmarc.rpt.bringyour.com  TXT  "v=DMARC1"                      ; warpctl; authorizes every network's rua (RFC 7489 §7.1)

headers (D-SMTP-6):
Message-ID: <26 base32 random>@<net>.<root>        ; the sidecar's; <blabel>.<net>.<root> for burners
X-UR-Ref: 1.<base32(key_id ‖ send_id[12] ‖ HMAC-SHA256(key, send_id ‖ network_id ‖ day)[0:8])>   ; the edge's:
          ; lowercase unpadded base32 of key_id (1 octet), send_id (12 random octets) and the MAC's first 8 octets,
          ; network_id 16 octets and day a u32be count of UTC days since the Unix epoch: 21 octets, 36 characters
Feedback-ID: <class>:<tier>:<nettoken>:urnetwork   ; the edge's: class n (network mail) or b (burners), tier c, p
          ; or t, nettoken the network's report token, 26 characters, so 40 characters in all
```

- **Report token.** `network_dns_zone.report_token` is 16 bytes from crypto/rand, shown as 26 lowercase base32 characters with no padding, unique-indexed, written in the zone's creating transaction and never rotated. It is `<report_token>` in the rua of `_dmarc` and `_smtp._tls` (§12.7), in the label zone and its alias and scope zones, and `<nettoken>` in Feedback-ID, with no key: `SmtpGate`'s cache carries it, so the preamble path stays off Postgres, and mxedge's platform listener finds a token's network by the index. A network's burners share its token. `_dmarc.<root>`'s rua uses the fixed local part `root`, which no 26-character token can equal, and the intake splits its rows by header_from's `<net>` label, so burner domains that fall back to it still count once.
- **Alignment (D-SMTP-5).** SPF never aligns (`-all` on the header domain `<net>.<root>` and, from §15.9.1, on `*` and so every burner name; the envelope domain `b.<net>.<root>` passes SPF, its record ending `~all`, so a forwarder's SPF failure softfails and DMARC still judges the aligned DKIM, RFC 9989 §7.1), so on shared sending addresses only strict DKIM alignment stops network A passing DMARC as `From: x@B.<root>`. `_dmarc.<root>` is strict too, since burner domains have no `_dmarc` and receivers that follow RFC 7489 fall back to it (RFC 7489 §6.6.3); a receiver that follows RFC 9989 walks up instead to `_dmarc.<net>.<root>`, whose `psd=n` makes the network its own organizational domain, so both hold burner mail to the same strict policy (§15.9.1).
- **DKIM (owner decision 36).** Each sending sidecar generates RSA-2048, and URnetwork publishes only public keys through `POST /smtp/dkim-keys`, replying and forwarding burners' selectors included until the PSL listing (owner decision 79; §15.9). Opaque selectors, 26 lowercase base32 characters from 16 random octets, one DNS label, rotate every 90 days, keeping the retired one 7 days; removal (§7.10, I-15) deletes the sidecar's selectors in the same write. Signing is relaxed/relaxed, no `l=`, oversigned From, `x=` 7 days, plus a second signature over only `from:date:message-id:x-ur-ref:feedback-id`, which survives reports that mask recipients. Every sender signs only under a selector it has found served with its key: the network's and its burners' asked of the zone's name servers directly, never a public resolver, a custom domain's as below, before the selector's first use, at each `dns` or `mail` push for its zone and daily; one it doesn't find it posts again and holds its sends as deferred until it is served, so a selector lost to a Postgres restore never signs (§15.9.1). A selector's record is `v=DKIM1; k=rsa; p=<base64 SPKI>`, one record, with dns.yml's `dkim` TTL (§12.6).
- **Addresses (owner decision 124).** smtpedge sends from its hosts' shared lb IPv4 addresses, each with one PTR name, `o<k>.out.bringyour.com`, that HELO repeats and whose A record names it (FCrDNS); no address sends before its FCrDNS holds. Every network and burner shares every address, with no IP pools or per-IP warm-up; reputation is per sending domain and per network, through selectors, halts and rate limits (14.7, 14.8). A listed address leaves the sending set, not ingress, within the feed refresh, its mail spreading over the remaining shared addresses, and rejoins after delisting and 3 clean days (§21.5).
- **Custom domains on every plan (v1, D-SMTP-15).** A network's verified `network_domain` (§7.6) may be the header domain, its DKIM delegated to §12 as `ur._domainkey.<domain>`, under selectors `<sel>.ur` (RFC 6376 §3.1), so another sender's selectors at the domain stay the customer's, or CNAMEd per selector, `<sel>.ur._domainkey.<domain>` to `<sel>._domainkey.<net>.<root>`, a `_domainkey` delegation made before §15.9.1 still accepted, its `_dmarc` at `adkim=s` (§2.8 EX2), and the rest of its mail set §15.9.1's. The sidecar signs only under a selector the domain answers: it takes a new selector into use only once its own DoH lookup of `<sel>.ur._domainkey.<domain>`, or of `<sel>._domainkey.<domain>` under a delegation made before §15.9.1, returns its key, a rotation signing meanwhile under the selector it replaces, which stays published and signing until the new one's answer retires it and then stays in DNS 7 days more, so a rotation starts 7 days before the 90 are up, and a device's first selector holding its send as deferred; `GET /network/dns` lists each custom domain's owed CNAMEs (§12.8), and names the domain's own mail zone and its name servers in `custom_domains[].mail_zone` once the network has a key under the domain, `dns.yml`'s `delegated.enabled` is on and the domain isn't set by names (`network_domain.mail_delegation`), `set` being the last look of §15.9.1 and the field absent otherwise, so that nobody hands a zone to servers that refuse it; and under delegation dns answers a new selector the moment its row is written (owner decisions 623, 656). The envelope stays `b.<net>.<root>`; strict mode (§15.4) moves it to `b.<domain>`, with the customer's MX and SPF include, as Z4 proves. A verified domain is strict for outbound mail while its network maps an active strict-mode MX host at or under it (§12.8 step 4; §2.8's mx-3), the edge's gate facts taking the strict domains from those rows and the sender reading the same set from api, `GET /mail/status`'s `strict_domains` (§15.15), so the two agree: for a From in a strict domain MAIL's bounce address is `bounces+<token>@b.<domain>`, its bounce record under that domain in mailcfg, and a From outside the set keeps `b.<net>.<root>`. The preamble result names the envelope the edge derived, which the sender compares with the one it read before it opens TLS; on a mismatch, as in the minute after an admin maps or unmaps a strict-mode MX host and before the gate's 60 s refresh, it resets the stream before any client record goes, so no part runs and nothing is cut, the preamble costing a burst token as an early refusal does (14.7), then reads `GET /mail/status` again and retries after the edge's refresh interval (owner decision 655).

**PSL listing (owner decision 79).** Once `<root>` is on the PSL (§12.4) and a test network's burner mail, signed only under its network selector, passes DMARC at Gmail, Outlook.com and Yahoo (D-SMTP-5), each `_dmarc.<net>.<root>` switches to `adkim=r` and burners sign with the network's selectors; 7 days later §12 deletes the per-burner selectors and records. `_dmarc.<root>` keeps `adkim=s`.

**The canary's address (§15.9.1).** An edge picks the usable address with the fewest connections, so a test could not prove each one. For mail from the canary's own domain (`network_domain` in config's `mail_auth.yml`), and for no other, the edge asks its store which address the message goes by, once the gate has held the domain to the ticket's network. `mailcheck` names it in Redis by the Message-ID's hash (`{smt_<hash>}`, 48 hours). While it is missing the message is told to try again; after 5 minutes it goes as any mail does. The edge takes only an address of its own set and writes down which one it took, and the check believes a result only for that one.

### 14.7 Quotas

The unit stays PLAN.md:89's outbound connections per UTC day (owner decision 30), at PLAN.md:356's 5/200/20,000, hard (owner decision 27), a Team's now Pro's a paid seat, pooled (owner decision 911); §20.4 holds the `smtp_*` keys and numbers. A connection carries one message to one recipient domain (14.4) and costs a unit once its MAIL record is forwarded, an earlier refusal only a burst token; retries, forwards and relayed replies are new connections (§15.10). The recipient cross-check is a daily cap (D-SMTP-14): each preamble reserves its recipient count, capped per message and proven exact by Z4, against `smtp_recipients_per_day`, or gets QUOTA.

**Abuse limits** (`sidecar_abuse:`, equal on every tier, D-QUOTA-7; §21 tightens them per network):
- **Send gate (D-SMTP-14).** Internet mail needs `network_abuse_state` standard or better and starts 24 h after `POST /mail/enable` (§15); restricted networks resume at Community caps after a halt, and probation and anonymous-only networks deliver only same-network deposits (§21.7; D-MAIL-8; owner decision 96). The gate answers a suspended network's preambles HALTED, with a retry-after of `SuspendedRetryTimeout` (1 h, a gate setting), and keeps DENIED for probation and a standing it does not know: a suspended network's mail waits at its devices as a halted network's does, under §21's HALTED hint, until the lift restores it at once or a person ends the case, the sender's own retry bound still ending a message held too long, and no `smtp_halt` row is written for it, so 14.8's ladder never counts a suspension as a halt (owner decision 652).
- **Breaker.** Community connections are capped per hour at the larger of 500 and 3× the trailing 7-day hourly median (`smtp_community_connections_per_hour`, `smtp_community_median_multiple`); a trip answers Community preambles TRY_LATER and alerts §19.
- **Proofs (owner decision 1214).** A check costs the edge about what the proof cost its sender, so it is paid for before it runs. One part's proof is at most 32 MiB (`proof_part_bytes`), and a network's day holds 32 MiB of proofs (`proof_connection_bytes`) for each connection its plan includes, 160 MiB on Community, counted at the length the part's head names, whether or not the proof holds. Past it the answer is QUOTA. The octets of a proof count toward no lease and toward no `smtp_bytes_per_day`, since they never reach an MX. An edge holds at most 768 MiB of proofs at once and checks 4 at once, 2 of one network, each on one core; a part that finds no room in 90 s is answered TRY_LATER, and its mail waits for the time the answer names.
- **Destinations.** At most 200 Community connections per destination domain per hour (`smtp_destination_connections_per_hour`); at most `smtp_destination_concurrency` (10) at once per (sending address, destination /24), in edge memory, tuned on M9's first runs.
- **Records.** The edge forwards exactly the records E3 admits, within 14.4's time limits; a client record its part refuses (unequal ciphertext, or a body past octet n), or a failed part, cuts the connection (14.8). Once the MX has closed, an outstanding part is moot, and a client record after the final `QUIT`, such as a close_notify, only ends the connection unforwarded; neither is a cut.

**Enforcement.** Each preamble runs one Redis script on `{smq_<networkId>}` (halt, bucket, concurrency, the day's counters and reservations); MAIL debits a connection and its recipients, and close the observed bytes, so one message may pass `smtp_bytes_per_day` and the next preamble's script answers QUOTA. Keys expire after 48 h; refusals return QUOTA with `retry_after_ms`. A Community preamble also runs, at accept, one single-key script on each fleet-wide counter: `{smg_<yyyymmddhh>}`, the Community total, and `{smd_<hex(SHA-256(domain)[0:16])>_<yyyymmddhh>}`, its destination domain's, by UTC hour, each expiring 2 h after its hour starts: INCR, and past the cap DECR and answer TRY_LATER, a breaker trip alerting §19. A taskworker job each hour counts `smtp_send` rows by UTC hour over the trailing 168 complete hours for networks whose current tier is Community, takes the median of those hours, empty hours included, and writes it to `{smg_median}` (TTL 2 h); the breaker is max(500, 3 × median), and a missing median means 500. Redis loss restarts the counters, as 14.9 accepts.

### 14.8 Abuse attribution and the halt rule

Reports and role mail reach `rpt.bringyour.com` (D-SMTP-19). Aggregate reports carry no Message-ID (RFC 9990), so attribution keys on each network's domain.

| Source | Carries | Joined by |
|---|---|---|
| ARF loops: JMRP (IP-based; headers only since 2026), Yahoo CFL (by DKIM d=) | Original headers, sometimes the body | A signature under the network's selector; X-UR-Ref; the Message-ID hash; last-hop Received IP and time against the send log |
| Gmail loop | Rates per Feedback-ID | `nettoken` |
| DMARC RUA, XML (TLS-RPT likewise, JSON, for §15), often gzipped | report_id, source_ip, header_from, DKIM d= and s=, counts | header_from, `rua` token |

**Confidence (D-SMTP-8).** High: a network signature verifies over the reported headers, and the last-hop Received shows a sending IP within ±10 min of a send. Medium: the X-UR-Ref MAC verifies and matches that IP and time, and the report carries a verifying DKIM signature whose `d=` is the MAC's network; without that `d=` the join is dropped, not demoted, since a recipient on the shared addresses could paste another network's X-UR-Ref into a complaint. Low: a Received join only, never halting; §21 reviews it.

False reports fail: replays come from other IPs, forgeries lack signatures, each (network, Message-ID hash) counts once, only allowlisted operators with verifying DKIM count, and `not-spam` (RFC 6430) cancels.

**Halt rule (owner decision 37).** Pro and Team halt on rates, since at 20,000/day Gmail's 0.1% target allows about 20 complaints.

| Trigger (high or medium confidence) | 24 h halt of |
|---|---|
| A complaint against one `<blabel>.<net>.<root>`, any tier | That label |
| Community: the first complaint against `<net>.<root>`, or a second halted label within 24 h | The network, burners included |
| Pro: complaints above 0.5% of 24 h recipients, at least 2 | The network |
| Team: above 0.1%, at least 5 | The network |
| Verified fraud, virus or phishing, any tier | The network, with §21 review |
| Two record cuts in 24 h (14.7) | The network |
| A network's RUA message counts from the sending addresses exceed its proven sends, per recipient (`smtp_send`), by >20% + 5 a day | No halt: §21 reviews it as an investigation signal |
| 3 network halts in 30 days, of any category, a burner label's never counting and one lifted as wrong never counting (§21.4) | Suspension until §21 reviews it |

- **Mechanics.** A Redis flag plus an `smtp_halt` row, for the network or one label, lasts 24 h from the report's arrival; edges reload every 60 s. New preambles in scope get HALTED, in-flight connections finish, and a §6 `mail` hint holds the sidecar's queue.
- **Appeals.** An admin, never a client token (AUTHZ1), appeals via `POST /smtp/appeal`; rechecks lift halts from duplicates, replays or contradicted medium joins, and §21 reviews the rest. smtpedge stores no session ciphertext (D-SMTP-10), so the only content evidence is the network's sealed report copy, which it may volunteer, and a Community network, which gets none (Reports, below; owner decision 816), may volunteer only what its own stores hold.
- **Reports (D-SMTP-12, D-SMTP-23; owner decision 78).** ARF parsing is header-only: the `message/feedback-report` part and, to the first CRLFCRLF (≤ 64 KiB), an enclosed `message/rfc822` or `text/rfc822-headers` header block (DKIM-Signature, Message-ID, X-UR-Ref, Feedback-ID, From domain, Received); no enclosed message body or attachment is decoded. Aggregate reports' XML or JSON, machine data rather than user content, is parsed within 8 MiB inflated (`report_inflate_bytes`) and a 100:1 ratio, with DTDs and external entities refused and nesting ≤ 32; it counts only from a reporter whose DKIM verifies, at the network's `rua` token, once per (reporter, `report_id`). The raw bytes pass once, in memory, through the reporter's DKIM body hash and an HPKE seal to the network mail key (§15.8), kept in `smtp_complaint.sealed_report` for 30 days; an aggregate's copy rides a `smtp_complaint` row of type `rua` or `tlsrpt`, which counts as no complaint and feeds no halt, `smtp_dmarc_daily` keeping its counts. The seal is HPKE-XWing as gkm's deliveries use it (KEM 0x647a, HKDF-SHA256, AES-128-GCM, base mode), streamed so the raw bytes pass once beside the body hash: `sealed_report = u8(1) ‖ enc (1,120 B) ‖ ct_0 ‖ … ‖ ct_k`, `ct_i` the HPKE context's i-th Seal of chunk i (65,536 B but the last, which holds 0 to 65,536 B, an empty report being one empty final chunk), `aad_i = u8(1) ‖ network_id (16 B) ‖ u64be(arrival ms) ‖ u8(1 for the last chunk, else 0)` and `info = "UR smtp 1.0 report"`; the context's sequence orders the chunks, the final flag stops truncation, and the network and arrival bind a copy to its row (owner decision 437). The intake finds the key by the network's own rows, which api already verifies, so `POST /mail/enable` takes no field: §15.8's mail repo's newest GenRotate, which api's gate read surface (§8.9) fetches from gkm under a self-issued 15-minute `repo:<id>:deposit` token, aud gkm, through `GET /gkm/repos/<id>/drop-key?since=<g>` (§10.14), a scope that reaches only this public-key read and that evs refuses. It seals only if g is the newest served, now is before `drop_not_after_ms`, and api's rows show g covers `holders_shrunk_at`, caching at most 5 min; otherwise it drops the raw bytes unread and keeps the fields, as for every report before M7. A Community network has neither the key nor the rows, since gkm holds none of its deliveries and api none of its log or projection (owner decision 816), so its reports keep their fields only and `GET /smtp/reports` returns it no sealed copy, sealed copies for it being [Later](DESIGN-DEFER.md#smtp-community-sealed-reports). A report at `<root>`'s rua (`root@rpt.bringyour.com`), which names many networks, is sealed to none: its counts are split by header_from's label and stored per network, with no sealed copy and no `rua` home row, so no network sees another's header_from domains or counts. A burner's reports reach its network's own token once the PSL listing lands (14.6); before it, a network has its burners' counts and no sealed copy of their aggregates from a receiver that follows RFC 7489, while one that follows RFC 9989 sends them to the network's own token already, its tree walk ending at the network's `psd=n`, and they are sealed as the network's own are (§15.9.1). The row keeps §2.8 smtp-5's fields; the last-hop Received IP and time serve the join only. For a custom domain under Manage for me, the intake also keeps each aggregate row's source as its /24 or /48, with its count, its DMARC, DKIM and SPF results and the reporter's override reason, in `smtp_dmarc_source` for 60 days, which the domain's ramp reads; it keeps them only for a domain that api's rows show managed by the network whose token the report reached (§15.9.1). Unattributable reports are dropped unread, and unattributable role mail is answered at the end of DATA with `550 5.7.1` and §21.8's pointer to the form, then dropped unread (owner decision 533).
- **Self-reports.** `SmtpOutcome` (reply codes, DSN counts, TLS level, refused downgrades; 14.14) only tightens and never feeds attribution. Its `dsn_count` and `hard_bounce_count` cover every DSN the sidecar made or received since its last accepted outcome, so bounces that arrive hours later ride the next send, and a sidecar that sends nothing more reports nothing. The edge takes an outcome from its connection's dialer once a send, from the connection's start until 15 min after its end, so one the driver sends at its own close, before the edge's QUIT round trip and its end of the send, still reaches this rule, raised with the connection's network; it only tightens, so taking it early grants nothing (owner decision 640). The network halts once its self-reported hard bounces pass `smtp_hard_bounce_percent` (10) of the recipients sent in the trailing 24 h and at least `smtp_hard_bounce_floor` (10) recipients were sent (§20.4's `sidecar_abuse:`), rates counting recipients, not connections, from `{smq_<networkId>}`'s 24 hourly bounce fields (§2.8 smtp-4).

### 14.9 The smtpedge service and the sidecar/server split

| Piece | sidecar repo | server, ops |
|---|---|---|
| `SmtpSender`: handoff, outbox, per-domain split, DKIM, preamble, proofs, TLS levels and pins, retries (14.4's schedule; `SmtpSenderSettings.RetryUnitsPerMessagePerDay`), DSNs, `Check` and per-domain outcomes (14.5); a `ReachReceipt` per send (recipients with BCC; §16.8, owner decision 25) | `smtp_*.go` | — |
| DKIM keys | `smtp_dkim_*.go`, keychain (§5) | `POST /smtp/dkim-keys`; §12 publishes |
| Engine (gate, quota, MX, pre-TLS, splice, timers, send log; E1-E3 run in `smtpproof`'s `edgeSession`) and reports (ARF and aggregate parsing, attribution, seal, halt, reconcile) | `smtpedgeservice` | `server/cli/smtpedge`, `SmtpEdgeStore`, vault `secret_files`; taskworker jobs; the report intake, `SmtpReportIntake`, runs in process in the `mxedge-platform` block from M5 (§19.4), attribution and halts joining it at M9 in the same package |
| Prover and verifier (TLS 1.2 and 1.3; BDAT and DATA), the edge's E1-E3 (`edgeSession`) and the dialog (`Prover`), through smtp_proof.go's seams; `SmtpSender` holds everything around `SendSmtp` | `smtpproof`, a nested module the root never requires; `cli/` injects its prover on desktop builds (owner decision 104; §4.4), and the sdk on phones and in ur.io's page Worker (owner decision 1214; built, in no released app, 2026-12-26) | server injects the verifier into smtpedge; each check runs in a process of its own, `cmd/smtpproofcheck`, which the image carries |

```go
type SmtpEdgeStore interface { // batched, off the connection path; server implements it until the review phase
	                            // moves sidecar's SQL into sidecar, over an Env's db (§4.5; owner decision 251)
	InsertSends(ctx context.Context, sends []*SmtpSendRecord) error
	FindSends(ctx context.Context, key *SmtpJoinKey) ([]*SmtpSendRecord, error)
	InsertComplaint(ctx context.Context, complaint *SmtpComplaint) error
	InsertAggregate(ctx context.Context, report *SmtpAggregateReport) (inserted bool, err error) // once per (reporter, report_id)
	SetHalt(ctx context.Context, halt *SmtpHalt) error
	ActiveHalts(ctx context.Context) ([]*SmtpHalt, error)
}
// The six methods stay as written; a second interface, SmtpReportLookups, adds FindDkimKey and the
// recipient count the report intake reads.
func NewSmtpEdgeService(ctx context.Context, host *ServiceHost, store SmtpEdgeStore, verifier SmtpProofVerifier, settings *SmtpEdgeSettings) (*SmtpEdgeService, error)
func (self *SmtpSender) Send(ctx context.Context, message *SmtpOutboundMessage) (*SmtpSendResult, error)
```

- **Shape.** One connect client per process in `urnetwork-edge`, its jwt, and the sockets token its `ur/smtpedge` registrations present (§9.8; owner decision 589), from `server.NewPlatformClientSource` on the `edge` class's bearer (§13.6; owner decision 428), on the two sending hosts (§19.4); `smtpedge.yml` lists (address, HELO name, fwmark) tuples, the block's own mark the default, and each dial binds one of its host's lb addresses in the sending set by its fwmark, a host with several sending addresses needing W7 to add the other rules (§19.5); no lb route or inbound port.
- **Prerequisites,** asked in M0, due at M9's entry: HE's outbound TCP 25 and reverse delegation, with PTRs §12 serves from smtpedge.yml; the HELO names' A records and W7's rules (§19); SNDS, JMRP, Yahoo CFL and Postmaster Tools enrollment. No address sends until its PTR and its HELO name's A record agree (FCrDNS).
- **Failure.** An edge crash resets its streams, and the sidecar retries on the §9 backup ticket; mail waits in the sender's queue or outbox, never at the edge, on Community in its current store or the device's write queue (14.4). Losing Redis reloads halts from Postgres and restarts counters, failing open by at most a day's quota; DNS or MX failure returns TRY_LATER without a debit.
- **Metrics** (`urnetwork_smtpedge_*`) carry results, modes, TLS levels and proof times, never network, domain or IP labels.

### 14.10 Alternatives considered

| Option | Pros | Cons | Verdict |
|---|---|---|---|
| Edge-terminated submission, an edge-held DKIM key, an SES relay, audit by disclosing the ECDHE secret, parsing enclosed message bodies, vendor report intake, a shared VERP bounce domain | Filtering, exact counts, sound without ZK, richer joins, bounce rates | URnetwork or a vendor reads user mail | Ruled out (owner directive 2026-11-03) |
| Prove client records only, trusting the sidecar's reading of MX replies | No server-record circuit, one part fewer | An MX without CHUNKING, or one that refused the envelope, runs commands smuggled in the alleged body | Rejected (D-SMTP-22) |
| BDAT only | No body-wide circuit | MXs without CHUNKING unreachable | Superseded (owner decision 125) |
| DMARC `ruf` | Failure samples | Mail copies at URnetwork | Rejected: `rua` only |

### 14.11 Decisions proposed

**D-SMTP-1 (proposed).** The sidecar reaches `smtpedge` only by a §6 stream; the edge dials the MX, runs pre-TLS and splices from the ClientHello on (14.4). *Why:* TCP/25 stays off providers, and the proofs get no-MITM.

**D-SMTP-2 (proposed).** STARTTLS is mandatory, TL4 needs the user's consent per recipient domain, and no recipient domain is sent through a host below the level it reached there, pins kept per (recipient domain, MX host) (14.4; owner decision 438). *Why:* an active edge could read such mail.

**D-SMTP-3 (proposed).** The preamble is protobuf frames ahead of raw TLS (14.5). *Why:* PLAN's placement without PROXY v2's 2,048 B parser cap (server/connect/transport_pp.go:28), and versioned.

**D-SMTP-4 (withdrawn).** Superseded by owner decision 35: no declared preamble ships, and D-SMTP-16 sets the proof gate.

**D-SMTP-5 (proposed).** 14.6's identity: header domain `<net>.<root>` with SPF `-all`, envelope `b.<net>.<root>`, strict DMARC with `rua` only, FCrDNS with HELO = PTR (owner decision 124), relaxed alignment only after the PSL test. *Why:* only the network's key passes, bulk rules hold (https://support.google.com/a/answer/81126), and old PSL copies still apply the strict `_dmarc.<root>`; a listed address leaves the sending set (14.6), with no separate IP pool (owner decision 124).

**D-SMTP-6 (proposed).** The sidecar declares the Message-ID; the edge issues a MAC'd X-UR-Ref and a per-network Feedback-ID (14.6). *Why:* unforgeable references with no recipient data.

**D-SMTP-7 (withdrawn).** Superseded by owner decisions 34 and 124: smtpedge sends from the shared lb addresses, with no IP pools.

**D-SMTP-8 (proposed).** Attribution has three confidence levels; only high and medium halt, and a medium join needs a verifying `d=` of the X-UR-Ref MAC's network (14.8). *Why:* resists replay, forgery and guessed Message-IDs, and a recipient on the shared addresses replaying another network's X-UR-Ref.

**D-SMTP-9 (proposed).** Halts are 24 h Redis flags with `smtp_halt` rows, per network or burner label (14.8). *Why:* PLAN.md:91 without per-packet work.

**D-SMTP-10 (proposed).** Retention follows §2.8 smtp-1 to smtp-6, plus 14 days of backups; send records keep the MX host, not its IP, and recipients, third-party IPs, a managed custom domain's report sources aside (§15.9.1), subjects, bodies, report plaintext, session ciphertext and record lengths are never stored, nor the SHTS that sidecars disclose (E2); everything else a connection shows stays in memory. *Why:* joins need only a network and a time (§2.11).

**D-SMTP-11 (proposed).** The engine is `smtpedgeservice`, hosted by `server/cli/smtpedge`, its report intake running in process in `mxedge-platform` from M5; the prover and verifier are the nested module `smtpproof`, which the root never requires (owner decision 104). *Why:* owner rule 1; no client links the engine, and only desktops link the prover.

**D-SMTP-12 (proposed).** Reports are parsed header-only, aggregate attachments by D-SMTP-23's bounded parser, then sealed unparsed to the network mail key or dropped (14.8). *Why:* the directive; attribution needs only headers and aggregate counts, neither of them user content.

**D-SMTP-13 (proposed).** For a URnetwork MX, smtpedge splices to mxedge over the host LAN (14.4). *Why:* Q-ARCH-3 (a); TLS stays sidecar to sidecar.

**D-SMTP-14 (proposed).** 14.7's send gate, breaker and destination caps bound Community volume, and its daily recipient cap every tier. *Why:* free Sybils are the largest risk, and connections alone would allow a Team network 2,000,000 recipients a day.

**D-SMTP-15 (proposed).** In v1, all plans send from verified custom domains (14.6), signing only under a selector the domain answers (owner decision 656), their envelope in `b.<domain>` while an active strict-mode MX host makes the domain strict, which the edge and the sender read alike and the preamble result confirms (owner decision 655). *Why:* PLAN.md:364.

**D-SMTP-16 (proposed).** M9's gate is 14.5's soundness, speed, coverage and interop tests, in both modes, through the sidecar's own TLS client. The owner, 2026-12-24: "We must have sufficient tests to measure the proof version 1 effectiveness." The reviews of the proof run alongside (owner decision 1195). The proof they measure is the one of owner decision 1214, on phones, in browsers and on computers. *Why:* owner decisions 35, 99 and 125 set the bar without a threshold or method.

**D-SMTP-17 (withdrawn).** Superseded by owner decision 125: the DATA-mode proof is built beside BDAT, and DATA coverage is part of D-SMTP-16's gate (D-SMTP-20).

**D-SMTP-18 (proposed; its first form, which held phones to an outbox, ended by owner decisions 1197 and 1214).** The device a mail is written on proves it and sends it, a computer, a phone and ur.io's page Worker alike, while the app or the page is open, so nobody with only a phone or a browser is without a way to send any more (it was so under owner decision 1153): "Make the proof on the phone", and then "New method everywhere". The member's mailbox outbox (§15.7) holds a signed copy meanwhile. A device that can't send, having no prover, no measure yet or a cap under the message, leaves the entry to one of the member's consented prover hosts (§8.5; owner decision 126), burner replies and forwards included (owner decision 53). The app says to keep it open until the mail is sent. A phone's app that is left gets a short time to finish, on iPhone and iPad at most 170 seconds (owner decision 1345). Put away or closed too early, it starts the send again when it is next open, unless another device has taken it over (14.5), and the mail never goes out twice. If the connection ends after the MX had the whole mail and before it answered, the outcome is `unconfirmed`: nothing is sent again by itself, and the person can choose Send again. *Why:* somebody with only a phone or a browser can write to anybody, and plaintext stays on the member's devices. The proof is made in the phone and desktop apps themselves, on at most four threads of a phone and eight of a computer, one processor staying free. ur.io's page has it made by a second program, in a Worker of its own that it opens for the first such mail and ends a minute after the last (owner decision 1340). So it measures the browser only then, and names a mail's size limit only from then on. The first release waits for all of them (owner decision 1321; written and joined, its tests in the apps not run yet, 2026-12-25).

**D-SMTP-19 (proposed).** Reports and role mail go to `rpt.bringyour.com`, whose TCP 25 reaches only §15.4's platform listener, terminating every session, SNI or not; `<root>`'s MX names it for `abuse@` and `postmaster@` (§21.8), from M5. *Why:* reporters without SNI must deliver; platform names stay off `<root>` (owner decisions 13, 16).

**D-SMTP-20 (proposed; its held body decided by owner decision 815).** 14.5's DATA mode: every message octet proven, in parts of one record, each proving within 2 min, within a 2 h connection, up to the host's measured `smtp_data_proof_bytes`, at most 102,400 octets on any device (owner decision 1215); a larger message to an MX without CHUNKING gets a DSN and, for that recipient domain alone, a `too_large` outcome naming its size and the cap, which `Check` predicts once the domain's mode is known; the prover, planning every part before it proves the first, keeps holding a DATA-mode body up to that cap, and a BDAT body is never held (14.5; owner decision 815's follow-up 15). *Why:* owner decision 125 keeps MXs without CHUNKING reachable, and its limit is outbound, so it belongs on the send, per recipient, not on receiver coverage (meta review K04); DATA ends by content, so an unchecked body could smuggle a second transaction; an idle MX closes after 5 min; and in-circuit AES-GCM bounds what 2 h proves; the owner kept DATA's held body, "Leave it, capped (Recommended)", since the cap that bounds the proof bounds the memory too. With owner decision 1214's proof a part takes seconds, and the cap may rise on computers once the proof is measured on some (owner decision 1215; 14.5).

**D-SMTP-21 (proposed).** Z1 proves TLS 1.2's server Finished in-circuit, so no 1.2 key is disclosed (14.5). *Why:* the server write key would open every MX reply, some of which echo recipients.

**D-SMTP-22 (proposed).** 14.5's relation also proves the MX's authenticated replies (post-TLS capabilities, envelope replies, the 354) under private server application keys (Z7-Z9). The key schedule is proven once, in the connection's first part, which publishes a perfectly hiding commitment to both directions' keys; every later part opens it (owner decision 433). Each part carries the client ciphertexts it opens and names the server records it covers and the replies they hold; no message record leaves the edge before verified parts cover every server record relayed before it and every reply the envelope is owed; state a scan carries across records travels in a perfectly hiding commitment; a verified part is never replaced; and BDAT's body streams unopened under the relation's count bound; `smtpproof/SPEC.md` freezes it. *Why:* a malicious sidecar's control flow is no evidence of the MX's grammar (RFC 3030 §2, RFC 3207 §4.2); an implicit server range fails an honest part when a record arrives during proving; a part that verifies before its records are sent lets the sidecar pace commands for an MX without PIPELINING and keeps message bodies out of edge memory; and proving the key schedule in every part cost three times what the gate allows and pushed every circuit past one domain, where a commitment uniform whatever it holds gives the edge nothing D-SMTP-21 withholds. With owner decision 1214's proof the commitments are SHA-256's, which hide as well as SHA-256 does, no longer perfectly.

**D-SMTP-23 (proposed).** DMARC and TLS-RPT aggregates are parsed within 14.8's bounds and counted once per (reporter, `report_id`), and the RUA check compares message counts with proven sends per recipient, not connections, as a §21 signal. *Why:* the counters live only in the XML or JSON, which header-only parsing skips, and one connection's message can count once per recipient (RFC 9990 §3.1.1.8).

**D-SMTP-24 (proposed).** On Community the outbox, sent copies, `or/` and `p/` live in the network's current store with its mailbox, which a device that does not hold it reaches through §11.11's cache and write queue: a desktop's internet-only away-send delivers its copy, `o/` and matching `or/` in one push, rebuilding on conflict (QD-1885, QD-1897), one that spends an I-8 decision waiting for the holder (§16.6's spend), and a prover host starts or takes over a phone's `o/` entry only once its `queued` `or/` record has committed at the holder; the edge path is unchanged (14.4, 14.5). *Why:* owner decision 816 keeps every repo in the network's own stores, off URnetwork's servers; 14.5's hand-off reads another host's progress in `or/`, which no cache shows while the holder is away, so a take-over from a cache would only send twice.

### 14.12 Open questions

**Q-SMTP-1.** [X7] How is the preamble made trustworthy, and what ships before a sound proof? **Decided by owner 2026-11-03 (owner decisions 35, 99):** nothing ships until 14.5's proofs pass D-SMTP-16's gate, with no external audit; burner email launches receive-only. **Decided by owner 2026-11-04 (owner decision 125):** always fund a DATA circuit, built beside BDAT and part of the gate (D-SMTP-20). DATA proves at most the host's `smtp_data_proof_bytes` in 2 h, so larger mail to an MX without CHUNKING gets a DSN, and both modes prove the MX's replies (D-SMTP-22). *Residual:* none.

**Q-SMTP-2.** What is the quota unit, given connects (PLAN.md:89) and emails/day (PLAN.md:356)? **Decided by owner 2026-11-03 (owner decision 30):** (a), outbound connections per day, with per-connection caps and a recipient cross-check, which D-SMTP-14 makes a daily cap (14.7). *Residual:* none.

**Q-SMTP-3.** Does any abuse report halt a network for a day on every tier (PLAN.md:91)? **Decided by owner 2026-11-03 (owner decision 37):** (d), tiered, domain-scoped halts (14.8). *Residual:* none.

**Q-SMTP-4.** [X7 residual] What happens to an unauthenticated MX (TL4)? **Decided by owner 2026-11-03 (owner decision 38):** (a), refused with a DSN unless the user allows the domain (14.4). *Residual:* none.

**Q-SMTP-5.** [X7 residual] Who holds DKIM keys? **Decided by owner 2026-11-03 (owner decision 36):** (a), each sending sidecar, under an opaque selector, at most 64, revealing how many devices send (§2.8 smtp-6). *Residual:* none.

**Q-SMTP-6.** Cross-cutting (§19.5, §21.5). Which IPv4 addresses send, under which PTR names? **Decided by owner 2026-11-04 (owner decision 124):** (a), the shared lb addresses, PTR names under bringyour.com, HELO = PTR, and no IP pools or per-IP warm-up (14.6). A listed address leaves the sending set but stays in ingress, with nothing to drain to; a listing that also hits api and connect ingress is an accepted risk (14.15). *Residual:* none.

**Q-SMTP-7.** Cross-cutting (§15, §21). What happens to an attributed report's raw bytes? **Decided by owner 2026-11-03 (owner decision 78):** (b), sealed unparsed to the network mail key for 30 days; URnetwork keeps only attribution fields (14.8). *Residual:* none.

### 14.13 Departures from PLAN.md

- **PLAN.md:90, :94.** The "first N bytes" proof is unsound as written; outbound mail waits for 14.5's BDAT and DATA proofs, which also prove the MX's replies (owner decisions 35, 99, 125; Q-SMTP-1). The "routing path" becomes the edge's trace (sending IP, HELO, MX, time).
- **PLAN.md:97.** DMARC aggregates carry neither Message-ID nor path, so joins use header_from, DKIM d= and IP; Message-ID and X-UR-Ref serve ARF (Q-SMTP-1).
- **PLAN.md:91.** A complaint halts its burner label, networks halt by 14.8's tiered ladder, and attribution is by DKIM, not Message-ID alone (owner decision 37; Q-SMTP-3).
- **PLAN.md:13.** The engine is a child package and the prover a nested module (owner decision 104; Q-REPO-5).

### 14.14 Interfaces

- **Provides:** `SmtpSender.Send`, `SmtpSender.Check` and per-recipient-domain outcomes (14.5), and the outbox sender (§15); send reach receipts (§16.8); `ur/smtpedge` and its LAN splice to mxedge; the report host, attribution and halts (§21); 14.6's record rules (§12, §19).
- **Consumes:** §4.4 module layout; §5 keychain; §6 streams, push, Service mode; §7.6 domains; §7.10 removal; §8 `mail_send`, consent; §9 Find; §10 drop keys in GenRotate (the network mail key, D-KEYS-17); §11.11's cache and write queue (Community); §12 records, reverse zones; §15 handoff, header rules, outbox, forwarding, platform listener, mail key; §19 hosts, addresses, W7, W11; §20 tiers, leases; §21 standing, `ScreenName`, breakers; §22 corpus.
- **Subprotocol messages** (service 0x16, §6.11): `SmtpPreamble` and `SmtpPreambleResult`, frames on the stream to smtpedge (14.5); `SmtpOutcome` (0x1603), a NO_REPLY envelope to the ticket's listener, which the edge accepts from the connection's dialer once a send, from the connection's start until 15 min after its end, and then drops (owner decision 640): `{bytes send_id = 1; uint32 tls_level = 2; uint32 mode = 3; repeated uint32 reply_codes = 4; uint32 dsn_count = 5; uint32 hard_bounce_count = 6; bool downgrade_refused = 7;}`, self-report only (14.8); `SmtpProof`/`SmtpProofResult` and `SmtpHandshake`/`SmtpHandshakeResult` (records on the stream to smtpedge, 14.5; the key part, envelope groups, header and DATA records; M9); the outcome's NO_REPLY send reaches the edge with no Hello (§6.4, owner decision 624); `SmtpStatus` (0x1604, in `PushHint.hint` on topic `mail`): `{uint32 kind = 1; uint32 retry_after_ms = 2;}`, 1 HALTED, 2 QUOTA, 3 CLEAR, 0 a protocol error, with no label, since a client reads a halt's scope from `GET /smtp/status`; smtpedge's halt job hints the clients with a send in the last 24 h, off the path, and a client that misses it gets HALTED at its next preamble.
- **API routes** (sidecar/api/sidecar.yml; server/api/route_authz.go classifies the Client routes sidecar, on §7.4's `strict_exp` allowlist): `POST /smtp/dkim-keys` (Client with `mail_send`, on Community, which has no projection, any client of the network; network and burner selectors); `GET /smtp/status` (Client; quota, halt); `GET /smtp/reports?since=` (Client with §8 read on the repo that holds the network mail key, the audience its sealed copies are sealed to; fields, sealed copies; on Community any client of the network, fields only, owner decision 816); `POST /smtp/appeal` (admin scope, never a client token, so the allowlist still refuses it).
- **Tables** (smtpedge, and from M5 `mxedge-platform`'s intake for `smtp_complaint` and `smtp_dmarc_daily`, which MG5 creates, the rest in MG9 (§19.7); migrations ≥926): `smtp_send` (daily partitions, PK (send_day, send_id), dropped after 30 days), `smtp_complaint` (13 months, with `sealed_report`, cleared at 30 days; an aggregate's sealed copy rides a row of type `rua` or `tlsrpt`, 14.8), `smtp_halt` (13 months), `smtp_dkim_key` (deleted 30 days after its selector leaves DNS), `smtp_dmarc_daily` (13 months; per network, day, reporter, header_from and `report_id`, so each report counts once); `smtp_dmarc_source` (60 days; for a custom domain under Manage for me, per network, domain, day, reporter and source /24 or /48: its count, its DMARC, DKIM and SPF results and the reporter's override reason; §15.9.1); Redis `{smq_<networkId>}`.
- **Services and config:** `server/cli/smtpedge`; `config/<env>/smtpedge.yml` (sending addresses with their HELO names and fwmarks, loop allowlist, report parser bounds, and the limits of a proof and its check); vault X-UR-Ref keys; `pro.yml` keys and `sidecar_abuse:`; taskworker jobs for reconciliation, retention, sealed reports and key expiry.
- **Assumptions about other sections:** on Community (owner decision 816), §8.10's gates pass `mail_send` and the DKIM key route for any client of the network, as for a network without a config repo, §11.11's write queue keeps a device's `o/`, sent-copy and `or/` writes in order until the holder takes them, and §15.4 names the one device that sends without a store indexer; §12 runs 14.6's PSL steps, serves the reverse zones and custom domains’ `ur._domainkey` delegations, and writes a burner label's explicit MX and addresses with its first selector, removing them with its last (D-DNS-11); §19 W11 publishes the HELO names' A records; §21.5's breakers pull a listed address from the sending set; §2.8's smtp-2 lists the id of the key set the sidecar proves under, a proof per part (the key part, one per envelope group, one per header record and, in DATA mode, one per body record), each with its reply count and, once, the header block's record count, the key and scan-state commitments the sidecar publishes, and smtp-7 what the key set path on ur.io sees of a prover host's fetch, which stays off until that row has landed (owner decision 253), `helo_name`, the length and timing of every client and server record, and no key that opens application data (D-SMTP-21, D-SMTP-22), and smtp-5 the aggregate parser (D-SMTP-23); §22 runs FS-31's scripted MXs (no PIPELINING and a late NewSessionTicket included), padded and KeyUpdate BDAT body records, a mutated witness for each of E1-E3 and Z1-Z9, the X-UR-Ref replay, FS-39's report-intake cases at M5-out, halt scoping, and network A failing DMARC as B's burners too.

### 14.15 Risks

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| The BDAT or DATA proofs miss D-SMTP-16's bar, or unaudited circuits are unsound (owner decisions 99, 125) | High | High | Started in M0; `SPEC.md`, non-author analysts, §22's corpus, the RUA check; one key part and unit-sized parts (D-SMTP-22); disclosed as unaudited (owner decision 119); burner email launches receive-only (owner decisions 9, 35) |
| A message above 102,400 octets to an MX without CHUNKING gets a DSN on any device, and a smaller one is slow on a weak uplink: the proof is about 240 octets for each octet of the body | Medium | Medium | one-record parts, each proving within 2 min; the cap reaches only the non-CHUNKING tail the M7 census sizes; `Check` and the `too_large` outcome name the size, the cap and the domain at composition or before MAIL (14.5); retries; the plain sentence above about 100 KB on a phone or in a browser (owner decision 1215); a designated-verifier prover (Later) |
| One step of the new proof's security argument isn't covered by published work (owner decision 1214), and someone forges proof parts | Low, by inference | Medium | Only abuse control rests on a proof; tests that forge every part the argument names; an outside review of that step, alongside; caps, halts and report joins still stop a sender (14.7, 14.8) |
| The new proof makes the edge work for seconds of a core a send, which a sender could turn against it | Medium | Medium | the exact size known and charged before the first octet; a process of its own for checking; the send gate and halts |
| Sybil free networks send their caps | High | High | Send gate, breaker, halts |
| A mail listing of a shared lb address also blocks api and connect ingress there; with no separate IP pool to drain to and no warm-up (owner decision 124), enough listings degrade sending and the shared ingress together (accepted) | Medium | High | The listed address leaves the sending set (14.6); per-domain and per-network reputation; halts; §21.5's breakers; delisting |
| HE refuses port 25 or reverse delegation | Unknown | Critical | Ask in M0 |
| The proof's argument has a gap, and someone forges proof parts (owner decision 1214: one step isn't covered by published work, and an outside review runs alongside) | Low | Medium | Only abuse control rests on a proof: a forged one could hide where spam comes from, and exposes no mail; there is no setup, so no secret whose holder could forge; caps, the send gate, report joins and halts (14.7, 14.8) still stop a sender; a new proof version replaces the old one with a release |
| MXs without a covered TLS version or suite get no outbound mail | Medium | Medium | Census, DSN |
| A phone's app is put away, or a page closed, before its mail is sent, and no other device of the member's sends | High | Low | The app says to keep it open; the send starts again when it is next open; `queued`'s copy names who sends it (§18.5) |
| On Community an entry that another device sends waits while the holder of the network's store is away, and without a store indexer only the receiver's device and the devices paired with it send; in a downgrade's or lapse's grace all internet mail waits until the mail repos move or the network pays (owner decision 816) | Medium | Medium | A store indexer that proves sends at once; `queued`'s copy; D-SMTP-24's hand-off sends nothing twice from a cache |
| A refused or mixed RCPT ends the connection before data, so the resend costs a second unit | Medium | Low | Resends go only to accepted recipients; Z8 keeps the proven envelope exact |
| Weak signals: bounces after the envelope are self-reported, hiding some list-washing; Postmaster Tools or Yahoo CFL ignore subdomains | High | Medium | Self-reports; connections ending before the message part bound envelope refusals (Z8); IP-based loops, RUA; test first |
| A compelled edge reads TL4-override mail | Low | High | Off by default; pins; label (§2.8 EX4) |
| After the PSL switch, a receiver on an old PSL copy aligns one network's selector with another's From | Low | High | 14.6's test gate (D-SMTP-5) |

### 14.16 Phasing

- **Before M9:** the report host with header-only and aggregate parsing (M5), whose M5-out waits on FS-39's report-intake cases, with S7's SNI-less abuse@`<root>` case run at M5 (§22.17, §23.6); the outbound probe (M7).
- **v0 (M9; owner decisions 35, 99, 124, 125):** the relay with edge-driven pre-TLS; TL1-TL3, TL4 refusal and pins; TLS 1.2 and 1.3 circuits in BDAT and DATA modes, proving the MX's replies (D-SMTP-22), past D-SMTP-16, by VOLE-in-the-head everywhere, phones and browsers included, which is built first (owner decision 1214); the LAN splice; per-sidecar DKIM, strict DMARC; the shared lb addresses with bringyour.com PTR and HELO names, none sending before its FCrDNS holds; quotas, send gate, breaker, record cuts; header-only reports, reconciliation, halts; the outbox, with §15's replies and forwarding; the send check and per-recipient-domain outcomes (14.5); on Community, the outbox, sent copies and send watch in the current store, with D-SMTP-24's hand-off at the holder (owner decision 816). Blocked by D-SMTP-16, HE, C9 (M5), §12 and §15, and on Community by M2's islands and M5's network store with its write queue (§11).
- **v1 (from M9)** includes custom domains on every plan (CO-130).
- **Later:** [a designated-verifier (VOLE) prover](DESIGN-DEFER.md#smtp-designated-verifier-prover) for a much smaller upload in DATA mode; proofs built on hashes and phones that prove, both Later until 2026-12-24, are in this release (owner decisions 1197, 1214); [the PSL cut-over](DESIGN-DEFER.md#dns-psl-listing) (14.6); [DKIM2](DESIGN-DEFER.md#smtp-dkim2); [sealed report copies for Community networks](DESIGN-DEFER.md#smtp-community-sealed-reports) (owner decision 816).
- **Deferred:** DESIGN-DEFER.md holds an entry for each Later item, linked above, and for [this section's v1 set](DESIGN-DEFER.md#smtp-v1) (owner decision 587).

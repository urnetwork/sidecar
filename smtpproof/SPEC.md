# smtpproof: what the outbound-mail proofs prove

*Draft 4, 2026-12-25; draft 3 was 2026-11-19. Draft 4 changes how the relation is proven and nothing of what is proven (owner decisions 1214 and 1215): VOLE-in-the-head with QuickSilver over F2 takes the place of Groth16 over BN254, and hash commitments that of Pedersen commitments. So there is no key set, no ceremony and no shape to fill, and a part is as long as what it opens. Z1 to Z9 and E1 to E3 stand as draft 3 stated them, and draft 3's structure with them (owner decisions 433 and 434): the key schedule is proven once a connection, in a key part that publishes a hiding commitment C to both directions' keys, and every later part opens C; the envelope goes in groups; and a scan carries its state from one record to the next in a hiding commitment, the carry. Not frozen: this specification freezes first and its bytes after it (DESIGN.md §22.10, D-PHASE-7), each on its tests, vectors and checks alone. Reviews run alongside and hold neither a freeze nor a release (owner decisions 1195 and 1196); section 14 lists them, and none is done. `testdata/vectors/` and `testdata/reference/` hold the bytes that would freeze (5.1, 10.3), and `testdata/mutations/table.md` the evidence that each check does work no other does (section 8).*

This document states the relation behind X7: what a sending sidecar proves to `smtpedge`, against which public values, and why that is sound against a malicious sidecar and zero knowledge against a malicious edge. It is the document D-SMTP-16 names. DESIGN.md §14.4, §14.5 and §14.9 are the source, with DESIGN-DETAILS.md section 3 for what they cite of it; where this draft and DESIGN.md disagree, DESIGN.md wins and the disagreement is a bug here, and none is known at this draft. Section 13 lists every reading taken where neither was explicit, and section 14 what is still open.

The code beside this file follows it. Section 12 says which parts of it exist.

## 1. The claim

Owner directive X7: TLS runs end to end from the sidecar to the destination MX, so the edge sees ciphertext plus a small declared preamble. Abuse control needs those declared values to be true, and a sidecar is not trusted to declare them. So:

**Soundness.** Let `smtpedge` and the MX be honest, and the sending sidecar be malicious. If the edge forwards records under this protocol, then except with negligible probability the MX's SMTP state machine sees, on that connection, at most one transaction, and any message the MX accepts in it has:

- an envelope sender in the network's envelope domain, and exactly `recipient_count` recipients, all at `recipient_domain`;
- exactly `message_byte_count` octets;
- a header block holding, once each, a From in `header_from_domain`, the declared Message-ID, the issued X-UR-Ref and Feedback-ID, and a DKIM-Signature with the declared `d=` and `s=` covering them.

**Reach.** A colluding MX gets only its own mail. The edge resolves and dials the MX for `recipient_domain` itself (E2), so a colluder can make any statement true about a connection that reaches only the colluder.

**Zero knowledge.** Let the sidecar be honest and the edge be malicious. Beyond the public inputs of section 5, the edge learns nothing about the keys, the plaintext of any client or server application record, or the recipients. This holds against an edge of bounded computation, in the random oracle model (section 10).

Both claims are draft 3's but for two words of the second: there is no setup that an edge could have run, and the claim is computational where draft 3's was perfect. The public inputs include the commitments the sidecar publishes, C and the carries, which say nothing without their blinds (10.2, K1); and soundness rests on SHA-256 for them too, and on no elliptic curve (9.1).

What is deliberately **not** proved:

- The body. BDAT's body streams unopened; DATA's is scanned only for its framing.
- That the DKIM signature verifies. A sidecar that signs badly fails DMARC at the receiver, which costs only itself.
- That the MX is the right MX. That is the sidecar's job as TLS client, at TL1-TL3 (§14.4). It is why E2 needs no PKIX check: the proofs protect the edge from the sidecar, and TL1-TL3 protect the sidecar from the edge.
- Anything about the edge's honesty. A compelled edge can drop, delay or misreport, and can read TL4-override mail (§2.8 EX4).

## 2. Parties

| Party | Holds | Trusted for |
|---|---|---|
| Sidecar (prover) | Its own TLS client state: HS, MS, every application key and IV, all plaintext; the blinds of C and of each carry | Nothing, for soundness |
| smtpedge (verifier) | The TCP connection to the MX, every relayed byte, the preamble and issued values, the proof versions its build knows (10.3); per connection, C and the latest carry | Nothing, for zero knowledge |
| MX | Its TLS and SMTP state | Assumed honest for soundness, and to follow RFC 5321, 3030, 3207, 2920 and 8446 or 5246 in the respects listed in 9.1. Assumed colluding only for Reach |

The edge sits on the TCP path. It relays the sidecar's bytes to the MX and the MX's bytes to the sidecar, and it alone decides which client records reach the MX. The sidecar is not on the path between edge and MX, which is ORIGO's no-MITM assumption (§14.4).

## 3. Notation

- `‖` is concatenation. `SHA-256`, `HMAC`, `HKDF-Expand-Label` and `Transcript-Hash` are as in RFC 8446. `PRF` is RFC 5246 §5 with SHA-256.
- `seq` is the TLS sequence number of a record in its direction, under its traffic key.
- Client application records in 1.3 begin at `seq` 0. In 1.2 the client's Finished takes `seq` 0, so they begin at 1.
- `CRLF` is octets 0D 0A. A **bare** CR is a CR not followed by LF; a bare LF is an LF not preceded by CR.
- `helo_name`, `x_ur_ref` and `feedback_id` are the issued values of `SmtpPreambleResult`.
- `envelope_domain` is `b.<net>.<root>`, or `b.<domain>` for a header From in a Team custom domain that is strict: a verified domain at or under which the ticket's network maps an active strict-mode MX host (§14.6, §12.8 step 4; owner decision 655). The edge derives it from the ticket's network alone, its gate facts taking the network's strict domains from those rows, and never takes it from the sidecar, which reads the same set from `GET /mail/status`'s `strict_domains` (§15.15) and compares the edge's result, section 5's issued value, with its own MAIL FROM's.
- `f` is the first client application record's `seq`: 0 in 1.3, 1 in 1.2. `R` is `recipient_count`, and `k` is `header_record_count`, the client records the header block takes.
- A **bit** is an element of F2, and a circuit's wires are bits (10.1). `Com(kind, blind, value)` is 10.2's hash commitment. `C` is the key commitment, and a **carry** is a commitment to a scan's state between two records (7, Z5 and Z6).
- A **witness bit** is what a part's proof is paid in: about two octets each (11).

## 4. The wire shape an honest sidecar produces

The relation is simple because the sidecar's own client produces one normal form, and anything else is unprovable and fails before any effect. An MX sees ordinary SMTP. This section fixes the shape; section 7 states the checks over it.

### 4.1 The TLS client

The prover runs `tlsClient` (`tls_client.go`), the sidecar's own TLS client. It exists for three reasons no stock client serves:

1. Go's `crypto/tls` exports TLS 1.2's master secret through `KeyLogWriter` but never TLS 1.3's HS (§14.3), and HS is Z1's witness.
2. A proof must cover a record's ciphertext before the record is sent, so sealing and sending are separate steps.
3. Z3 needs exact control of record boundaries and of what is never sent: padding, KeyUpdate, early data.

It offers:

- TLS 1.3 with `TLS_CHACHA20_POLY1305_SHA256` and `TLS_AES_128_GCM_SHA256`; TLS 1.2 with `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` and `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`. These are E1's suites and no others. `ProverSettings.SuiteOrder`'s default offers TLS 1.3's AES-128-GCM first, then ChaCha20, then the two of TLS 1.2: an octet costs 66 witness bits of AES keystream against ChaCha20's 156 (11.2), so an MX that follows the client's preference takes the shorter proof (reading 35).
- SNI = the MX host.
- No `pre_shared_key`, `early_data`, `session_ticket` or `psk_key_exchange_modes`. Omitting the last is deliberate: RFC 8446 §4.2.9 lets a server skip tickets a client cannot use, so compliant MXs send no NewSessionTicket, and a ticket is pure proving cost. Z7 still handles one.
- An empty legacy session id, so no compatibility mode and no resumption. A CertificateRequest is answered with an empty Certificate.

It verifies CertificateVerify and Finished itself and hands the chain to an injected `VerifyPeer` for TL1-TL3. A nil `VerifyPeer` fails closed.

### 4.2 Records

Each opened client record holds exactly one of these contents, and 1.3 appends the inner type octet 17 with no padding:

| Content | Literal form |
|---|---|
| EHLO | `EHLO ` helo_name CRLF |
| MAIL | `MAIL FROM:<` local `@` envelope_domain `>` CRLF, or `> REQUIRETLS` CRLF when the REQUIRETLS flag is set |
| RCPT | `RCPT TO:<` local `@` recipient_domain `>` CRLF |
| BDAT | `BDAT ` decimal(n) ` LAST` CRLF |
| DATA | `DATA` CRLF |
| Header record | One of the 1 to `HeaderRecordMaxCount` (16) records the header block is cut into by its length alone (4.3), the block in section 7's Z5 form, with nothing after its final CRLF CRLF |
| Body record (DATA) | One of the records the dot-stuffed body is cut into by length, `DataRecordByteCount` (8 KiB) octets each, the last shorter and ending CRLF (reading 3) |
| End mark (DATA) | `.` CRLF |
| QUIT | `QUIT` CRLF |

`local` is 1 to 64 octets of `A-Z a-z 0-9` and ``# $ & ' * + - / = ? ^ _ ` { | } ~ .``. That is RFC 5321's Dot-string with `%` and `!` removed, and with no leading, trailing or doubled dot enforced only by the sidecar, not the relation. No `@`, `<`, `>`, `,`, `:`, CR, LF or SP can occur, so a path holds one address at one domain. Quoted local parts, source routes and non-ASCII addresses are not expressible, and such a recipient gets a DSN.

Because one record holds one command and Z3 fixes its length, **every offset in a command is a function of public record lengths**. This is what keeps grammar out of the circuit: section 5's position templates are computed from public values by the edge, and the circuit only compares. A header or body record's length is a function of public values too: the header block's cut is a function of its length (4.3), and a body record holds 8 KiB, the last what is left, so a cut says nothing the edge does not already see.

### 4.3 The connection

A send is a run of parts, each one proof, as DESIGN.md §14.5 draws it (DESIGN-DETAILS 3.2.1):

```text
sidecar                                   smtpedge                              MX
 |--SmtpPreamble, naming its proof version-->|--banner, EHLO, STARTTLS----------->|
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

| Part | Kind | Client records it opens | Server records it covers | Checks |
|---|---|---|---|---|
| 1 | key | EHLO | None (`server_record_count` 0) | Z1 (the derivation and C), Z2 Z3 Z4 |
| 2 | env | MAIL and the first group of RCPT | Through the EHLO reply: one reply | Z1 (the opening) Z2 Z3 Z4 Z7 Z8 Z9 |
| Later envelope parts | env | The next group of RCPT; in DATA mode the last group ends with DATA | The replies to the group before | Z1 Z2 Z3 Z4 Z7 Z8 |
| The first message part | msg | In BDAT mode BDAT's command, then header record 1; in BDAT mode with a one-record header block also QUIT, and `last` | The replies to the last group; in DATA mode the 354 | Z1 Z2 Z3 Z4 Z5 Z6 Z7 Z8 |
| Header parts | hdr | One later header record; in BDAT mode the last also QUIT, and `last` | None | Z1 Z2 Z3 Z5 Z6 |
| Body parts, DATA | body | One body record; the last also the end mark and QUIT, and `last` | None | Z1 Z2 Z3 Z6 |
| A part that opens no client record | env | None | One or more: a late ticket, or replies the part before could not hold | Z1 Z7 Z8 |

Z1 is proven once a connection. The key part derives both directions' keys and IVs from the handshake, always both, and publishes C, a hiding commitment to them (10.2); every later part proves that the keys it uses open C, which the gate supplies from the key part, and holds no key schedule (D-SMTP-22; owner decision 433). A body with no octet has no body record, and its last part opens only the end mark and QUIT.

**Roles by position.** A client record's role follows from its `seq` alone, so the edge assigns every template with no word from the prover but k (DESIGN-DETAILS 3.2.5; `recordRoleAt`, `partRoles`):

```text
f                  EHLO
f+1                MAIL
f+2 .. f+1+R       RCPT
f+2+R              BDAT n LAST in BDAT mode, DATA in DATA mode
f+3+R .. f+2+R+k   header records 1 .. k
BDAT   every record after header record k and before the last part's last_record is body, unopened;
       QUIT is at last_record
DATA   body records from f+3+R+k, one a part; the end mark and QUIT follow the last, in the last part
commands, which the MX answers: EHLO, MAIL, RCPT, DATA
message records, which E3 step 5 holds: BDAT's command, header records, body records, the end mark
```

A part's kind follows from what it opens (`partKindOf`): MAIL, RCPT or DATA, or no record at all, is env; header record 1 is msg, with BDAT's command before it in BDAT mode; a later header record is hdr; a body record, or an empty body's end mark, is body. A part opens records of one kind, at most one header or body record, and QUIT only on the last part of one of the three message kinds.

**The header block's cut.** The sender puts the whole header block in one record: 16,384 octets, the longest block (`HeaderBlockMaxByteCount`), are what a TLS record holds, and a part has no size to fit. So k is 1 in every send this prover makes, and there is no hdr part.

The gate takes more, and the relation proves more: any cut of 1 to `HeaderRecordMaxCount` (16) records in which every record but the last holds at least `HeaderRecordMinByteCount` (128) octets and the last at least `HeaderLastRecordMinByteCount` (4). The first bound is longer than the longest literal the scan looks for, the fixed signature's 99-octet prefix (Z5.5), so a literal can straddle one record boundary and never two. `headerCut` makes such a cut by length alone, for a host that would prove shorter parts, and the tests send through it.

**Envelope groups.** The sender sends the envelope's commands, MAIL, R × RCPT and in DATA mode DATA, in groups, waits for a group's replies, and proves them with the next group (DESIGN-DETAILS 3.2.4; owner decision 434). Within a group it pipelines where the post-TLS EHLO reply offers PIPELINING and otherwise sends command by command, still under the one part:

```text
group(commands left):   the next group: commands in order, at most PartRecordMaxCount (64), what a part may open,
                        and at most EnvelopeGroupMaxCount when that is set
```

So MAIL and 63 recipients go in the first group, and `RecipientMaxCount` (100) recipients take two. Group sizes are a function of public values alone, so the edge learns nothing from them it does not see (10.2, K3).

**The plan.** The prover plans the parts as the connection goes, since replies decide the next step (DESIGN-DETAILS 3.2.6; `prover_plan.go`): the key part after the handshake; part 2 after the EHLO reply, with the mode and group 1; an env part a group while commands remain. After the last group's replies it seals every message record in order, computes every scan state and draws every blind; the msg part covers those replies when the part stays under the limit of 10.4 with them, and otherwise env parts that open no client record cover them first. The msg, hdr and body parts follow, proven up to `ProveConcurrency` at once (1 by default), each submitted once every part before it was answered OK, its records going to the stream once its own answer is OK. A server record read after a part was built, such as a late ticket, is covered by an env part that opens no client record, submitted next. That part takes the next index and moves the count of covered records, both of which the statement of every later part holds (5.1), so the parts not yet submitted are proven again. A reply record that takes a part past the limit fits no part, and no MX's replies come near it: the prover ends the connection before any message record with `EnvelopeRetry`, and the sender retries once a command a group (DESIGN-DETAILS 3.5).

## 5. Public inputs

Each is a value the edge already holds or computes, or one the prover publishes whose form the gate checks. From the prover come `records`, which the stream must then repeat (E3); the disclosed SHTS, which is used only after E2 checks it; C and each carry, which the gate holds to 10.2's form and which say nothing of what they commit to (K1); and `reply_count` and `header_record_count`, which the gate bounds (E3, steps 8 and 9) and the relation fixes (Z8, Z5). A later part's statement takes C and the carry it opens from the gate's state, never from the part (E3, step 12).

**Session.** TLS version and suite, the send's id, the proof version its preamble names (`proof_key_set`), then Z1's handshake inputs, computed by the edge over the bytes it relayed:

```text
1.3  H_shts = SHA-256(SHTS)
     H_sh   = Transcript-Hash(ClientHello .. ServerHello)      a HelloRetryRequest included (RFC 8446 §4.4.1)
     H_sf   = Transcript-Hash(ClientHello .. server Finished)  the flight as E2 opened it
1.2  r_c, r_s   the hello randoms
     S_ckx      the SHA-256 state (chaining value, unhashed tail, length) after ClientHello .. ClientKeyExchange
     SF         the server Finished record as relayed: explicit nonce and ciphertext
```

**Preamble and issued values.** `recipient_domain`, `recipient_count`, `message_id`, `header_from_domain`, `dkim_selector`, `message_byte_count`, `flags`, `helo_name`, `x_ur_ref`, `feedback_id`, `envelope_domain`. The edge names its `envelope_domain` in `SmtpPreambleResult.envelope_domain` (QD-1154), and the sidecar resets the stream before any client record where it differs from its own MAIL FROM's, so a send whose strict set the edge has not loaded yet is held rather than cut (§14.7); the sidecar never sends at the edge's value, and the statement takes the edge's either way.

**Part.** `index`, `mode`, `first_record`, `last_record`, `server_record_count`, `last`, `reply_count`, and k as the part that opens header record 1 named it; `records`, the ciphertext of each client record the part opens; the server records it covers, as the edge relayed them, from the previous part's `server_record_count` on.

**Commitments.** `KeyCommitment`, C: the key part's own `key_commitment`, and for every later part the C the gate kept from it. `CarryIn`, on a hdr or body part: the carry the gate kept, the latest a part published, or 10.2's start constant wherever a scan starts, before the body's first record and after the header block's last. `CarryOut`, on a msg, hdr or body part: the part's own `carry`, of the state it leaves; an empty body's last part, which opens no body record, leaves the state as it was, so its `CarryOut` is its `CarryIn`.

**Position templates.** These are not new information: they are a fixed function of the values above, and the edge computes them itself. For each opened client byte position the template gives one of:

- `lit(b)`: the plaintext octet is b;
- `local`: the octet is in section 4.2's `local` set;
- `free`: no constraint at this position.

For example the template of a 40-octet MAIL record is `lit("MAIL FROM:<")`, then `local` up to the suffix, then `lit("@" envelope_domain ">" CRLF)`, which fixes the length of `local` from the record's length. A template whose `local` run falls outside 1 to 64 octets has no satisfying plaintext, and the edge refuses the part without verifying it.

The statement a circuit proves is these values as canonical octets (5.1). Encoding is frozen with the bytes at M9's exit.

### 5.1 The statement as octets

`encodePartStatement` (`part_statement.go`) writes a statement as one string of octets, which is what the proof's first challenge takes in whole, and what the process that checks a part decodes to build the same circuit. Each statement has one encoding, and the decoder takes that and nothing else: it bounds every length, lets nothing trail, encodes what it read again and compares, and does not panic on any input. The edge computes every field from section 5's values, so nothing in a statement comes from the prover but the records it opens, the send's id, C in the key part and the part's own carry.

Big endian. A *string* is a 1-octet length and its octets; *bytes* a 2-octet length and its octets.

| In order | Octets |
|---|---|
| format | 1, value 1 |
| TLS version, cipher suite | 2, 2 |
| the send's id | string, 1 to 64 octets |
| under 1.3: H_shts, H_sh, H_sf | 32 each |
| under 1.2: r_c, r_s | 32 each |
| under 1.2: S_ckx | its chaining value, 8 words of 4; its tail, a string; its length, 8 |
| under 1.2: SF | bytes |
| the preamble | recipient count 4, message octet count 8, flags 4; then as strings recipient domain, Message-ID, header From domain, DKIM selector, HELO name, X-UR-Ref, Feedback-ID, envelope domain |
| the local part's longest | 2, equal to the verifier's own setting |
| C | string of 32 |
| the part | index 4, mode 4, first record 8, last record 8, last 1, server records covered before it 8 and with it 8, reply count 4, replies proven before it 4, k 4 |
| the carry in, the carry out | a string each, of 32 or empty |
| the client records it opens | their count, 2; then each: `seq` 8, the record as on the wire, bytes |
| the server records it covers | the same |

What a length or a position fixes, the templates, the counters, which octets are content, is computed from these octets by the circuit's own code before any gate, on both sides (10.4). A public value enters a circuit as a constant, and the proof binds it twice: in the first challenge, with the statement, and in the last, with the digest of the circuit's calls.

Changing any octet of a statement changes the claim, so a proof of one statement is refused for every other (`TestPartProofsVerifyFromTheStatementBytes`).

The vectors, recomputed on every run:

- `testdata/vectors/connection-*.json` are nine honest connections, fixed once, each with every part's witness: six over both versions, both 1.3 suites and both modes (`tls13-aes-bdat` and its five siblings), and three BDAT connections, one a leg, whose envelope goes a command a group and whose header block takes two records (`*-groups-bdat`), so that every one of the fifteen circuits and every public flag has a part in some vector (`TestSpecVectorsCoverEveryCircuit`). Each witness holds the session's keys, C's blind, and for a scan part the state its carry in opens to with that carry's blind and its carry out's blind.
- `testdata/vectors/statements.json` gives for each of their parts the circuit's name, the count of its witness bits and constraints, the length and the SHA-256 of its statement's octets, its `reply_count` and k, C and each carry in hex as on the wire, and the template of each command record it opens, a run of local octets written `⟨local×n⟩` (`TestSpecVectorsReproduce`). Every part satisfies the relation over its witness, so C is the commitment of its keys under its blind and each carry that of its state; every later part's C is the key part's, and every carry in is the carry the scan part before it published or the start constant. `TestSpecVectorsCoverEveryCircuit` holds the vectors to having a part of each circuit.
- `testdata/reference/*.statement` hold one statement for each circuit, whose calls the proof version covers (10.3). The proof's own bytes are fixed by `zk/vole`'s vectors.

## 6. Checks at the edge

`edgeSession` runs E1-E3. They are ordinary code, not circuit: each fails closed, and each failure before the first forwarded application record is a refusal, not a record cut, unless 14.7 says otherwise.

**The proof version, before anything.** The preamble's `proof_key_set` names the proof version every part of the connection is proven under (10.3). A verifier that does not hold that version answers `ErrSmtpProofKeySet` (`HoldsKeySet`), which the engine sends as KEYS before it dials an MX or debits anything; a session verifies every part under the version its preamble named, for its whole life.

**The preamble, before E1.** A template is a literal and the circuit proves a record equals it, so a declared value holding `>` or CRLF would have the proof vouch for a command of the sidecar's own: `recipient_domain` set to `a.example>` CRLF `RCPT TO:<victim@other.example` would make a second recipient at another domain part of the template. So a session refuses, and the prover too before it dials, any preamble in which:

- `recipient_count` is 0, or more than `RecipientMaxCount` (100, §20.4's largest). BDAT with no RCPT draws a refusal, an MX that then reads the chunk as commands runs the unopened body, and the first message part would be satisfiable with the EHLO and MAIL replies alone (9.6). This is also why `partRoles` refuses it, so no statement of that count has a satisfying witness;
- `recipient_domain`, `header_from_domain`, `dkim_selector`, `envelope_domain` or `helo_name` is not RFC 5321's Domain: labels of 1 to 63 octets of letters, digits and hyphens, no hyphen at either end, 255 octets in all;
- `message_id` is not one `@` between two non-empty runs of section 4.2's `local` set;
- `x_ur_ref` or `feedback_id` is not in its exact form: X-UR-Ref is `1.` then the lowercase unpadded base32 of 21 octets, 36 characters, and Feedback-ID is `n` or `b`, `:`, `c`, `p` or `t`, `:`, the lowercase unpadded base32 of the 16-octet report token, `:urnetwork`, 40 characters (§14.6; plan-SMTP-small-readings #3 and #4). Each has one spelling: base32's unused low bits are zero. The edge issues both, so this is a check on itself, and their fixed lengths are what let the sidecar declare the octet count before the mode is known (plan-SMTP-preamble-byte-count).

**E1, handshake shape.** Over the relayed handshake:

- The client's first bytes are a ClientHello in a record of type 22. Its extensions hold no `pre_shared_key`, `early_data` or `session_ticket`, and none repeats. Its session id is empty, and its `server_name` holds exactly one name, the MX host, so no MX can read it as naming another.
- The ServerHello selects 1.3 with `AES_128_GCM_SHA256` or `CHACHA20_POLY1305_SHA256` and no `pre_shared_key`, or 1.2 with one of section 4.1's two suites and no `session_ticket`.
- After a HelloRetryRequest a 1.3 server may send a dummy change_cipher_spec, which reaches the edge ahead of the second ClientHello and is dropped there.
- 1.3: after the ClientHello the client sends at most one change_cipher_spec, then exactly one record of type 23, whose length is that of the client's Finished under the suite, plus an empty Certificate's 8 octets when the flight held a CertificateRequest. Nothing else passes before the key part verifies. This is what makes "no early data" hold for the client's second flight too.
- 1.2: the flight is exactly ServerHello, Certificate, ServerKeyExchange, optional CertificateRequest, ServerHelloDone; then optional empty Certificate, ClientKeyExchange, change_cipher_spec, one Finished record; then the server's change_cipher_spec and Finished record. Any other shape fails, because S_ckx and SF depend on it.
- Once application data starts, each client record's outer type is application_data and its version 0303. In 1.2 a server record of type handshake is refused too: no renegotiation.

**E2, the server's signature.**

- The edge dialed the MX it resolved (§14.4).
- 1.3: the disclosed SHTS is exactly 32 octets. HMAC zero-pads a short key, so a longer one could open the same flight. From it the edge derives the server handshake key and IV, opens the server's flight, checks CertificateVerify over `Transcript-Hash(ClientHello .. Certificate)` under the leaf key, and checks Finished under `HKDF-Expand-Label(SHTS, "finished", "", 32)`. Only then does it compute H_shts and H_sf.
- 1.2: it checks ServerKeyExchange's signature, in clear, over `r_c ‖ r_s ‖ params`.
- Accepted signature schemes are those the client offers, and SHA-1 is never accepted.
- The edge then forgets SHTS. D-SMTP-10 forbids storing it.

**E3, the record gate.** The gate is a state machine under one lock, so that "relayed before it" has a single meaning. It keeps, for the connection: C; the verified parts; the next client record a part must start at, f at first; the server records covered; the replies proven and the commands opened; the mode; k; the carry; and `commits`, the count of parts landed. For each client record, in stream order:

1. Its `seq` is the next expected. A record arriving early is held, within a bound; past the bound the connection ends.
2. Some verified part covers `seq`, or the record is held.
3. An opened record must equal the ciphertext the part proved, byte for byte. Unequal is a record cut.
4. In BDAT, a record between header record k and the final QUIT is body. The edge adds `len - 17` (1.3) or `len - 24` (1.2) to its count of chunk octets, and a record taking the count past `message_byte_count` is a record cut.
5. A **message record** (BDAT's command and chunk, the header records, DATA's body records and end mark) is held until verified parts cover every server record relayed before it. Holding is not a cut.
6. After the final QUIT no client record is forwarded. A later one, such as close_notify, ends the connection and is not a cut.

A 1.2 server record whose explicit nonce the server's Finished or an earlier record had is refused as it arrives, and is not a cut: under GCM a server never uses one twice, and the record would open again in another reply's place, since Z2 takes its nonce from it and no part reads its tag.

**The parts.** `VerifyPart` runs DESIGN-DETAILS 3.2.5's fences in this order. Each refusal ends the session (reading 20), and only step 13's is a cut:

1. The session has ended: refused. The MX has closed: the part is moot, and nothing more is done.
2. The handshake's inputs do not exist yet: refused.
3. `index` is the latest part's: an exact resend of that part, byte for byte, is a no-op, and any other part there is refused, so a verified part is never replaced (reading 32). `index` is not the next, or passes `PartMaxCount` (8,192): refused.
4. Part 1 opens exactly the record at f, with `mode` 0, no server record, no reply, no carry, no k and not `last`, and carries `key_commitment` in 10.2's form, 32 octets, and the send's id. No other part carries a key commitment, and every later part's statement holds the id of the key part.
5. The client range starts at the next record. A part opens no record, with `last_record` = `first_record` − 1 and not `last`, or the records `first_record` to `last_record` in strictly increasing `seq`, except that BDAT's last part carries QUIT alone at `last_record`, past the unopened body: at a `seq` the header block already holds, QUIT would stand in for that record and pass `BDAT 0 LAST` with no header block. At most `PartRecordMaxCount` (64) records. Each opened record holds at least its type octet in 1.3, and its outer type is application_data: that octet is public, and the circuit sees only ciphertext, so the gate checks it before verifying (reading 26). After a part with `last`, only parts that open no record.
6. The server range: `server_record_count` never falls and never passes what was relayed, and a part that opens no client record covers at least one more server record.
7. Part 2 names BDAT or DATA, and every later part repeats it.
8. The roles of the records it opens, from their positions, and the part's kind (4.3). k is on the part that opens header record 1, from 1 to `HeaderRecordMaxCount` (16), and on no other.
9. Replies. Part 2's `reply_count` is 1, it covers at least one server record, and it opens MAIL. A later part's is at most the commands earlier parts opened that are not yet answered, and 0 if it covers no new server record. The part that opens the first message record, BDAT's command or in DATA mode header record 1, brings the replies proven to exactly 2 + R, or 3 + R in DATA mode: the EHLO reply, MAIL's, R RCPT replies and DATA's 354.
10. Lengths: every opened command has a template at its length (reading 23); every header record but the last holds at least `HeaderRecordMinByteCount` (128) octets and the last at least `HeaderLastRecordMinByteCount` (4); a header or body record holds a content octet; DATA's octets never pass `message_byte_count` and reach it on the last part.
11. A part that opens a header or body record carries a `carry` in 10.2's form; no other carries one.
12. The statement is built from the gate's state alone: C, the part's own in part 1 and the gate's after; the carry in, the gate's, which is the start constant before the body's first record; the part's own carry out; the counts and flags of section 5. `commits` is noted as it stands.
13. The proof is checked over the statement's octets (5.1), with no lock held, since it is the slow step and server records may arrive during it. The engine reads a part's proof only as long as the part declared, charges for that length first, and checks it in a process of its own, under limits of time and memory. A proof that does not hold is a cut (`ErrSmtpRecordCut`). A check that could not finish, for a limit or a fault of the edge's own, is neither a pass nor a cut (`ErrSmtpPartUnchecked`): the connection ends, and nothing is counted against the sender.
14. The session ended meanwhile: refused. Another part landed while this one verified, so `commits` moved: refused, because its order checks ran against what no longer stands. That holds for an exact resend that verified beside its original too (reading 41).
15. Commit. The part joins the verified ones and `commits` grows by one; part 1's commitment is C from then on; the next record follows `last_record` if the part opened any; the covered server count, the replies proven and the commands opened grow by the part's; mode and k are as it named them; the carry becomes the part's own, and the start constant once it opened header record k.
16. Release, by the six rules above. The records step 16 hands back are all the call returns.

Once the MX has closed, outstanding parts are moot. A late server record, such as a NewSessionTicket, holds message records by rule 5 until a part that opens no client record covers it, before or after `last`.

Every refusal and every cut ends the gate, whichever of E1-E3 it came from: each later call is refused, and nothing more is released for the MX, not even by a part that finishes verifying afterwards. The engine ends the connection on any error too, so this does not rest on the engine alone.

The engine cannot read records, so the gate tells it when it has handed out the record at f + 1, MAIL's, which is when §14.7 charges the connection a unit (`MailForwarded`). Records cleared by a call that ends in a cut are never handed out, and do not count.

The edge stores none of this past the connection (D-SMTP-10). Beyond draft 2's bounds (`MaxHeldBytes`, `MaxServerBytes`), a session holds C and one carry, 64 octets, and at most `PartMaxCount` parts' ranges.

## 7. The relation

For each part, the prover knows a witness such that every listed check holds. Z1-Z9 are DESIGN.md's; the text below states them over the normal form.

**Z1, keys.**

```text
1.3  witness HS
     SHTS = HKDF-Expand-Label(HS, "s hs traffic", H_sh, 32);  SHA-256(SHTS) = H_shts
     dHS  = HKDF-Expand-Label(HS, "derived", SHA-256(""), 32)
     MS   = HMAC(dHS, 0^32)                                   RFC 8446 §7.1
     CATS = HKDF-Expand-Label(MS, "c ap traffic", H_sf, 32);  SATS likewise with "s ap traffic"
     key  = HKDF-Expand-Label(secret, "key", "", key_len);    iv = HKDF-Expand-Label(secret, "iv", "", 12)
1.2  witness master_secret
     key_block = PRF(master_secret, "key expansion", r_s ‖ r_c)
                 = client key 16 ‖ server key 16 ‖ client salt 4 ‖ server salt 4
     cf = 14 00 00 0c ‖ PRF(master_secret, "client finished", SHA-256 finished from S_ckx)[0:12]
     SF opened under the server key and salt =
          14 00 00 0c ‖ PRF(master_secret, "server finished", SHA-256 resumed from S_ckx over cf)[0:12]
```

That is Z1's first step, and only the key part takes it, deriving both directions always. Its second step is in every part (DESIGN-DETAILS 3.2.3; `relationZ1`):

```text
the key part   witness HS or master_secret, as above, and rho, 32 octets
               ck, civ, sk, siv the derived client and server keys and IVs; in 1.2 civ and siv are the
               4-octet salts, each followed by 8 zero octets
               C = Com(kind, rho, ck ‖ civ ‖ sk ‖ siv)        C is public: the part carries it
later parts    witness ck, civ, sk, siv, rho
               Com(kind, rho, ck ‖ civ ‖ sk ‖ siv) = C        C is public: the gate supplies the key part's
               Z2 and Z7 take their keystreams from these wires
```

A later part holds no handshake input and no key schedule. The opening costs two compressions under AES-128-GCM and three under ChaCha20, about 45,000 and 68,000 witness bits, where the derivation costs 577,685 in 1.3 (11.2).

**Z2, keystream.** Each proven plaintext octet is its ciphertext octet XOR the keystream at its record and offset. For a record of nonce `N`:

```text
N    = iv XOR (0^32 ‖ seq)          1.3
N    = salt ‖ explicit_nonce        1.2
AES-128-GCM        keystream block j = AES(key, N ‖ uint32(2 + j)), 16 octets
CHACHA20-POLY1305  keystream block j = ChaCha20(key, N, counter 1 + j), 64 octets
```

No tag is checked in the circuit. For client records the MX checks it; for server records the edge relays what the MX sent, and the key is already bound by Z1. A 1.2 IV is its salt and 8 zero octets, so the same XOR of the IV with the counter's upper 64 bits forms both versions' nonces.

**Z3, framing.** 1.3: each opened client record's plaintext, of length `len - 16`, ends in the octet 17 at its final position, which with section 4.2's templates rules out padding and every other inner type, KeyUpdate included. 1.2: the outer type is application_data (E1), and the plaintext length is `len - 24`. The outer type is public in both versions, so the edge checks it, on the stream by E1 and on a part's records by E3, and in 1.2 Z3 holds nothing a witness could break (reading 26).

**Z4, envelope.** Each opened command record matches the template its position gives it (4.3): `EHLO` at f, `MAIL` at f + 1, `RCPT` at f + 2 to f + 1 + R, then `BDAT n LAST` or `DATA` at f + 2 + R. Over the connection's parts, which open records of one kind each and whose ranges E3 holds contiguous, that is `EHLO`, `MAIL`, exactly `recipient_count` × `RCPT`, then `BDAT n LAST` or `DATA`, and these are all the client records before the message: one transaction.

**Z5, header block.** The header block's content `H`, the concatenation of its k records' contents in order, satisfies:

1. Every octet of H is HTAB, SP through `~`, CR or LF. CR occurs only before LF, and LF only after CR.
2. H ends in CRLF CRLF, and no earlier line is empty.
3. The first line is not a continuation, and every line that does not begin with SP or HTAB begins with one or more octets of 21-7E other than `:`, then `:`, and its first octet is not `.`. So `From :` is refused rather than left to each receiver's reading of obsolete syntax, and `.From:` is refused because an MX reading DATA deletes that dot (RFC 5321 §4.5.2): the field Z5 read as `.from` would reach it as a second From.
4. Exactly one line has each of the field names `from`, `message-id`, `x-ur-ref` and `feedback-id`, compared without case, and no continuation follows any of them. Each has its literal form:
   - `From: ` [phrase SP] `<` local `@` header_from_domain `>` CRLF, where phrase holds only `local` octets and SP, so `From` holds one address. Encoded words fit in phrase, with no `"`, `,`, `:`, `;`, `<`, `>` or `@`.
   - `Message-ID: <` message_id `>` CRLF
   - `X-UR-Ref: ` x_ur_ref CRLF
   - `Feedback-ID: ` feedback_id CRLF
5. Exactly one line begins with the constant `DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; h=from:date:message-id:x-ur-ref:feedback-id; `, and it continues `d=` header_from_domain `; s=` dkim_selector `; `. This is §14.6's second signature, the one that survives masked reports. `h=` comes first because DKIM's tag order is free, and a constant prefix is what makes "exactly one" cheap to count in the circuit. The fuller signature and any other are unconstrained.
6. If BULK is set, exactly one line has the field name `list-unsubscribe-post`, compared without case, no continuation follows it, and it is `List-Unsubscribe-Post: List-Unsubscribe=One-Click` CRLF. Without BULK the field is unconstrained.

One fact is added to the six rules: the four single fields of rule 4, `List-Unsubscribe-Post` on a BULK message, and the fixed signature's line through its `d=` and `s=` tags lie in the header block's first record. An honest sender writes them first, before both signatures and the message's other fields (SMTP-M9-04's order; reading 30), and refuses at assembly a block whose head passes `SmtpSenderSettings.HeaderHeadMaxByteCount` (720 octets), under the shortest msg head (831); a header block that puts them elsewhere is unprovable.

*Z5 by record* (DESIGN-DETAILS 3.2.4; `scanHeaderRecord` in `relation.go`, `ScanHeaderRecord` in `zk/f2`). Each record's part scans its content c of n octets from a state `in` and leaves a state `out`, and the part's carries commit to both: the msg part starts from `start`, constants of its circuit, and a hdr part opens the gate's carry to its `in`. The state is 24 bits, least significant first; its bit positions are identifiers:

```text
 0-1    pos      0 inside a line; 1 the last octet was CR; 2 it was LF, so a line starts next;
                 3 it was "." at a line's start (body only)
 2      name     a field name is unfinished: a line that is no continuation has not reached its colon
 3-9    run      octets so far of the line in progress, when it began in this record and is no continuation:
                 1 to 126, or 127 for more; 127 for a line that began in an earlier record; 0 after a line's end
                 and inside a continuation
 10-15  prefix   one bit for each of from:  message-id:  x-ur-ref:  feedback-id:  list-unsubscribe-post:  and the
                 fixed signature's prefix: run is under that literal's length and the line so far is its first
                 run octets (names without case, the prefix exactly)
 16     single   the line that ended at the last octet is one of rule 4's or rule 6's single fields
 17-23  zero
start = pos 2 and nothing else: before a header block's first octet, and before a body's
```

`Field[i]` is public and 1 on every header octet but the block's final CRLF. L ranges over the six literals above.

```text
every header record
 H1  each octet is HTAB, SP to "~", CR or LF                                                            rule 1
 H2  LF at i exactly when CR at i-1; at i = 0, exactly when in.pos = 1                                  rule 1
 H3  lineStart(i) = Field[i] and (LF at i-1, or i = 0 and in.pos = 2); a line does not start with CR    rule 2
 H4  nameStart(i) = lineStart(i) and c[i] is neither SP nor HTAB; a name's first octet is neither ":" nor ".";
     from a nameStart, or from i = 0 when in.name, until the next ":", no octet is SP, HTAB or CR       rule 3
 H5  hit(L, i)  = nameStart(i) and c[i .. i+|L|) = L, with every octet of it inside the record
     cross(L)   = in.prefix[L] and c[0 .. |L| - in.run) = L[in.run ..)
 H6  in.single implies c[0] is neither SP nor HTAB                                                      rules 4, 6
 H7  out.pos = 1 if c[n-1] is CR, 2 if LF, else 0;  out.name = a name is unfinished after c[n-1];
     out.run = as the state defines it, for the line in progress after c[n-1];
     out.prefix[L] = 1 <= out.run < |L| and c[n - out.run .. n) = L[0 .. out.run)
the first record (msg): in = start
 H8  c[0] is neither SP nor HTAB                                                                        rule 3
 H9  sum over i of hit(L, i) = 1 for from:, message-id:, x-ur-ref:, feedback-id: and the fixed prefix;
     = Bulk for list-unsubscribe-post:                                                                  rules 4, 5, 6
 H10 each hit's literal form, read at the hit (the From positions among them); an octet past the record's
     end reads as 0 and fails, so each of those lines lies inside this record                           rules 4, 5, 6
 H11 a single field's line is not followed by SP or HTAB inside the record;
     out.single = a single field's line ends at c[n-1]                                                  rules 4, 6
a later record (hdr): in = what the gate's carry opens to
 H12 cross(L) = 0 and hit(L, i) = 0 for every L and i, list-unsubscribe-post: only when Bulk;  out.single = 0
the header block's last record
 H13 its last four octets are CR LF CR LF by its template, and Field is 0 on the last two               rule 2
```

Each part asserts Com(3, sigma_in, in) = `CarryIn` (hdr) and Com(3, sigma_out, out) = `CarryOut` (msg, hdr), and that the unused bits of a state it opens are zero. A record the gate accepts is at least 128 octets unless it is the last, so a literal of at most 99 octets straddles one boundary at most, where `cross` finds it. 9.5 argues that H1 to H13 over the records give rules 1 to 6 over their concatenation.

**Z6, the end of the message.**

- BDAT: the header records' chunk octets are exact (opened), the body's are bounded by E3's count, and together they reach `message_byte_count` exactly at a record boundary, which the edge checks as records stream. The record at `last_record` opens to exactly `QUIT` CRLF.
- DATA: `message_byte_count` counts the octets of the header and body records. Over their concatenation in order, the octets end in CRLF, hold no bare CR or LF and no line that is exactly `.`, and the final records open to exactly `.` CRLF and `QUIT` CRLF. Records are cut by length, not at line ends (reading 3), so a body record's scan starts from the state the record before left, which its carry in opens to: `start` for the body's first record, since the header block ends at its CRLF CRLF.

*The body by record* (DESIGN-DETAILS 3.2.4; `scanBodyRecord`, `ScanBodyRecord` in `zk/f2`), for a record c of n octets from `in`:

```text
 B1  LF at i exactly when CR at i-1; at i = 0, exactly when in.pos = 1
 B2  an octet at a line's start (after LF; at i = 0 when in.pos = 2) that is "." is not followed by CR;
     at i = 0, in.pos = 3 forbids CR
 B3  out.pos = 1 after CR; 3 after "." at a line's start; 2 after LF; else 0;  every other bit of out is 0
the body's last record: its last octet is LF, by the public End flag, so the end mark starts a line
```

A body part asserts its carry in and carry out as a hdr part does, under kind 4. A body with no octet has no body record, and its last part opens the end mark and QUIT alone, from the start constant, its carry out equal to its carry in. A header record's DATA conditions are Z5's H1 and H2, whose CR and LF rule is B1's, and the header block's CRLF CRLF leaves the body's first record at a line's start.

**Z7, server records.** The private server key and IV that open C decrypt every server record the part covers, at its `seq`. Each is either application data, whose content joins the reply stream, or in 1.3 a NewSessionTicket: inner type 16, first octet 04, content skipped. Which is which stays private. Any other inner type, a KeyUpdate included, fails. In 1.3 each server record is unpadded: a padded one is unprovable and ends the send. In 1.2 a server record's type is public, and E1 passes only application_data after the handshake; the circuit has no ticket flag there. `relation.go` and the checker count a server record's opening at its `seq` under Z2, as a client record's (reading 27).

**Z8, replies.** The reply stream of the server records a part covers parses as RFC 5321 reply lines: three digits, then `-` or SP with text, or CRLF directly; text holds no CR or LF. A reply is its lines through one without `-`. A part's server records begin at the start of a reply and end at the end of one: nothing of the parser crosses a part, so there is no carry for it. Then, part by part:

- the stream holds exactly `ReplyCount` whole replies;
- with `EhloRule`, part 2's alone, that is one reply, every line coded 250;
- otherwise every reply is coded 2xx, except that with `Last354` the last is coded 354.

Across the connection the gate adds the counts, and the part that opens the first message record must bring them to 2 + R, or 3 + R in DATA mode (E3, step 9): §14.5's "exactly 1 + R replies, then 354" beside the EHLO reply. A server record relayed past the message's start is covered only by a part that opens no client record, whose `ReplyCount` the gate holds at most the commands left unanswered, which is 0 by then: a ticket can be covered, a reply never, so a reply there holds the message's records for good. In BDAT mode this ends at the chunk; in DATA mode the sidecar stops.

**Z9, mode.** `mode` is public and fixed from part 2, whose `RequireChunking` is set exactly when it names BDAT. For BDAT, the EHLO reply of Z8 holds a line that is exactly `250-CHUNKING` or `250 CHUNKING`, keyword compared without case, and it is not the reply's first line. That line and the CRLF before it lie in one application record, and a ticket's octets do not count. BDAT to an MX lacking it is unsatisfiable. DATA has no such condition: DATA to an MX offering CHUNKING is allowed, and interop forces it (§14.5).

## 8. Which adversarial case each check stops

D-SMTP-16's corpus, FS-31 included. Each row must fail before any effect, with honest controls passing.

What §22.10 asks of each check is shown by `testdata/mutations/table.md` (SMTP-M9-29): for each of E1 to E3 and Z1 to Z9, in each TLS version and mode the check applies to, a break of one honest connection that only that check refuses, the part refused named by its index and kind. The relation, through the gate, and `smtpproof/checker` name the one check alike; then the circuit refuses the part, evaluated over the edge's own statement and the broken witness, or the gate refuses on its own with the circuit as its verifier as well. The table also lists the cells no witness can break alone, and why: 1.2's Z3 and Z7, whose content is public (reading 26), and DATA's Z9, which has no condition.

DESIGN-DETAILS 3.6 added five cells for parts bound to one key part, and the table fills each in every TLS version and mode its check applies to:

| Check | Cell | Mutation, as the table runs it |
|---|---|---|
| Z1 | a later part opens other keys than the key part committed | the env part's client key one bit off, its records sealed again under that key |
| Z5 | a scan started from another state than the record before left | header record 2 scanned from the start state, where record 1 ended inside a field's name |
| Z6 | the same, in DATA's body | body record 2 scanned from the start state, where record 1 ended inside a line |
| Z8 | `reply_count` is not what the records hold | one more, MAIL's reply continued into the first RCPT's; one fewer, the first RCPT's reply rewritten as two; and an env part's own count one fewer, the envelope a command a group |
| E3 | a first message record before 2 + R replies are proven | the msg part covers none of the envelope's replies, its own count 0, so only the EHLO reply is proven |

| Case | Stopped by |
|---|---|
| Key substitution: one ciphertext, benign under one key, real under another | Z1 ties the key part's keys to the observed handshake, and every later part's to C (9.2, 9.3) |
| Key substitution between parts: a later part under other keys, or naming another C | Z1's opening: other keys open C only through a collision in SHA-256 (9.3); a later part's C is the gate's, never the part's (E3, step 12) |
| Record splits, a command split or two in one record | Z3 and Z4: one command per record, template by length |
| Replayed server replies | 1.3: Z2, a record decrypts only at its own `seq`, which the edge assigns. 1.2, whose records carry their nonce: E3 refuses a server record whose explicit nonce the server used before |
| A pipelined second transaction | Z4 and E3: every client record is proven; a second MAIL has no part |
| A declared value that carries a command, or no recipient at all | The preamble's forms, before any template is built (section 6) |
| A part's records stood on one number, to drop the header block | E3: `seq` strictly increases within a part |
| Smuggled headers, a second From, one behind a leading dot | Z5.3, Z5.4 |
| A header field name, or the fixed signature's prefix, split across two records | Z5's carries: `name`, `run` and `prefix` cross the boundary, and H12 refuses a crossing (9.5) |
| A header or body record scanned from a forged state | The carry: a part's carry in is the gate's, and opens only to the state the part before published (9.3, 9.5) |
| A BULK message whose one-click field is continued, doubled or of another value | Z5.6 |
| An early or bare-LF DATA end, wherever a record boundary falls | Z6, B1 and B2 across boundaries by the carry |
| No CHUNKING; CHUNKING only before TLS | Z8, Z9 over the post-TLS reply; the edge's pre-TLS hints are not inputs |
| No PIPELINING | The sidecar paces a group's commands; one part covers them; E3 forwards in order |
| A refused MAIL or RCPT, mixed recipients | Z8: the part that covers that reply is unsatisfiable, so no record after it is forwarded |
| A reply count the records do not hold | Z8: exactly `reply_count` whole replies |
| A message record before the envelope's replies are proven | E3, step 9: 2 + R replies, 3 + R in DATA mode, before the first message record |
| No 354 | Z8, `Last354` |
| A late NewSessionTicket | Z7 skips it; E3 holds message records until a part, which may open no client record, covers it |
| Two parts verified against one state | E3, step 14: a part commits only if no part landed while it verified |
| A verified part sent again, changed | E3, step 3: no part is replaced |
| A second transaction in the alleged BDAT body | Z8, Z9 prove the MX is reading a chunk; E3's count bounds it |
| Padded or KeyUpdate BDAT body records | May fail the send, smuggle nothing (9.7) |

FS-31 (SMTP-M9-30) runs these as adversarial rows through the real prover and gate, scripted MXs among them, each failing before any effect beside its honest controls, the 100-recipient and 16 KiB header-block controls included.

## 9. Why it is sound

This is the authors' own argument, and nobody else has reviewed it yet. Two engineers who did not write the circuits are still to argue soundness in writing (D-SMTP-16). That runs alongside and holds no release (owner decisions 1195 and 1196), and this section is what they start from, not a substitute. The tests don't replace it either: they show that the breaks they try are refused (sections 8 and 12), not that no other break exists. It follows DESIGN-DETAILS 3.3: draft 2's argument with its key step replaced and three added, labelled S1 to S7.

### 9.1 Assumptions

- The proof system is knowledge sound in the random oracle model, with SHA-256 as the oracle: a proof of a false statement passes with a chance of about 2^-126 for each hash an attacker computes (`zk/vole/SECURITY.md` section 4). There is no key, so nothing to generate honestly.
- SHA-256 is collision resistant, which binds C and the carries too (10.2), and HMAC-SHA-256 is a PRF and collision resistant under the key input in the sense 9.2 uses.
- Forging a proof, or finding a second opening of a commitment, costs abuse control and never confidentiality.
- The honest MX: verifies AEAD tags with the keys of the handshake it took part in; assigns `seq` by counting; answers commands in order; reads exactly n octets after `BDAT n LAST`; and resets nothing after STARTTLS except what RFC 3207 §4.2 says.
- The edge's TCP path to the MX is not under the sidecar's control.

### 9.2 Keys are the MX's

**S1, once.** The key part's circuit derives ck, civ, sk, siv from a witness that the following shows is the MX's secret, and asserts C = Com of exactly those wires. So C commits to the MX's keys.

1.3. The MX computes its traffic secrets from one HS. Its Finished, verified in E2 under SHTS, and its AEAD-protected flight fix the SHTS the edge accepts: an honest MX's ciphertext opens under only that key, except with negligible probability, since the sidecar cannot choose that ciphertext. That removes the non-committing-AEAD attack for the flight. Z1 then shows the prover knows HS' with `SHA-256(Expand(HS', "s hs traffic", H_sh)) = H_shts`. If HS' differs from the MX's HS, that is a collision in SHA-256 or in HMAC under the key input. So HS' = HS, and everything derived from it under the edge's H_sf is what the MX derived. This is the step PLAN's "first N bytes" lacked.

1.2. No secret is disclosed (D-SMTP-21). Instead SF, a ciphertext the honest MX authored, must open under a key derived from master_secret' to a verify_data which that same master_secret' gives the relayed handshake. An honest master secret satisfies this. For any other, the 16-octet equality holds with probability 2^-128 per candidate, treating PRF outputs as random, and the prover has only offline trials. So it is the MX's. The margin is 128 bits with no tag check, the reason to treat 1.2's Z1 as a separate review item.

### 9.3 Every part uses them, and a verified part is fixed

**S2, every part uses them.** A later part's statement has the gate's C as a public input (E3, step 12), never a value the part carries. Its circuit asserts Com(its key wires, its rho) = C. If those wires differ from the MX's keys, the two openings of C, the key part's and this one, are two inputs of one length with one SHA-256 hash: a collision (9.1). So every keystream in every part is the MX's, which is what 9.4 needs of each part. The key part's own keys are the MX's by S1, both directions, so the server records any part covers open under the MX's server key too.

**S3, a verified part is fixed.** Step 12 builds the statement from the gate's state, and step 14 commits a part only if no part landed while it verified (`commits`), so the C, the carry, the counts and the ranges a proof was verified against are the gate's at the moment it lands. No step replaces a part (step 3), so a part's published carry and counts cannot change after the records it covers have left.

### 9.4 What the MX reads is what was proven

With the key bound, CTR-mode decryption is a function of key, nonce and ciphertext. In 1.3 the nonce depends on `seq`, which E3 fixes by stream position; in 1.2 it is in the record the edge compares. So the plaintext the MX obtains from an opened record, if its tag verifies, is the proven plaintext. If its tag does not verify, the MX aborts and nothing happens. Z3's final octet makes the inner type application_data, so the MX treats the octets as SMTP input and nothing else. E3 forwards opened records only if they equal the proven ciphertext. So the MX's input stream, through every opened record, is exactly the concatenation of proven contents, part by part in `seq` order.

### 9.5 The header block across records

**S4, the header block across records.** Let the header block be c_1 .. c_k, every record but the last at least 128 octets and the last at least 4 (E3, step 10), and let each record's part verify with `CarryIn` the commitment the gate kept. By binding, the state a part opens is the state the part before published, and H2 and H7 make that the true state of the block's scan at the boundary, by induction from `start`. Then Z5 holds of the concatenation. Rules 1 to 3 are H1 to H4 at every octet, with `pos` and `name` standing for the octet and the name across a boundary, and H13 at the end. For rules 4 to 6, every line start of the block is a `nameStart` in exactly one record, and a literal L at it either lies inside that record, a `hit`, or runs past its end. In the second case it ends in the next record, since L has at most 99 octets and the record at least 128, and there `cross(L)` is true, because `run` and `prefix[L]` say exactly that the line so far is L's beginning. H9 counts one hit of each L in the first record, and H12 allows no hit and no crossing after it. So each single field and the fixed prefix begin exactly one line of the block, that line is in the first record, H10 reads its literal form there, and H11 with H6 let no continuation follow it. That is Z5, with the added fact of where those lines sit.

### 9.6 The MX's state is what the relation assumes

**S6, the replies.** Z7 opens the MX's own records under its own key, and E2's dial means they are the MX's. So Z8's parse is of what the MX really said, in order. This is why D-SMTP-22 proves replies rather than trust the sidecar's reading (RFC 3030 §2, RFC 3207 §4.2): the same bytes mean a message to a chunk-reading MX and commands to any other. A part's server records are contiguous from the last covered record (E3, step 6) and parse from a reply's start to a reply's end as exactly `reply_count` replies, each accepting, the last a 354 where `Last354` is set (Z8). So the verified parts' counts sum to the number of replies in the covered records, each proven. Step 9 lets the first message record be covered only when that sum is 2 + R, or 3 + R in DATA mode, and step 16 releases a message record only when every relayed server record is covered. The honest MX answers commands in order (9.1), so at that moment it has accepted EHLO, MAIL and exactly R recipients, has said 354 in DATA mode, and has said nothing since. So no refusal can be in flight unnoticed at the moment a message record is released. It can still arrive just after; 9.8 covers that.

That argument needs an envelope to accept. With `recipient_count` 0, the first message part needs only the EHLO and MAIL replies and the MX has no recipient, so it refuses BDAT however it reads what follows. Section 6 refuses that count for this reason.

### 9.7 BDAT's unopened body

The MX reads chunk octets from records. An honest edge counts each body record as carrying `len - 17` (or `len - 24`) octets. A 1.3 record carries at most that, and fewer if padded or if it is not application data; a 1.2 record of clear type application_data carries exactly that. So at every point the MX's count is at most the edge's, and the edge's never passes n. Hence:

- If every body record is unpadded application data, the MX reaches octet n exactly at the proven QUIT, and sees `QUIT`.
- Otherwise the MX is short of n when the QUIT record arrives, and the QUIT's octets are chunk data, or the chunk ends inside them and the MX reads at most the 5 remaining octets as a command. No client record follows (E3 step 6), and 5 octets hold no transaction.
- A KeyUpdate in the body makes the MX change keys, so the proven QUIT, sealed under the old key, fails its tag and the connection dies.

In no case does a body octet reach the MX's command parser.

### 9.8 DATA

**S5, DATA's body across records.** The same induction as S4 over B1 to B3: `pos` is the true state at every boundary, B1 pairs every CR with an LF across boundaries, and B2 with `pos` 3 refuses a line that is exactly "." wherever a boundary falls in it. The header block's records hold no bare CR or LF by H1 and H2 and no "." line by H4, and end at a line's start, which is the start constant the gate hands the body's first part. The last body record ends in LF, so the end mark starts a line. That is Z6 over the concatenation of header and body records.

Every octet is opened. Z6's no-bare-CR-or-LF and no-`.`-line conditions mean no receiver, strict or lax about line endings (CVE-2023-51764), sees an end of data before the proven end mark. A reply arriving after a message record was released, such as a late refusal, holds the next message record (E3 step 5), and a refusal is unprovable, so the connection ends with no further octets.

What the MX stores is not quite what was proven: it deletes each line's leading dot (RFC 5321 §4.5.2). Z5.3 keeps that from touching the header block, whose lines begin with a field name or with SP or HTAB, so the header block Z5 read is the one it stores. The body is unconstrained either way.

### 9.9 Conclusion

**S7, the claim.** With S1 to S6: 9.4 gives the exact client command stream, the concatenation of proven contents, Z4 gives its shape, 9.6 gives that the MX acted on it as a transaction, and 9.7 and 9.8 that nothing beyond it reaches the command parser. Z5 and Z6 give the message's properties, each over proven octets, across records by 9.5 and 9.8. That is section 1's claim.

### 9.10 Known weak points for the reviewers

- Z5 constrains what receivers parse only as far as receivers agree with RFC 5322 on the normal form. A receiver that treats some other octet as a line ending defeats Z5.3; none is known for the class Z5.1 permits, and the corpus should keep looking.
- Z5 does not bound a line's length. A hop that breaks a line past 998 octets without folding it would start a new header line mid-field, where Z5 saw none. Nothing here has tested what real hops do with such a line. A bound would be a counter and a range check per octet, by estimate about 50,000 constraints on a 4 KiB header block, if the reviewers want it.
- 9.7 holds for 9.1's MX, which reads n octets after `BDAT n LAST` even where it refuses the command, for a size it won't take or a passing fault of its own. An MX that refuses and reads the chunk as commands would run the body, which no part opens. RFC 3030 §2 rules that out and none is known; nothing here has looked for one yet. The header block goes first and holds no command, and E3's step 5 ends the release once the refusal arrives, so what such an MX could read is what was on its way by then. The edge can't rule it out: an MX that takes a chunk is silent until the chunk's end, just as one whose refusal is slow. DATA has no such case: the 354 is proven before any message octet, and every octet is opened (9.8).
- 1.2's 128-bit margin (9.2), the proof system's 126 bits (10.1) and SHA-256's 128 against a collision, for opening C to other keys (9.3), are the three smallest numbers in this document. Each costs abuse control, never confidentiality.
- S4's step from 128-octet records to "a literal straddles one boundary" holds only while every literal the scan seeks is shorter than `HeaderRecordMinByteCount`. The longest is the fixed signature's prefix at 99 octets; `TestSpecHeaderRecordsOutlastEveryLiteral` holds that order against the settings' default, and a host that lowered the setting would lose S4.
- The proof system goes beyond published work at five points, which `zk/vole/SECURITY.md` names B1 to B5 and puts in the order a reviewer should read them: the consistency check's hash at these lengths first.
- The circuits are new code (`zk/f2`, `part_circuit.go`). Each gadget is held to Go's own implementation of what it computes, each part's circuit to `relation.go` case by case, and that to a checker written apart (section 12). None has had a review outside this build.

## 10. Proof system

### 10.1 Choice

**VOLE-in-the-head with QuickSilver over F2**, the construction of FAEST's signatures (owner decisions 1214 and 1215), in place of draft 3's Groth16 over BN254. Three packages hold it:

- `zk/f2`: wires, the `Builder` a circuit is written against, and this relation's gadgets: SHA-256, HMAC, HKDF and the TLS 1.2 PRF, AES-128 and its counter mode, ChaCha20, the templates, the two scans and the reply rules. The standard library alone.
- `zk/vole`: the proof system. Its format, transcript, limits and security argument are in `zk/vole/SECURITY.md`, which this section cites and does not repeat. The standard library and `golang.org/x/sys/cpu`.
- this package: a part's canonical statement (5.1), its circuit (`part_circuit.go`) and the claim that joins the two (`part_vole.go`).

Why it decides for every host:

- **No setup.** There is no key set to make, publish, fetch or check, and no trapdoor that could leak. Draft 3's prover host fetched 0.9 GiB and kept 3.7 GiB before its first mail, and needed 6 GB of memory; a phone or a browser cannot.
- **Speed.** The relation is hashing, block ciphers and octet comparisons, which are bits. Over F2 a send costs about 2 million witness bits; as constraints over BN254 the same send cost six million (11).
- **The prices.** A proof is about two octets a witness bit, a few megabytes a send where Groth16's was 164 octets a part, and checking one costs about what proving it did, so the edge spends seconds of a core on a send. The edge checks each part in a process of its own, in one pass over the stream, in memory that does not grow with it.

A circuit over F2 has no field element that could stand for a bit and be none: every wire is a bit, so there is no booleanity to forget. `And` makes one witness bit and one product constraint, and exclusive or is free. A witnessed hint, the inverse in AES's S-box, is held by two products that leave it no second value (`TestAesSubOctetRefusesEveryOtherInverse` tries all 65,280 others).

**License check against §4.7.** Nothing is linked for the proof but the standard library and `golang.org/x/sys` (BSD-3-Clause). The construction is written from the published specifications that `zk/vole/SECURITY.md` names; no code was copied.

**Decoding a proof.** A proof is read as a stream in one pass. Its 32-octet head names its witness bits and constraints, and both are held to the limits before anything past the head is read, so nothing is allocated by a number a proof names. `VerifyPartStatement` takes a proof that is exactly the stream, with no octet after it.

### 10.2 Zero knowledge

The proof is zero knowledge in the random oracle model, computationally: it rests on SHA-256 and on the generator that expands the trees' leaves, AES-128-CTR or ChaCha12 (`zk/vole/SECURITY.md` section 5). Draft 3's was perfect, given a well-formed key. What is given up is protection against an edge with unbounded computation; what is gained is that nothing the prover uses comes from the edge, so there is no key to check first and no subversion to argue.

**The commitments** (`part_circuit.go`; `zk/f2/commit.go`). C and each carry tie one part to the next, and each is a hash:

```text
Com(kind, blind, value) = SHA-256(kind ‖ blind ‖ value)        kind 1 octet, blind 32 octets
kind 1   C under AES-128-GCM     value = ck ‖ civ ‖ sk ‖ siv, 56 octets
kind 2   C under ChaCha20        the same with 32-octet keys, 88 octets
kind 3   a header carry          value = the 24 bits of Z5's scan state, least significant first, 3 octets
kind 4   a body carry            value = the same for Z6's
         civ, siv: 12 octets each; 1.3's write IVs, 1.2's 4-octet salts each followed by 8 zero octets
the start constant = Com(kind, 32 zero octets, start), which the gate supplies wherever a scan starts: the state is
         public, so its commitment needs no blind
every other blind: 32 octets from crypto/rand, one a connection for C and one a carry, never derived, never reused, and
         passed to testHookSecret where they are drawn
on the wire: the 32 octets of the hash; the gate refuses any other length
```

A kind has one length, so no two kinds share an input. The circuit reads exactly 32 octets of blind, so its gates do not depend on a witness's length.

**Why the statement says nothing**, against an edge that deviates as it likes:

- **K1, the commitments say nothing.** Each has 256 fresh uniform bits in its input that appear nowhere else. In the random oracle model its hash is uniform and independent of the value until those bits are guessed, so C and every carry are simulatable without the witness.
- **K2, the proofs say nothing.** Each proof is zero knowledge over a statement that holds public values and commitments alone, which K1 makes simulatable. So the edge's whole view, commitments and proofs together, is indistinguishable from a simulator's that is given only the public inputs. A proof's randomness, its tree roots and its iv, is drawn from `crypto/rand` for each proof, and only a test can replace the source.
- **K3, the part structure says nothing new.** A part's ranges, `last`, `mode` and `server_record_count` are as draft 2's. The cut of the header block and of DATA's body is a function of their lengths, which the edge sees. `reply_count` is the number of commands the group before held, which the edge relayed, unless an overflow split a group's replies, and that follows from server record lengths it relayed (reading 36). A group's size is its count of commands, a function of the recipient count and the settings alone (4.3). A proof's length is a function of its circuit's witness bits, and those of the statement (K4).
- **K4, the circuit follows from the statement.** Every call a circuit makes on its `Builder`, and every constant in one, is a function of the statement's octets: a part whose witness is refused, another part of the same statement and the verifier's own run make the same calls. The proof's last challenge holds a digest of the calls, so a circuit that did branch on a secret would make proofs that are refused, never ones that tell (`TestACircuitThatBranchesOnItsWitnessIsRefused`).

*If the blinds failed.* Suppose a bug made C's blind known to the edge. C would then be a hash of the 448 or 704 key bits: a way to test a guess of all of them, and nothing shorter. A record's ciphertext and tag already give the edge that test. A carry's blind is worth more, since its value has 24 bits: an edge that knew one could find the state at a record's end, which says whether a line or a field's name was unfinished there. `TestHashCommitmentsAreFreshAndKeptApart` holds that no two blinds of a connection are equal and that no two kinds give one hash.

What a failed proof reveals: a part that cannot be proven tells the edge the MX's reply was not the accepted one. This is the "connections ending before the message part" signal §14.15 already counts, and the only intended leak beyond the public inputs.

**Time.** The proof system's products and generators over secrets are constant time on the hosts that prove (`zk/vole/SECURITY.md` section 6). The gadgets' own Go code indexes no table by a secret, but it is not claimed constant time: a private bit becomes a wire through a branch. What an edge can time is a part's seconds of proving, whose work K4 fixes, so this is a local attacker's item on a host that proves (section 14).

### 10.3 Versions

What a preamble names as its `proof_key_set` is the **proof version**, 32 octets (`PartProofVersion`):

```text
SHA-256("urnetwork smtpproof proof version 1" ‖ vole.FormatId() ‖ the circuit set's digest)
the circuit set's digest = SHA-256("urnetwork smtpproof circuit set 1" ‖ for each circuit, in its name's order:
                                   its name's length, 1 octet ‖ its name ‖ the digest of its calls over its reference statement)
```

- `vole.FormatId()` covers the proof's layout, its transcript and its parameters.
- `testdata/reference/` holds one statement for each circuit, with the shape of a real part and fixed octets where the values only fill the gates. The digest over them is pinned in the code (`partCircuitSetDigestHex`), and `TestCircuitSetDigestIsPinned` fails on a change to any circuit's gates.
- The verifier holds the versions its build knows and answers any other `ErrSmtpProofKeySet`, KEYS on the wire, before an MX is dialed or anything is debited. A changed circuit is a new version: the edge takes the new one before the first release that proves under it, and the old one until releases that prove under it are out of use.
- The generator a proof used is in its own head and in its first challenge, and the edge accepts both.

### 10.4 Circuits

A part's circuit is made from its statement: as long as the records it opens and the server records it covers, with nothing to fill. There are fifteen names, a kind for each of three variants, `smtpproof/<kind><version>-<cipher>/1`:

| Kind | `13-aes` | `13-chacha` | `12-aes` | Holds |
|---|---|---|---|---|
| `key` | yes | yes | yes | Z1's derivation, C, the EHLO record |
| `env` | yes | yes | yes | C opened; up to 64 commands, or none; the replies before them |
| `msg` | yes | yes | yes | C opened; BDAT's command, header record 1, QUIT; the envelope's last replies; the carry |
| `hdr` | yes | yes | yes | C and the carry in opened; a later header record; QUIT; the carry |
| `body` | yes | yes | yes | C and the carry in opened; a DATA body record, the end mark, QUIT; the carry |

The kind follows from the roles of the records, which follow from their positions alone (`partKindOf`, `recordRoleAt`). Everything the statement fixes is worked out in Go before any gate: the roles, the templates and every check of public values. A statement that the relation refuses for a public reason has no claim at all (`ErrPartStatement`), and the edge refuses it before it reads a proof.

**The limit.** A part's proof may have at most 2^24 witness bits at the edge, about 32 MiB of proof. The planner's largest parts stay under it: a header block of 16 KiB in one record, 64 commands of the longest addresses, and a body record of 8 KiB, in either cipher (`TestTheLargestPlannedPartsStayUnderTheLimit`). A sidecar that asks for more is told that the part was not checked, which is not held against it.

**What no part holds**, each failing closed: a header block past 16,384 octets (`HeaderBlockMaxByteCount`), which assembly refuses, and a header block whose single fields and fixed signature do not lie in its first record, which Z5 refuses and which the sender's order never writes (reading 30).

## 11. Costs

### 11.1 What the owner was told

1 to 8 s on phones and 2 to 25 s in browsers a mail, calculated (owner decision 1214). D-SMTP-16's rows are set again once the proof is measured on a phone, in a browser and on a computer; draft 3's stood for Groth16's units. In DATA mode a device sends a message of at most about 100 KB (owner decision 1215).

### 11.2 Witness bits

A proof's size and time follow its witness bits: about two octets of proof a bit (`vole.ProofByteCountFor` gives the exact count). `TestGateSendCost` and the gadget tests of `zk/f2` hold these:

| Piece | Witness bits |
|---|---|
| SHA-256, one compression over a private state and block | 22,573 |
| the same with a public block | 16,107 |
| AES-128, one block | 1,280: 160 S-boxes of 8 hint bits |
| AES-128's key schedule | 320 |
| AES-128 in counter mode, a block of 16 octets, the first two rounds shared over a key's 330 blocks | 1,062, 66 an octet |
| ChaCha20, a block of 64 octets | 10,015, 156 an octet |
| Z1, TLS 1.3 from HS, 29 compressions | 577,685 |
| Z5's scan | 259 a header octet |

An octet under AES-128-GCM costs less than half of one under ChaCha20, which is why the client offers it first (4.1, reading 35). Under Groth16 it was the other way round.

D-SMTP-16's send, ten recipients and a header block of 3,979 octets in BDAT mode under TLS 1.3 with AES-128-GCM:

| Part | Witness bits | Constraints |
|---|---|---|
| key | 624,363 | 622,541 |
| env: MAIL, 10 RCPT, the EHLO reply | 105,387 | 74,309 |
| msg: BDAT, the header block, QUIT, 11 replies | 1,388,690 | 1,432,459 |
| the send | 2,118,440, about 4.2 MB of proof | 2,129,309 |

A short mail over a real `crypto/tls` connection, one line to two recipients: 911,827 bits under TLS 1.3 with AES-128-GCM, 1,100,148 with ChaCha20 and 835,784 under TLS 1.2, or 1.7 to 2.2 MB of proof.

### 11.3 Time and memory

Measured on 24 December 2026 on an Intel Xeon E5-2697 v2 of 2013, 2.7 GHz with AES-NI and PCLMULQDQ, shared and heavily loaded. CPU time is the steadier figure; an idle core takes about that long.

| What | Prove | Verify | Peak memory, prove and verify |
|---|---|---|---|
| D-SMTP-16's send as a test load of its size, native, 4 workers | 2.9 s of CPU | 2.7 s | 54 and 29 MiB |
| the same as wasm in Node 22, one thread | 16.4 s | 13.6 s | 130 and 98 MiB |
| the largest part the edge takes, 2^24 bits, native | 143 s of wall time | 21.8 s | 33 and 16 MiB |

The circuits' own Go code adds to that; `TestGateSendCost` takes 0.73 µs a bit. Whole sends through the edge's service, with real proofs each checked in a process of its own, are in `send_world_test.go`. Not measured: any phone, any browser, the M1 and the m5.large (section 14).

## 12. State of the code

Kept honest as the module grows. Anything not listed as built fails closed.

| Piece | State |
|---|---|
| `tls_*.go`: the TLS client, 1.3 and 1.2, HelloRetryRequest, CertificateRequest | Built. Checked against Go's `crypto/tls` server, whose key log confirms HS and the master secret regenerate its own secrets; against RFC 8448's trace through HS, MS, SHTS, CHTS, the handshake keys, the server application key and IV and the resumption secret; against NIST ACVP's TLS 1.3 KDF vector, which gives both application traffic secrets from MS; and against the TLS 1.2 PRF's published vector. RFC 8448's application traffic secrets are not derived from its MS: that needs its hash through the server's Finished, and no copy of the RFC was at hand. `FuzzTlsParse` runs the four parsers over one stream split at every offset, from a committed corpus of real flights, and compares each ClientHello with `crypto/tls`'s server's reading and each ServerHello with how `crypto/tls`'s client answers it: no ServerHello the parser takes is one `crypto/tls` cannot decode, reads at an unsupported version, or refuses for a 1.2 suite E1 covers |
| `relation.go`: Z1-Z9 over plain Go values | Built, both versions and modes, over parts bound to one key part (SMTP-M9-36, -37): Z1 in its two steps, Z4 by roles from positions, Z5 and Z6 record by record from the carries, Z8 part by part from its count and flags. Each check has mutated witnesses that it alone refuses. The record-by-record scans are held to one pass over the concatenation (`checkHeaderBlock`, `checkDataLines`): the sender's corpus cut at every length from 128 octets up, a single field's name and the fixed prefix cut at each of their octets across the first boundary and a later one, CR and LF either side of a boundary, a final CRLF CRLF cut at each of its four octets, and DATA's "." line cut after LF, after "." and after CR (`circuit_scan_test.go`) |
| C and the carries (`part_circuit.go`, `zk/f2/commit.go`) | Built. `TestHashCommitmentsAreFreshAndKeptApart`; `TestPartCircuitRefusesAnotherConnectionsKeys`, a later part under other keys than C's; `TestPartCircuitRefusesAForgedCarry`, a header or body record scanned from a forged state, nine of the state's bits and three wrong blinds each |
| `mutate_*_test.go`, `testdata/mutations/table.md`: §22.10's mutated witnesses | Built (SMTP-M9-29), on parts bound to one key part, with DESIGN-DETAILS 3.6's five cells (section 8). For each of E1-E3 and Z1-Z9, on every leg and in each mode the check applies to, a break of one honest connection that the gate's relation and the checker each pin on that check alone, refused by the circuit at its part or by the gate on its own; the table is held to the registry and lists the cells no witness can break alone. Holding the two readers to one table found two disagreements, now settled (readings 26 and 28) |
| `mutate/`: the code itself broken, one change at a time | Built. The table above breaks a witness or a connection; `mutate -out <directory>` breaks the code: each assertion, private bit and public value of the circuits, each refusal, alternative and bound of the edge's gate, of the TLS parsing and of the sender. All changes are in one test binary and one is switched on a run, so a run says for each whether a test fails. A change that only a digest, size or cost test notices counts apart, since that test says that a circuit changed and not what it lets through. `mutate -rules` writes the table of section 1's rules and section 8's cases with the tests of each and the level they run at |
| `edge.go`: E1-E3 | Built (SMTP-M9-38), as one state machine per connection that ends at its first refusal: E1 and E2 as draft 2's, E3 as DESIGN-DETAILS 3.2.5's sixteen fences (section 6), with no replaced part, parts that open no client record, and `MailForwarded` at f + 1. A test a fence, in their order (`edge_gate_test.go`); `ProofParts.tla`'s five twins as tests, `TestGateSuppliesTheKeyCommitment`, `TestGateSuppliesTheCarry`, `TestGateCountsRepliesBeforeTheMessage`, `TestGateHoldsMessageRecordsBehindALateRecord` and `TestGateRefusesASecondPartThatVerifiedBesideTheFirst`, run on a blocking verifier, deterministic, rather than the named barriers; `FuzzEdgeRecordOrder` interleaves records, parts, late server records and parts that open none, and holds every message record behind coverage. `TestEdgeInputsEqualServerKeyLog` holds Z1's inputs to the MX's own key log, after a HelloRetryRequest too; every run of the handshake, 1.3's sealed flight included, passes split across two records at every offset with Z1's inputs unchanged; a SHA-1 signature that verifies is refused in both versions; `FuzzEdgeHandshake` edits real handshakes and holds the gate to its bounds |
| `prover.go`, `prover_f2.go`, `prover_plan.go`, `prover_measure.go`: a whole connection | Built: BDAT and DATA, pipelined or paced, the envelope in groups, the header block in one record, DATA's body in records of 8 KiB, a part that opens no client record over a late server record or replies the part before could not hold, and the message's parts proven up to `ProveConcurrency` at once and submitted in index order (4.3). It checks its own witness before proving. `TestTheNewPlannersPartsFollowTheSend` holds the count of parts through the real gate on every leg, `TestTheNewPlannerCutsDataAtItsRecordSize` DATA's, `TestTheNewPlannersGroupsAreAFunctionOfPublicValues` K3's, and `TestTheLargestPlannedPartsStayUnderTheLimit` the largest parts against the edge's limit. `Measure` proves one body part a cipher and prices a send by the slower (reading 22) |
| `zk/f2`, `part_circuit.go`: Z1-Z9 over F2 | Built for the fifteen circuits of 10.4. Each gadget is held to Go's own implementation (SHA-256, HMAC, HKDF, AES-128 and its counter mode under GCM, ChaCha20, the 1.2 PRF's published vector), and refuses each lie its tests tell it: a flipped hint, a wrong output. The parts are held to `relation.go` case by case: every honest part of every leg (`TestPartCircuitsAcceptEveryHonestPart`); every case of the Z1 to Z9 tests, through the relation and the circuit alike; the header scan over the sender's corpus and its breaks, cut at every length (`TestHeaderCircuitAgreesWithTheReferenceAtEveryCut`); DATA's scan the same way (`TestBodyCircuitAgreesWithTheReferenceAtEveryCut`); and every reply case (`TestReplyCircuitAgreesWithTheReference`). `TestPartCircuitsRefuseLies` flips witness bits. A change to any gate fails `TestCircuitSetDigestIsPinned` |
| `zk/vole`, `part_vole.go`, `part_check.go`: prove and check | Built. `TestPartProofsVerifyFromTheStatementBytes` proves every part of a real connection on each leg, checks it from the statement's octets alone, and refuses it for a changed statement and a changed proof. `zk/vole`'s own tests refuse a change in each field of a proof and some hundreds of single bits anywhere in it, work out the soundness bounds at the largest part and run a forger against a set weakened for it. `TestF2ProverSendsEveryKindOfPartThroughTheEdge` sends real proofs of each kind of part through the gate, and `send_world_test.go` whole mails through the edge's service, each part checked in a process of its own, one of 99 KB in DATA mode among them |
| BDAT's unopened body (9.7) | A sidecar that pads its body records or puts a KeyUpdate among them, and sends the proven QUIT without waiting, smuggles nothing through a `crypto/tls` MX: past QUIT's 6 octets of padding the chunk never completes; short of them the MX takes a message of the declared length with the proven header block and reads at most 5 octets as a command; a KeyUpdate kills the connection at QUIT's tag (`part_bdat_test.go`) |
| DATA at D-SMTP-16's size | A 100 KiB message goes through the gate on every leg a body record a part, in 16 parts (`TestTheNewPlannerCutsDataAtItsRecordSize`), and one of 99 KB with real proofs through the edge's service (`TestAMailNearTheDataLimitArrives`) |
| FS-31: D-SMTP-16's adversarial corpus | Built (SMTP-M9-30), row by row at T2 through the real prover and gate (`fs31_test.go`): D-SMTP-16's corpus with scripted MXs, DESIGN-DETAILS 3.6's five rows over parts bound to one key part, padded and KeyUpdate BDAT bodies and an edge that forges a reply, each in every cell it applies to and failing before any effect beside honest controls, a 100-recipient send and a 16 KiB header block among them, held to `testdata/fs31/matrix.md`. T3 reruns, in server's `cli/smtpedge`, the rows whose sender acts on the wire |
| `spec_test.go`, `testdata/vectors/`: this document held to the code | Built (SMTP-M9-33). `TestSpecNamesEveryCheck` requires each of E1-E3 and Z1-Z9 to have its definition here, tests of its own and a row in the mutation table, and each of S1 to S7 and K1 to K4 its one statement; `TestSpecHeaderRecordsOutlastEveryLiteral` holds S4's premise; the vectors of 5.1 reproduce on every run and hold a part of each circuit between them |
| `checker/`: the public relation, written apart | Drafted from this document, DESIGN.md and DESIGN-DETAILS 3.2.3 to 3.2.5 alone, importing nothing from this module, computing C and the carries itself (SMTP-M9-28). It passes every leg's honest BDAT and DATA connection, two-record header blocks and envelopes a command a group among them, and names the same failing checks as the gate and `relation.go` over the mutation table's breaks and DESIGN-DETAILS 3.6's cells, record by record (`checker_agreement_test.go`). It reads the relation and the gate's order rules, not a part's limit, so a part past it passes. An agent wrote it, without reading `relation.go` or the circuits. It is a correctness check and runs with the ordinary tests. It would show where the code reads these documents wrongly; it can't show a mistake in the documents, which it reads too |
| `smtp_proof.go` in the root: the injection seam | Built (SMTP-M9-35): `MailForwarded`, `Measure`, `KeySet`, `PrepareKeys` and `SmtpProverReadiness`, the preamble's `ProofKeySet`, `ErrSmtpProofKeySet` and `HoldsKeySet`, `ErrSmtpPartUnchecked`, the job's `EnvelopeGroupMaxCount` and the result's `EnvelopeRetry`. What a key set was is the proof version now (10.3), and a prover is ready from the start. `cli/smtp_prover.go` builds the prover, and the edge's engine takes `NewPartVerifier` over a check that runs `cmd/smtpproofcheck` for each part |

Not built, each failing closed as stated:

- **The reference machines.** D-SMTP-16's runs on the M1 and the m5.large, and any run on a phone or in a browser: 11.3's figures are one computer's of 2013. The command that ran them for Groth16 went with it, and none has taken its place (section 14).
- **Witness edits end to end.** FS-31's rows that change a witness, its RecordMx rows and its forging-edge rows run at T2 alone, the circuits evaluated and not proven; the scripted MX runs over `crypto/tls`, which cannot send a late ticket, a KeyUpdate or a padded record on demand, so those cases are held at the relation, the gate and through RecordMx, not through real proofs.

**Names.** The plan's tasks SMTP-M0-03 to SMTP-M9-25, and SMTP-M9-35 to SMTP-M9-40 after them, name their Provides before the code existed; the code took these names, and where the two differ this document's are the ones that stand:

| Plan's name | In the code |
|---|---|
| the circuits' gadgets, shapes, commitments and backend | `zk/f2`, `part_circuit.go`, `zk/vole` and `part_vole.go`, which replaced them (owner decision 1214) |
| `SmtpProverMeasure`, `Prover.Measure` | as named: the root type and `SmtpProver.Measure`, `Prover.Measure` (`prover_measure.go`) |
| `TestMutatedWitness*`, the M9 evidence table | as named, one test a check (`mutate_edge_test.go`, `mutate_circuit_test.go`), and `testdata/mutations/table.md` |
| `smtpproof/testdata/vectors/` | as named, with `statements.json` and nine fixed connections (5.1) |
| `relationZ1` in two steps; `relationZ5`, `relationZ6` and `relationZ8` per part | as named, with `relationZ1Derive` and `relationZ1Open`, and `scanHeaderRecord` and `scanBodyRecord` under Z5 and Z6 (`relation.go`) |
| `recordRoleAt`, the scan state and `scanStart` | as named, with `partKindOf` and `partRoles` |
| the planner in `proverRun`; envelope groups | `proverRun` (`prover.go`) over the group sizes of `prover_plan.go`, which are counts (reading 34) |

## 13. Readings taken

Each is one reading of a point DESIGN.md leaves open, followed because it changes no D- item, format or invariant. A reviewer should challenge them. Reconciled with the owner's answers as of draft 3. Draft 2's: reading 14 is the owner's decision, and the forms of reading 19 for the issued values are plan-SMTP-small-readings #3 and #4 as answered. Since then the owner answered DESIGN-DETAILS section 3's five questions (QD-712 to QD-716, owner decisions 253 and 433 to 435), and DESIGN.md §14 now carries what they decided: readings 2, 3, 11, 21, 22, 24 and 28 are restated for it, readings 11, 32 and 35 are now DESIGN.md's text as well, and DESIGN-DETAILS 3.9's own readings, which belong here (DESIGN-AMENDMENTS.md), are 3, 24 and 30 to 35. Readings 36 to 43 are the drafted tasks', SMTP-M9-35 to SMTP-M9-40. No answer touches the others.

1. **One command per record** (4.2). Z3's "lengths fix offsets" and §2.8 smtp-2's "each command's length, every RCPT TO's included" imply it.
2. **The header block is 1 to 16 records, cut by its length alone, ending at its CRLF CRLF** (4.2, 4.3, Z5). The relation and the gate take any such cut, and this prover sends one record. The cut is a function of a length the edge already sees, so it adds nothing to what smtp-2 lists, which since owner decision 253 names the header block's record count. The block stays bounded at `HeaderBlockMaxByteCount`, 16,384 octets.
3. **DATA's records are cut by length** (Z6), replacing draft 2's whole lines (DESIGN-DETAILS 3.9, reading 3). A body record holds 8 KiB, the last what is left, and the scan's state crosses each boundary in a carry, so a line may span records. The edge then sees the body's length and no line end, which reveals less than draft 2's lengths did (10.2, K3).
4. **MAIL takes no parameter but REQUIRETLS** (4.2), following Z4's literal form: no `SIZE=`, `BODY=` or `SMTPUTF8`. So bodies are 7-bit clean, and a non-ASCII address gets a DSN.
5. **`local` drops `%` and `!`** (4.2). §14.5 says every RCPT is at the recipient domain, and percent or bang routing would undercut that on an MX that honors them.
6. **Z5 proves its signature on §14.6's second signature** (Z5.5), whose `h=` is a fixed list, so "covering them" is a literal comparison. Other DKIM-Signature fields are unconstrained, which reads Z5's "once each" as applying to this one.
7. **`d=` equals `header_from_domain`** (Z5.5), from strict alignment (§14.6).
8. **`message_id` carries no angle brackets** in the preamble, and Z5 adds them.
9. **E1 fixes the client's second flight** to one record of Finished's length (section 6), which §14.5 implies by "no early data" but does not state.
10. **The edge decrypts the 1.3 flight only for E2.** E2 checks the server's signature and does not validate the chain (section 1).
11. **The key part's `mode` is 0** and not part of its statement. Now DESIGN.md's too: §14.5's `SmtpProof.mode` is 0 in part 1 and fixed from part 2 on.
12. **A padded 1.3 server record is unprovable** (Z7). No text requires padded server records, and the census will show whether any MX sends them.
13. **Whether a server record is a ticket stays private** (Z7). Making it public would be cheaper, and would add a value §2.8 smtp-2 does not list.
14. **The declared count follows the owner's answer to `plan-SMTP-preamble-byte-count`** (`prover.go`), so this one is decided rather than read. The sidecar declares the count of the mode it expects. The mode comes from the EHLO reply alone (Z9, reading 17), never from the count, and where that mode cannot meet the declared count the prover stops before MAIL and names this mode's count for one new connection. So an MX offering CHUNKING gets BDAT unless DATA is forced for interop (§14.5), and too_large means DATA was the only mode.
15. **The fixed signature leads with `h=`** (Z5.5), since DKIM's tag order is free and a constant prefix makes "exactly one" a sum.
16. **A chunk short of octet n at QUIT is a record cut** (E3). §14.7 names only a body past octet n, but Z6 requires n exactly and an honest sidecar never falls short.
17. **Z9 reads its keyword inside one record** (Z9). The window holds the CRLF before the line, the line and its own CRLF, so a line at a record's edge does not count, and the sidecar, which applies the same test, sends such an MX DATA. That costs coverage, never soundness, and the census will show how many MXs write a line per record.
18. **A header field name never starts with a dot, in either mode** (Z5.3). DATA needs it, since an MX deletes that dot. BDAT does not, but one rule is simpler, and a sidecar writing the header block has no reason to emit such a name. RFC 5322 allows one, so a message a mail client wrote that way fails the send.
19. **The preamble's forms** (section 6). §14.5 calls these values proven and says the edge resolves `recipient_domain`, but states no syntax. The proofs mean what the design says only if a template holds one command, so the forms are refused here, whatever the engine's own gate does.
20. **The gate ends at its first refusal** (section 6). §14.7 says a refused record or part cuts the connection, and the root's seam says an error ends it; the gate now ends itself too, so nothing is released after a refusal even where a caller would go on.
21. **MAIL counts as forwarded when a call hands it out** (`MailForwarded`). A record cleared by a call that then cuts is returned to no caller and never written, so the unit §14.7 charges "once its MAIL record is forwarded" is not charged for it. With envelope groups part 2 is no longer the whole envelope, so `MailForwarded` is "the record at f + 1 has been handed out" (DESIGN-DETAILS 3.2.5).
22. **A host's DATA cap and its price are one body part's** (`Measure`). A proof's time follows its witness bits (11.2), so one part of 8 KiB stands for the rest: the host proves it once for each cipher it offers, over a session made up for it, and the slower one's time is the host's `UnitTime`, its octets over it the DATA rate. `smtp_data_proof_bytes` is that rate over §14.4's 2 h, held to the 100 KB of owner decision 1215.
23. **A template no plaintext of the record's length can fill is refused as E3** (section 5). The edge refuses such a part before verifying it, so it is the gate's refusal, and the independent checker names it so too, though the relation would fail Z4 on it.
24. **Withdrawn.** It placed the ceremony's command, `smtpproof/setup`; there is no ceremony (10.1).
25. **On a BULK message `List-Unsubscribe-Post` is a single field** (Z5.6). DESIGN.md's Z5 asks for the field when BULK is set, and RFC 8058 §3.1 says it holds the single key/value pair `List-Unsubscribe=One-Click`. Counting only lines equal to that literal, as draft 1 did, let a continuation turn the field's value into something else, or a second field of another value stand beside it, and the relation, the circuits and the checker all passed both. So the field is counted by name, as rule 4 counts its four, held to the literal and to no continuation. A message without BULK keeps whatever such fields MAIL wrote.
26. **Z3's outer type, and all of 1.2's Z3, are the edge's** (sections 6 and 7). A record's outer type is public and the circuit sees only ciphertext, so a part whose record is not application_data is refused before verification, as E3, as the checker refuses it: the relation named it Z3, while a real proof of it would have verified, its record able only to meet E1. In 1.2 Z3 holds nothing more, the plaintext's length being the record's, so no witness can break Z3 alone there; and Z7's 1.2 half, a server record's type, is E1's likewise. The mutation table lists these cells as no witness's (section 8).
27. **A server record's opening is Z2's** in `relation.go` and the checker, as a client record's is, and Z7 is what an opened server record may hold. Z7's text names the opening too; section 8's row for replayed server replies means it, and the relation's Z2 is where a 1.3 replay fails; a 1.2 one fails at the gate (E3).
28. **A part that opens records its kind cannot open is refused as E3** (E3, step 8). Roles follow from positions and a part's kind from what it opens (4.3), both public, so the edge refuses such a part before verifying it, as reading 23 has it for a template. The checker named it Z4 or Z6 until SMTP-M9-29 held the two readers to one table.
29. **Withdrawn.** It asked that every public wire be read by some constraint, which Groth16 needs. There are no public wires now: a public value is a constant, bound by the statement in the first challenge and by the digest of the circuit's calls in the last (5.1).
30. **The header block's order** (DESIGN-DETAILS 3.9, reading 1). The single fields come first, then the fixed signature and the full signature, then the message's other fields (SMTP-M9-04), where draft 2's assembler wrote the signatures first. RFC 6376 §5.6 asks only that a new signature go before any other DKIM-Signature field, and a verifier takes signed fields by name from the bottom up (§5.4.2) wherever the signature sits. D-SMTP-16's interop run is where this is confirmed; if a receiver objects, the fallback is another order, which costs no proof more.
31. **The fixed signature's prefix is still counted over the whole header block** (DESIGN-DETAILS 3.9, reading 2), exactly once, as Z5.5 has it, though nothing rests on a second such line being absent. That keeps Z5 word for word.
32. **No part is proven again** (DESIGN-DETAILS 3.9, reading 4). Draft 2's "a part proven again with a later `server_record_count` replaces it" becomes a later part that opens no client record. The cost is the same, one proof, and a verified part's published carry and counts can no longer change after its records left (9.3, S3). Now DESIGN.md's: "a verified part is never replaced".
33. **The check ids stay E1 to E3 and Z1 to Z9** (DESIGN-DETAILS 3.9, reading 5). The opening of C is Z1's second step, the carries are Z5's and Z6's, the counts Z8's and E3's, so §22.10's table and `TestSpecNamesEveryCheck` keep their rows.
34. **Withdrawn.** It took a group's reply estimate from public values, to fill a shape. A group's size is now its count of commands, up to 64 and a function of public values alone (4.3, K3; `TestTheNewPlannersGroupsAreAFunctionOfPublicValues`).
35. **The TLS client offers TLS 1.3's AES-128-GCM first** (4.1; DESIGN.md §14.5), as draft 2's did. Draft 3's offered ChaCha20 first, whose octets cost Groth16 half as much; over F2 they cost more than twice as much (11.2).
36. **Replies spread over more records than one env part holds go in several parts that open no client record** (SMTP-M9-39), each the longest run of whole server records that ends at a reply's end. That tells the edge that a record boundary there ends a reply, which an MX that spread one group's replies over too many records gives away; it is K3's one exception (10.2). A record no part holds then ends the send in `EnvelopeRetry`, possibly after such a part went. A part holds what the limit of 10.4 allows, so neither happens with an MX of ordinary replies.
37. **Withdrawn.** It filled the shapes' pools; there are no shapes (10.4).
38. **A circuit's digest names no package path** (10.3): it is over the circuit's calls and its name, so the release's `/v2026` module rewrite does not change the proof version.
39. **The edge holds the proof versions its build knows** (10.3), and drops none by a date: a version leaves with the build that no longer takes it.
40. **The verifier answers KEYS before the dial** (`HoldsKeySet`, SMTP-M9-35). A session needs the MX its dial chose, so the engine asks whether the version is held before it dials, and §14.5's "no MX is dialed, nothing is debited" holds.
41. **An exact resend that verifies beside its original ends the connection** (SMTP-M9-38), by E3 step 14 and DESIGN-DETAILS 3.5's "two parts reach the gate at once", where draft 2's gate passed it as a no-op. A resend after its original landed is still one, by step 3.
42. **Withdrawn**, with 43: they held the fetch of a key set, and nothing is fetched.

## 14. Open

Raised to the owner (`.stack/questions/`, one file each), and answered in `.stack/decisions/RESOLUTIONS.md`:

- `smtpproof-start-shts-wire` (QD-487): `SmtpHandshake{send_id = 1, shts = 2}` as `SMTP_HANDSHAKE = 0x1607`, sidecar to edge as soon as the handshake ends, answered by `SmtpHandshakeResult{code = 1}` as `0x1608`, 1 OK and 2 INVALID, on which the edge ends the connection. TLS 1.2 sends none. The key part follows it.
- `smtpproof-start-key-distribution` (QD-123, owner decision 266) and `details-3-key-rotation` (QD-715, owner decision 435): ended by owner decision 1214. There is no key set.
- `smtpproof-start-z1-reproof-cost` (QD-144): reopened by DESIGN-DETAILS section 3 with the measurements its estimate lacked and answered again by `details-3-key-commitment`; its rule for a confirmed miss is the m5.large's rows (11.1).
- `details-3-key-commitment` (QD-712, owner decision 433): one hiding commitment to the session's keys is public, so Z1 is proven once a connection (4.3, 7, 9.2, 9.3, 10.2).
- `details-3-speed-bar` (QD-713, owner decision 433): D-SMTP-16's rows in Groth16's units, which end with it; the new rows follow the measurements (11.1).
- `details-3-recipient-groups` (QD-714, owner decision 434), which also answers `smtp-m9-22-recipient-classes`: envelope groups on one connection and no recipient class (4.3, 10.4).
- `details-3-metadata-rows` (QD-716, owner decision 253): smtp-2 amended. smtp-7, the fetch of a key set, has nothing left to describe.
- `plan-SMTP-preamble-byte-count`: applied in `prover.go` (reading 14).
- `plan-SMTP-data-connection-lifetime`: grants become per `ur/` service, SOCK-M9-01's, with nothing in this module.

- `smtp-m9-33-part-memory-default` (QD-1115): Groth16's memory budget, ended with it. A proof's memory is 11.3's.

Raised and not yet answered: none.

Reviews, which run alongside and hold neither a freeze nor a release (owner decisions 1195 and 1196). None is done:

- soundness and zero knowledge, argued in writing by two engineers who did not write the circuits (D-SMTP-16): S1 to S7 and K1 to K4 (9, 10.2), beginning with the weak points of 9.10;
- the proof system, `zk/vole/SECURITY.md`'s points in its order (9.10);
- the circuits, `zk/f2` and `part_circuit.go`, which nobody outside this build has read;
- the vectors of 5.1 against an implementation written apart from this module;
- Z5 against what real receivers and hops do with a line past 998 octets, or with an octet they take for a line ending (9.10);
- the gadgets' Go code over the witness, which is not claimed constant time (10.2). The timing an edge can observe is a part's seconds of proving, so this is a local attacker's item on a prover host, not the edge's.

Evidence that is measured or made, not reviewed, and is still missing (§22.10):

- D-SMTP-16's speed, coverage and interop runs on its named hardware, on a phone and in a browser, and with the census MXs, for which the command has still to be written (11.3, section 12), the interop run also confirming reading 30's header order;
- FS-31's rows that change a witness, and its RecordMx and forging-edge rows, at T3, where they do not yet run (section 12);
- a hundred sends at once through one edge.

# evs format 1

The bytes of §11's format 1 that DESIGN.md names without fixing: its enumerations and refusal codes, the encodings of the stored objects and the ids in their keys, the fixed layouts of segments, record headers, batches, window entries and refusal records, the push payload's framing, and the HTTP bodies of push, part, seal, lease, read and the listings. `evs.proto` holds every value that is protobuf. §11.5 to §11.13 own the design. Where this file and DESIGN.md part, DESIGN.md wins, and the mismatch is reported.

**Status.** Proposed, as plan-EVS1-format-bytes's first option: EVS1-M2-01, EVS1-M2-04 and EVS1-M2-05 write the missing bytes here, `testdata/evs/` pins them in vectors as those tasks land, and design-records folds this file into §11.6 before M2's entry review, where peer review judges real bytes. Nothing is frozen: the specification freezes at M2's entry review and the bytes at its exit review (§23.8). A choice a reviewer dislikes costs a vector rewrite. Each rule below cites the owner's answer it comes from, by question file and row, and the last section lists what this file chose beyond those answers. One part waits on a question this file raised, the §2.8 rows of the fields `testdata/evs/metadata_rows.yml` lists as pending, and says so where it appears.

## Common encodings

- **Integers** in a fixed layout are big-endian, unsigned unless named signed. Times are milliseconds since the Unix epoch, UTC, as signed 64-bit integers, unless named seconds or days (plan-EVS1-format-bytes#7).
- **Ids** are 16 bytes: repo, ref, push, slot, parcel, drop, deletion and file ids, sidecar and client ids. A segment id is 32 bytes, the SHA-256 of the segment's bytes. A token is 16 bytes, and a token path is its tokens concatenated in order, 16 B per component, at most 32 components.
- **Protobuf.** Every message is proto3 from `evs.proto`. No message holds a map or a oneof (§22.5), so `proto.MarshalOptions{Deterministic: true}` writes one encoding for a value on every leg. A reader keeps the fields it cannot name. Hashes and signatures cover bytes as received, never a re-marshal (§22.6): `entry_sha256`, `statement_sha256`, `parts_sha256`, every payload hash, C_v and every Merkle leaf read the stored or received bytes.
- **AEAD.** Every seal is XChaCha20-Poly1305 with a random 24 B nonce, written nonce | ciphertext | 16 B tag unless a layout below places them (§11.6's nonces row). Nothing is encrypted deterministically.
- **Keys** are §10.5's, each `HKDF-SHA256(RK_g, salt repo_id, info "UR evs 1.0 " || purpose || u64be(g))`, through `EvsRepoKey.DeriveKey`: `fek` wraps object keys, `manifest` seals names, entry fields, push metadata and ref names, `path` keys tokens, `ref` keys ref ids from RK_1 for the repo's life.
- **Statement hash.** `statement_sha256` is the SHA-256 of a Signed `EvsPush`'s bytes as received.

## Enumerations

Each is an `evs.proto` enum, so the numbers live in one place. Fields the design fences as `uint32` (`ref_kind`, `ref_mode`, `kind`, `flags`, `layout`, `versioning`) carry these numbers.

| Value | Numbers | From |
|---|---|---|
| Ref kind (`EvsRefKind`) | 1 shared, 2 owned, 3 deposit, 4 erasure | plan-EVS1-format-bytes#6 |
| Ref mode (`EvsRefMode`) | 1 git, 2 file | `EvsPush.ref_mode`'s comment |
| Entry kind (`EvsEntryKind`), `EvsEntryVersion.kind` and `EvsName.kind` | 1 file, 2 directory | #6 |
| Record kind (`EvsRecordKind`) | 1 checkpoint, 2 diff, 3 chunk | #6 |
| Key ref kind (`EvsKeyRefKind`) | 0 the container's own key block, 1 a slot | #3 |
| Oid kind (`EvsOidKind`) | 1 SHA-1, 2 SHA-256; format 1 writes SHA-1 only | #3, #4 |
| Batch record type (`EvsBatchRecordType`) | 1 push, 2 part, 3 seal, 4 reseed | #6 |
| Repo kind, `repo/`'s kind | `acl.proto`'s `RepoKind`, general 1 to secret 9 | #6 |
| Repo state (`EvsRepoState`) | 1 keying, 2 active, 3 deleted, 4 shredding, 5 shredded; a migration's 6 arriving, 7 moving, 8 moved | #6; storage-plan-wire-numbers (owner decision 816) |
| Store mode (`EvsStoreMode`), a moved repo's destination | 1 hosted, 2 network, 3 island | storage-plan-wire-numbers |
| Moved repo's frees (`EvsMovedFrees`) | 1 begun, 2 done; none until they delete its history | §11.12's Migration |
| Payload section (`EvsPayloadSection`) | 1 to 14, below | #7 |
| New-object kind (`EvsNewObjectKind`) | 1 segment, 2 staged segment (format 2), 3 slot | #7 |
| Why content is lost (`EvsLossReason`) | 1 not_replaced, 2 drop_missing, 3 drop_cancelled | owner decision 1612 |
| Read path state (`EvsReadPathState`) | 1 collected, 2 drop_pending, 3 dropped, 4 provisional, 5 lost, all format 2's | #8, protos-services-read-states |
| Read object kind (`EvsReadObjectKind`) | 1 segment, 2 slot, 3 map part, 4 log page, 5 batch record | this file |
| Push outcome (`EvsPushOutcome`) | 0 settled, 1 unknown | this file |

## Refusal codes

`EvsRefusalCode` is §11.8's fixed code table. The head's 16 B `EvsRefusal` record holds a code in 2 bytes, and `EvsRefusalReply.code` names why evs answered anything but a 200, on every route: every such answer carries a code, so a client tells each apart by its code alone (owner decision 411). A code has one status, and its range says how it lives:

- **1 to 63: recordable.** What §11.8's refuse row records in the head before answering, which every later attempt of the push id then gets with `recorded: true`. Some of these codes are also final in a case the refuse row names, such as 5c's VERSIONING from a kind or ref rule and 5d's INDEX_EPOCH below the head's (plan-EVS1-format-unsupported). 1 to 25 are plan-EVS1-format-bytes#6's. Format 2's refusals are numbered from format 1, so a format-1 binary after a rollback answers a recorded one by its code.
- **64 to 127: final.** Refusals the head or a terminal `repo/` state settles for good, which are never recorded.
- **128 and up: refuse nothing.** The client may retry the same statement.

| Code | Name | Status | Where |
|---|---|---|---|
| 1 | SCOPE | 403 | 5c's scope |
| 2 | TIME_STALE | 409 | 5b's time |
| 3 | REPO_KEYING | 409 | 5c: `repo/` keying; and, final and never recorded, every route but the migration's of an arriving repo, with `arriving` where the move of its whole store brings it |
| 4 | REPO_DELETED | 409 | 5c: `repo/` deleted |
| 5 | QUOTA_PAYMENT | 402 | 11.13's storage limit, a purchase lifting it (§20.7) |
| 6 | QUOTA_LIMIT | 403 | the storage limit otherwise; never 429, which refuses nothing |
| 7 | CLUSTER_FULL | 507 | the storage limit at §19.9's cohort limit |
| 8 | GATE_CLOSED | 412 | 5d's predicate |
| 9 | INDEX_EPOCH | 409 | 5d's index epoch |
| 10 | MAP_PARTS | 409 | 5e: a map's parts missing or over 24 h old |
| 11 | EPOCH_SOURCES_FULL | 412 | 5e |
| 12 | PATH_EPOCH_DUE | 412 | 5e: a creation while a mapper's block holds the ref (§11.6's block row; QD-1057); no due blocks creation (QD-1046) |
| 13 | DIRECTORY_FULL | 409 | 5g |
| 14 | SEGMENT_GONE | 409 | 5h: a receipt past its age |
| 15 | VERSIONING | 409 | 5c and 5h |
| 16 | SLOT_UNKNOWN | 409 | 5h's slot rule |
| 17 | SLOT_STALE | 409 | step 6 |
| 18 | NOTHING_TO_ERASE | 409 | 11.12 |
| 19 | DROPPED | 409 | 5h (format 2) |
| 20 | DROP_PATH | 409 | 5c (format 2) |
| 21 | DROP_CONSENT | 409 | 5c (format 2) |
| 22 | DROP_STATE | 409 | 5c (format 2) |
| 23 | DROP_BOUNDARY | 409 | 5h (format 2) |
| 24 | DROP_LIST | 409 | 5h and the checks row (format 2) |
| 25 | FORMAT_UNSUPPORTED | 409 | a format-2 construct, with `needs_format` (plan-EVS1-format-unsupported) |
| 64 | REF_MODE | 409 | 5c's ref rules, and plan-EVS1-ref-name-bytes#3's erasure ref |
| 65 | PUSH_ID_REUSED | 409 | 5a |
| 66 | NON_FAST_FORWARD | 409 | 5f and the lease, git mode |
| 67 | BASE_STALE | 409 | 5f, file mode, including an EXACT_HEAD version or chain mismatch |
| 68 | PATH_CONFLICT | 409 | naming the paths: 5g, 5e's tail, a seal's rerun, a BASE's other changes |
| 69 | PATH_EPOCH | 412 | 5e: an older epoch |
| 70 | SHREDDING | 409 | 5c, and restore past deleted; in a recovery (`reseed` on), `PUT /evs/v1/repos/<id>` and `/reseed` for a repo past restoring, its RepoDelete carrying now, undated or past the 7 d window (QD-1062) |
| 71 | DROP_KIND | 409 | 5c (format 2) |
| 72 | SEGMENT_STALE | 409 | the segment route, and a re-upload |
| 73 | STATEMENT_MISSING | 409 | DELETE and restore without their projected statement; in a recovery, `PUT /evs/v1/repos/<id>` for a repo re-seeded as deleted whose RepoDelete the projection names no signer for |
| 74 | GROUP_NOT_READY | 409 | the activate route (plan-EVS1-repo-activate-route) |
| 75 | MAP_SOURCE | 409 | 5e, a PATH_EPOCH: its map's source unknown, under another chain or of an epoch no longer current, and a map part whose key holds other bytes (DESIGN-DETAILS 9.2.6) |
| 76 | REPO_PLACED | 409 | `PUT /evs/v1/repos/<id>`: `place/` names another creator, or `repo/` holds another repo than this create's, which alarms; the client picks another id and files its RepoCreate again, where STATEMENT_MISSING keeps the id (owner decision 411) |
| 77 | MOVED | 409 | every route of a repo a migration moved out, `moved_to` naming the destination's mode, which the device's current store then routes to; the source's `repo/` is a tombstone for good (§11.12's Migration; owner decision 816) |
| 128 | INVALID | 400 | a body, statement or signature that does not parse or verify, or a statement over its bound, 4,334 B |
| 129 | NOT_FOUND | 404 | a repo, ref or object evs holds no record of, and a path or method no route takes |
| 130 | PARTS_MISSING | 409 | a seal's part missing at its place |
| 131 | BUSY | 429 | 8 lost head races |
| 132 | FOLD_BEHIND | 429 | step 6 |
| 133 | TIME_AHEAD | 429 | 5b |
| 134 | RESOURCE_EXHAUSTED | 429 | the write budget, and a quota's window (§20.7) |
| 135 | WAIT | 429 | another push's lease, a fence wait, or a refusal meeting 8 live records or a refusal fence under 1 s old |
| 136 | UNAVAILABLE | 503 | the store unreachable, evs's clock unsure, the HDD share, or the outcome unknown |
| 137 | UNAUTHENTICATED | 401 | every route: a token that does not authenticate, or one whose client, sidecar or member a `rev/` object voids (§7.8); the daemon mints a new token and retries once, where 403 SCOPE means the state no longer grants the right (owner decision 411) |
| 138 | MOVING | 409 | a push to a repo at its cut-over: the device's write queue keeps the same statement for the destination, or for the source again if the move aborts (§11.11, §11.12's Migration; owner decision 816) |

A 429 and a 503 carry `retry_after_ms` and a Retry-After header of the same delay rounded up to whole seconds. A 503 whose attempt may still have committed sets `outcome` to unknown, and the client's retry with the same push id and statement resolves it (§11.8's outcomes). A refusal past a quota carries `quota`, §20.7's QuotaRefusal. A route that meets a refusal no row above names takes the next free code in the range its refusal belongs to, here and in `evs.proto` at once.

## Ids and object keys

- **Ref ids.** `ref_id = HMAC-SHA256(K_ref, "ref" || ref name bytes)[:16]` (§11.6). The ref name bytes are `<b>` for `refs/heads/<b>`, the full `refs/tags/<t>` for a tag, and the bare name for every other ref, such as `main`, `ur/<sidecar_id>/…`, `ur/index`, `ur/lfs` and `cards`; `<sidecar_id>` inside a name is `Id.String()`, 36 characters, and a conflict ref's `<time>` is UTC `yyyymmddThhmmssZ` (plan-EVS1-ref-name-bytes#1 and #2).
- **Deposit ref ids** are the first 16 B of SHA-256(repo_id || sidecar_id), and the erasure ref's id is the first 16 B of SHA-256("UR evs 1.0 erasure" || repo_id) (plan-EVS1-ref-name-bytes#3). Deposit and erasure refs stay at path epoch 1 for life, their entries named by random 16 B ids (plan-EVS1-epoch-kinds#2).
- **Tokens.** t_i = HMAC-SHA256(K_path_p, t_(i-1) || name_i)[:16], t_0 sixteen zero bytes, over a component's raw bytes: nothing is normalized, so NFC and NFD spellings are two paths, and a component that is empty or holds a slash or NUL, which git's tree format cannot hold, is refused. A token path is 1 to 32 components in a change, or the empty path, the ref's root, in a directory's delta alone; a covering prefix may be shorter, down to the empty path, which covers every change. Deposit and erasure-ref entries take random 16 B ids in tokens' place (§11.6, plan-EVS1-epoch-kinds#2).
- **In object keys** repo, ref, slot and parcel ids are lowercase hex with no dashes; segment ids lowercase hex of their 32 B; tokens 26 lowercase RFC 4648 base32 characters, unpadded; versions, epochs, page numbers and parts decimal, zero-padded to 20 digits. A map's `<map>` is its `path_map_sha256` in lowercase hex. A batch's `<instance>` and `<seq>` are 8 lowercase hex digits each (§11.8's batches). The deepest `idx/` key is 956 B, within §11.3's 1,024 (plan-EVS1-format-bytes#9).
- **Entry state.** Objects carry no user metadata, except an `idx/` entry's state while its head lists sources: the key `entry-state`, whose value is `carried:<source epoch in decimal>`, `fresh` or `removed`, read by HEAD (plan-EVS1-entry-state-metadata).

## The chain and the digest

- C_0 = SHA-256("UR evs 1.0 ref" || repo_id || ref_id); C_v = SHA-256(C_(v-1) || push_id_v || statement_sha256_v) (§11.8).
- The paths digest is a 64-bit Bloom filter, k = 2: for each token path it covers, h = SHA-256("UR evs digest" || token path), and it sets bits u32(h[0:4]) mod 64 and u32(h[4:8]) mod 64. It is written as a u64 whose bit i is index i (#7).
  It covers each changed token path and, when the change list is not inline, each covering prefix in `changed_prefixes`. A query asks of a path and of each prefix holding it down to its first component; the empty path is no query, since no change names it. A miss on all of them proves the push changed neither the path nor a directory holding it, and a match only sends the asker to the change list.
- Merkle trees are RFC 9162's: leaf SHA-256(0x00 || bytes), node SHA-256(0x01 || left || right). A change's leaf is its `EvsChange` bytes as listed. Changes sort by their token paths' bytes, each part a contiguous run in part order; a part's `changes_root` is over its changes, and a statement's over its parts' roots as 32 B leaves (§11.6's merkle row).
  A one-part push whose change list is not inline states `changes_root` over its changes directly, so an inclusion proof is one RFC 9162 path there and two, part level last, in parts. The order is strict: a path listed twice is refused as out of order. The empty tree's root is SHA-256 of no bytes. An absence proof (§11.9) speaks for one token path: its leaves sort on either side of it, and they are adjacent in one part, the last and first of adjacent parts, or, with one side empty, the list's first or last leaf. A one-part proof's tree size must equal the statement's `change_count` and a part-level proof's its `part_count`; a part's own size is signed nowhere, so the two leaves of one part must claim one size, and RFC 9162's split of leaves from nodes lets no other leaf stand where a part's first or last does. A reader asks for absence proofs of the path and of each prefix holding it that a covering prefix covers.

## Segments, object keys and record headers

A segment (§11.6) is at most 8 MiB: a public header, then for a general repo the wrapped-key block, then records, then random padding to Padmé(length). Its id is the SHA-256 of all its bytes.

| Bytes | Field |
|---|---|
| 0-3 | "URvs" |
| 4 | format: 1; 2 for format 2's kind-5 header |
| 5 | flags: 0 in format 1, and a reader refuses any other |
| 6-7 | zero |
| 8-23 | repo_id |
| 24-31 | generation g, u64 |
| 32-47 | a kind-5 header only: the push_id that introduces it (format 2) |

The widths of the public header are this file's; §11.6 gives its fields. The **wrapped-key block** is 72 B: 24 B nonce | 32 B object key sealed | 16 B tag, under fek_g, g the header's generation, AAD "UR evs 1.0 object key" || repo_id || u64be(g). In a general repo's kind-1 segment it sits at byte 32, records following at byte 104; in a kind-5 segment at byte 48. An inline chain's first inline record opens with the same block, and the chain's later records use that key. Slot-keyed repos and deposits have no block (plan-EVS1-format-bytes#2).

A **record** is a 160 B header, then its body in 64 KiB STREAM frames under its object key: nonce = the header's 19 B prefix || u32 frame counter || a final-flag byte (1 on the last frame, else 0), AAD repo_id || file_id || record_id || u64be(generation) || u32be(frame index), as in age (§11.6). The header is 24 B nonce | 120 B sealed | 16 B tag, under manifest_g (a deposit's K_dep, below), g the segment header's generation or an inline record's push generation, AAD "UR evs 1.0 record" || repo_id || u64be(g) (#3). The 120 sealed bytes:

| Bytes | Field |
|---|---|
| 0-15 | record_id |
| 16-31 | base_record_id, zero unless a diff in an entry's chain; a history diff's is zero (DESIGN-DETAILS 8.2.2) |
| 32-63 | oid; SHA-1 left-aligned and zero-filled |
| 64-79 | slot_id, zero unless key_ref_kind 1 |
| 80-87 | generation, u64 |
| 88-95 | body_length, u64 |
| 96-97 | key_index, u16 |
| 98 | kind |
| 99 | key_ref_kind |
| 100 | oid_kind |
| 101-119 | nonce_prefix, 19 B |

The widths of the frame AAD's generation and index are this file's. The header's `generation` is the one its frames' AAD names: the container's g for key_ref_kind 0, which a reader holds to the segment header's or the inline chain's, and for key_ref_kind 1 the slot key's own generation, which a reader holds to that key's `EvsSlotKey.generation`, so a versionless path's slot key keeps opening after a rotation. A body of L bytes is max(1, ceil(L / 64 KiB)) frames, every one but the last full and the last the remainder, empty only when L is 0; a whole record is 160 + L + 16 per frame bytes, which a locator's length must equal; and L is at most 8 MiB, since a record lives in a segment or inline. kind 1 to 3, key_ref_kind 0 or 1, oid_kind 1 (SHA-1, plan-EVS1-format-bytes#4), a generation from 1, a slot only for key_ref_kind 1 with key_index below 64, and a base only for a diff; a reader refuses any other header as tampering.

An **inline record** (§11.7: a chain that pads to at most 16 KiB) is its locator's bytes: for the chain's first record the block of a fresh key under fek of the push's generation, then the record; for a later one the record alone, under the chain's key and with the chain's generation in its header; either then random bytes to Padmé of its length, as a segment pads, so an entry version, which evs sees, shows no exact record length. A locator's bytes are at most 16 KiB.

EVS1-M2-04 owns the record and segment codecs and pins these in `testdata/evs/record_vectors.json` and `segment_vectors.json`.

**Deposits.** A depositor holds no manifest key, so a deposit seals its record header, its entries' `sealed_fields` and its push's sealed metadata under K_dep = HKDF-SHA256(object key, salt repo_id, info "UR evs 1.0 deposit"), the object key being the deposit's own, which its slot wraps by HPKE to the drop key. The header uses #3's layout with key_ref_kind 1; a push's sealed metadata goes under the K_dep of its first entry; bodies stay under the object key. `sealed_ref_name` stays empty and deposit entries carry no name row. A reader takes the slot from the entry's cleartext `slot_ids`, opens it with the drop private key, then derives K_dep (plan-EVS1-format-bytes#5).

A deposit's slot key is HPKE in base mode with §10.6's wraps' suite, X-Wing (`MLKEM768X25519`), HKDF-SHA256 and AES-128-GCM, info "UR evs 1.0 deposit key" and AAD repo_id || u64be(g), g the drop key's generation, which `EvsSlotKey.generation` carries: enc 1,120 B | the 32 B key sealed | 16 B tag, 1,168 B. A **slot object** lists its keys in ascending `key_index`, all wrapped one way, under fek or to a drop key; a slot every key of which was erased stays, holding none.

**Record slot rows** (QD-739; question record-m2-01-slot-row-salt, option 1). A record log's stream push keeps its entries' keys in its one slot as rows, not object keys: a row is an entry's 32 B key || its 256-bit salt, 64 B (RECORD.md section 5.2), and the slot holds it as a 104 B **record slot row block**: 24 B nonce | the 64 B row sealed | 16 B tag, under fek_g, g the `EvsSlotKey.generation`, AAD "UR evs 1.0 record slot row" || repo_id || u64be(g). The key and the salt share one block, so the ERASE naming the row's `(slot_id, key_index)` destroys both at once, and neither sits in the entry file, whose own key is another slot's. The label keeps a row from opening as an object key and a key as a row; a slot-keyed record header names an object key's 72 B block, never a row. A slot's keys are all of one width, 72 B, 104 B or 1,168 B, which is all evs checks of them: it opens none (I-1). 64 rows are 6,656 B of blocks, and their slot, each key's index, generation and framing included, stays within §11.8's 8 KiB at any generation.

## Sealed values and names

- `EvsEntryVersion.sealed_fields` opens to `EvsSealedFields`, and a push's sealed metadata to `EvsSealedMetadata`. Each is sealed as 24 B nonce | ciphertext | 16 B tag under manifest_g, g the push's generation, AAD "UR evs 1.0 fields" or "UR evs 1.0 metadata" || repo_id || u64be(g) (#9). `content_sha256` is set for versioning 1 and 2 only, which are format 2's.
- `EvsSealedMetadata` holds §10's (group_id, epoch, epoch_authenticator) the writer pins, as §6's `GroupHead`; the provenance, §5.5's agent id and format 2's tainted bit, which format 1 ignores; in git mode every commit of the update, oldest first, each with its sealed changes against its first parent, so export rebuilds every original oid (§11.7's mapping to git); and an import's Signed `EvsImport`.
- From v1 the provenance of a push made for an agent carries the agent's subkey signature beside its `agent_id` (QD-159; EVS1-M6-02): `agent_cert` the marshalled `AgentCert` for the subkey, which carries no signature of its own and stands under the push's double signature, since `sealed_metadata_sha256` covers the sealed metadata it rides in (owner decision 821), `agent_key_id` SHA-256 of the subkey's public key, and `agent_signature` its Ed25519 signature over §6.9's provenance bytes "urnetwork-sidecar-v1/" || "evs-agent" || 0x00 || message, a purpose no statement is signed under (the statement's own is "evs-push"), message = repo_id || ref_id || push_id || i64be(time_ms) || u32be(n) || the push's n carried commits' 20 B oids in `commits`' order (none outside git mode). The statement that names the push id is the identity key's, and a push id commits at most once, so the signature speaks for this push and its commits alone. A reader checks that the certificate names the sidecar that signed the statement, the statement's `time_ms` before its `not_after_ms` and within the 30-day bound, then the signature; one that fails alarms as tampering and the push reads unattributed; no certificate is agent_asserted. Nothing of it reaches a field evs reads.
- A name (§11.7's name row) is sealed alone: the name, then 0x80 and zeros to the next multiple of 64 B, under a random 24 B nonce with a 16 B tag, AAD repo_id || u64be(p) || parent token || child token, p the path epoch whose tokens the row uses, under manifest_p. The key's generation and the AAD's widths are this file's reading, for EVS1-M2-04's vectors to pin.
  The padding is exactly one step: a reader refuses a marker outside the last 64 B, or a non-zero byte after it, and then recomputes the child's token from the parent's and the name, refusing a mismatch. A carried row (`EvsName.epoch`) opens under its source epoch's manifest and path keys and its directory's token in that epoch, an epoch older than its table's. A table that lists a token twice, or a kind other than file and directory, is refused whole. The 448 KiB bound counts each row as the table encodes it with its epoch cleared.
- A file's sealed fields hold a 16 B `file_id`, a git file mode (100644, 100664, 100755, 120000 or 160000; a directory is no file) and a SHA-1 oid; format 1 refuses `content_sha256` as FORMAT_UNSUPPORTED.
- **Erasure notes** (§11.12's push and rekey rows; QD-682; question evs1-m2-30-erasure-note-format). An ERASE's and a CLOSURE's note is `EvsSealedMetadata.erasure_note`, sealed with the rest of the push's metadata under manifest_g. An ERASE's is erasure id 16 B | flags u8, 1 where this ERASE ends the erasure and 2 where a stretch follows | the stretch, where one does | the caller's note bytes of what the keys covered (RECORD's sealed note, MAIL's documents), which may be none: 17 B at least. A stretch is ref id 16 B | newest version u64be | its push id 16 B | oldest version u64be | its push id 16 B | path length u16be | path (a deposit's token for a deposit): the versions of one path, from the newest down to the oldest, whose every key this ERASE and earlier ones destroyed. An erasure of a path of more versions than one ERASE takes keys of goes in several, and one that goes on after a restart passes over what a stretch of the same erasure, or one its own device signed, covers, once the path's history shows both its ends. A CLOSURE's is its erasure's id alone, exactly 16 B, no caller bytes. An ERASE changes no path, so it creates nothing on the erasure ref, which evs takes as a creates-only push of no change. A reader refuses an ERASE that changes a path, or whose note is under 17 B or has a stretch that is cut short or whose newest version is below its oldest, and a CLOSURE whose note is not 16 B. A note with a flag the reader doesn't know is a newer version's: the reader says which flag it lacks and in which repo, asks for an update, and never says the repo is damaged. One DROP carries one, the DROP that erases a file (§11.12's file row), laid out as an ERASE's with complete 1; its reader lists the erasure by it and checks the DROP by its own rules alone, and an unreadable one is an ordinary DROP's. No other push carries one. A file erasure's caller bytes, in its ERASE and its DROP alike, are the lines `ur-file-erasure`, the ref's id, the newest version erased and the removal's ref version in decimal with one space between, then the path to the end, which may hold a line break.
- **Completion ERASEs** (§11.12's push and reconcile rows; QD-1132; question record-m10-01-complete-with-no-key-left). Where an erasure ends with no ERASE that destroys a key left to say complete (an index rewrite that finds no file to rewrite, the resume of an orphaned CLOSURE whose ERASE found its keys gone, a mailbox erasure no i/ segment holds), its eraser sends one more ERASE, from an admin of the repo, whose note says complete and whose erased list names only keys an earlier ERASE of the same erasure_id destroyed: by the client's rule, one key that an ERASE of the erasure named first and no ERASE has named since. It destroys nothing, and a reader reads it as completing its erasure and nothing more, changing no cached key, slot copy or mask for it, so the next CUT drops the erasure from its ref's set. Its statement is format 2's, flagged 1024 COMPLETION beside 64 ERASE and no other flag (QD-1137; question erasure-completion-erase-evs-cannot-read-complete), since evs cannot open the note; a format-1 reader refuses it as FORMAT_UNSUPPORTED {needs_format: 2}, and the flag on any other push is INVALID. evs takes one from an admin only when no slot still holds a key it names (else 400 INVALID), an earlier committed ERASE of the erasure ref named each key, looking back from the head over at most `EvsSettings.CompletionLookbackCount` ERASEs (1,024), and the newest such for each key carries no COMPLETION; else 409 NOTHING_TO_ERASE, recorded. So a racing runner's second completion, which names the key its twin took, is refused, and a late copy's ERASE leaves a key no completion took. An unflagged ERASE naming no held key stays NOTHING_TO_ERASE. A reader refuses a completion whose note says nothing complete, and reads one as completing its erasure only where an earlier ERASE of the same erasure id named each key it names, and as completing nothing otherwise.
- **What a repair writes over** (DESIGN-DETAILS 16.2.7's metadata row; QD-833; question evs1-m6-04-repair-written-over). A repair form, a write over an event of a path its writer ignores under the repo's prefix rules, names what it writes over in `EvsSealedMetadata.written_over`, sealed with the rest of the push's metadata under manifest_g: for every path the push repairs, the push id of each event of that path the writer ignores, above the path's effective version and up to evs's newest, 16 B each, all the paths' together in ref-version order, so a push two paths' ignored events came from is named once. The writer takes them from the walk that found the effective version (16.2.5), or, where its read record answered with no walk, from the same events read again by number. Every other push leaves the field empty, a git-mode ref's re-creating push included, and a push from before the field has none. It is for `ur evs log` alone, which marks each version a later repair names with that repair's version: a reader checks nothing against it and takes an absent list, a list in a push it ignores, and a list holding an id of another width as no list, so nothing a reader shows of a version's content or verdict rests on it.
- A creating push's ref name (payload section 15) is sealed alone under manifest_g, g the push's generation, AAD "UR evs 1.0 ref name" || repo_id || ref_id, its plaintext the ref name's bytes unpadded (DESIGN-DETAILS 8.2.2). A reader opens `EvsHeadSummary.sealed_ref_name` so and compares it with the creating push's `EvsSealedMetadata.ref_name`.

## Statements and payloads

A statement is a Signed `EvsPush`, at most 4,334 B as signed (§11.6's <= 5 KiB under owner decision 821: format 1's 1 KiB grown by what the identity key's 3,373-byte double signature adds; `EvsFormatSettings.StatementMaxByteCount`). A **payload** is a sequence of sections, each type u8 | length u32 | bytes, in ascending type, each at most once and absent when empty (#7). Inside a section, repeated items are u32 length | bytes, but part hashes and DROP lists are bare 32 B values. Each `*_sha256` field of the statement hashes its section's bytes, the type and length excluded.

| Type | Section | Its bytes | Hashed by |
|---|---|---|---|
| 1 | entry versions | an item per change that writes an entry, in change order: the `EvsEntryVersion` bytes its `entry_sha256` names | each change's `entry_sha256` |
| 2 | sealed metadata | the sealed `EvsSealedMetadata`, one value | `sealed_metadata_sha256` |
| 3 | inline records | none in format 1: held for kind 3's push-payload range, refused as INVALID when present (below) | none |
| 4 | change list | an item per change, sorted: its `EvsChange` bytes, only when the statement carries `changes_root` | `changes_root` |
| 5 | part hashes | each part's SHA-256 in part order, bare | `parts_sha256` |
| 6 | new objects | an item per segment or slot the push introduces: kind u8 \| id (32 B, a slot's 16 B) \| padded_size u64 \| upload_day u32 (days since the Unix epoch, 0 for staged segments and slots) | `new_objects_sha256` |
| 7 | slot bodies | an item per new slot, in the order of its kind-3 new-objects item: its `EvsSlotObject` bytes; carried to evs, a push in parts' in its seal request and in no part, and kept in no push record (below) | none: a key that is not its record's fails that record's AEAD |
| 8 | erased list | an item per erased key: slot_id 16 \| key_index u16 | `erased_sha256` |
| 9 | DROP body | the `EvsDropHistory` bytes, one value (format 2) | `drop_sha256` |
| 10 | DROP lists | each `EvsDropPath`'s listed `entry_sha256` values in `paths` order, ascending within a path, bare (format 2) | each path's `listed_sha256` |
| 11 | tail moves | an item per move: its `EvsPathMove` bytes | `path_tail_sha256` |
| 12 | source paths | an item per change, in change order: that change's `EvsSourcePath` encodings, each u32 length \| bytes, none for a change no listed source may hold | `source_paths_sha256` |
| 13 | reuse list | an item per committed version a new version's segments cite: ref_id 16 \| entry version u64 \| its token path | none: it only points 5h at what the chains, under their `entry_sha256`, already name |
| 14 | Merkle proofs | an item per entry version, in section 1's order: its `EvsMerkleProof` to its part's `changes_root`, empty when the change list is inline | `changes_root` |
| 15 | ref name | a creating push's ref name, sealed alone: 24 B nonce \| ciphertext \| 16 B tag under manifest_g, g the push's generation, AAD "UR evs 1.0 ref name" \|\| repo_id \|\| ref_id; evs copies the bytes into `EvsHead.sealed_ref_name` | none: `EvsSealedMetadata.ref_name` repeats the name under the statement's signature, and a reader compares the two |
| 16 | overlay base | a creating push's `EvsOverlay` bytes {ref_id, version}; evs copies it into `EvsHead.base` | none: `EvsSealedMetadata.base` repeats it, and a reader compares the two |

Sections 1, 2 and 4 to 6 and 9 to 11 are plan-EVS1-format-bytes#7's. The item layouts of sections 7, 8, 12, 13 and 14 are this file's, for EVS1-M2-05's `push_vectors.json` to pin. Sections 15 and 16 are DESIGN-DETAILS 8.2.2's, on question evs1-m2-01-ref-creation-fields's option 1: they ride only in a push that creates its ref, on no head, a placeholder or a deleted head, and evs refuses either on any other push 409 REF_MODE. Section 16 rides only on a git-mode push, names a git-mode ref other than its own at a version that ref has committed, and on the first push after a DELETE repeats the head's base exactly (none when the head has none), each else 409 REF_MODE.

**Inline records** (QD-735; question evs1-m2-01-inline-record-home, option 1). An inline record travels only inside its entry version's chain, as a kind-2 `EvsLocator` whose `inline` (5) holds the record's bytes (above) and which names no `id`, `offset` or `length`, so `entry_sha256` covers the record and a push carries it once. A version that keeps its base's inline chain and adds to it carries the chain's records again, each in its own locator. Section 3 and `EvsPushPart.inline_records` (5) stay empty in format 1: evs refuses a push or part that carries either, section 3 among a part's `sections` included, as INVALID, recording nothing, and both are held for kind 3's push-payload range (§11.6's kinds row), which ships only with a format readers learn before writers use it. Nothing renumbers. A kind-2 locator holding no record, or naming an `id`, `offset` or `length`, is INVALID at evs, and a reader refuses a version that names one. 5h adopts nothing for a kind-2 locator: its record is neither an upload nor a citation.

In `idx/` a file's newest folded version keeps its inline records and each older one has them elided: every locator's `inline` emptied, nothing else changed, the result marshaled deterministically and `EvsIndexVersion.elided` set, its leaf place kept; a version whose chain names no inline record keeps its signed bytes and is not marked. evs restores an elided version from its push record's entry versions before it serves the signed bytes: by its leaf place, or, in an inline list whose place is unrecorded, from the one write of its push whose bytes elide to its own (Path epochs, below). A reader refuses a served version marked elided. From a drop's `not_before_ms`, evs serves a listed version's entry version only when its chain names no inline record, whole or elided, and never an inline record of its chain (§11.9's serve row; format 2's drop states).

**Slot bodies** (QD-806; question record-slot-104-push-record-slot-bodies, option 1). Section 7 rides to evs and no further. At step 6 evs writes each body to its `slot/` object, from the request, before it appends the push's record, and the record keeps the payload with section 7 taken out and every other section's bytes as received, as `idx/` elides inline records. So the slot object is the one stored copy of every key a one-part push introduces, and once an ERASE has rewritten a slot no push record evs keeps or serves, in `pb/`, a parcel or a pack, holds a key it destroyed, a record slot row's key and salt (QD-739) included. No hash covers section 7, so the statement and every other section verify over the record as over the push. A retry of the push carries its bodies again; a crash between the slot writes and the record leaves slots no record names, under their statement's origin, which that statement's retry finds as its own. A reader checks a record's payload with section 7 absent, takes a slot's keys only from a slot read, and checks a section 7 a record still carries as a push's. A re-seeded one-part push's record keeps none either, whatever its mirror sends.

**A push in parts' slot bodies** (QD-819; question push-record-no-slot-bodies-part-slot-bodies, option 1). A push in parts carries section 7 whole in its seal request, `EvsPushRequest.slot_bodies`, outside every hash, and in none of its parts: `EvsPushPart.sections` never holds section 7, so `parts_sha256` covers no body, and evs refuses a part holding one as INVALID, at the part route and wherever it reads a part back. The seal's bodies are at most `SealSlotBodiesMaxByteCount`, a part's 1 MiB, refused INVALID past it, and checked as a one-part push's section 7 is, one `EvsSlotObject` with at least one key per kind-3 new object in order, a seal whose bodies do not match refused INVALID. At the seal's step 6 evs writes each slot from the request, before the seal record, which keeps no body, as a one-part push's record keeps none. A seal's retry carries its bodies again: after its commit 5a answers its version, and before it an attempt whose slots stand finds them its own. A client splits a push whose bodies pass the bound into pushes each within it. So no part record evs stores, evacuates into a parcel or a pack, or serves, and no mirror's copy, holds a key an ERASE destroyed, and a reader checks a sealed push's parts with section 7 absent. A re-seeded push in parts' parts carry none either, its slots returning by their own calls.

**Parts.** A push over 1 MiB or 1,024 entry writes goes in 2 to 1,024 parts (§11.8). A one-part push's payload, and a part with its receipts, become one batch record of at most 1 MiB beside the push's statement (Batches, below), so a builder leaves the record's framing, the statement and those receipts their room: a payload without it goes in parts, and a part is cut `StatementMaxByteCount` and the framing short of 1 MiB, less its receipts. A reader takes a part of up to 1 MiB; evs answers a record past 1 MiB 400 INVALID before its budget and its slots. Each `EvsPushPart` carries its changes, entry versions and sealed metadata slice in fields 3, 4 and 6, its field 5 (`inline_records`) empty (above), and its slice of every other section but section 7 in `sections`, framed as a payload is: joined in part order, the slices of one section are what a one-part push carries, and a slice may split anywhere. `parts_sha256` covers `sections` because it sits inside the part, which counts against the part's 1 MiB. The seal, never a part, runs a DROP's body and list checks, since only the seal reads every part (plan-EVS2-drop-list-parts). The seal itself carries no payload, only the push's slot bodies, section 7 whole, outside every hash (above).

**Changeless parts** (DESIGN-DETAILS 8.2.2's parts row; question details-8-changeless-parts). A part may hold no change when it holds a slice of a spilled section, sealed metadata or a section in `sections`, that did not fit beside the changes. Such parts come after every part that holds a change, carry no `changes_root` and are no leaf of the statement's root: `changes_root` is over the roots of the parts that hold changes, in part order, a tree of one leaf when one part does. `parts_sha256` covers every part, changeless ones included. A part with neither a change nor a slice, or a part with a change after one without, is INVALID. A push in parts may hold no change at all (QD-658; question evs1-m2-48-changeless-push-in-parts): every part changeless, the statement's `change_count` 0, no `changed_prefixes`, and `changes_root` the root of zero parts with changes, SHA-256 of no bytes; `changes_root` with a count of 0 is INVALID on any other statement. evs runs steps 4 and 5 for none of a changeless part's entries, having none, and records and hashes it as any part. A part-level proof's `size` is the number of parts that hold changes, at most `part_count`; a reader holds both proofs of an absence to one size.

**Staged bytes**, format 2's, follow the last section outside every hash: in a batch record after the payload, and in a request as `staged`.

**What EVS1-M2-05's codec reads into these rows.** A part's changes are its field-3 messages' bytes as the part was received, which its Merkle leaves are, never a re-marshal; parts number from 1 to `part_count`, and each holds at least one change but the changeless parts above. Section 5 is never carried in format 1: a part cannot hold its own hash and the seal carries no payload, so the seal computes `parts_sha256` from the parts it reads, and a payload or part holding section 5 is refused. Section 12 is present while the head lists sources, an item per change, empty for a change no source may hold. A one-part push's payload passing 1 MiB, or its entry writes passing 1,024, sends the push to parts. `changed_prefixes`' 512 B counts token bytes, 16 per component; a covering prefix may be the empty path, which covers every change, and a writer picks the deepest prefixes that keep the signed statement within its bound. A removal (`entry_sha256` empty) names a version, so one with `base_entry_version` 0 is refused. The checks row refuses as INVALID what needs no head: an entry version naming another push or base version, a locator outside kinds 1 and 2 or out of shape, layout other than 0; it leaves the versions rule to 5g, whose answer is 409. A new slot body is an `EvsSlotObject` with at least one key, one per kind-3 new object in order.

## Batches

A batch (§11.8) is at most 256 KiB, or one record of up to 1 MiB, its own header and tail counted and the batch's not: header | records | index | trailer (#7).

| Part | Layout |
|---|---|
| header, 32 B | "URpb" \| format u8 (1; 2 for a batch holding staged segments or purge candidates) \| 3 zero bytes \| instance u32 \| minute u32 (minutes since the Unix epoch) \| seq u32 \| created_ms i64 \| record_count u32 |
| record | type u8 \| 3 zero bytes \| repo_id 16 \| ref_id 16 \| push_id 16 \| signer_sidecar_id 16 \| time_ms i64 \| length u32 \| body |
| index | offset u32 \| length u32 per record, in record order |
| trailer, 36 B | index_offset u32 \| SHA-256 of every byte before the trailer |

A record's body is its items in the order §11.8's record row lists them, each u32 length | bytes: a push's Signed `EvsPush`, then its payload with section 7 taken out (Slot bodies, above); a part's Signed `EvsPush`, its `EvsPushPart`, then one item per receipt (`EvsUploadReceipt` bytes), then the head version evs checked it at as a u64 item; a seal's Signed `EvsPush`, then one item per part of its 20 B `EvsPlace`, its 32 B `changes_root` and its first token path, empty when that is the root, or for a changeless part its `EvsPlace` alone; a reseed's re-seeded Signed `EvsPush` with its payload, section 7 taken out as a push's, or, for a part of a re-seeded push in parts, a part's body (below). A push's or part's staged segments, and in a format-2 batch its purge candidates, follow its items. This framing is this file's; EVS1-M2-05 owns the batch codec and pins it in `batch_vectors.json`.

**A re-seeded push in parts** (QD-818; question evs-reseed-route-part-records, option 1; QD-836, question evs-reseed-parts-request-bound, option 1). `POST .../reseed` takes a push in parts as the push route does, a part a call and then a seal, never whole, so no reseed call carries more than one part and each stays within the route's 2 MiB body bound and the lb's 16 MiB, whatever the push's 1,024 parts hold. A part call is `EvsReseedRequest` {`statement`, `part_number` k from 1, `parts` holding that one `EvsPushPart` as the mirror holds it}: evs checks the part against the statement as the part route checks one (its push id, its index k under `part_count`, which `part_number` repeats, its `changes_root` over its own changes, no section 7), and the statement's signature at its own auth pin, then reads the ref's head; a push that stands committed there answers 200 `{version}` and nothing is written, and otherwise evs appends the part's reseed record and answers 200 `{place}`, writing nothing to the ref. The seal call is `EvsReseedRequest` {`statement`, `part_places`, one per part in part order, as their calls answered}: evs runs the push route's seal over the records at those places, taking reseed records alone, as the push route's seal takes part records alone, so neither seals the other's parts. A place holding no part of the statement answers 409 `PARTS_MISSING`, which records and refuses nothing, and parts that are not the statement's push 400 `INVALID`, each committing nothing; otherwise it writes the seal record and commits the version. A call holding more than one part, a part with no number or numbered unlike its part, a part call with places, or a push in parts' statement with neither a part nor places is 400 `INVALID`. A part call retried after an answer it lost writes a second record and the seal names one; parts no seal names, a seal that never came's or a retry's copy, are left to evacuation, which drops them once their push is dead, as it drops a posted part no seal names. evs stores one reseed record per part, whose body is a part record's: the Signed `EvsPush`, the `EvsPushPart` as sent, which carries its index under the statement's `part_count`, no receipt item, since a re-seed takes its segments from `seg/`, and the version of the head its call read as a u64 item. Beside them it stores a seal record, of the seal type, naming the parts' places as a pushed seal does, and that seal record's place is what the version's window entry names. The two reseed bodies are told apart by where the record is named: a push record's body holds two items and a part record's at least three, its last 8 bytes, so a reader takes a reseed record at a seal's part place as it takes a part record, when its body parses as a part's, and anywhere else as a push record, and refuses a reseed record whose body is the other's. The type stays the mark §11.13's slot rule reads: a slot returns only under a version committed as a reseed record, or as a seal whose every part is a reseed record. A re-seeded part carries no slot body, as no part does, and the seal call carries none (A push in parts' slot bodies, above): the push's slots return by their own calls, stripped. Evacuation resolves such a part as any part, following its seal; a one-part reseed record still counts as committed.

**A seal's part items** are therefore 20 B for a changeless part, exactly 52 B (`EvsPlace` and `changes_root`, no token bytes) for a part whose first token path is the root's empty one, and 52 B plus 16 B for each component of any other first token path; a reader refuses every other length, and a part with a change after a changeless one, as INVALID. A push in parts sorts its changes by token path, so one whose changes include the root's delta (a top-level creation or removal changes the root's table, DESIGN-DETAILS 9.2.8) names the root's empty path as its first part's, and readers, evacuation and FI-1's walk read that 52 B item as the root (QD-661; question evs1-m2-40-seal-root-part). `TestEvsSealRecordNamesTheRootAsItsFirstPart` holds the round trip. The record's other token-path items take the root as well (a change, a source path, a move, a covering prefix, an absence, a purge candidate or a DROP path), but for the reuse list's (section 13), which names a file's committed version and refuses the root, a directory with no segments to cite.

## Places, window entries and refusal records

- `EvsPlace` packs to 20 B: minute, instance, seq, offset and length, each u32 (#7).
- `EvsWindowEntry`, 64 B (§11.8's entry row): push_id 16 | statement_sha256[0:16] | place 20 | paths_digest u64 | flags u32. Flag bits are `EvsWindowFlag`'s, bits 16-31 the change count, saturating. Format 1 reads past bits 4 to 6.
- `EvsRefusal`, 16 B (§11.8's refusal row): push_id[0:8] | statement_sha256[0:2] | code u16 | until_s u32, until_s UTC seconds rounded up.

## Stored objects

| Key | Body | Notes |
|---|---|---|
| `place/<repo_id>` | `EvsRepoPlacement` | written once, on the first metadata cluster |
| `repo/<repo>` | `EvsRepoObject` | `network_id` from the creating token, checked against the projection's `AclRepo`, never changed, kept in the shredded tombstone; a reader finding none treats the repo as held (plan-EVSB-repo-network); during a migration `migration_id` with arriving, moving or moved, and `moved_to` with moved, a tombstone kept for the store's life whose move back up turns it arriving again by If-Match (QD-1559) |
| `head/<repo>/<ref>` | `EvsHead` | server-internal: readers get `EvsHeadSummary` |
| `log/<repo>/<ref>/<n>` | `EvsLogPage` | built alike by any writer, so a 412 on equal bytes is success; this message is this file's |
| `idx/<repo>/<ref>/<p>/<t1>/.../<tn>.e` | `EvsIndexEntry` | per file up to four `EvsIndexVersion`s, newest first, the newest whole and every other with its inline records elided (Inline records, above); a directory's table with `names_through`; a removal's marker; a drop mark, which format-1 writers keep |
| `slot/<repo>/<slot_id>` | `EvsSlotObject` | up to 64 keys in ascending index; an erased key leaves the list and no index shifts (#9); a key's `wrapped` is the 72 B wrapped-key block a segment carries, under fek of the key's generation, a record log's row the 104 B record slot row block under the same fek (QD-739), and a deposit's is HPKE-XWing to that generation's drop key, as above; one width a slot |
| `pmap/<repo>/<ref>/<p>/<map>/<part>/_` | a Signed `EvsPathMap` part | |

| `pidx/<repo>/<ref>/<v_first>-<id>` | `EvsPidxEntry` | create-only, never extended: one container's records of one ref, each with its version (a part its seal's), batch record type, offset and length in the container and its batch `EvsPlace`, the log pages a pack holds and the segment ids its records introduce; `v_first` zero-padded to 20 digits and `<id>` the container's id, so keys under a ref share one length (EVSB-M2-10) |
| `pack/<repo>/<pack_id>`, on the segment cluster | a container | records and log pages, written by a streamed PUT with its SHA-256 (plan-EVSB-pack-put) |
| `hp/<repo>/<parcel_id>` | a container | records only (plan-EVSB-parcel-log-pages), If-None-Match with its SHA-256 |

A container is a 16 B header, "URpk" for a pack or "URhp" for a parcel \| format u8 (1) \| 3 zero bytes \| item_count u32 \| 4 zero bytes, then its items: kind u8 (1 record, 2 log page) \| 3 zero bytes \| ref_id 16 \| number u64 (a record's version, a log page's page) \| length u32 \| bytes. A record's bytes are its batch record's as the batch held them, so a range read parses as a read at its place did, less a format-2 record's staged bytes, which no container holds (§11.13's staged row): such a record keeps its purge list, or takes format 1's form when it has none, and its length in the container, which its `pidx/` entry gives beside its `EvsPlace`, is under its place's. Items go records first, by ref, version and place, then log pages by ref and page, so a rerun over the same inputs gives equal bytes; the container's id is the first 16 B of SHA-256 over them. `testdata/evs/pidx/pack_vector.json` pins one. `pb/` holds batches above, and `seg/` segments.

## HTTP bodies

Bodies are `evs.proto` messages, `application/x-protobuf`, except a segment PUT's raw bytes (#8). Every answer but a 200 is an `EvsRefusalReply` carrying its code (Refusal codes, above).

| Route | Request | 200 |
|---|---|---|
| `PUT .../segments/<sid>?push=<push_id>[&closure=1]` | the segment's bytes | `EvsUploadReceipt` |
| `POST .../push` | `EvsPushRequest`: a one-part push's statement, payload, receipts and staged bytes, or a seal's statement, `part_places` and `slot_bodies` | `EvsPushReply`: `version` |
| `POST .../push/<push_id>/<k>` | `EvsPartRequest` | `EvsPushReply`: `place` |
| `POST .../push/<push_id>/lease` | `EvsLeaseRequest` | no body |
| `POST .../reseed` | `EvsReseedRequest`: a re-seeded one-part push's statement with its payload; a push in parts' statement with one part and its `part_number`, a call a part, then with its parts' `part_places` (QD-836); a slot with the statement of a re-seeded version naming it; a Signed `EvsReseed` alone; or a ref's `end` alone (Absent content, below) | `EvsPushReply`: `version`; `place` for a part call, or `version` when its push stands committed; empty for a slot; `losses` with an `end` or a Signed `EvsReseed` |
| `POST .../read` | `EvsReadRequest` | the framed reply, below |
| `GET .../refs[?moved_after=<push sequence>]` | none | `EvsRefsReply` |
| `GET .../log?ref=<ref_id hex>&since=<version>` | none | `EvsLogReply`, at most 1,000 statements |
| `PUT /evs/v1/repos/<id>?migration=<migration_id hex>` | as a creation's | places the repo arriving under the migration (§11.12's place row) |
| `POST .../migrate` | `EvsMigrateRequest`: `EvsReseedRequest`'s fields and calls, and a merge's Signed `EvsMoved` alone in `moved`, only while `repo/` is arriving; and on an active repo, with no `migration`, one `EvsMoved` in `moved` that another repo admin signs again over the boundary held (§11.13.1's vouch row) | `EvsPushReply`, as `/reseed` answers |
| `GET .../objects?after=<key>` | none | `EvsObjectsReply`: up to 1,000 `EvsListedObject`s by logical key, the mirror layout's names, ascending, each hashed as served (QD-1558), and the next page's `after` |
| `POST .../move` | `EvsMoveRequest`: `migration_id`, `to` MOVING, MOVED or ACTIVE, and with MOVED the destination's mode | no body |
| `GET /evs/v1/store/objects?after=<key>`, a local store's alone | none | `EvsStoreObjectsReply`: up to 1,000 of the store's objects by key as stored, ascending; a snapshot's page gives an `idx/` entry's state too, in `entry_state` |
| `GET /evs/v1/store/object/<key>`, a local store's alone | none | the object's bytes as stored |
| `GET /evs/v1/store/status`, a local store's alone | none | `storage.proto`'s `EvsStoreStatus` |

Query values are decimal, and ids in them lowercase hex. The other routes' bodies are their tasks', added here as they land.

**The read reply** is a stream of u32 length | `EvsReadFrame`, each frame one of §11.9's parts by its set fields, with no oneof: the head summary first; the statement of each version after the pin, in order, or `behind` with the first missing version; one frame per path, a directory's deltas after it one a frame (below); then the records, slots, map parts, log pages and push records they name, an object past 1 MiB spanning frames by `offset`; and last a frame with `end` set, or an error frame in its place (below). A streams read (`refs` alone, at most 64, each once) repeats per ref: its head; then each version after its pin, its statement, its push record as a `BATCH_RECORD` object numbered 0 (a sealed push's seal record, and each part's numbered by part), the segment ranges its entries' chains name (from a segment's start through the furthest record within 256 KiB, else the 104 B keyed header and each record exactly) and the slots its entries name and it introduces; `behind` with the first missing version where the pin is older than the window, which the client pages from the log, nothing more of that ref following; and `more` with the next version where the reply's 4 MiB stops it, every later ref with a version past its pin answering `more` too. A request serves at least one version whatever its size (#8; EVS1-M6-01). A reader refuses a path frame holding any `EvsReadPathState` as FORMAT_UNSUPPORTED {needs_format: 2} (protos-services-read-states). No frame passes the format's `ReadFrameMaxByteCount`, 1 MiB + 64 KiB: evs writes none past it and a reader refuses one.

**A delta's proof and a prefix's delta** (QD-681; question evs1-m2-28-rooted-delta-proofs). `EvsReadPathReply.delta_proofs` holds one `EvsDeltaProof` per entry of `deltas`, in order: that delta's inclusion proof to its own statement's `changes_root`, part level last, and empty where that statement's list is inline. A reader checks each delta of a walked statement against that statement's change of the directory's token path by it; a reply carries none or one a delta, and a delta of a rooted statement with an empty proof is refused. `EvsAbsenceProof.present` (repeated `EvsMerkleProof`, part level last, as `below` and `above` are) stands in place of `below` and `above` for the path, or a strict prefix of it, that the statement changed: that change's inclusion proof, with `below` and `above` empty. What a reader accepts turns on what the reply served. Beside any reply, a strict prefix's change that writes an entry: a directory's delta, which does not end the path (§11.7's newest row). Beside a path served holding no version, its own removal or a prefix's or plain absent, also a strict prefix's removal, which leaves it as served (QD-978). Beside a path served plain absent, with no version, removal or base, also the path's own change, a write or a removal, which the reader judges in its walk's order (QD-979). It refuses the path's own change beside a version or a removal served and a prefix's removal beside a version, either of which ends what the reply served, and a proof of another path's change. evs sends an absence for the path and for each prefix a covering prefix reaches: adjacent leaves where the statement left it alone; `present` where it changed a strict prefix by a delta; for a path it serves plain absent, `present` too where it changed the path itself or removed a strict prefix, read from the record and part those adjacent leaves come from, one inclusion proof a statement (QD-1043); and for any other reply nothing where it changed the path or removed a prefix.

**A directory's frames** (QD-662; question evs1-m2-40-unfolded-listing-frame). A directory's path frame carries its version, the statement that wrote it when the reply returns it nowhere else, its proof, its absences, `names_through` and `names`: the folded table as its entry holds it, or no table when none stands, none folded or the window having removed or created the directory since. Its `deltas` follow, each in a frame of its own in version order: a path frame with `continues` set, the path's `token_path` and that one delta in `deltas`, and that delta's one `delta_proofs` entry beside it, nothing else. The deltas are the window versions that wrote the directory after the table, or with no table those since its newest creation in the window, the served version among them as before. A reader folds each delta frame into the path before it in order, so a path's reply is one message as a reader verifies it, and refuses as INVALID a delta frame that does not follow its path's frames, names another token path, carries more than its one delta and that delta's one `delta_proofs` entry, or is one past `ReadPathDeltaMaxCount`, 255, a head window's entries, since every delta is a window version. A reader opens the table's untagged rows under `entry_epoch` and each delta's under its own statement's epoch. So a directory within §11.7's 448 KiB bound lists in any fold state, its rows spread over a push's parts never in one frame, and the frame bound stays: a path frame holds at most a table and the newest delta, a delta frame one delta.

**The error frame** (QD-662). Once evs has written the first frame the answer is a 200, so a read that fails afterwards, a frame evs cannot encode within the bound or a store read that fails, is logged, an unencodable frame as an alarm, and the stream ends with a frame whose `error` holds an `EvsRefusalReply` {code: UNAVAILABLE, retry_after_ms} in the end frame's place, never silently. A reader answers the read as that refusal, a 503 that refuses nothing, and reads nothing after it; a stream that stops with neither `end` nor `error` was cut, and is invalid. Only a write that fails, the client gone, ends a stream with nothing more.

**For how long the store takes writes** (QD-2094). The first frame of an authenticated fresh single-ref read carries `EvsReadFrame.takes_writes_ms = 9` (uint64) beside the head, for a device of the repo's own network: for how many milliseconds at least the store has refused no write of the network's for its plan or its payment. It is 1 while the store refuses them or only just began to take them, and 0 where the host can't say, as every older host. It is an elapsed time, so no two clocks are compared, and never longer than the host is sure of (DESIGN.md §11.9's writes row). A device that waits for a session's claim counts its term from no earlier than that (DESIGN-COMPUTE §7.10). It is unsigned and may only lengthen a wait. Streams reads, reads that are not fresh and other networks' devices get none.

**Exact-head file pushes (formats 1 and 2).** An authenticated fresh single-ref read of a file-mode ref, or of an uncreated ref at version 0 and C_0, returns `EvsHeadSummary.supports_exact_head = 18` (bool) when this host supports the check. The stock ACL writer requires a true value before signing or submitting a confirmed policy change. Ref listings, stream reads and cached summaries cannot establish support.

An authorized file-mode writer opts in by setting `EVS_PUSH_EXACT_HEAD = 2048` in the signed `EvsPush.flags` (field 16). At the head CAS, including each retry and a multipart seal, `base_version` (6) and `base_chain` (7) must equal the current version and chain for the signed repo and ref. A mismatch returns final 409 BASE_STALE even if all paths are disjoint. A replay of an identical, already committed push returns its original success. An older host rejects an unknown signed flag. Older format-1 and format-2 clients also reject a flagged statement as invalid during replay and need an upgrade to follow that ref past its version. The capability describes the serving instance. The flag is invalid for git mode.

**The deposit head.** A push's 200 on the caller's own deposit ref carries `deposit_head`: for a commit the version it committed, for a 5a retry the current head. So does 5f's BASE_STALE there, read from the cluster head. `consumed_through` is the head's, which the ingester declares in its CONSUME's `EvsPush.consumed_through`, the highest version of the deposit ref at or below which its read left no unconsumed deposit, and which evs copies to `EvsHead.consumed_through`, never falling (plan-EVS1-deposit-head, plan-RECORD-depositor-spool). A depositor learns nothing else of the head.

## Git mode

DESIGN-DETAILS.md section 8 settles these rules (8.2.2), and governs where it and §11.7 differ until design-records folds its 8.8 into the design. A git-mode push but a PATH_EPOCH seals an `EvsGitUpdate` in `EvsSealedMetadata.git`; evs sees its flags and changes, never its shape, a mode or an oid, so every rule here that names one is a replaying reader's.

| Row | Rule |
|---|---|
| shapes | UPDATE: FORCE when new does not descend from old, IMMUTABLE on a tag's creation, 0 to n commits, the net change of the path state (none on a tag ref), old_tip to new_tip. DELETE: flag DELETE, no commit, no change, old_tip to none. REKEY: no flag, no commit, file entries only, each with the standing mode and oid and a fresh checkpoint, no tip stated. PATH_EPOCH: flag PATH_EPOCH, no `git` field. |
| commits | the carried commits (8.2.3), parents before children, each object's SHA-1 its oid |
| changes | a commit's changes are the files that differ between its tree and its first parent's (none: the empty tree), each {path, mode, oid}, a removal with no oid, ascending by path bytes; mode is canon(m): 100644, 100755, 120000 or 160000 by git's canon_mode, and 100664 kept; a directory is never a change |
| trees | a tree object is canonical when it is what `EvsGitTree.Encode` gives for its entries; a commit's `trees` holds every tree of it that is not canonical, unless its first parent holds that object at that path |
| history | a history record is a checkpoint, a chunk or a diff (§11.6's record, 160 B header); its header's base_record_id is zero, since its base is named by oid; it sits in a segment of the push, and no entry version's chain names it |
| gitlink | a file entry whose sealed mode is 160000 has an empty chain, size 0 and the link's oid; no other file entry has an empty chain; evs takes both, and a reader refuses the mismatch |
| kinds | on a git-mode ref a change may write a file where a directory stands and create a directory where a file stands: it is a creation (base_entry_version 0), and the push removes every path below a replaced directory by its own changes; on a file-mode ref both stay 409 PATH_CONFLICT |
| versions | on a git-mode ref a creation's version is its push's effective base version + 1, which TIP makes max(b, m) + 1 (every earlier version is at most b) |
| sections | payload sections 15 and 16 ride only in a push that creates its ref or is the first after a DELETE (question evs1-m2-01-ref-creation-fields, option 1); the first after a DELETE repeats the head's base |
| tags | `tags` holds new_tip's annotated tag objects from new_tip down, each one's `object` the next one's oid, the last naming a commit; a tag of a tree or a blob is refused before any evs write |
| sources | at most 16 committed versions of other git-mode refs of the repo, each at a version at least 1 that has a tip; a reader replays each to its version first |
| blobs | each history blob is sealed once, after the blob it is a diff of; `records` index `segment_ids`, which are among the push's new objects |

## Path epochs

DESIGN-DETAILS.md section 9 settles these rules, and governs where it and §11.6 differ until design-records folds its 9.8 into the design. Every value here is format 1's, unfrozen.

- **A map** holds one move per path live at its source head S, the root included (EVS1-M2-46), ascending by `new_token_path`'s bytes within a part and across parts, so each part is a run and the copy takes them last part first. A part is at most 8 MiB signed, a map at most 1,024 parts (`EvsPathMapMaxPartCount`). A move's sources name the path in the epoch current at S, then in each source S lists at or above the epoch its standing creation committed in, or its row's, newest first; `sealed_name` is the name under `manifest_{p_new}` with AAD repo_id || u64be(p_new) || new parent || new child token, and empty for the root. `path_map_sha256` is SHA-256 over the parts' signed bytes in part order (`EvsPathMapSha256`), which the copy checks with the order as it reads the parts, moving nothing on a mismatch.
- **A tail** holds one move per token path a version in (S, b] created, b the PATH_EPOCH push's base, whether or not the path still stands, ascending; its sources name the current epoch alone. evs checks it against the creations its window holds after S. A tail past one part's room goes in parts as any section does, each a slice, and the seal alone, which joins them, is held to the creations.
- **A map's source** S is at or below the head with C_S its `map_source_chain`, read from the window, or from log page S/64 when that page is among `MapSourcePageCount` (1) just below the window; the epoch S's statement declares, a PATH_EPOCH's being its p_new, must be the head's current one, so no PATH_EPOCH committed after S. Anything else is 409 MAP_SOURCE, final, as is a map part posted under a key holding other bytes.
- **Source paths** (payload section 12) name a change's path in each listed source at or above its floor (DESIGN-DETAILS 9.2.3), never another; a removal delta's `removed_tokens` hold the child's token in the current epoch and in each of those sources. Once the current entry holds a change, the fold deletes the source copies its source paths name, and below a removed directory every key in those sources, before its range counts as folded.
- **Dues** (QD-1046). Every due is batched: the first commit whose generation pin crosses a REMOVE generation records it with `due_by_ms` 24 h on, and no due holds a creation, in the push that crosses it or after. `due_blocks_creation` stays in the format, unused: evs writes it false and reads past it, and so does every client. A refusal records no due. A mapper's block (§11.6's block row; QD-1057) is the one creation refusal left, 412 PATH_EPOCH_DUE before `block_until_ms` on its own ref.
- **A ref's first epoch** (DESIGN-DETAILS 9.2.3, 9.2.6; QD-632). A ref with no head starts in the epoch its first push names: the newest REMOVE generation its creator holds at or below the push's generation, 1 when there is none; an overlay's, its base ref's current epoch, which evs reads from the base ref's head in step 4; a deposit or erasure ref's, 1. evs takes 1 to the push's generation on a ref that is no overlay, the base's epoch on an overlay and 1 on a deposit or erasure ref, else 412 PATH_EPOCH. A push planned on no head, base version 0, commits only as the push that creates the ref: on a ref that has a head it is 409 before its epoch is compared, BASE_STALE in file mode and non-fast-forward in git mode, and its sender plans again on the head. A ref that a DELETE removed has a head, and the push that creates it again is an ordinary push in that head's epoch.
- **The root** is a directory whose token path is empty in every epoch (question evs1-m2-24-root-directory-names, option 1; DESIGN-DETAILS 9.2.8). A change names it only as a directory's delta, kind 2, names only, never as a file nor in a removal, and a source path, a move's source and a read may name it, each at the empty path; a source path and a move's source have their change's depth. Its entry is `idx/<repo>/<ref>/<p>.e`, beside `idx/<repo>/<ref>/<p>/`, so no key prefixes another and no LIST of an epoch's entries lists it. Its rows are the top-level names, each sealed with parent t_0. A top-level creation or removal adds to its delta as any child's does to its parent's, the first creating it; nothing removes it. 5g's directory bound holds at it. Its digest bits are SHA-256("UR evs digest")'s, the empty path's, which every path's query reads as a prefix of it, and only the empty covering prefix calls for its absence. A read may name it in any epoch with no token, and evs reads and carries it from every listed source, named or not. In a path map its move is first, with an empty path in each epoch and no sealed name, and the copy, moving in descending order, moves it last.
- **Leaf places.** `EvsIndexVersion.leaf_part` and `leaf_index`, the same on `EvsRemovalMarker` for the change that removed the path or its prefix, and `EvsIndexEntry.names_leaf_part` and `names_leaf_index` for the delta at `names_through`, say where the change sits in its statement's list: for a list under `changes_root`, the part, 0 for a one-part push and the part's number from 1 for a sealed one, and the change's index in that part's list plus 1; for an inline list, part 0 and the change's index in the statement's list plus 1 (QD-633). A fold records them from the list it folds, inline or rooted; a carry, a fold's or the copy's, keeps them; an elided version keeps them. An entry folded before inline places were recorded holds none for an inline list's changes, and is answered as below.
- **The keys of a carried version** (QD-666; question evs1-m2-41-tail-creation-read). A push seals its rows' names under manifest_p, p the path epoch its statement names, and its sealed fields, records and metadata under the keys of g, the generation its statement names, which is ahead of p while a batched due stands and its writer holds the newer key. A reader opens each by what the statement that wrote it names, never by the head's current epoch, a source's, or a tail move's p_new: so a creation of epoch p under generation g above p, carried across a PATH_EPOCH by its tail, reads through its source before evs's copy runs, and from the current epoch after it, where its row alone was sealed again, under manifest of p_new.
- **A read** names a path's token path in at most 8 epochs, one each (`EvsFormatSettings.ReadPathMaxEpochCount`), matched to the head by `epoch`, never by position; an epoch of 0 or named twice is 400 INVALID. The current epoch's and the listed sources' are read by §11.6's read rule. A path naming none in the head's current epoch is answered `stale_epoch`, its reply's token path the first the request named, and nothing is read for it. `entry_epoch` names the epoch whose copy served, 0 the current one.
- **Statements in their own epoch.** A served version, removal or delta at `names_through` committed after the newest cut-over is found by the current token path; one of an older epoch by its leaf place, else by the request's token path in that epoch. A statement after it under `changes_root` gets adjacent-leaf proofs under the request's token path in its own epoch, and nothing when the request names none there. Window versions after `folded_through` are all the current epoch's.
- **History.** `commit_version`, with `version`, is the ref version an older version's push committed at, from the newer version's `prev_commit_version`. evs serves the version from the entry's folded versions by their leaf places, else from the window, else from the push at `commit_version` by the request's token path in that push's epoch.
- **The statement alone.** A version, removal or delta evs can locate by none of these, an inline list of an epoch the request names no token path in, is answered with its statement alone: the path's reply carries `statement` and nothing it would speak for, and the reader that finds its own token path there may name that epoch and ask again (question evs1-m2-45-inline-leaf-place). An elided version an inline list wrote is restored from the one write of its push whose bytes elide to it.

## Local stores (owner decision 816)

A Community store's holder runs evs's own code over a local backend (§11.13.1), so every object, route and body above is the same on a local store, and the migration routes and their states above are the hosted services' and a holder's alike. What only a local store and its devices exchange is `storage.proto`, the storage family's wire, which no server reads; it and the layouts here freeze with store format 1 at M2 (D-PHASE-7). The numbers and names are the storage plan's (storage-plan-wire-numbers, QD-1580), and what neither it nor the design writes, the readings this chapter and the choices table below give, the owner's answer to storage-wire-readings takes as written (QD-1714).

- **StoreOpen**, §9.9's header, opens every `evs/store` stream in OPEN's early data: a fixed layout, `version u8 (1) | kind u8`, two bytes, the kind `StoreOpenKind`'s 1, HTTP/1.1 requests and replies kept alive one at a time, or 2, the holder's hints: `PushReset` parts until one is complete, then `PushHint`s, each behind a u32 big-endian length, the dialer writing nothing. Any other version or kind resets the stream, and nothing follows the header on a kind the reader does not take.
- **The export** (§11.13.1's export, D-EVS-79) writes a store's objects as stored at their keys under its folder `ur-store-<network_id>-<export_id>`, then its object list, then its manifest, a §6 Signed `EvsStoreManifest` of type `SIGNED_EVS_STORE_MANIFEST` (0x1406) and purpose `store-export` by the exporting device. Every object key holds a `/` and starts with a family (QD-1574), so the folder's top-level `objects` and `manifest` collide with no object. The object list is one line an object, `<key> <size> <sha256>\n`, and for an `idx/` entry that has an entry state `<key> <size> <sha256> <state>\n`: the key as stored, the size in decimal with no leading zero, the SHA-256 in lowercase hex, the state as the object's metadata holds it (the entry state above), single spaces, sorted by the key's bytes ascending, each key once. The state is the only metadata an export carries, since without it a path a removal took would read again from a source epoch. The manifest names the list's SHA-256 over its bytes as written and its line count, so every object's hash stands under the device's signature while the importer streams the list and hashes it as it reads, holding neither whole (storage-plan-manifest-shape, QD-1553). Its repos are by `repo_id` ascending and each repo's refs by `ref_id`, its tip the store's authorization log at the snapshot.
- **The migrate/ record**, `StorageMigrateRecord`, is a running migration's state in its source store: its id, its `StorageMigrationState` and each repo's `StorageMigrateRepoPhase` with the cursor of the last object key the phase finished, in the list route's order. With the driver's sealed state it resumes the migration after a kill (§11.13.1's resume row); every destination write is create-once, equal bytes counted done.
- **The status route** answers `EvsStoreStatus`: the store's bytes, its cap (0 none), its disk's size and free bytes, the reserve, and each migration running with its id, state and bytes, total and moved.
- **A merged repo's boundary** is a Signed `EvsMoved` per ref, type `SIGNED_EVS_MOVED` (0x1405) and purpose `evs-moved`, by a repo admin in the destination, which the migrate route takes alone and evs keeps at `reseed/<repo>/<ref>`, serving it with the head as it serves an `EvsReseed` (§11.13.1's boundary row, D-EVS-82). Another repo admin may sign the same boundary again at a newer pin, which replaces it there, and the object's metadata `moved-first` then keeps the first one's SHA-256, hex (§11.13.1's vouch row). A reader that no longer retains its pin takes it only while its signer stands as a repo admin.
- **An import's older history** is one Signed `EvsReseed` a repo, with no ref, version or chain, its `import` set and its `incident_id` the migration's id, which the migrate route takes in `EvsMigrateRequest.imported` from the import's driver while the repo arrives. With it go the refs the export held, 56 bytes each and ascending by ref id: the ref id (16), its version (u64, big-endian) and C_v (32), whose SHA-256 and count `import` signs. evs keeps both at `reseed-import/<repo>/_` and gives them, object kind `EVS_READ_OBJECT_IMPORTED`, to a read that sets `imported` (§11.13.1's older row).

## Format 1's reservations

`testdata/evs/reserved_numbers.yml` is the decided list of what format 1 holds for format 2 (§11.6's kinds row, D-PHASE-9), and `protocol/evs_reserved_test.go` holds `evs.proto` to it. EVS2-M2-01 walked every place format 2 writes against it before format 1's bytes freeze, and what it found stands as follows.

| Format 2 writes | Format 1 holds | Format-1 code |
|---|---|---|
| An entry version's `versioning` 1 or 2, a kind-5 or `staged` locator, a staged new-objects item, `EvsUploadReceipt.versionless` | fields 14, 6 and 8, locator kind 5, new-object kind 2 | refuses each in a push, part or seal 409 FORMAT_UNSUPPORTED {needs_format: 2}, recorded |
| Staged bytes after a payload: `EvsPushRequest.staged`, `EvsPartRequest.staged` | field 4 of each, which the walk added to the list | refuses a body holding any, alike |
| A DROP or CUT: flags 256 and 512, `drop_sha256`, `index_epoch`, payload sections 9 and 10 | flags, fields 33 and 34, sections 9 and 10 | refuses the push, alike |
| A head's `index_epoch`, which a CUT sets | `EvsHead.index_epoch` 24, `EvsHeadSummary.index_epoch` 15 | a format-1 commit carries the head's forward, evs's head rule keeping it from falling, and a reader reads past the summary's (question evs1-m2-39-head-index-epoch, option 1; QD-640) |
| Window bits 4 to 6, `EvsProvenance.tainted` | flag values 16, 32 and 64, field 2 | reads past each, applying nothing |
| A record's staged segments and purge list, after its payload | batch header format 2 and record format 2, the only way to that tail | refuses a format-2 batch or record as needing format 2 |
| A kind-5 segment | segment header format 2 | refuses it as needing format 2 |
| A read reply's `collected`, `drop_pending`, `dropped`, `provisional` and `lost`, and a drop's five fields | `EvsReadPathState` 1 to 5, `EvsReadPathReply` 11 to 16 | a reader refuses the path as FORMAT_UNSUPPORTED, with no fork, tamper or missing-segment alarm |
| An entry's drop mark and a marker's carried segment and slot ids | `EvsIndexEntry.drop_mark` 5, `EvsRemovalMarker` 4 and 5 | a fold or copy carries them unchanged; a newer marker over an older one inherits its ids; a write that cannot keep a marker's ids on a standing entry alarms `fold_carried_ids` and deletes no content (plan-EVS2-marker-carried-ids's interim) |
| `repo/`'s format 2 | `EvsRepoObject.format` 8, `EvsRefsReply.format` 1 | answers a push 503 with Retry-After before any check, serves stored bytes, and issues no fold, page-out or path-epoch copy write |
| `sealed_fields`' `content_sha256` | `EvsSealedFields` 6, optional | cannot see it, the fields being sealed; a format-1 client leaves it empty |
| A DROP's lists over parts | `EvsPushPart.sections` 8, a general field (plan-EVS2-drop-list-parts) | carries it for format 1's own sections; flag 256 refuses a DROP before the section is read |

The refusal table holds format 2's nine codes from M2: VERSIONING 15, DROPPED 19, DROP_PATH 20, DROP_CONSENT 21, DROP_STATE 22, DROP_BOUNDARY 23, DROP_LIST 24 and INDEX_EPOCH 9, each recordable, and DROP_KIND 71, final. So a format-1 instance after a rollback answers a push id whose refusal a format-2 instance recorded with that code and `recorded: true`, never as an unknown code. DROP_KIND never reaches a head: a repo's kind does not change, so §11.8's refuse row settles it without a record.

An instance's format is a fact of its binary: this code runs as format 2, and a test stands in for the rolled-back binary by `EvsSettings.InstanceFormat` 1. No number here serves keep-last-n (owner decision 165).

## Not fixed here

- **The upload receipt's MAC input**, whose bytes EVSB-M2-09 fixes with the receipt keys.
- **Fields no §2.8 row names yet**, which `testdata/evs/metadata_rows.yml` lists as pending and questions/evs1-m2-01-metadata-rows.md raises.

## What this file chose

For design-records, each is a reading that changes no D- item:

| Item | Chosen |
|---|---|
| Refusal codes past 25 | Ranges by how a refusal lives; 64 to 77 the final ones §11.20 and the answers name, 128 to 138 the answers that refuse nothing; PATH_CONFLICT for every 409 naming paths, INVALID, NOT_FOUND and WAIT where §11 names no code |
| A migration's codes | MOVED 77 final, the source's tombstone settling it for good; MOVING 138 refusing nothing, since the write queue sends the same statement on to the destination, or back to the source after an abort, which a recorded refusal would block (storage-wire-readings, QD-1714) |
| A migration's cut | `EvsMoveRequest` carries the destination's mode with MOVED, the one way a hosted source learns what `moved{migration_id, destination}` keeps (QD-1714) |
| The store's wire | `storage.proto` beside `evs.proto`, off the forwarding leg; StoreOpen's kinds an enum there, its two bytes this file's layout, since §9.9 fixes them as bytes (QD-1714) |
| The export's list | One text line an object, key, size and SHA-256, sorted, beside the manifest, which names its hash and count (QD-1714) |
| `EvsRefusalReply.outcome` | The `EvsPushOutcome` enum, 0 settled and 1 unknown |
| Segment public header | "URvs" \| format u8 \| flags u8 \| 2 zero bytes \| repo_id \| u64 generation; flags 0 |
| Frame AAD widths | u64 generation, u32 frame index |
| Names | Under manifest_p, p the row's path epoch; AAD repo_id \| u64 p \| parent token \| child token |
| Slot keys | A fek-wrapped key is the segment's 72 B wrapped-key block, its AAD included; a record slot row is QD-739's 104 B block under its own label |
| Payload items | Sections 7, 8, 12, 13 and 14 as tabled above |
| Batch record bodies | Items in §11.8's order, each u32 length \| bytes |
| `log/` | `EvsLogPage` |
| `EvsSealedMetadata` | `GroupHead`, provenance, commits with their changes, the signed import, an ERASE's or a CLOSURE's erasure note (QD-682) |
| Read reply | `EvsReadRequest`, `EvsReadFrame`, `EvsHeadSummary`, `EvsReadPathReply`, the three proof messages and `EvsReadObject` as `evs.proto` writes them |
| Listings | `EvsRefsReply` with the repo's format and push sequence, and `all` set where every ref is listed (no `moved_after`, a value above the sequence now, an unreadable sequence or `{evsh_}`, or a ref `{evsh_}` holds no value for); `EvsLogReply` with the next version |
| Agent provenance | `EvsProvenance` fields 3 to 5, the subkey's signature over purpose evs-agent and the push's repo, ref, id, time and carried commits, as above |
| Streams read | Per ref: head, then each version's statement, records, ranges and slots; `more` past 4 MiB after at least one version; `behind` alone |
| Path components | Empty, slash and NUL refused, as git's tree format refuses them; nothing else |
| Digest queries | A path and each prefix down to its first component, never the empty path |
| One-part `changes_root` | Over the changes directly, so a proof there is one level |
| Absence proofs | One per token path; sizes held to `change_count` and `part_count`, a part's two leaves to one claimed size |
| Present proofs | In an absence, in place of `below` and `above`: a strict prefix's delta beside any reply (QD-681); a strict prefix's removal beside a path served holding no version (QD-978); the path's own change, a write or a removal, beside a path served plain absent (QD-979), for which evs sends the path's own change and a strict prefix's removal in each rooted statement's absence (QD-1043); refused for anything else, another path's change, or beside `below` or `above` |
| Delta proofs | None or one a delta, in order; a rooted statement's delta with an empty proof is refused (QD-681) |
| Padmé | Lengths 0 to 3 pad to themselves; past 2^63 nothing is computed |
| Record `generation` | The frames' AAD generation: the container's, or the slot key's own |
| Frames | max(1, ceil(L / 64 KiB)), only the last short; L at most 8 MiB |
| Inline records | The first carries the chain's key block; each locator pads to Padmé with random bytes, at most 16 KiB |
| Kind-2 locators | The record in `inline` and nothing beside it: an `id`, `offset` or `length` there is INVALID, so a kind-2 locator cannot point at bytes it does not hold (QD-735's one copy) |
| Deposit slot keys | HPKE base mode, X-Wing, HKDF-SHA256, AES-128-GCM; info "UR evs 1.0 deposit key", AAD repo_id \| u64 g |
| Slot objects | Keys in ascending index, all wrapped one way; an emptied slot stays |
| Name padding | Exactly one step; a carried row's epoch older than its table's |
| Part hashes | Never carried; the seal computes `parts_sha256` from the parts it reads |
| Parts | Numbered 1 to `part_count`, each with a change; leaves are field 3's bytes as received |
| Covering prefixes | 512 B of token bytes; the empty path allowed; the deepest that keep the statement within its bound |
| Window flags | Bits 7 to 15 refused on read |
| Refusal records | Only codes below 64; until_s the ceiling of the milliseconds over 1,000 |

# evs format 2

Format 2 (v1; R-PHASE-13, owner decision 163) gives meaning to what format 1 reserves: versionless files, their kind-5 and staged content and its purge (§11.7, §11.13), dropped history (owner decisions 173, 183, 184), the search index's CUT and `index_epoch` (§11.12, §11.14), and the read states. This chapter fixes the bytes §11.6 to §11.9, §11.13 and §11.20 leave open for it, as the format-1 chapter above does for format 1, and it changes nothing above: no number format 1 declared moves, every format-1 refusal stays, and format-1 data is valid format 2.

**Status.** Proposed, as EVS2-M10-01 writes it. M10's entry review reads this chapter beside real bytes in `testdata/evs/format2/` and `testdata/evs/citation/` and `purge/` (§22.10), and its bytes freeze at M10's exit (D-PHASE-7); a change after the entry review needs that review again. `testdata/evs/format2/schema.yml` lists every message, enum and layout number format 2 adds and every format-1 number it reads, and `protocol/evs_format2_descriptor_test.go` holds it to `evs.proto`. `testdata/evs/format2/metadata_rows.yml` maps each field format 2 adds to its §2.8 row (I-18). EvsCommit.tla's purger extension passing TLC is evidence for that review, not part of this chapter.

## A repo's format

`repo/`'s `EvsRepoObject.format` is 2 from the repo's creation (owner decision 1583). One that is still 1 becomes 2 once a push carrying a format-2 value raises it: an If-Match on `repo/` changing only `format`, after step 6's record and before step 7, which never lowers it. A raise whose push then fails stands, since format-1 data is valid format 2. `GET .../refs` answers it in `EvsRefsReply.format`. A new repo starts at format 2 (owner decision 1583), so nothing is left to raise but a repo of before that. A push carries format 2 when an entry version has versioning 1 or 2, a locator is kind 5 or staged, a new-objects item is kind 2, or the statement sets flag 256 or 512, field 33 or field 34; the provenance's `tainted` bit, which format 1 ignores, does not count.

Format-1 code meeting a format-2 construct in a push refuses it 409 FORMAT_UNSUPPORTED {needs_format: 2}, recorded; meeting a format-2 `repo/` it answers a push 503 before step 4, serves stored bytes and writes nothing (plan-EVS1-format-unsupported).

**The raise at 5c (EVS2-M10-05).** No gate stands before format 2 (owner decision 1583). A push that carries it onto a format-1 repo raises the repo: the raise runs under the push's own grant, priced with it as one overwrite of `repo/`: it reads `repo/` from the cluster, and on a 412 or a lost answer reads again, continuing when it finds format 2 and active. A repo it finds keying, deleted, shredding or shredded is never written; the attempt goes back to steps 4 and 5, where 5c refuses by its own rule. Step 7's 5 s still bounds the whole. §19.11's `format2` line holds the `purge` and `drop` modes alone, each observe unless exactly `on`.

## What format 2 gives meaning to

| Value | In format 2 |
|---|---|
| `EvsEntryVersion.versioning` | 0 every version kept; 1 versionless; 2 a versionless file of the search index. A directory carries 0; a value past 2 is malformed (INVALID) |
| `EvsLocator.kind` 5 | a versionless segment, below; `staged` is set only on kind 5 |
| New-object kind 2 | a staged segment, below |
| `EvsUploadReceipt.versionless` | the uploaded segment's header is a kind-5 header naming the receipt's push; the MAC covers it |
| `EvsSealedFields.content_sha256` | the SHA-256 of the file's whole plaintext, in versioning 1 and 2 only, required there and refused elsewhere |
| `EvsPush` flags 256 DROP and 512 CUT, fields 33 `drop_sha256` and 34 `index_epoch` | below for the DROP; the CUT and `index_epoch` are §11.12's and §11.14's, on evs EVS2-M10-11's |
| Payload sections 9 and 10 | a DROP's body and lists, below |
| Window bits 4 to 6 | below |
| `EvsReadPathState` 1 to 5 and `EvsReadPathReply` fields 12 to 16 | the read states, below |
| `EvsProvenance.tainted` | the writing run's tainted bit (§16.6) |
| Segment header format 2, batch header format 2, record format 2 | below |

## Kind-5 segments

A kind-5 segment holds exactly one record of one versionless version: a `checkpoint`, or one 4 MiB `chunk` of a file over 8 MiB, never a diff. Its public header is 48 B:

| Bytes | Field |
|---|---|
| 0-3 | "URvs" |
| 4 | format: 2 |
| 5 | flags: 0 |
| 6-7 | zero |
| 8-23 | repo_id |
| 24-31 | generation g, u64 |
| 32-47 | push_id of the push that introduces it |

In a general repo the 72 B wrapped-key block of its object key follows at byte 48 under fek_g, as format 1's, and its record starts at byte 120; in a slot-keyed repo its record starts at byte 48 and names the path's one slot key (§11.7's keys row). Random padding follows to Padmé of its length, at most 8 MiB in all, and its id is the SHA-256 of every byte. A reader verifies it as kind 1: the id, the header's repo and generation, each frame's AEAD, then `content_sha256` over the whole plaintext and the git oid; a range read checks only the frames it reads. A kind-1 locator may name a kind-5-headed segment, one a later version adopted with versioning on (§11.7's on row), so a format-2 reader of a kind-1 locator takes either header.

An upload (`PUT .../segments/<sid>?push=P`) whose bytes start with a format-2 header naming another push than P gets 409 VERSIONING, recorded; one naming P gets a receipt with `versionless` true. Equal bytes carry an equal header, so a re-upload's receipt takes the same mark with no extra read, and equal bytes under another push are refused, never adopted (§11.13's receipt row).

## Staged segments

A kind-5 segment that pads to at most 16 KiB rides in its push or part instead of an upload (§11.7's staged row), except an `ur/lfs` object, which always uploads (plan-EVS2-small-readings#8). Its new-objects item is kind 2 | id (32 B) | padded_size u64, its byte length, a Padmé size of at most 16 KiB | upload_day u32, 0; its locator is {kind 5, id, offset, length, staged true}; it has no receipt. `new_objects_sha256` covers its item, never its bytes.

Its bytes travel outside every payload hash, as the **staged bytes**: absent when a push or part stages nothing, else u32 count, at least 1, then per segment u32 length | its bytes. A request carries them in `EvsPushRequest.staged` or `EvsPartRequest.staged`, and its record in its tail (below). Joined over a push's parts in part order, the staged segments are the kind-2 items of the joined new-objects list, one each and in that order.

The checks (§11.6's checks row): each staged segment hashes to its item's id, its length is its item's padded_size, and its header is a kind-5 header of this repo naming this push; one naming another push is 409 VERSIONING, as an upload is, and any other mismatch INVALID. A record's 1 MiB counts its staged tail, so a sender counts staged bytes against a part's bound (plan-EVS2-small-readings#13). A staged segment is cited only by the version that introduced it; a later version re-stages its bytes (§11.7's cite row).

## Batches and records

A **format-2 record** is a batch record that stages segments or lists purge candidates. Its header's byte 1, which format 1 writes zero, is 2, and its body is format 1's items followed by two more: its staged bytes (empty when none) and its `EvsPurgeList`'s deterministic bytes (empty when none). Any other record writes byte 1 zero and no tail, in a batch of either format. A batch's header format is 2 exactly when it holds a format-2 record. So a record read alone at its place shows its own format, and an evacuator meeting a batch or record format it does not know leaves the batch, alarming (§11.8's batches). A seal or reseed record stages nothing. A record is at most 1 MiB alone or 256 KiB beside others, its tail included.

Format-1 code refuses a batch of format 2 and a record whose byte 1 is 2 as FORMAT_UNSUPPORTED.

## Absent content

A version that a re-seed or a store's move brings back without content (§11.13's re-seed row; owner decision 1612) says so in its record: the seal's for a push in parts, else its reseed record. No other record may. The record's header byte 2, zero in every other record, is 1, and its body ends with one item more, past any tail: u32 length | its `EvsReseedAbsent`'s deterministic bytes. A reader splits it off the end before it reads the items, so what a record's items say is the same with and without it. The record header's byte 3 stays zero.

- `segments` (1): each segment that the version's entries name and evs's store does not hold, once, in the order they name it. `EvsAbsentSegment` is `segment_id` (1), 32 B, and `drop_push_id` (2), the 16 B push id of the DROP that came for it, empty for versionless content that no DROP took.
- `elided_drops` (2): the push ids of the DROPs that took the entry versions that came as zeros, each once. The record shows which those are.
- `unlisted` (3): past 2,048 segments (`EvsReseedAbsentMaxSegmentCount`) or the record's room, alone. Who judges the version then asks the store for every segment it names. A builder leaves these 2 bytes free in every record (`evsBatchPushFramingByteCount`), so a push that fitted once fits again.

An empty `EvsReseedAbsent`, `unlisted` beside a list, an id cut short or named twice, and one in a record of another type are refused. Evacuation carries the item with its record into packs and parcels. Its staged bytes go; the item stays.

`EvsReseedRequest.end` (9), an `EvsReseedEnd` of `ref_id` (1), `version` (2) and `chain` (3), stands alone in its call and says that this device has sent all it holds of the ref, whose head it names. The answer to it, and to a Signed `EvsReseed` or `EvsMoved`, holds `EvsPushReply.losses` (4) where something is lost: `EvsReseedLosses`' `count` (2) of them all and at most 1,000 `losses` (1), each an `EvsReseedLoss` of the ref `version` (1), its `path_epoch` (2), `token_path` (3), `path_version` (4) and `reason` (5). `repo/` names the refs that came back so: `EvsRepoObject.lost_ref_ids` (23), at most 64, and `lost_refs_more` (24) once there were more.

## Purge lists

`EvsPurgeList` is a record's purge candidates (§11.13's purge row), unsealed, since it says only what the push's own entries and their bases show:

- `candidates`, one per versionless version V the push replaces or removes, in change order, an entry with no id left out: `token_path`, V's path in the push's path epoch; `replaced_version`, V's path version, its change's `base_entry_version`; `segment_ids` and `staged_segment_ids`, V's unstaged and staged kind-5 segment ids that no version of the push names, in V's chain order; `slot_ids`, V's slots that no version of the push names, in V's order.
- `marked`, when the ids in all would pass 2,048 or the list would take the record past 1 MiB: then no candidate is listed, and evacuation's sweep recomputes them from the record's changes and their replaced versions (plan-EVS2-small-readings#13).
- `replaced`, in a part's record alone (DESIGN-DETAILS 10.2.6): for each versionless version the part replaces or removes, its unstaged kind-5 segment ids, its staged ones and its slot ids, all of them, nothing subtracted, or `marked` past 2,048 ids or the record's 1 MiB. No purger or sweep deletes from it, whoever reads it: a part cannot know what another part's versions name. A list with `replaced` set in a push's or a seal's record is INVALID.

A version of the push names an id through any locator, staged or not and of any kind, or its slot ids. `evsservice.PurgeCandidates` computes the list, the one implementation evs and the sweep share. A one-part push's record lists its candidates. A push in parts lists them in its seal's record, `replaced` unset: each part's candidates in part order, each less every id a kind-5 locator or a `slot_ids` entry of any part's entry versions names, an emptied candidate dropped, `marked` when any part was marked or the result would pass 2,048 ids or the record's 1 MiB; window bit 4 is set when any part listed a candidate or was marked. The committing process's purge is handed the seal's list alone, and the sweep reads candidates from push and seal records only, a marked seal recomputed over every part's versions. A seal that reruns 5g after the head moved refuses any part whose path changed, so each part's replaced version is still its path's newest when the seal commits.

## Window entries

Bit 4 (`EVS_WINDOW_VERSIONLESS_REPLACED`) marks a push that replaces or removes a versionless version, whose record's purge list lists the candidates or is marked; bit 5 (`EVS_WINDOW_DROP`) a DROP push, a cancel included. Readers take both as hints, the statement deciding; format-1 readers read past them. Bit 6 (`EVS_WINDOW_CONTENT_ABSENT`) marks a version that a re-seed or a move brought back without content, whose record names it (Absent content, above). `EvsHead.absent_from` (28) is the first such version of the ref, 0 for none, and never changes once set. Bits 7 to 15 stay refused.

## DROP pushes

A DROP's statement sets flag 256 and no other flag, and `drop_sha256`, the SHA-256 of its body's bytes. Its `index_epoch` is any push's: the head's when it carries §11.14's drop row's index rewrites, which 5d holds to the head's as any push writing an index file, else 0 (QD-1078). Its payload adds:

| Type | Section | Its bytes | Hashed by |
|---|---|---|---|
| 9 | DROP body | the `EvsDropHistory` bytes, one value | `drop_sha256` |
| 10 | DROP lists | per `EvsDropPath` in `paths` order, its `count` listed `entry_sha256` values, bare 32 B each and strictly ascending | each path's `listed_sha256`, over its values joined |

A cancel carries section 9 and no section 10. In a push in parts both ride in `EvsPushPart.sections` slices (plan-EVS2-drop-list-parts), and the seal runs the body and list checks over the slices in part order, streaming the lists, never joining them.

**Bounds** (DESIGN-DETAILS 10.2.2, QD-700). A body, `EvsDropHistory`'s bytes, is at most 262,144 B: a longer one is INVALID, checked on the received length before any hashing, as a body off `drop_sha256` is. The counts of a DROP's paths sum to at most 1,048,576 (409 DROP_LIST), so section 10 is at most 32 MiB; a path's own count keeps its bound, the same number. A client cuts a larger drop into several DROP pushes at lineage boundaries, each previewed, and refuses locally a lineage that alone passes either bound (`EVS_DROP_TOO_LARGE`). The bounds are `EvsFormatSettings`' fields, whose defaults are these values.

**Parts** (DESIGN-DETAILS 10.2.5). A DROP goes in parts when its one-part payload would pass 1 MiB. Its parts that hold changes are cut as any push's, a DROP having one change per written boundary, at most 1,024, and one per index file its index rewrites write again (QD-1078); part 1's run is cut to leave room for section 9, which rides whole in part 1's `sections` slice; section 10's values fill each part's room left in part order from part 1 on, a value never split; then parts with no change take at most 32,000 values (1,024,000 B; `DropListPartValueCount`) each until the lists end, so a DROP without index rewrites is at most 51 parts. A DROP with no change at all, removed boundaries alone or a cancel, that passes one part states the empty change list of QD-658: `change_count` 0, `changes_root` the SHA-256 of the empty string, no `changed_prefixes`, every part changeless, part 1 holding section 9 and the first values. A checker takes a section-10 slice cut anywhere; a DROP in parts whose section 9 is not whole in part 1 is INVALID. A part runs no body or list check, which only the seal can, holding every part.

The body's rules, which `EvsCheckDropPayload` runs before anything needs the head:

- `drop_id` is 16 B, drawn per statement and kept by a retry; `action` is 1, a drop, or 2, a cancel.
- A drop: 1 to 1,024 `paths`, strictly ascending by their newest lineage entry's token path bytes, then its epoch; `not_before_ms` equal to `time_ms` + 604,800,000 or to `time_ms` (else 409 DROP_STATE; plan-EVS2-small-readings#2); `preview_id` empty or 16 B; no cancel field.
- A cancel: `cancels_drop_id` 16 B, `cancels_version` at least 1, no path, `not_before_ms` 0 and no `preview_id`.
- An `EvsDropPath`: its `lineage` newest first, each entry's epoch strictly below the one before and at least 1, the newest at most the push's path epoch, each token path 1 to 32 components; one `map_parts` value per older entry (0 the PATH_EPOCH tail, else the map part, 1 to parts); `through_version` at least 2; `boundary` 1 written or 2 removed; `count` 1 to 1,048,576 and below `through_version`; `listed_sha256` 32 B.
- A body that does not parse or breaks a rule above is INVALID, a body off `drop_sha256` too, being a payload hash; a list whose order, repeats, count or `listed_sha256` is wrong is 409 DROP_LIST. Kind, path, consent, boundary, the base step 4 read, the fence and the cancel's target are evs's (EVS2-M10-09).

**Membership** (plan-EVS2-drop-list-proof, QD-699; DESIGN-DETAILS 10.2.3): `Covers(B, e, t, k)`, for a body B of action 1, is true exactly when some path of B has (e, t) in its lineage and k is below its `through_version`; a ref's version V, committed in path epoch e at token path t at path version k, is listed by the DROP exactly when it has an entry and `Covers` holds: a removal is never listed (plan-EVS2-small-readings#1). A head reader decides it from the signed body alone, through `EvsDropLists`, checked against the name and version it asked for; `listed_sha256` stays one flat SHA-256, the listed set's equality with the lineage's versions being a replaying reader's, computed from its own history with no list byte fetched, and the job's resolve. No list byte is ever sent to a reader. A read reply carries, for a path whose requested version evs finds listed, its state, `drop_id` and `not_before_ms` or `drop_version`, and once per drop it names the DROP's statement, unless the reply's statements already hold it, and its body, unless the request's `held_drops` names that drop's ref version; evs sends at most `DropBodyReplyByteCount` of bodies in a reply, a path past that carrying its state with `drop_body` empty, and the reader reads that path again.

## Read states

`EvsReadPathReply.state` (§11.9), each of which a format-1 reader refuses as FORMAT_UNSUPPORTED {needs_format: 2}:

- 1 `collected`: a replaced versionless version from T, the end of the UTC minute of the replacing record's `EvsPlace` plus 60 s, whether or not its bytes remain, and any version whose kind-5 segment or staged range 404s (plan-EVS2-small-readings#5). The frame keeps the version's signed entry version and statement, and its content is not served.
- 2 `drop_pending` {`drop_id`, `not_before_ms`} and 3 `dropped` {`drop_id`, `drop_version`}, each with the DROP's statement in `drop_statement` when the reply returns it nowhere else, and its body in `drop_body` on the first path of the reply naming that drop, unless `EvsReadRequest.held_drops`, at most 64 ref versions of this ref's DROP pushes whose bodies the reader holds and has checked, names it (DESIGN-DETAILS 10.2.3). No list range is served (plan-EVS2-drop-list-proof).
- 4 `provisional` and 5 `lost`: a version whose record names it as absent content and whose content evs's store still lacks, that no later version collected and no DROP takes. It is provisional while its repo arrives from another store, or its ref's re-seed is not over, and lost from then on: the move has ended, the ref's Signed `EvsReseed` names it or a later version, or re-seeding is off. The frame keeps the statement, and the entry version unless that came as zeros.

## Drop routes

| Route | Request | Answer |
|---|---|---|
| `POST .../drops/preview` (admin) | `EvsDropPreviewRequest`: `ref_id`, and `paths`, each an `EvsDropPath` whose `through_version` is the version a drop now would keep and whose `count` and `listed_sha256` are the client's | 202 `EvsDropPreviewReply` with `preview_id` alone; 429 past `evs_drop_previews_per_day`; one dry run at a time a repo |
| `GET .../drops/preview/<preview_id>` (admin) | none | `EvsDropPreviewReply`: `state`, `progress` of `progress_total` versions, per requested path its `list_match`, resolved `count`, `map_parts` (per older lineage entry the map part holding its move, 0 the tail) and `linked` (every older entry a source of the one before it; false, `map_parts` stopping at the first that is not), `freed_bytes`, `shared_bytes`, `inline_bytes`, `packed_bytes` and `young_bytes`, and the snapshot's ref version and time; 404 for a dry run evs holds no record of |
| `GET .../drops` (r) | none | `EvsDropsReply`: each drop of `drops/<repo>/_` as an `EvsDropStatus`, oldest first |

`EvsDropStatus` reports a held drop as done, its held bytes counted in `freed_bytes`, so no field, value or count shows a hold (owner decision 184). Its phase is `EVS_DROP_HORIZON` while a resolved job, or one between rounds, waits for evacuation's horizon (DESIGN-DETAILS 10.2.8). A preview request's `EvsDropPath.map_parts` may be empty, and a DROP copies the dry run's `map_parts`, on which nothing but the job's own read cost rests (DESIGN-DETAILS 10.2.4). A void record (plan-EVS2-drop-table-bound) lists as its `drop_id` and state alone. DROP pushes and their cancels go through `POST .../push`.

## The drop table and the drop job's files

`drops/<repo>/_` (§11.8's drops/ row, QD-179, DESIGN-DETAILS 10.2.2; EVSB-M10-03) is fixed-size records, at most 64 KiB but for its held entries and the records of jobs whose no-hold twins have ended, held or resumed, which never count toward a refusal (owner decision 643, QD-1126, QD-1127), written If-Match and created If-None-Match; integers big-endian:

| Part | Bytes |
|---|---|
| header, 16 B | "URdt" \| format u8 (1) \| 1 zero byte \| held job count u16 \| drop count u16 \| void count u16 \| dry run count u16 \| job count u8 (0 or 1) \| 1 zero byte |
| job, 128 B | job_id 16 \| owner 16 \| until_ms i64 \| phase u8 \| flags u8 (bit 0 held: the rest of D waits on a hold, never set here; bit 1 resumed: a held job back in the slot for its round after its holds ended, kept from then on) \| 2 zero bytes \| round u32 \| fence_ms i64 \| horizon_ms i64 \| cursor (cand file sequence u32, row u32) \| retry_ms i64 \| covered u16 \| 6 zero bytes \| freed u64 \| held u64 \| started_ms i64 \| 16 zero bytes |
| held job, 128 B each | the job's layout, flags bit 0 always set: a job a hold stopped, in the order the jobs moved to held |
| drop, 128 B each | drop_id 16 \| ref_id 16 \| push_id 16 \| version u64 \| place 20 \| not_before_ms i64 \| seen_ms i64 \| state u8 \| phase u8 \| freed u64 \| held u64 \| preview_id 16 \| ended_day u16 |
| void, 17 B each | drop_id 16 \| state u8 |
| dry run, 64 B each | preview_id 16 \| ref_id 16 \| state u8 (`EvsDropPreviewState`) \| 7 zero bytes \| created_ms i64 \| until_ms i64 (its run's lease while running, its end once ended) \| snapshot version u64 |
| trailer, 32 B | SHA-256 of every byte before it |

A drop's state byte is 1 pending, 2 cancelled, 3 executing, 4 done, 5 refused {locked}, 6 refused {mismatch}, 7 refused {verify}, 8 held, 9 observed, with its high bit (0x80) set where a re-seed brought the DROP and the DROP had a window, so that a cancel of it may still come with the rest of its ref's history and its job waits for the end of re-seeding; its phase, while executing, `EvsDropPhase`'s value. `seen_ms` is the appender's checked clock read after the answer that showed it the DROP committed (step 7's 200, or a cluster read), never earlier. `ended_day` is the UTC day since the epoch the drop ended, which the entry's 30-day life needs and 10.2.2's 126 B lack, keeping QD-179's 128 B; a held drop's is the day it moved to held, which its move to done keeps, and `ended_day` 1 on a held entry means the bound unlisted it where it would have evicted its done twin, so its 30 days have passed (QD-1126). A void record's state is one of 2, 5, 6 and 7. The job record is the repo's one running job, the slot (one job a repo); a job whose deletes a hold stops moves its record to the held jobs, with no owner and its retry_ms when it next reads the holds, and gives up the slot, so a drop made during the hold starts, runs and moves to held under it as its no-hold twin starts and ends (QD-1127; §11.13's table row, whose running job "also points at any job still holding ids"). Once a held job's retry_ms has come and no hold covers the repo, the oldest held job takes the free slot back, before any new job, its resumed bit set and its phase horizon, for a round over the ids its own files hold; its drops read done throughout and move to done at its end, and the jobs left held wait behind it, their retry_ms 0, each taking the slot in turn as soon as it is free. Header bytes 5 to 7 were zero before QD-1127, so a table written then reads with no held job. A held job's files, like the running job's, are kept by tidy and withhold their ids from reads. The table holds every record kind at once and no repeated id of a kind, a job's id once among the running and held jobs; a write evicts ended entries and dry runs 30 d after they end, or sooner, ended entries oldest first and none evs saw committed under 27 h ago, when it would pass 64 KiB. A held entry is never evicted until its deletions finish (owner decision 643): the bound counts and orders it as its done twin while it is listed, and unlists it, its `ended_day` set to 1, where it would evict that twin, but neither held entries nor the record of a job whose twin has ended, held or resumed, count toward a refusal, so the table passes 64 KiB by them alone. `GET .../drops` leaves out every entry whose 30 days have passed, a held one's counted from its `ended_day`, so a held drop leaves the listing when its done twin's entry would.

A drop job's and a dry run's files are `dropscan/<repo>/<id>/<kind>-<sequence>` on the segment cluster (QD-562), each created If-None-Match: "URds" \| format u8 (1) \| kind u8 \| 2 zero bytes \| repo_id 16 \| job_id 16 \| sequence u32 \| row count u32, its rows, then SHA-256 of every byte before it. The kinds are DESIGN-DETAILS 10.2.2's: 1 snap (sequence 0: per covered drop drop_id 16 \| ref_id 16 \| version u64 \| push_id 16 \| place 20 \| seen_ms i64, and in the first of its header's 2 zero bytes what the job's listed versions show of the repo's history, bit 0 renames, a listed version's push removed one path and created another citing its kind-5 content, and bit 1 cross-ref copies, a listed version's chain named a reuse source of another ref, its other bits zero (owner decision 513, which `sidecarctl evs observe-report` counts for D-TEST-18's soak; a snap-0 written before it reads neither, and every other file keeps both bytes zero); sequence r: horizon_ms i64 and 24 zero bytes, then per ref ref_id 16 \| version at M_r u64 \| at V_r u64), 2 cand (id 32, a slot's 16 B zero-filled on the right, \| kind u8, 1 segment and 2 slot, ascending), 3 list (10.2.9's listed index), 4 mark (a cursor row ref_id 16 \| version u64 \| 9 zero bytes, then ids as cand's), 5 del (id 32 \| kind u8 \| outcome u8: 1 deleted, 2 absent, 3 packed, 4 young, 5 replaced, 6 held, 7 observed; an id's newest row its outcome) and 6 held (ids as cand's); and two this file adds for a dry run, which QD-179 puts in dropscan/ with no layout: 7 ask, its `EvsDropPreviewRequest`'s bytes, and 8 res, its `EvsDropPreviewReply`'s, each with the row count its length. A dry run's GET answers its res file's reply as stored.

## Rules the format-2 codecs share

- **The citation rule** (§11.7's content, kind 5, staged and cite rows; §11.8's 5h), `EvsCheckCitation`, which 5h and replaying readers both run: kind-5 locators only in versionless versions, each naming a staged segment of this push, an upload of this push marked versionless (a replaying reader: a segment of the push's new-objects list, whose kind-5 header it checks as it reads it), or an unstaged kind-5 locator of its path's base version or of a path the push removes, never a reuse source's; a staged segment only by its introducing version; a versionless version's kind-1 locators only from its path's base version or a path the push removes, and no kind-2 locator; a kind-1 locator of any version naming a segment its sources name only as kind 5 only from the path's base or a removed path, never staged; no slot a versionless version names named by another path's version, but the rename target of the push removing that path; and each kind-5 segment, and each slot of a removed versionless path, named by at most one new version of the push (plan-EVS2-slot-rename, decided). Each breach is 409 VERSIONING.
- **Purge candidates**, above.

## Not fixed here

- **Fields no §2.8 row names yet**, which `testdata/evs/format2/metadata_rows.yml` lists as pending until M10's exit and questions/evs2-m10-01-metadata-rows.md raises.

## What this chapter chose

For design-records, each a reading that changes no D- item:

| Item | Chosen |
|---|---|
| Kind-5 header | Format 1's 32 B with format 2, then the 16 B push_id; the key block at 48 and the record at 120 in a general repo, the record at 48 slot-keyed |
| `content_sha256` | Required in versioning 1 and 2 and refused in 0, as sealed-field tampering |
| Versioning past 2 | Malformed: INVALID, not VERSIONING |
| Staged bytes | Absent when none, else a count of at least 1 and length-prefixed segments; in the kind-2 items' order, joined over parts |
| Staged header naming another push | 409 VERSIONING, as an upload's |
| Record format | The record header's byte 1 is 2, and the body ends with the staged and purge-list items; other records keep format 1's form in a batch of either format; a batch is format 2 when it holds one |
| `EvsPurgeList` | Staged and unstaged ids in two lists, in V's chain order; a candidate with no id left out; the cap counting every id; `marked` listing nothing |
| Window bit 4 | Every push replacing or removing a versionless version, candidates left or not |
| DROP statement | Flag 256 alone; `index_epoch` the head's when it carries §11.14's index rewrites, else 0 (QD-1078, which replaced this chapter's reading of 0 alone) |
| DROP paths' order | Strictly ascending by the newest lineage entry's token path bytes, then its epoch |
| DROP shape | `through_version` at least 2, `count` below it; a cancel's `not_before_ms` 0 and no `preview_id`; the newest lineage epoch at most the push's |
| DROP codes | Shape, `drop_sha256` and a body past 262,144 B INVALID; lists and counts past 1,048,576 in all DROP_LIST; `not_before_ms` DROP_STATE |
| DROP in parts | Section 9 whole in part 1, section 10's values unsplit from part 1 on, 32,000 a changeless part, the empty change list for a DROP with no change (DESIGN-DETAILS 10.2.5) |
| Purge list of a push in parts | A part's record lists its replaced versions' ids whole with `replaced` set; the seal's record lists the candidates over every part (DESIGN-DETAILS 10.2.6) |
| The DROP on a read | `EvsReadPathReply.drop_statement` (15) and `drop_body` (16), each sent once a reply |
| Drop listing | `EvsDropState` with observed and no held; a phase and its done and total counts; a refusal reason; held bytes counted as freed; a void record as its id and state |
| Dry runs | `EvsDropPreviewState` with queued, running, done and failed; per path `list_match` and the resolved count; the snapshot's ref version and time |
| The drop table | Fixed records within 64 KiB, the drop entry 10.2.2's 126 B and an ended day; a dry run's request and results as ask and res files, its record holding its run's lease (EVSB-M10-03) |
| Held jobs | A job a hold stops gives up the slot as a held job's record of the job's 128 B, flags bit 0, counted in header bytes 6 and 7 (QD-1127); a held job resumed in the slot carries flags bit 1; neither record counts toward a refusal or the bound's eviction |

## 10. Group keys for evs: MLS and the GKM service

### 10.1 Purpose and scope

This section owns X12: the in-house MLS subset, ciphersuite, credentials and groups; GKM, stateless over metadata-cluster objects (owner decisions 2, 145); the key hierarchy, generations, key holders and their wraps, the write-gate predicate, membership flows and committers, revocation, erasure, recovery, re-seeding, key domains and sizes. §5 owns the identity key and recovery code, §6 push and `HeadCheck`, §7.9 the config repo, the authorization log and the `leaves` rule of the config and team directory groups, §16.11 the directory, §8 readers and consent, §11 the object format, placement and the gate's enforcement, and §19 the file cluster. On Community a network's gkm objects live in its local stores, whose holders' storage services serve them as gkm, and each island keys its own groups (10.5's Local stores; owner decision 816); compute plans and Team are as written.

### 10.2 Requirements

| id | requirement | source |
|---|---|---|
| R-KEYS-1 | MLS (RFC 9420) secures evs from v0 | PLAN.md:44; owner decision 1 |
| R-KEYS-2 | One directory = one git repo, under "one session key stored in GKM" | PLAN.md:53 |
| R-KEYS-3 | Lazy rewrap: a client that detects a needed rewrap sends a checkpoint | PLAN.md:47-50, :338 |
| R-KEYS-4 | Forward-only revocation: a removed or expired holder reads nothing new | PLAN.md:149, :167-168; I-15 |
| R-KEYS-5 | One accepted Commit per epoch | PLAN.md:157-161; RFC 9420 §14 |
| R-KEYS-6 | No server holds a group secret, epoch key or file key; gkm sees ciphertext and 10.6's headers | CONVENTIONS §0; PLAN.md:221; I-1; owner decision 115 |
| R-KEYS-7 | MLS built in house in the sidecar repo, pure Go, no cgo | owner rule 1; owner decision 43; sdk/js/Makefile:69 |
| R-KEYS-8 | A breached server yields only ciphertext and listed metadata and adds no reader | P5:745 |
| R-KEYS-9 | Two key domains: sessions for their author, others reading only by consent or as the audit reader; actions and approvals for admins | P5:579, :640; MK2:482-486; owner decision 126 |
| R-KEYS-10 | Per-entry keys for records from the first release | REC:217-223; owner decision 61 |
| R-KEYS-11 | MLS membership follows the signed readers, which clients verify; agents, and config and team directory readers past a network's first 1,000 member devices, hold wraps, so no member-device cap applies | owner decisions 3, 6, 114, 144, 182; §8.12 |
| R-KEYS-12 | Ciphertext resists harvest-now-decrypt-later by a passive adversary | [R:ext-storage-crypto] §2.5, §2.12; owner decision 44 |
| R-KEYS-13 | Signed grants, admissions and revocations decide membership, waiting for no admin; members update their own leaves | owner decisions 7, 8, 113, 128 |
| R-KEYS-14 | gkm's durable state is objects on its repo's metadata cluster, never Postgres or Redis, written within §11.13's NVMe write budget; acks are Redis soft state; on Community the objects are its local store's and the acks its holder's memory | owner decisions 2, 136, 140, 145, 816 |
| R-KEYS-15 | On Community every key delivery, recovery wrap and other gkm object stays in the network's local store, served by its holder; each island keys its own groups, delivering none to the devices paired with it, which reach it alone; a migration re-delivers each moved repo's key to the destination's holders; a store lost without an export loses its recovery wraps; a phone's OS backup holds its island's sealed objects and, but through the platform's keychain backup, no key | owner decision 816 and its answers 16 and 19 |

### 10.3 What exists today

- **GKM** appears only at PLAN.md:53; no repo has code for it [R:ext-storage-crypto].
- **Go 1.27.5** (connect/go.mod:3). `crypto/hpke` implements X-Wing as `MLKEM768X25519()`, KEM 0x647a, from draft-ietf-hpke-pq (GOROOT/src/crypto/hpke/pq.go:21, :39-41); `crypto/mldsa` arrived in Go 1.27 (GOROOT/api/go1.27.txt:4).
- **Constraints.** The browser build is `CGO_ENABLED=0` (sdk/js/Makefile:69). server's `BlobStore` has `PutIfAbsent` but no Delete, If-Match or ranged read (server/blob.go:160-192); `ServiceHost.Blobs` adds them, per metadata cluster (§4.5, §19).
- **Test material** (2026-11-03). The mlswg's 16 vector files carry only RFC 9420's classical suites (https://github.com/mlswg/mls-implementations/tree/main/test-vectors). MIT differential peers: thomas-vilte/mls-go v1.6.0 (0x0001-0x0003; [R:ext-storage-crypto] §2.4); tmc/mls, whose provisional 0x004F has exactly 0x0010's algorithms (wire.go:33-50); OpenMLS, whose unregistered 0x004D pairs X-Wing with ChaCha20-Poly1305 (https://cryspen.com/post/pq-openmls/).

### 10.4 Implementation, ciphersuite, credentials

**MLS is Later (owner decision 610).** v0 distributes every group key RK_g through 10.5's `KeyDelivery` wraps alone: a join is a LATE delivery, a removal is the REMOVE rotation, which wraps to every remaining holder, and a resync fetches deliveries, so gkm keeps no epochs, Welcomes, KeyPackages, GroupInfo or acks and `gkm:<group_id>` is versioned by generation alone; the generation, the ladder, ReaderKeys and their bounds, DelegationWraps, RecoveryWraps, drop keys and 10.6's gate are unchanged. This subsection, and what 10.5 to 10.9 say of epochs, leaves, commits, KeyPackages, Welcomes and GroupInfo, is the design [MLS](DESIGN-DEFER.md#keys-mls) returns with: the drafted MLS code stays on the branch, dark, with owner decision 99's deferred audit, and the review phase reworks KF1-KF7 onto deliveries. Lost: TreeKEM's post-compromise healing of the key-encryption keys; a copied keychain heals by 10.5's bounds instead, a reader at its ReaderKey's not_after plus the next generation. Each rotation costs about 1.37 KB a holder, about 1.37 MB and 1,000 objects at 1,000 holders; no phone holds a 1,000-leaf tree, an agent's repo is keyed with no member device forming a group, and recovery above 16 leaves needs no leaf online.

**Subset (D-KEYS-12).** Only what evs uses; anything else is refused when parsed.

| RFC 9420 feature | v0 |
|---|---|
| Tree math; codec, mls10 only (§6, App. C) | yes |
| Labeled crypto, key schedule, exporter (§5, §8) | yes |
| Secret tree, PrivateMessage, transcript hashes (§6.3, §8.2, §9) | handshakes only |
| TreeKEM, parent and tree hashes, validation (§7) | yes |
| Add, Remove, GroupContextExtensions, inline (§12.1); path-only commits for self-update (§12.4) | yes |
| Welcome, `ratchet_tree`, ExternalInit (§12.4.3) | external commits only to resync or recover |
| KeyPackages, last resort; credential 0xF552 (§10, §16.8, §17.5) | yes |
| PSK, ReInit, branching, application messages, external senders, standalone and Update proposals | refused |

**Conformance.** No vectors exist for 0x0010, so every mlswg vector file covering a v0 feature runs under 0x0001, from the 16 files committed in testdata/mls/mlswg/, whose repository carries no license (§4.4; owner decision 263); 0x0010 adds X-Wing known-answer tests (KATs) and owner decision 43's differential runs: mls-go under 0x0001, tmc/mls patched to 0x0010, and OpenMLS's 0x004D once an M0 KAT matches its X-Wing to Go's. The patch is literal: mlsinterop/ builds tmc/mls at v0.0.0-20260930074835-1c42a372504a with one build overlay changing its provisional 0x004F, wire.go:39's constant, to 0x0010, which no other tmc/mls suite uses, so both stacks sign and hash one number; the artifact records the patch, and that tmc/mls cites the suite's draft -06 where this section cites -07. **The 0x0010 gate (D-KEYS-10)** adds what those cannot show:

```text
specified  the MLS wire (credential 0xF552, GkmCommitHeader, GenRotate, ur_group), the delivery wire
           (ReaderKey, KeyDelivery under its ReaderWrap and DelegationWrap types, 10.6's wrap and recovery
           paths) and suite 0x0010, at M2's entry; no field is removed after it
frozen     at M2's exit (D-PHASE-7), on §22.10's 0x0010 interop artifact:
  kem      X-Wing KATs from the draft's vectors pass for Go's crypto/hpke MLKEM768X25519(), DeriveKeyPair
           included, the only independent X-Wing evidence; tmc/mls's encapsulation and decapsulation equal
           Go's on fixed seeds, a check of wiring, not of X-Wing, since tmc/mls runs that same code
           (owner decision 359)
  stacks   one scripted lifecycle in both directions between mls_* and tmc/mls (patched to 0x0010, above): at
           least 10 epochs with a Welcome, path commits, a Remove, an external commit with ExternalInit and a
           PrivateMessage decrypted per epoch, both sides computing equal epoch_authenticator and "UR evs 1.0
           kek" exporter outputs
  ladder   GenWrap's, LeafWrap's and GenLink's AAD and KeyDelivery's wrap_aad (10.5), reproduced by
           mlsinterop/'s own code
  gaps     no stacks step may be a gap: one tmc/mls lacks holds the freeze unless a second peer runs it in
           both directions (OpenMLS's 0x004D, once its M0 KAT matches); mlswg vectors under 0x0001 count toward
           no part of it
```

**Ciphersuite (owner decision 44; D-KEYS-12).** MLS is dark (owner decision 610), and takes a suite whose signatures are ML-DSA when it returns (owner decision 821); as drafted, 0x0010, MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519, in groups and credentials from v0 (draft-ietf-mls-pq-ciphersuites-07, Publication Requested 2026-11-01; [R:ext-storage-crypto] §2.1). Each MLS AEAD key is used once, so wasm's table-based AES (GOROOT/src/crypto/internal/fips140/aes/aes_generic.go:58-74) is no practical timing target.

**Framing (D-KEYS-3).** Member commits are PrivateMessage (RFC 9420 §6.3), whose clear header shows group_id, epoch and content type; only external commits (resync, recovery self-join) are PublicMessage, as RFC 9420 §6 requires for non-members. `authenticated_data`, clear but bound into the AEAD and signature, adds only what the gate needs and no roster delta (owner decision 59):

```proto
message GkmCommitHeader {   // sidecar/protocol/gkm.proto, in authenticated_data of every commit
  uint64  generation = 1;   // the generation of this epoch's GenWrap: the newest gen/ the committer holds;
                            //   0 only for a recovery self-join that carries no GenWrap (10.6's epoch PUT, 10.8)
  AuthPin auth = 2;         // the state (§7.9) the new roster was checked against
}
```

**Leaves and readers (D-KEYS-2, D-KEYS-23).** Member devices that read a repo are its group's leaves, at most 1,000 (owner decisions 1, 7, 60); in a data repo, those past the 1,000 seats wait keyless (§8.12). Agents read by 10.5's wraps, outside that cap (owner decision 114). Readers are §8's `RepoReaders`, which every device evaluates (owner decision 6) and the projection carries as ids. In the config group, which every admitted sidecar reads, §7.9's `leaves` rule alone ranks member devices, whose admissions carry no not_after, and moves them between leaf and wrap, as a function of the log (owner decision 144); the team directory's group, its own MLS group (owner decision 60), which every admitted sidecar of a team network reads (§16.11), follows the same rule: the first 1,000 live member devices are its leaves, and a rotation costs ~1.3 KB a wrap per overflow device (owner decision 182). In both, the rest, and an entitled device not yet added, read by ReaderWraps (wrapped) and stay leaves of their data repos. §10 adds:

```text
adds      in both groups members accept an Add or external join only of a leaf-entitled device (§7.9); one
          without a KeyPackage reads by ReaderWrap until it uploads one, and no other device takes its place
wrapped   a wrapped member device commits no Add or Remove in them, only first wraps and rotations (10.9)
```

**Credential.** Private-use type `ur_sidecar = 0xF552` (RFC 9420 §17.5), required through `required_capabilities`; KeyPackages are public, so it names no member, tag or client:

```proto
message UrMlsCredential {                         // sidecar/protocol/gkm.proto
  bytes sidecar_id = 1;                           // durable leaf identity (§5)
  bytes identity_public_key = 2; string identity_alg = 3;  // whole 1,984-byte identity key, dark with MLS (QD-1733)
  bytes mls_signature_public_key = 4;             // rotated by self-update
  uint32 cipher_suite = 5; int64 not_after = 6;   // 0x0010 (owner decision 44); not_after: ms since the
                                                  // epoch, the signing time plus 90 days, KeyPackages'
                                                  // life; every UpdatePath leaf and external join
                                                  // re-signs it, so the tree carries each leaf's last
                                                  // change (10.9's Remove row)
  bytes admission_sha256 = 7;                     // its §7.9 SidecarAdmit's statement id (§7.9's ids), from
                                                  // Signed.body or AuthorityProposal.statement; for the
                                                  // first device SHA-256(Signed Genesis)
  bytes identity_signature = 8;                   // both signatures required (§6.9), purpose mls-credential, fields 1-7:
                                                  // over "urnetwork-sidecar-v1/mls-credential" || 0x00 ||
                                                  // u32be(0x1306, SIGNED_UR_MLS_CREDENTIAL) || the
                                                  // credential's received bytes before field 8's tag
}
// A credential encodes fields 1 to 7 in ascending order with no unknown field, then field 8 last with nothing
// after it, or it is refused; a verifier checks that prefix, never a re-marshal.
```

- **Admission (owner decisions 3, 5, 110, 112, 127).** Members accept a credential only if an unrevoked, unparked `SidecarAdmit`, verified through the authorization log back to the genesis and signed as §7.9 allows (one admin, the member's own device unless `self_admit` is off, or k of n for AdminSet members), names its sidecar_id and identity key. Only a network's first device is trusted on first use, against its safety number (§2.8 EX5). Clients pin that key, refuse a second and share pins through §6's `Hello` (D-PROTO-13). After a `SidecarRevoke`, GKM deletes the sidecar's KeyPackages.
- **Self-updates and forks.** A leaf that commits no path for 7 days (30 in groups above 50 leaves) commits a path-only commit (D-KEYS-14). Clients pin each push's sealed (group_id, epoch, epoch_authenticator) (§11.6) and each generation's C_g, refuse a lower or conflicting pin with an alarm and compare pins by §6's `HeadCheck`, whose generation heads serve holders that are not leaves (I-16, D-PROTO-14, D-TRUST-10; owner decision 129).
- **Last resort (owner decision 361).** A last-resort KeyPackage carries draft-ietf-mls-extensions' `last_resort` extension, type 0x000A with empty extension_data, in its own extensions only, and every leaf lists 0x000A and 0xF553 in its capabilities; a device that joined through it commits a path-only self-update at its first opportunity and replaces it at its next upkeep pass. D-KEYS-12's suite migration moves the number if the draft's does.

### 10.5 The key hierarchy: what "one session key stored in GKM" means

The MLS exporter changes every epoch, is not forward-secure (draft-ietf-mls-extensions-11 §4.4), and gives a new member nothing earlier, so the evs keys sit above MLS. In v0 no epoch exists (10.4; owner decision 610): no KEK_e, GenWrap_e, LeafWrap or GroupInfo_e is written, GenRotate's `leaf_wrap` stays in the format unset, and every holder of a generation, member devices among them, takes RK_g by a `KeyDelivery`, STAGED to each holder at its rotation or LATE when it joins, the rows below that name leaves and epochs being MLS's, Later:

```text
MLS epoch e --MLS-Exporter("UR evs 1.0 kek", repo_id, 32)--> KEK_e (key-encryption key)
RK_g: repo key generation g, 32 random bytes = PLAN's "session key"; cause_g ∈ {remove, request, schedule};
      gen/1 carries cause REQUEST, and a reader refuses REMOVE there (owner decision 360)
C_g = SHA-256("UR evs 1.0 commit" || repo_id || u64be(g) || RK_g)                 the generation's commitment
GKM stores only:
  GenRotate_g = the Signed record in gen/<g> (below): C_g, parent C_{g-1}, cause, auth pin, time, holders
                hash, the wrap count, GenLink_g, an optional LeafWrap, the drop key and its expiry
  GenLink_g   = XChaCha20-Poly1305(K_link_g, RK_{g-1}; aad repo_id||u64be(g)||u8(cause_g), 25 B)   the ladder
  GenWrap_e   = XChaCha20-Poly1305(KEK_e, RK_g; aad group_id||u64be(e)||u64be(g), 32 B)    in epoch object e,
                g its newest
  LeafWrap    = XChaCha20-Poly1305(KEK_e, RK_g; aad group_id||u64be(e)||u64be(g), 32 B)    in GenRotate_g,
                for every leaf of e
  GroupInfo_e = XChaCha20-Poly1305(K_groupinfo, GroupInfo incl. ratchet_tree; aad group_id||u64be(e), 24 B)
                inside each epoch object at <= 16 leaves; on demand above (10.6); these widths are as built,
                and testdata/gkm/ladder.json pins the bytes (owner decision 360)
  RecoveryWrap_{m,g}   = HPKE-XWing(recovery_pub_m, RK_g), unsigned, bare enc || ct, 1,168 B (a 1,120 B enc,
                         the 32 B RK_g, a 16 B tag), info "UR evs 1.0 recovery", aad member_id || group_id ||
                         u64be(g) || C_g || the binding's signing key hash (§6.9)[0:8], the bytes b8 spells (10.8)
  ReaderWrap_{g,s,k}   = §6 Signed, purpose reader-wrap, a KeyDelivery (below): {group_id, g, C_g, s, k,
                         staged or late, a late one's auth pin and time, HPKE-XWing(ReaderKey_{s,k}, RK_g)}
  DelegationWrap_{g,d} = the same to the reader key of d, which d fixes, d = delegation_id = the Signed
                         Delegation's statement id, the SHA-256 of its signed bytes (§7.9's ids); k = SHA-256
                         of the X-Wing public key sealed to, its incarnation
HPKE-XWing = HPKE base mode with KEM 0x647a (X-Wing), KDF HKDF-SHA256 (0x0001) and AEAD AES-128-GCM (0x0001),
             by crypto/hpke's NewSender and Sender.Seal, since hpke.Seal takes no AAD, for ReaderWraps,
             DelegationWraps, RecoveryWraps and deposit slots, a slot's info "UR evs 1.0 deposit" and its aad
             repo_id || u64be(g) || slot_id (§11.12)
RK_g --HKDF-SHA256(salt repo_id, info "UR evs 1.0 "||purpose||u64be(g) [||group_id||u64be(e)])-->
     link|fek|manifest|path|ref|drop|groupinfo|index|statement (the last: §7.9's sealed bodies)
ReaderKey_{s,k} = §6 Signed, purpose reader-key, {sidecar_id, xwing_public_key, not_after}, numbered 1 to 3 in
              that order, not_after an int64 of ms since the epoch, at most 7 days after signing; every reader
              holds one, a fresh X-Wing pair once it is 6 days old, k its incarnation (readerkey, below)
ur_group    = GroupContext extension 0xF553 (RFC 9420 §17.3's private use), listed in required_capabilities and
              fixed at creation, in TLS presentation (RFC 9420 §2.1.2): struct { opaque network_id<V>; opaque
              repo_id<V>; uint8 kind; opaque owner_member_id<V>; }; kind is acl.proto's RepoKind, one of
              §11.12's kinds, general 1 to secret 9, directory among them from M2's reservation (owner
              decision 171); owner_member_id is empty for a repo that is not owner-bound
```

- **PLAN.md:53, precisely.** One current key, RK_g, encrypts every new object, and GKM stores it only wrapped (I-1). It rotates when a key holder drops or its authorization expires (`remove`), on `ur keys rotate` (`request`) and after 30 days (`schedule`); Adds and self-updates keep it, so in-flight writes stay valid.
- **Ladder.** RK_g opens every earlier generation, so a joiner gets the whole history; to withhold history, use a new repo (§11). A removed reader gets no later KEK, RK or wrap, but keeps every generation it held and opens files untouched since its removal until they are rewritten or `ur evs rekey` re-checkpoints them. MLS updates heal the tree and its KEKs, but a copied keychain derives every KEK until the device's own next path commit (10.4) and opens every delivery to a ReaderKey it holds, to which a rotator or deliverer seals only before that key's not_after, at most 7 days after its signing, whatever advertisement gkm serves (readerkey, below); so content heals only at the first generation sealed after both. A passive copy (the keychain's bytes, used only to open what the operator serves, a stale advertisement included) therefore reads, while the device runs, what is sealed up to about 37 days after the copy, 60 above 50 leaves (the path commit within 7 days, 30 above 50 leaves, the newest copied ReaderKey's not_after within 7, then up to 30 days to the next generation), and every earlier generation through the ladder; while the device does not run, its copied leaf derives each later epoch's KEK until it commits again or a stale Remove (10.9) removes it, and a copy of a wrapped reader's keychain heals at that not_after whether or not the device runs. An active clone, one that uses the copy's identity key or ClientKey, signs fresh ReaderKeys and KeyPackages and commits as the device, so no path commit or key replacement ends it: only a `SidecarRevoke{reason: compromise}` from a since_n at or before the copy, whose cascade parks what the clone admitted (§7.9), and the device's enrollment anew, since `--replace` keeps its identity key (§5.5), as for a compromised backup (10.8). A Delegation's reader key in it reads as the Residual below says. X-Wing protects ciphertext against harvest-now-decrypt-later (owner decision 44), and what leads to RK_g, admissions, ReaderKeys and GenRotates, is double-signed (owner decision 821), so an adversary that can forge Ed25519 alone, or ML-DSA-65 alone, gets nothing; one that can forge both, and that the operator serves, could forge admissions, or a holder's ReaderKey, to which an honest rotator or hinted holder then seals RK_g with no person acting, and, through the ladder, read all retained history; a device's daily check of the ReaderKey gkm serves under its id (readerkey, below) shows such a key only after deliveries to it, and only where the operator does not hide it from the device (owner decision 358). An external commit needs RK_g, under which the GroupInfo is sealed, so a published identity key alone commits nothing; RK_g itself rests on those signatures.
- **Authentication.** The key schedule and every GroupInfo signature bind `ur_group`; clients accept RK_g only if it matches `gen/<g>`'s signed C_g; the newer, verified generation authenticates each GenLink, whose AAD covers the cause §11's rewrap rule reads; a missing key is refused, never defaulted (ePrint 2024/546).

**Generations (D-KEYS-15).** Every evs head carries the generation pin {group_id, g, C_g}, C_g as the block above defines it (§11.8). `gkm/<group_id>/gen/<g>`, created If-None-Match, is the only place a generation is created, which a gen pack later holds verbatim (10.16): MLS commits change the tree and give joiners the newest generation's key in GenWrap_e, and the rotation a Remove requires is a separate gen/ claim, by any writer.

```proto
message GenRotate {              // sidecar/protocol/gkm.proto; §6 Signed, purpose gen-rotate, by the rotator's identity key
  bytes   group_id = 1; bytes repo_id = 2;
  uint64  generation = 3;        // g; generation 1 is written with epoch 0 (KF1) and has no parent
  bytes   parent_commitment = 4; // C_{g-1}
  bytes   commitment = 5;        // C_g
  uint32  cause = 6;             // 1 REMOVE, 2 REQUEST, 3 SCHEDULE; REMOVE iff it covers a shrink, an
                                 //   authorization expiry or a compromise retirement since the parent (10.9)
  AuthPin auth = 7;              // the state KeyHolders was computed at (§7.9); never below the previous
                                 //   base or the parent's auth
  int64   time_ms = 8;           // the evaluation time for expiries; within 10 min of gkm's clock
  bytes   holders_sha256 = 9;    // SHA-256 over the sorted KeyHolders(R, auth, time) identities (below)
  uint32  wrap_count = 10;       // staged wraps and recovery wraps, for completeness checks
  bytes   genlink = 11;          // GenLink_g
  LeafWrap leaf_wrap = 12;       // optional: one wrap for every leaf of that epoch, 72 B
  bytes   drop_public_key = 13;  // only for kinds that take deposits (D-KEYS-17)
  int64   drop_not_after_ms = 14;  // time_ms + GkmSettings.DropKeyLifetime, 90 days (owner decision 357);
                                 //   members refuse one past time_ms + DropKeyLifetime + 10 min (10.9)
}
message LeafWrap { uint64 epoch = 1; bytes ciphertext = 2; }  // RK_g under KEK_epoch,
                                                              //   aad group_id||u64be(epoch)||u64be(g)
message KeyDelivery {              // the body of a ReaderWrap or DelegationWrap, gkm's wrap/ object (10.6)
  bytes   group_id = 1;
  uint64  generation = 2;          // g
  bytes   commitment = 3;          // C_g, all 32 bytes
  bytes   recipient = 4;           // sidecar_id; a DelegationWrap's, the delegation_id
  bytes   recipient_key_sha256 = 5;  // SHA-256 of the X-Wing public key sealed to: a ReaderKey's, which a
                                     //   replacement changes, or the Delegation's reader_xwing_public_key
  uint32  delivery_kind = 6;       // 1 STAGED: by gen/<g>'s rotator before its claim; 2 LATE: after it (10.9)
  AuthPin auth = 7;                // LATE only: the signer's newest verified state when it signs
  int64   time_ms = 8;             // LATE only: the signer's clock or, if later, gen/<g>'s time_ms; within 10 min of gkm's
  bytes   ciphertext = 9;          // HPKE-XWing(that key, RK_g), info "UR evs 1.0 wrap", aad wrap_aad
}
message ReaderWrap { KeyDelivery wrap = 1; }      // §6 Signed, purpose reader-wrap, by the signer's identity key
message DelegationWrap { KeyDelivery wrap = 1; }  // the same, to a Delegation's reader key
// wrap_aad = u8(1 ReaderWrap | 2 DelegationWrap) || group_id || u64be(g) || C_g || SHA-256(recipient)
//            || recipient_key_sha256 || u8(delivery_kind), then, LATE only, u64be(auth.version) || auth.chain
//            || i64be(time_ms)
```

```text
Rotate: one algorithm for every cause and every rotator
1  S = my newest verified state (n, A_n); t = now; H = KeyHolders(R, S, t); require me in H or covered by a
   Delegation in H, and me ∈ writers(R, S) or, in the config group, me = the signer of an admission or
   revocation this rotation answers (owner decision 128) or, after api's reap of an uncovered ephemeral
   agent, of its admission (§7.10)
2  g = the newest generation (GET gen/<g+1> answers 404); RK' = 32 random bytes; persist RK' and the
   GenRotate draft in my keychain; a stored draft is reused only while its time_ms is within
   RotateDraftMaxAge (5 min, under 10.6's 10 min of claim skew) of now and its group_id is my pinned
   group, else dropped and drawn afresh, as one whose delivery set changed is (owner decision 666)
3  stage deliveries for g+1, each a STAGED KeyDelivery at wrap/<g+1>/<c8>/<recipient>/<k8> (10.6), c8 =
   hex(C_{g+1}[0:8]), in batches of at most 256, up to 4 at once, RecoveryWraps by their own batch route
   (10.14), reading the recipients' ReaderKeys, and a config rotator its forwarding Delegations' reader keys,
   in batches of up to 256 (owner decision 364):
     leaves        if I am a leaf at the current epoch e and e's tree holds no leaf outside H, one leaf_wrap
                   under KEK_e inside GenRotate; else a ReaderWrap to each leaf's ReaderKey
     wrapped       in the config and directory groups, member devices in H that e's tree lacks, wrapped or not
                   yet added: a ReaderWrap each (owner decisions 144, 182); in other groups they join by Add (KF2)
     agents        not covered by a live Delegation: a ReaderWrap each
     Delegations   live ones in H: a DelegationWrap each
     recovery      members reading R with a current RecoveryBind: a RecoveryWrap each
4  PUT gen/<g+1> If-None-Match                                          <- the linearization point
     201      done; hint (D-KEYS-19); the generation is complete, since every delivery already exists
     412      GET it and check it (10.9); if it covers every shrink and expiry I rotate for, adopt it and fetch
              my wrap; else go to 1, rotating at g+2
     unknown  GET gen/<g+1>: my commitment = done; another = 412; 404 = repeat 4 with the same bytes
5  seal content to g+1; delete my keychain draft
retry      the GenRotate bytes, named by their commitment, a restart resuming from the draft within step 2's
           bound and re-staging every delivery under a fresh RK' past it; every delivery precedes the claim,
           so a crash before 4 leaves only staged objects, which GC removes after 24 h, and one after it a
           complete generation;
           a recipient whose ReaderKey appears or changes later gets a LATE delivery to that key from any
           holder but a read_only one (10.6's late wraps, 10.9)
remove X   a writer leaf commits Remove(X) at epoch e+1 (the revoking device first, 10.9); then any writer
           rotates (in the directory group, in 10.9's order), a leaf by leaf_wrap under KEK_{e+1}, which X
           cannot derive; until a leaf commits the Remove, a wrapped writer (an agent, or in the config or
           directory group a wrapped member device, 10.4) may rotate by ReaderWraps to every remaining leaf,
           no leaf_wrap uses an epoch whose tree holds X, and the next leaf commit must remove X; wrapped
           writers never commit Removes (owner decisions 114, 144, 182), yet no repo stays gated while every
           leaf is offline
```

**Key holders (D-KEYS-16).** For repo R at state S and time t:

```text
KeyHolders(R, S, t) = leaf(s)        member devices reading R (§8.12), MLS leaves of R's group; in the config
                                     and directory groups wrapped ones (10.4) hold wraps and keep this identity
                    ∪ agent(s)       other admitted sidecars reading R, unless covered
                    ∪ delegation(d)  live Delegations whose reach holds R
                    ∪ recovery(m)    members reading R with a current RecoveryBind
covered(s, R)  = s was admitted under a Delegation d with delegation(d) ∈ KeyHolders(R, S, t)
reach(d)       = the config, in a team network the directory, and each repo that a read or write grant
                 naming one of d's tags reads (the grants §8.6's ceiling counts for a tag a sidecar carries);
                 every agent d admits carries exactly d's tag_ids (§7.9's scoped), so a covered agent reads
                 each repo d's key opens; a forwarding Delegation's is the config alone (owner decision 197)
live(d)        = d has not ended (§7.9's delegation row) at S, t < d.not_after, and no Suspend, and no
                 revocation for any reason but reaped, of a sidecar d admitted precedes S; a forwarding d is
                 live while §7.9's forwarding row keeps it, with no not_after, and while its sidecar holds keys
                 (not parked or suspended); d.key_dropped_at
                 is the position of the first such Suspend or revocation, or of d's end, and no Unsuspend
                 undoes it; an ephemeral covered agent's own not_after drops nothing, as its reap does not,
                 since it can close itself, and api can reap it, at any time before (§7.7), and §7.9's
                 scoped rule refuses a non-ephemeral one whose not_after precedes d's
identity bytes = kind byte (1 leaf, 2 agent, 3 delegation, 4 recovery, 5 forwarding) || sidecar_id | delegation_id
                 | member_id | a forwarding Delegation's sidecar_id, 17 B for every kind but 3's 33 B, so a
                 newer forwarding Delegation of one sidecar keeps its holder's identity, as a ReaderKey
                 replacement does; holders_sha256 = SHA-256 of the identities sorted ascending by
                 bytes.Compare and joined with no separator or count, the kind byte fixing each length and
                 each identity appearing once, KeyHolders being a set
readerkey  every reader, leaves included, keeps a current ReaderKey at gkm/rk/<sidecar_id>, replacing it with a
           fresh X-Wing pair once it is 6 days old, its not_after at most 7 days after signing, never re-signing
           an old pair, and keeping a replaced or lapsed private key until 30 days past its not_after, for the
           deliveries made to it, which open nothing a copy of its key cache does not; a delivery to s seals to
           the ReaderKey gkm serves at its time_ms, only if s's admitted identity key signed it and time_ms <
           not_after <= time_ms + 7 days + 10 min; a lapse stops deliveries, not authorization, so it is no
           expiry (§7.9), KeyHolders stays a function of the log and time, and s gets a late delivery to its
           new key, which one to an older key never blocks (10.6, 10.9); once a day, at this upkeep, each
           device GETs reader-key/<its own id> and compares the key's digest with those it signed: a key it
           never signed raises §5.4's key_changed with the foreign digest, whose remedy is an active
           clone's, SidecarRevoke{reason: compromise} and a new enrollment (owner decision 358)
           where gkm serves it none though one went up, as after its log moved to a new store (§7.9), whose
           gkm starts with none of its devices' records, the device sends its ReaderKey again in that same
           upkeep, and a full set of KeyPackages (10.6). A device whose clients take another store checks at
           once, trying again as for an upload until that store answers, and acks its groups there anew. So
           does a device that follows a re-formed group (10.8), whose site loss took the ReaderKeys too
covered    a covered agent reads R through its Delegation's wrap and holds no ReaderWrap there; it holds a key
           in its own right only where a grant names it
dwraps     the device that signs a Delegation, an admin's or for a forwarding one its sidecar's (§18.6), writes
           late DelegationWraps of the current generation of every repo it can read in the Delegation's reach,
           a forwarding one's sidecar uploading the Delegation's reader key object first (10.6; owner decision
           202); any holder but a read_only one writes the rest on wrap-pending (10.9's late row); every
           rotation stages one per live Delegation in H
signer     every GenRotate is signed by a holder of R's key, or one covered, at a pin covering what it rotates
           for (a writer of R, or a config statement signer; 10.9), so a dropped sidecar, whose ReaderKey and
           wraps no later rotation contains, cannot sample or reissue the generation that excludes it

event                                     KeyHolders change                   gate, rotation, path epoch (§11.6)
reap of a covered agent, or a covered     none where its Delegation covers    none there; its own grants' repos
  ephemeral agent's not_after passing                                         shrink, or see an expiry
reap, revocation or Suspend of an         agent(s) leaves                     shrink: a REMOVE rotation excluding
  uncovered agent                                                             it; path epoch in 24 h
DelegationRevoke{since_n}, or not_after   delegation(d) leaves; d's live      shrink or expiry: a REMOVE rotation
  passing                                 agents become uncovered holders,    excludes d and any parked agent and
                                          but those it admitted from a        wraps to the rest; path epoch in
                                          since_n > 0, which §7.9 parks; d    24 h
                                          admits nothing more
Suspend, or SidecarRevoke for lost or     d's key drops at that position      shrink, as DelegationRevoke: the next
  removed, of a sidecar d admitted        (key_dropped_at); d's other live    generation is wrapped neither to d
                                          agents become uncovered holders;    nor to that agent (owner decision
                                          d admits until it ends, its later   114); path epoch in 24 h; after an
                                          agents uncovered                    Unsuspend the agent reads uncovered,
                                                                              by a late ReaderWrap (KF2)
SidecarRevoke{reason: compromise} of a    d ends there, as DelegationRevoke   shrink: a REMOVE rotation excludes d
  sidecar d admitted (§7.9's cascade)     with that since_n: its agents       and the parked agents; a path epoch
                                          admitted from since_n parked, the   in 24 h
                                          rest uncovered holders
SidecarRevoke{reason: compromise}         delegation(d) leaves there          shrink: a REMOVE rotation excludes d
  whose closure voids d (§7.9)            (key_dropped_at); its agents,       and its parked agents; a path epoch
                                          parked, hold nothing until an       in 24 h
                                          AdmissionConfirm, then uncovered
RepoGrant or requested grant expires,     the holder leaves at T_e, with no   expiry: a REMOVE rotation; path epoch
  or an uncovered agent's SidecarAdmit    entry (§7.9)                        in 24 h
  not_after passes
RecoveryRebind{reason: compromise}        none: recovery(m) keeps its         shrink by §7.9's compromise clause: a
                                          identity under a new key            REMOVE rotation; a path epoch in 24 h
removal of a member device                leaf(s) leaves                      shrink: remove X above, a wrapped one
                                                                              by the rotation alone; a path epoch
                                                                              in 24 h
ReaderKey lapse or replacement; a move    none                                none; its holder gets a late
  between leaf and wrap (owner decisions                                      delivery to its new key (10.9)
  144, 182); a newer forwarding
  Delegation of a sidecar (owner decision
  197)
DelegationRevoke of a forwarding          the forwarding holder of its        shrink: a REMOVE rotation of the
  Delegation, or its sidecar's            sidecar leaves                      config excludes it; path epoch in
  revocation                                                                  24 h
```

Every path epoch the table names is due within 24 h of its rotation, a compromise's and a member device's removal's alike, and none holds a creation (owner decision 585).

**Residual (owner decision 114).** Every holder of a Delegation's reader key reads every later generation of the Delegation's reach (the config, a team network's directory and its tag repos) until the key drops: each agent it admitted, reaped ones and ephemeral ones past their own `not_after` included, since such an agent can close itself, and api can reap it, before any cutoff keyed to that `not_after` (§7.7), and each copy of its auth key. The key drops, at its position, at `DelegationRevoke`, at a revocation for any reason but reaped or a `Suspend` of one of its agents, and at a compromise revocation whose closure voids the Delegation (§7.9's cascade), and at `not_after`; reaping an agent does not drop it. A copy of the whole auth-key bundle also holds the Delegation's signing seed, which no honest daemon's erasure reaches: it admits fresh agents, uncovered once the key has dropped and so reading by their own ReaderWraps, until the Delegation ends or passes `not_after` or `max_admits` (§7.9's delegation row), after which api and every reader refuse its admissions, whatever bearer or client the operator supplies. A lost or removed revocation, or a `Suspend`, thus retires the key but not the admission authority; the revoking device's plan says so and offers `DelegationRevoke`, whose `since_n`, like a compromise revocation's, parks the agents the Delegation admitted from that position on (§7.10's agents row). Bounds: `not_after` is required, at most 90 days (§7.8); `max_admits` counts every admission for the Delegation's life; the console gives CI and cloud Delegations 30 days and replaces them (a new Delegation, then `DelegationRevoke` of the old) at each CI secret rotation and after a key drop.

| Content key | Use (symmetric sealing with XChaCha20-Poly1305; ids, tokens and pads with HMAC-SHA256) |
|---|---|
| `fek` | Wraps each object's random 256-bit key (PLAN.md:148) in a sealed segment header (general repos) or a deletable slot (record-class repos, group inboxes; 10.8); a versionless path in those repos, the search index's files included, keeps one key in a slot only that path's versions name, until a REMOVE generation, a CLOSURE or `ur evs rekey` replaces it (§11.7, §11.14) |
| `manifest` | Names, entry fields, push metadata and ref names (§11) |
| `path` | Token keys per path epoch (§11.6, owner decision 2) |
| `ref` | Ref ids and the search index's document keys, from RK_1 for the repo's life, since ref ids name every `head/`, `log/` and `idx/` key (§11.6) and a document's key must not change at a rotation (§11.14) |
| `drop` | An X-Wing key pair for deposits that depositors cannot read back, `hpke.MLKEM768X25519().DeriveKeyPair(K_drop)`, K_drop being this 32-byte derivation, published in its generation's GenRotate under the depositor rule below |
| `groupinfo` | Seals GroupInfo and its tree per (group_id, epoch) |
| `index` | Draws the keyed pad that hides which trigrams a search-index shard's documents share (§11.14); per generation, which the shard's header names, so a removed reader cannot predict a later shard's size |

```text
depositor (D-KEYS-17)  before sealing to generation g's drop key, a depositor, which reads the config,
           requires: GenRotate_g verifies; g is the newest generation gkm serves (10.14's drop-key route); g
           covers R's holders_shrunk_at and every holder expiry up to now in its own state (§7.9); now <
           drop_not_after_ms, and g's time_ms < drop_not_after_ms <= time_ms + DropKeyLifetime + 10 min, as
           readerkey's check is, so no signer voids the backstop with a far-future value (owner decision 357);
           g is not below its pin for R, which it then raises; else it waits for a newer rotation, which the
           gate, or for a drop key with under 7 days left 10.6's renewal, makes writers write
```

Clients cache every RK_g in the §5 keychain and, beside it from v0's first generation, each verified GenRotate's Signed bytes, since a signature cannot be rebuilt later and a re-formed group's ladder carries them (10.8); they keep MLS state, trees included, on disk under §5's AEAD, load one group's tree at a time (§18.4's budgets) and delete other epoch secrets (RFC 9420 §9.2). The engine keeps a large tree on disk and streams it rather than holding it whole: a path sealed and written a node at a time, the tree hashed and encoded from its on-disk sections, one decode for a resync, and a copy-on-write of the path in place of a whole-tree clone before a commit, so that a 1,000-leaf group's join, path commit and resync fit a phone's budget; the review phase brings the engine there, measured on §22.8's ios32 cell first, its harness reporting the peaks and failing nothing until then (owner decision 366). Every derivation and unwrap calls §22's `testHookSecret`.

**Local stores (owner decision 816; D-KEYS-28, D-KEYS-29).** On Community every gkm object of a network, its `KeyDelivery` wraps, RecoveryWraps, GenRotates, GroupForms, owner markers, ReaderKeys and forwarding Delegations' reader keys included, lives in the network's local store that holds the repo, beside evs's objects, under `<state>/store/<network_id>/gkm/` as §11.13.1 lays it out, and that store's holder answers gkm's routes (10.14) on its `evs/store` socket with 10.6's checks and 10.9's rules unchanged: it gives each call the rights 10.6's scopes would carry, from its own newest verified state and the caller's socket identity, reading no capability token or `rev/` object, keeps acks in its memory and runs taskworker's reconciler duties for its store, retention, hints and staged-wrap GC, as §11.13.1 runs evs's GC; an unadmitted client of the network reaches only its own member's recovery wraps there, as `recovery:<member_id>` reaches them at gkm (§7.9's Local stores).

```text
islands   each island keys its own groups and generations, its config group first (§7.9's Bootstrap); no
          group spans two stores, so a device holds no key of an island but its own, a pairing included
          (pairing); the member's one recovery code is bound in each island's log (§5.9's D-CORE-25), so every
          island's RecoveryWraps open by that one code, and a merge keeps the destination's binding
pairing   an island's bit-5 admission of a paired device (§7.9's pair row; owner decision 816's answer 19)
          is for reach alone: the island delivers it no key, no RK_g, ReaderWrap or RecoveryWrap, so it is no
          key holder of any group there, counts in no leaves rule and seals nothing to that island; an
          unpairing, a SidecarRevoke{reason: unpaired}, changes no key holder and so rotates nothing; and the
          devices of a removal's islands start unpaired (§7.9's handoff, QD-1682). They lose the old
          store's keys as any removed device does. Each group they held rotates with cause REMOVE
          (10.8). A later pairing grants no keys.
handoff   a migration that moves a whole store (§7.9's handoff) moves its gkm objects byte for byte with
          evs's, their pins on the same log, so nothing is re-keyed or re-judged
merge     a migration into a store with a log of its own (§7.9's merge) keeps each moved repo's id and keys
          and carries its group as a re-form does (10.8), through gkm's re-seed routes before the repo's
          other objects: the migrating device, a repo admin of it there, signs a GroupForm in the destination
          at its pin there, naming the old group and its newest generation g, and posts the old GenRotates
          byte for byte by the ladder route, readers taking the forms and generations at or below the repo's
          EvsMoved boundary as the driver verified them, their pins in the source's log never judged (10.9;
          §11.13.1's boundary row). The signed GroupForm binds the source Genesis, migration id and rotation
          cause to the carried ladder's SHA-256: prefix "urnetwork/gkm-moved-ladder/v1" and one zero byte,
          then each original Signed GenRotate in order, preceded by its eight-byte big-endian length.
          A reader checks this digest and the commitment chain before taking the carried generations. The
          source goes on taking writes until its cut, so its key may turn after that form, or a holder go. Each
          copy round, between reading the source's history and sending it, and the last round after the cut,
          holds the newest form to the source's ladder again. Where the ladder grew, or the cause became
          REMOVE, the migrating device signs another GroupForm, which re-forms the group of the one before
          over the whole ladder, and members follow the forms to the newest. The gkm takes a carried form over
          one of the same migration and source Genesis that carries no more generations, and over no other.
          The form's signer is judged at its pin, and by a reader that starts at a newer base in its newest
          state, by the same rule (10.6). Once that signer may form the group no more, its device lost, the ladder counts for
          such a reader where a generation after it, linked to C_g by the parent commitments between, was signed
          by a device that may form the group in that state: C_g is of the key whose GenLinks open all the
          ladder carried. So beside the EvsMoved it signs again (§11.13.1's vouch row) another repo admin's
          device turns the key once, where none that may has since, in the same turns, taking the form first
          where it has not: at the form's pin, or past it by the oldest state it retains, as it proves the
          history. A turn that a device that may not form the group made before it counts for nothing,
          and it turns the key again on top. No base waits for it, since no pin is asked. On the way from the
          group a device holds to the newest, a form counts by the one that re-forms its group: whoever signed
          that one took its ladder over. A store resolves statements by a form it took while its signer might
          sign one. The
          migrating device then delivers RK_g to each destination holder lacking it, a LATE
          delivery judged at the destination's state, the late row comparing its auth with the form's for g
          at or below the form's generation, as the delivery row compares the group_id. Each reading member's
          current binding takes a RecoveryWrap of RK_g at its own b8 path. The form's signer, still a destination
          repo admin, files that wrap under the move's id, and the store checks its current binding as it does
          for a rebind's re-wrap. The first write waits for a rotation at the destination's pin, cause REMOVE where a source holder
          is no destination holder, else REQUEST, since a generation whose pin lies off the destination's
          chain covers nothing there (§7.9's coverage)
          A device that has not followed the move yet still pins the source's group, for which the destination's
          gkm answers 403: a read or a write that meets that refusal reads the repo's newest form and follows
          it at once by 10.8's members row, as its next sync would, and with none to follow the refusal stands
          (HOME-7). A write whose newest generation is pinned off the destination's log does so too where the ask
          itself fails, since such a generation is nothing to write on, and the device that moved the repo
          follows it by its own clients as the destination begins to serve it
recovery  RecoveryWraps live in the store: a store lost with no export loses them, so a code opens nothing of
          it, and a member who loses every device of a network with no store indexer loses every repo only
          those devices' islands held (§2.18); an export carries them (§11.13.1), and so does a phone's
          island in its iCloud or Google backup, sealed objects only, where its switch is on, as by default
          (owner decision 816's answer 16): restored, the island opens again only through the member's
          recovery binding (10.8) or the platform's own keychain backup where it carried the device's keys,
          and without either its objects stay unreadable, which the storage screen says
backups   no key enters an OS backup but by the platform's own keychain backup, so Apple or Google hold the
          island's sealed objects, wraps included, and never a key to them otherwise (§2.6)
```

### 10.6 GKM: the Delivery Service and wrapped-key store

GKM is a strongly consistent Delivery Service (DS; RFC 9750 §5.2.1) with no state of its own: its records are metadata-cluster objects ordered by conditional writes (owner decisions 2, 21, 145). It verifies 15-minute capability tokens offline (aud `gkm`; scopes `repo:<id>:r|rw|admin`, `deposit` on the drop-key route only, and an unadmitted client's `recovery:<member_id>` for that member's own recovery wraps), honors its scopes as §8.12 says, in gkm's newest verified state, the drop-key route taking the `deposit` check though the key it serves is public (§7.9's tokens row), and honors §7.8's `rev/` objects. gkm reads that state, and taskworker's reconciler each network's, through ACL's one gate cache (§8.9), whose scope check for the gkm audience both share, adding only what gkm alone answers: readers, writers, pins, Delegations, late holders and dropped holders; the cache lists the networks it holds, maps a sidecar to the network that admits it and calls back when a network's new state is installed, and until both views stand the gkm block and the reconciler fail closed (owner decision 371). Each route takes the scope the scopes block below gives. On Community gkm is a local store's holder's storage service, with the objects below in that store and each scope's right taken from the caller's socket identity, no gate cache, token or `rev/` object involved (10.5's Local stores; owner decision 816).

```text
object (keys: below)                          written                       holds
on the repo's cluster
gkm/<group_id>/owner                          If-None-Match, by gkm from    GkmGroupOwner {repo_id, network_id}, the
                                                the token, before the form  group's one repo, through which alone gkm
                                                at a creation or re-form    resolves it (owner decision 201); the
                                                                            shred deletes it, and a re-seed's form
                                                                            writes it again
gkm/repo/<repo_id>/<seq>                      If-None-Match                 GroupForm, Signed by a repo admin's device
                                                                            (for owner-bound kinds, only the owner's
                                                                            consented device) or by a network admin's
                                                                            outside owner-bound kinds; its auth pin is
                                                                            the signer's state when it signs, at which
                                                                            members judge the signer (owner decision
                                                                            368)
gkm/<group_id>/epoch/<n>                      If-None-Match, once n-1       a GkmEpochObject: 0, creation or re-form;
                                                exists                      else the commit, header, uploader, time,
                                                                            GenWrap_n of the newest generation; at
                                                                            most 16 leaves, the sealed GroupInfo and
                                                                            the generation that seals it
gkm/<group_id>/closed                         If-None-Match, by gkm at a    the closing marker: the Signed GroupForm
                                                re-form's POST, after the   that re-forms the group, byte for byte,
                                                new owner marker, before    naming the new group and the generation its
                                                the form; emptied by        ladder carries; empty once a void closing
                                                If-Match at a void          reopened the group; kept until the repo's
                                                closing, or taken by        shred (owner decision 709)
                                                another re-form
gkm/<group_id>/closing/<h>                    If-None-Match, once per       a closing's verdict: the closing form's
                                                closing, by its first try   bytes (sealed) or none (void), h their
                                                                            SHA-256; every try of the request follows
                                                                            the one that won; kept until the repo's
                                                                            shred
gkm/<group_id>/gen/<g>                        If-None-Match, by the         the Signed GenRotate, for the repo's life,
                                                rotating writer (10.5)      or until a gen pack holds it (10.16)
gkm/<group_id>/group-info                     If-Match, rising              a GkmGroupInfoObject: at most 16 leaves, a
                                                                            pointer {epoch}, rewritten at each Add and
                                                                            by gkm with any epoch object carrying a
                                                                            GroupInfo 16 or more past it, so a crash
                                                                            between the two PUTs heals at the next
                                                                            commit; above, the sealed GroupInfo and
                                                                            the generation it names, which a leaf
                                                                            writes on demand, at most once per epoch
                                                                            and only for a join or resync, never with
                                                                            another commit, since a 1,000-leaf
                                                                            GroupInfo is ~0.7 MB on each drive; a
                                                                            resyncing device reads the pointer and
                                                                            probes epoch/<n+1>.. until a 404,
                                                                            uncapped, ~16 GETs without a crash
gkm/<group_id>/welcome/<n>                    after epoch n, by its         the Welcome, its MLSMessage bytes;
                                                uploader                    recipients' KeyPackageRefs in the clear
gkm/<group_id>/wrap/<g>/<c8>/<recipient>/<k8> If-None-Match; staged before  ReaderWrap (s:<sidecar_id>) or
                                                a claim, or late by any     DelegationWrap (d:<delegation_id>),
                                                holder but a read_only one  sealed to the key k8 names,
                                                (10.9)                      k8 = hex(recipient_key_sha256[0:8])
gkm/recovery/<member_id>/<group_id>/<g>/<c8>/<b8>
                                              If-None-Match, staged like    RecoveryWrap (bindings: §7.9's
                                                wraps or by a rebind        RecoveryBind) of the binding b8 names:
                                                (10.8)                      hex(its signing key's hash[0:8])
on the first cluster, per sidecar or network
gkm/welcome/<sidecar_id>/<group_id>/<n>       with the Welcome              a GkmWelcomePointer {group_id, n,
                                                                            key_package_ref}, one per Welcome, so a
                                                                            last-resort KeyPackage's Welcomes never
                                                                            share a key; a device holding several for
                                                                            one group takes the highest n above the
                                                                            newest epoch it reached (owner decision
                                                                            363)
gkm/kp/<sidecar_id>/<ref>                     by the sidecar                a one-time or last-resort KeyPackage
gkm/kp/<sidecar_id>/<ref>.claim               If-None-Match, then <ref>     a GkmKeyPackageClaim {group_id, claimer}
                                                deleted
gkm/rk/<sidecar_id>                           by the sidecar                its Signed ReaderKey
gkm/dkey/<network_id>/<delegation_id>         If-None-Match, by the         a forwarding Delegation's 1,216 B X-Wing
                                                sidecar its row names, the  reader key (owner decision 202), deleted
                                                network the token's         24 h after the Delegation ends or is
                                                                            superseded (owner decision 370)
in Redis (soft state, owner decision 136)
{gka_<group_id>}                              gkm for the leaf, at most     each leaf's newest applied epoch and when;
                                                daily                       since, the family's creation time; 31 d
keys: <n>, <g> and <seq> are 20 decimal digits, zero-padded, as proj/'s are (§7.9), <seq> from 1; sidecar_id,
  member_id, repo_id, group_id and network_id 32 lowercase hex characters with no dashes, not Id.String()'s form;
  delegation_id, <ref> and <h> 64; c8, k8 and b8 16; s: and d: literal ASCII prefixes; testdata/gkm/wrap_paths.json
  pins them
c8 = hex(C_g[0:8]); staged objects whose c8 is not gen/<g>'s are deleted after 24 h; a recipient's delivery of
  g to an older key goes 30 days after one of g to a newer key of that recipient exists

placement (owner decision 145): a group's objects live on the cluster its repo's create-only place/<repo_id>
  names, which evs writes on the first cluster when it creates the repo, its If-None-Match deciding a race
  (§11.8); gkm resolves it from the token's repo and caches it for the repo's life, since a repo's cluster
  never changes without a later move tool, and a re-formed group stays on its repo's cluster; per-sidecar
  objects live on the first cluster beside place/, proj/, projrows/ and rev/, as §11.8's first-cluster row
  lists (§7.8, §7.9); a recovery fetch lists recovery/<member_id>/ on each cluster; v0 has one cluster,
  8 × PM9A3 1.92 TB at EC:4, ~7.7 TB usable (§19.6)
```

```proto
// sidecar/protocol/gkm.proto: the objects' bodies; a Signed, a KeyPackage, a Welcome and a RecoveryWrap's
// ciphertext are stored bare
message GroupForm {              // §6 Signed, purpose group-form, its signer Signed's (owner decision 368)
  bytes repo_id = 1;
  bytes group_id = 2;
  bytes previous_group_id = 3;   // the group this one re-forms, or empty
  uint64 generation = 4;
  AuthPin auth = 5;              // the signer's state when it signs, at which members judge the signer
  bytes moved = 6;               // a merge's id (16), source Genesis SHA-256 (32), ladder SHA-256 (32), rotation cause (1)
}
message GkmGroupOwner { bytes repo_id = 1; bytes network_id = 2; }   // owner decision 201
message GkmEpochObject {         // gkm writes header, uploader and time_ms itself, from the commit, the token
                                 //   and its clock, so an upload has none to state falsely
  bytes commit = 1;              // empty at epoch 0
  GkmCommitHeader header = 2;    // at a creation's epoch 0 gen/1's generation and auth; at a re-form's the
                                 //   form's generation and no auth
  bytes uploader = 3;            // at epoch 0 gkm-1's creator
  int64 time_ms = 4;
  bytes gen_wrap = 5;
  bytes sealed_group_info = 6;
  uint64 group_info_generation = 7;
  bytes network_id = 8;          // 8 and 9 only in epoch 0
  uint32 cipher_suite = 9;
}
message GkmGroupInfoObject {     // at most 16 leaves the pointer {epoch}, that epoch's object holding the sealed
                                 //   GroupInfo; above, all three
  uint64 epoch = 1;
  uint64 generation = 2;
  bytes sealed_group_info = 3;
}
message GkmWelcomePointer { bytes group_id = 1; uint64 epoch = 2; bytes key_package_ref = 3; }   // owner decision 363
message GkmKeyPackageClaim { bytes group_id = 1; bytes claimer = 2; }   // the target is the sidecar_id in its key
```

```text
duty               mechanism
one commit         epoch/<n> is created with If-None-Match once epoch/<n-1> exists; the first wins, and the loser
                   gets 409 with the winner
checks             the token scopes the repo that gkm/<group_id>/owner names (owner decision 201), whose newest
                   GroupForm names the group and whose repo/<id>, reread
                   as gkm issues each write (cached at most 5 s, like §11.13's skip rule), is active, or keying
                   for its group's creation or re-forming (KF1, 10.8: the GroupForm, epoch 0, ladder and first
                   wraps), or deleted for a repo re-seeded as deleted in §19.10's re-seed mode; so a write in
                   flight at a shred lands before §11.12 repeats the group's deletion; an external commit names
                   the uploader; the header passes the epoch PUT check, gen/ claims the claim checks and wraps
                   the wrap checks below, each route under its scope (scopes, below), the guard asking the
                   state for the strongest right the token holds of those the route's scope row takes together
                   with each weaker right of its role that the row takes, which the state honors only whole, as
                   evs's guard does over the one rights table (D-ACL-21): a live repo's admin or writer is asked
                   nothing more, and a deleted repo's standing admins, who hold admin alone (§8.8's repo rows),
                   pass only the admin routes (POST /gkm/groups, forms and ladder), which repo/'s state closes
                   outside a re-seed, and are refused the repo's reads (its forms, the group, its epochs,
                   Welcomes) and its other writes (KeyPackage claim, Welcome, gen/ claim, epoch commit,
                   GroupInfo, wrap batches) from the moment the RepoDelete is in the gate's state, before repo/
                   shows deleted as after (§11.12's refused row; owner decision 563); sizes; 60 commits per hour
                   per uploader per group (rates); §11.13's NVMe write budget, which never refuses Removes and
                   REMOVE rotations and queues other commits, Adds, Welcomes, KeyPackages, ReaderKeys, LATE
                   deliveries and GroupInfo per network, refusing the heaviest first (429, RESOURCE_EXHAUSTED);
                   a staged delivery or claim of g+1 is a REMOVE rotation's only while gkm's newest verified
                   state shows a shrink, an authorization expiry or a compromise retirement since gen/<g>'s
                   auth pin and time (the causes of 10.9's REMOVE that gkm can see, a poisoned parent not among
                   them), and a commit to epoch/<n>, whose PrivateMessage gkm cannot read, counts as a Remove
                   only while that state shows a holder dropped since epoch/<n-1>'s auth pin and time (10.9's
                   roster row); else each is §11.13's P1; a device's gkm client, which presents a batch of repos
                   each at the strongest role its own state gives it (§7.8), meets a 403 once, within the same
                   call, under that call's repo scope alone at the role the call needs, where the batch held a
                   stronger role on that repo, since an ACL save that moves the device's role leaves its state and
                   gkm's apart for a moment and the guard honors a right set only whole; evs's client presents
                   each call's own role and needs none (owner decision 708)
fence              (owner decision 709) a re-form closes the group it re-forms: its forms POST writes the old
                   group's closed marker after the new group's owner marker and before its form, reads the old
                   group's gen/<form's generation + 1>, and records the closing's verdict once by creating
                   closing/<h>: sealed, and the form filed, where no generation stands past the form's; void where
                   one does, the marker emptied by If-Match to reopen the group, whose generations written
                   meanwhile are its own, and the form answered 409 with the newer generation; every try of the
                   request follows the verdict that won the create; a claim, a wrap batch and a recovery-wrap
                   batch in the old group write and then read the marker, a claim reading it before its create
                   too, and a standing marker answers 409 with its bytes, the rotator following the form; an epoch
                   commit reads it before its PUT; GET gen and the drop-key route serve no generation past the
                   closing form's; another re-form at a standing marker answers 409 unless that closing is void,
                   or has no verdict while the old group holds a generation past its form's, or has no verdict
                   and a marker older than GkmServiceSettings.ReformClosingStallAge (10 min, by its LastModified)
                   while this re-form's generation is at least the marker's, when it voids that closing and takes
                   the marker by If-Match, the verdict's one create keeping a takeover safe at any age; the rebind
                   re-wrap and the group-info, Welcome and KeyPackage-claim writes, which rotate nothing, are
                   not fenced
Welcomes           written only after their epoch object, by its uploader, so a loser's never exist; joiners get
                   a pointer, keyed by group and epoch (owner decision 363), and a welcome hint; a writer leaf
                   that adopted an Add at epoch n asks HEAD welcome/<n> once GkmSettings.WelcomeTimeout, 10
                   minutes, has passed, and on a 404, the uploader having crashed first, removes and re-adds the
                   joiner in one commit, whichever leaf uploaded the epoch (owner decision 372)
GroupInfo          with an Add, for its joiners, and inside every epoch object in groups of at most 16 leaves,
                   for recovery with no leaf online (10.8), a generation-0 self-join's included: it moves the
                   pointer as any epoch does and seals under K_groupinfo of the newest generation the joiner
                   holds, named in its group_info_generation, while its header says generation 0 and it carries
                   no GenWrap; else a resyncing device's ?want= hints wrap-pending every 60 s until a leaf writes
                   the current epoch's (KF5)
KeyPackages        up to 128 one-time and 1 last-resort per sidecar, valid 90 days, refilled below 32; a sidecar's
                   first upload hints pending to the writers of each repo it reads (KF2); a claim creates
                   <ref>.claim with If-None-Match, then deletes <ref>, so a one-time KeyPackage serves one claim,
                   for a target the newest state lists as a reader; 10 per minute per (claimer, target) (rates)
retention          (Q-KEYS-11) the reconciler deletes epoch/<n> once it is 30 days old and every ack written in
                   the last 30 days has passed n, never the newest epoch, and only while the ack family has
                   existed 30 days, so a lost family delays deletions and never causes one; before deleting the
                   epoch group-info names, it moves the pointer to the newest; a preservation hold pauses this
                   sweep (§21.9; owner decision 133)
pending changes    the reconciler hints pending on the per-client gkm topic of the group's writers, the revoking
                   device first, when an entry shrinks or grows the repo's key holders, and every 60 s while its
                   gate is closed; a store that does not answer for the gate delays both to the next 60 s it
                   answers, and loses neither; in the directory group this hint, and a first KeyPackage upload's, goes only
                   to the signer of the statement it answers and to the config writers (10.9); for a keying
                   repo with no GroupForm, which an agent created, it hints the network's config writers, the
                   first that reads the repo and holds its admin at gkm forming its group (KF1; owner decision
                   365), and for an agents' enclave's agent repo its sponsor's devices, which administer it
                   (DESIGN-COMPUTE.md §16.6)
late wraps         a recipient whose GET wraps/<g> finds no delivery of g, the newest generation, to a key it
                   holds asks with ?want=<its current k8>&since=<its first ask>, at most once a minute; gkm then,
                   at most every 30 s for one recipient and generation, half the asker's minute, so that an
                   ask that arrives a moment early is not passed over for another minute,
                   hints wrap-pending naming it on the per-client gkm topic of R's writers (in the directory
                   group, the config writers) and, once since is 15 min old, of up to 64 other holders, the
                   recipient's member's (an agent's sponsor's) devices first, then by identity bytes; a hinted
                   holder waits 0-15 s at random and, only if its newest verified state lists the recipient in
                   KeyHolders (10.5), GETs the recipient's ReaderKey, checks it (10.5's readerkey) and PUTs a
                   LATE delivery to it at that state (10.9's late row); a 412 returns the winner, which it judges
                   (10.9), and an unknown outcome repeats the PUT, which then answers 201 or 412
drop keys          a GET of a drop key whose newest GenRotate has under 7 days to drop_not_after_ms hints pending
                   to R's writers, at most once an hour per group and process; a writer on that hint, and every
                   writer at its hourly resync (§6.8), rotates with cause SCHEDULE when R takes deposits and its
                   newest drop key has under 7 days left, with no write of its own (owner decision 357)
Delegation keys    the reconciler deletes gkm/dkey/<network_id>/<delegation_id> DelegationKeyRetention, 24 h,
                   after its forwarding Delegation ends or is superseded, keeping each end it tracks past the
                   row's leaving the rows, and now and then, and after a restart, lists one network's dkey/
                   prefix and deletes at once each object that no forwarding row in the state's rows and no
                   tracked end names, its retention having passed with its row (owner decision 370)
rates              gkm counts its per-uploader limits per process, in memory, as §9.10 counts sockets', so each
                   is the stated rate times the process count and a restart forgets it: the 60 commits and 60
                   claims an hour per uploader and group, the STAGED bound and the 10 KeyPackage claims a minute
                   per (claimer, target), each a GkmServiceSettings field; the 24 h ReaderKey rule stays exact,
                   read from the stored object
networks           at a taskworker runtime's start the reconciler's gate cache is told of every network with a
                   config log and a gkm-gated service enabled (sidecar.yml's gkm: networks), listed from
                   Postgres a page at a time under the cache's load concurrency and page rate, both settings,
                   and a network the bounded cache evicts is told again when the reconciler next reads it, so a
                   quiet network's hints, key deletions and sweeps run after a restart and §2.8's ttls hold
                   (owner decision 371)

claim checks, POST /gkm/groups/<id>/gen/<g>
scope      rw on the repo, or in the config group a member device's rw, never a read_only one's (§7.8)
chain      generation = g; gen/<g-1> exists and parent_commitment equals its commitment
auth       auth.version >= gen/<g-1>'s and the previous base's position, and auth matches proj/ at that version
time       time_ms within 10 min of gkm's clock
signer     admitted, not read_only, and not revoked, parked or suspended in gkm's newest state
leaf wrap  its epoch exists
rate       60 per hour per uploader per group, in each process (rates)

wrap checks, POST /gkm/groups/<id>/wraps/<g>/<c8>, each item of its batch
batch      a GkmWrapBatch of 1 to 256 Signed ReaderWraps and DelegationWraps, and at recovery-wraps/<g>/<c8> a
           GkmRecoveryWrapBatch of 1 to 256 RecoveryWraps {member_id, b8, ciphertext}, answered by a 200 whose
           GkmWrapResults give each item, in order, 201, 412 with the winner, 403, 409, 429, or 0 for not
           tried; gkm runs each item through these checks, 16 PUTs at once, and starts no PUT past 20 s into
           the request, under the lb's 30 s, marking the rest 0; If-None-Match makes a retry safe
object     wrap/<g>/<c8>/<recipient>/<k8>, If-None-Match; the body's group, generation, commitment prefix,
           recipient and key digest agree with the path; STAGED only while gen/<g> is absent, or of generation 1
           by gen/1's signer while the repo is keying for its creation (KF1); LATE only once gen/<g> exists, is
           gen/'s newest and carries the body's commitment
signer     admitted, not read_only, and not revoked, parked or suspended in gkm's newest state
late       auth.version >= gen/<g>'s and the previous base's position, auth matching proj/ at that version;
           time_ms within 10 min of gkm's clock; the recipient reads R in gkm's newest state; a ReaderWrap's
           key digest names the ReaderKey gkm serves at rk/<recipient>
bound      one object per (recipient, key); the late row's key check allows one LATE one per ReaderKey a
           recipient publishes, which own's upload limit bounds (scopes, below), and §11.13's budget queues
           them; an uploader's STAGED objects in a group stay within 60 an hour per reader and live
           Delegation of R, the claim rate's worth, counted per item in each process (rates)

epoch PUT check, POST /gkm/groups/<id>/epochs/<n>
header     GkmCommitHeader.generation is gen/'s newest index as gkm read it before the PUT (a rotation landing
           in between is harmless: joiners fetch a late wrap) and never below the previous epoch's; its auth
           pin exists and never falls below the previous epoch's or, for epoch 1 of a re-formed group, whose
           epoch 0 carries none, below gen/<the form's generation>'s auth (owner decision 362); one exception:
           an external commit by a device that its member's recovery key admitted may say generation 0 and
           carry no GenWrap (10.8), and the group's next commit carries gen/'s newest generation
refused    a committer that gets 403 for its own commit whose checks it passed reads gen?since= its header's
           generation once; while a newer generation stands, it takes it under 10.9's rotation checks and the
           ladder, restages the commit with it in GkmCommitHeader and commits again as one of the pass's
           attempts, raising no alarm; only when none explains the refusal, or the newer one fails its checks
           (that check's own alarm), does it alarm refused and wait; each pass of its pending engine also
           reads gkm's newest generation before its first commit (owner decision 375)

scopes, per route (aud gkm; §7.8's exchange gives a read_only device, and a reader that writes nothing, only r)
own        POST /gkm/reader-key and /gkm/key-packages: a gkm token holding an r, rw or admin scope on some
           repo whose ur_sidecar_id is the record's sidecar_id (a KeyPackage's, its credential's), of a
           sidecar admitted and not revoked, parked or suspended in gkm's newest state; KeyPackages only from
           member devices (untagged, not ephemeral); a ReaderKey at most once per 24 h per sidecar after its
           first; PUT delegation-keys/<delegation_id>: the sidecar a forwarding Delegation's row names
read       GET of a group, its epochs, gen/, wraps (the caller's own: its s: objects and its covering
           Delegation's d: ones), group-info, Welcomes and a repo's forms, and POST ack (its own leaf's): r,
           rw or admin; GET reader-key/<sidecar_id> and POST reader-keys, a public record, under a gkm token
           holding an r, rw or admin scope on some repo, of an admitted sidecar; GET and POST
           delegation-keys: r, rw or admin on the network's config repo
leaf       POST epochs/<n>: r, rw or admin, from a member device reading R; gkm sees no proposal in a
           PrivateMessage, so members refuse what its committer may not commit (10.9), from a read_only
           device all but a path-only commit; an external commit names its uploader and removes at most its
           own old leaf, but for 10.9's recovery self-join
info       POST group-info: r, rw or admin, from a member device reading R that is not read_only
deliver    POST wraps/<g>/<c8>, and a rotator's RecoveryWraps at recovery-wraps/<g>/<c8>: r, rw or admin,
           from a sidecar that is not read_only, under the wrap checks
write      POST gen/<g> (claim checks), key-packages/claim and welcome/<n> (epoch n's uploader only), and HEAD
           welcome/<n>: rw, or in the config and directory groups the rw §7.8 gives a member device or a
           sidecar that is not read_only; admin: POST /gkm/groups, forms and ladder
recovery   GET recovery/<member_id>/wraps: a device of that member, or its unadmitted client under
           recovery:<member_id> (§7.9); POST: that member's device re-wrapping after a rebind (10.8), under r,
           rw or admin of the group's repo; DELETE ?binding=<b8>: that member's device
deposit    reaches GET repos/<id>/drop-key only, which r, rw and admin also reach (10.14); a token whose only
           repo scopes are deposit reaches nothing else at gkm; so does api's own deposit token for §14.8's
           report intake, which names no sidecar and holds one repo:<id>:deposit scope, admitted there alone,
           with no standing check, while the network's newest verified state holds the repo and it takes
           deposits, unknown while the network is not loaded (owner decision 728)
```

**Write gate (D-KEYS-6; D-EVS-18).** The predicate below, over §7.9's causal identities, decides which writes a key-holder change blocks; §11.8 enforces it at each ref's head CAS. Target: p99 close-to-reopen ≤5 min with a writer online, in the directory group a hinted or pushing one (10.9); alarm at 1 h.

```text
pass      a push or deposit to R declaring generation g passes only if g covers R's holders_shrunk_at in evs's
          newest verified state and no holder of R expired in (t_g, now] (§7.9's coverage)
shrinks   SidecarRevoke, MemberRevoke and parks (§7.9's compromise cascade); api's reap of an ephemeral
          sidecar no live Delegation covers; Suspend; GrantRevoke and RepoRevoke of a grant that reads;
          DelegationRevoke and a Delegation's key drop (10.5); a compromise retirement (SidecarRevoke or
          RecoveryRebind with reason compromise, or a leaked bundle's DelegationRevoke with since_n > 0), a
          shrink by §7.9's test though a rebind keeps recovery(m)'s
          identity; an authority statement's completion that drops a holder; any base whose rows drop one
expiries  RepoGrant and requested grants' expires; an uncovered agent's SidecarAdmit and a Delegation's
          not_after (a member device's admission carries none, §7.9); a ReaderKey's lapse is none (10.5)
never     admissions, grants, OwnerConfirm, Unsuspend, routine RecoveryRebinds, reaps of covered agents and,
          where their Delegation covers, ephemeral agents' own not_after, and a member device's move between
          leaf and wrap (10.4; owner decisions 144, 182)
window    heads' auth pins never fall (§11.8); a push validated before a shrink commits ordered before it,
          within §11.8's bound: about 10 s, 5 min if api's notification is lost, plus §19.6's 10 s store
          request deadline, since §11.8 issues and reissues a head PUT only within 5 s of its validation, or,
          for one whose drive commits stalled, until §19.6's settle rule releases the head, which no read or
          commit passes meanwhile
```

**Sizes (D-KEYS-14)**, from RFC 9420's structures, which §22.8 measures at M2:

```text
inputs: X-Wing key 1,216 B, ciphertext 1,120 B (GOROOT/src/crypto/mlkem/mlkem.go:27, :30;
  GOROOT/src/crypto/hpke/pq.go:27-29, :110, :165); signing key 1,984 B, its hash 32 B,
  signature 3,373 B (§6.9; owner decision 821); credential, dark, 207 B with Ed25519

per group                                   10 leaves    100 leaves    1,000 leaves
tree (ratchet_tree), parents blank .. full  16-27 KB     158-282 KB    1.58-2.83 MB
commit with a path (Remove, self-update),   11-17 KB     18-126 KB     26 KB-1.18 MB
  every parent full .. blank
sealed GroupInfo                            the tree plus 1.6 KB (GroupInfo with external_pub); at most
                                            16 leaves, under 50 KB, inside each epoch object
self-updates a day at 10.4's interval       1.4 (7 d)    3.3 (30 d)    33 (30 d); 143 at 7 d
  so a full 1,000-leaf group uploads ~0.86 MB of self-updates a day, which each leaf fetches, and a
  device a week away lacks ~233 commits (~6 MB) and resyncs from one 2.8 MB GroupInfo (KF5)

per object
KeyPackage 2.85 KB; leaf 1.54-1.57 KB; parent 1.25 KB plus 4 B per unmerged leaf
Add-only commit 0.2 KB plus 2.85 KB per joiner; Welcome without the tree 0.4 KB plus 1.2 KB per joiner
ReaderKey 4.7 KB; ReaderWrap and DelegationWrap ~4.7 KB per holder per rotation and late;
  RecoveryWrap 1.17 KB; GenRotate ~3.8 KB, ~5.0 KB with a drop key; GenWrap, LeafWrap and GenLink 72 B

store operations, for §11.13's budget (§7.8's rev/ GETs besides)
commit       gkm: GET epoch/<n-1>, GET repo/<id> (5 s cache), GET gen/<g+1> (404), If-None-Match PUT epoch/<n>;
             each leaf: 1 LIST, 1 GET; at most 16 leaves, +1 group-info GET (5 s cache) and, 16 epochs past it,
             a pointer PUT
rotation     GET gen/<g+1> (404), W staged PUTs, 1 claim PUT; a leaf rotator's leaf wrap rides in the claim
Add          +per joiner: claim PUT and DELETE, Welcome and pointer PUTs; +1 group-info PUT (the pointer at
             <= 16 leaves)
ack          one Redis write per leaf per group per day; none on the metadata cluster
ReaderKey    one gkm/rk/ overwrite per sidecar every 6 days, on the first cluster
late wrap    GET rk/<recipient> (first cluster) and gen/<g>, 1 PUT; a fetch 1 GET, +1 LIST of the recipient's
             prefix on a miss
drive cost   ~17 KiB a commit (three blocks) and ~9 KiB per other create on each drive, 14 KiB an overwrite
             (§11.13); gkm totals ~0.014 DWPD in year one and ~0.14 in year two at the rotation upper bound
capacity     gkm/ holds ~15M objects, ~70 GB of each 1.92 TB drive, in year one (§19.9)
```

**What GKM sees.** §2.8 adopts these rows verbatim; owner decision 115 confirmed them (Q-KEYS-12).

```yaml
gkm-1:
  sees: GroupForm chain (repo_id, group_id, previous group, generation, signer, and the signer's auth pin when it signs (owner decision 368)); epoch 0 (network_id, cipher suite 0x0010 (owner decision 44), creator); each group's owner marker (repo_id, network_id), written first at a creation or re-form, through which alone gkm resolves the group (owner decision 201); and each forwarding Delegation's reader public key, by delegation_id, which gkm and every rotator check against its row's digest (owner decision 202)
  why: one accepted commit per epoch; re-forming; one repo to a group; sealing to forwarding Delegations (§10.5)
  ttl: life of the repo, epoch 0 while epoch/0 exists; an owner marker until the repo's shred, a re-seed's form writing it again; a forwarding Delegation's reader key until 24 h after the Delegation ends or is superseded
gkm-2:
  sees: epoch objects; group_id, epoch, content type, generation, auth pin, size, time, uploader sidecar_id; the commit as PrivateMessage ciphertext; GenWrap; at most 16 leaves, the sealed GroupInfo and the generation that seals it
  why: ordering; the write gate
  ttl: 30 d, then until every leaf acking in the last 30 d has applied it; never the newest epoch
gkm-3:
  withdrawn: no roster delta in the clear (owner decision 59); membership shows only as sidecar ids in gkm-4, gkm-5, gkm-7 and gkm-10, as in api-7
gkm-4:
  sees: "KeyPackages (init and leaf HPKE keys, signature key, credential: sidecar_id, identity key and its algorithm, suite, not_after, admission hash, signature); claims (group, claimer, target); ReaderKeys (owner decision 114)"
  why: asynchronous adds; wrapped readers
  ttl: KeyPackages until claimed, or 90 d; claims 90 d; ReaderKeys until replaced or past their not_after, at most 7 d
gkm-5:
  sees: Welcome objects and pointers, the pointers keyed by recipient, group and epoch and naming the KeyPackageRef the Add used (owner decision 363); recipient sidecar_ids and KeyPackageRefs in the clear; secrets and GroupInfo encrypted
  why: deliver joins
  ttl: until every recipient has acked, at most 90 d
gkm-6:
  sees: external commits, for resync and recovery only (PublicMessage); the joiner's leaf and credential, its removed old leaf, their ExternalInit and Remove proposals and their UpdatePath's public keys and encrypted path secrets
  why: offline catch-up and recovery
  ttl: as gkm-2
gkm-7:
  sees: key ladder; GenRotates (group, generation, parent and own commitments, cause, auth pin, time, holders hash, the count of its staged and recovery wraps, signer; GenLink and leaf-wrap ciphertexts; the drop public key and its expiry where the kind takes deposits); GroupInfo pointers and, above 16 leaves, sealed GroupInfo and the generation it names; staged and late wraps (group, generation, commitment, recipient sidecar_id or delegation_id and the SHA-256 of the key sealed to, staged or late, a late one's auth pin and time, ciphertext, signer; owner decisions 114, 144, 182)
  why: ladder, resync, deposits; wrapped readers
  ttl: life of the repo, a gen pack's GenRotates as gen/'s; GroupInfo until superseded; wraps until the next generation's exist, staged wraps of a lost claim 24 h, a recipient's wrap to an older key 30 d after one to a newer key exists
gkm-8:
  sees: recovery wraps (member_id, group_id, generation, the 8-byte prefix c8 of the generation's commitment, which gkm-7 shows whole, an 8-byte prefix of the binding's signing key hash, which the authorization log already shows, HPKE ciphertext); the bindings are §7.9's RecoveryBind config records, not gkm objects
  why: recovery after losing every device
  ttl: until a RecoveryRebind replaces them or the repo is deleted; staged ones of a lost claim 24 h
gkm-9:
  sees: request log; client, route, group, time, bytes (GroupInfo requests included)
  why: rate limits, abuse
  ttl: 7 d
gkm-10:
  sees: acks in Redis {gka_<group_id>}; group_id, sidecar_id, newest applied epoch, time; written at most daily
  why: retention
  ttl: overwritten by the leaf's next ack; 31 d after its last write; deleted with its group's gkm objects at a shred (§11.12); soft state outside the rdb bundles, lost with Redis, after which gkm deletes no epoch for 30 d; a hold's copy excepted (api-14)
```

### 10.7 Flows

In v0 each flow runs on deliveries (10.4; owner decision 610): a creation stages its first generation's wraps, an admitted device or a new member takes a LATE delivery of the current generation, a removal rotates with cause REMOVE to every remaining holder, and a resync fetches the deliveries its generations lack; the review phase rewrites KF1-KF7 so, and their epoch, Welcome, KeyPackage and GroupInfo steps below are MLS's, Later.

**KF1. Create a repo.** A member's device C files §8.8's `RepoCreate`, creates the repo in evs as `keying` (§11.12), placing it (owner decision 145), and becomes its admin (owner decision 8); a config repo follows §7.9's bootstrap. `POST /gkm/groups` takes C's Signed GroupForm, epoch 0's GenWrap_0 and sealed GroupInfo (a random 16-byte group_id) and `gen/1`'s Signed GenRotate of a new RK_1, without a parent, and writes the group's owner marker (owner decision 201), the GroupForm, `epoch/0` and `gen/1` in that order, each If-None-Match, equal bytes answering success, so KF1 resumes after a crash, however long C was away: gkm judges a form or `gen/1` that stands with the same bytes no second time, by its time or its pin, and C signs a form and `gen/1` that never landed again, over the group_id and RK_1 it drafted, once they are older than `RotateDraftMaxAge`, going on from an earlier try's where the 409 brings one. C writes generation 1's deliveries (10.5's step 3: ReaderWraps, DelegationWraps, RecoveryWraps) while the repo is still keying, resuming from its keychain after a crash, and only then has evs activate it (`POST /evs/v1/repos/<id>/activate`, which checks the GroupForm and `gen/1` and answers 409 GROUP_NOT_READY without them, §11.12), so no content predates its recovery wraps. A member's `secret` repo whose creation stopped after its `RepoCreate`, with evs or gkm out of reach, is finished by the device that filed it when it next reads the repo, with no second statement: at once after a create of its own that failed, else 10 s after it first found the repo half made (`DeviceSealSettings.RepoFinishWait`), and never while a create of its own of that repo still runs; until then no device of the member can list the member's connections or read its shared redaction key. Where the device that filed it was removed from the network before evs placed the repo, nobody places it any more and it holds nothing: the member's devices pass over it, and the mailbox's block set takes another repo, except where one of the devices has read the one it has: evs lost that one for a while, as with its site, and it keeps its id. An id that evs refuses as another creator's is asked for once and passed over the same way. A Team's directory or team record whose creator's device stopped in the same way is finished by any other device that administers it (§8.8), 1 min after that one first saw it unfinished (`EvsSettings.TeamRepoOtherWait`): it goes on from the placement, forms the group if gkm holds none, and where one is formed activates the repo only once it holds that group's key. A key that died with C is held by no device, so such a repo stays keying until a person deletes it; a directory's next one is filed by `ur admin directory new` and a team record's by `ur admin record new` (§7.5). C then adds the other leaves in one Add-only commit with its Welcome and GroupInfo. A tagged or ephemeral sidecar, which holds no leaf for an epoch 0, files the `RepoCreate`, places the repo and stays its admin, and a member device forms the group: gkm hints `pending` to the network's config writers for a keying repo with no GroupForm (10.6), and the first to act that is a key holder of the repo and holds admin on it at gkm, which §8.5's implicit document gives every member device, runs the steps above as the group's creator, epoch 0 holding its own leaf, and wraps generation 1 to the agent, which then has evs activate the repo; a repo an agent creates while no such device is online, or under an ACL document that gives no member device both, stays keying, which leaks nothing, a rule revisited at M6, when Team policies can narrow member devices' evs rights (owner decision 365). An agents' enclave's agent repo follows the same steps with other hands: the enclave is never its admin, a device of its sponsor that is forms the group, and finishes at its next sync one it stopped partway through, whose deliveries no other device can stage, and the hint goes to those devices (DESIGN-COMPUTE.md §16.6). A network's first device splits KF1 for its config repo at bootstrap (§7.9): before base 1 it draws the config group's id and RK_1, keeping them as KF1's draft, seals and signs the first config head's push with them, auth {0, A_0} and generation pin {group_id, 1, C_1}, and publishes base 1; after it, it signs GenRotate_1 at S(1) over that RK_1, runs the rest of KF1 and sends the push, C_g holding no pin (owner decision 373).

**KF2. Add a device D.** D enrolls, its `SidecarAdmit` enters the authorization log (§5.6, §7.9), and it uploads a ReaderKey and, as a member device, KeyPackages. At a store it joins it does so anew, trying until that store has said which of its keys it holds. Once the state lists D where its subject reads, and again at D's first KeyPackage upload (10.6), GKM hints `pending` to the writers, and a committer per 10.9 claims a KeyPackage and commits the Add with other pending changes, the Welcome, the sealed GroupInfo and GenWrap; an agent, or in the config or directory group a member device that is wrapped or has no KeyPackage (10.4; owner decisions 144, 182), gets a late ReaderWrap of the current generation instead, signed at a state that lists D (10.9's late row), and a covered agent reads at once through its Delegation's wrap. D checks RK_g against `gen/<g>`'s C_g and walks the ladder (10.5). A newly admitted device holds no generation of the config repo, so until it does it joins on states its config follower applied rows-only, which serve only to take its config Welcome or wrap and open the config repo's generation keys; once it holds the key the follower re-reads those bases in full before it stands, and D signs, seals, commits and rotates nothing before that (§7.9's no key row; owner decision 319). Owner-bound repos park a D without its owner's consent (§8.5; owner decision 126), whose devices raise `approval_pending` until an `OwnerConfirm`.

**KF3. Add a member N.** A repo or network admin signs N's grant into the repo's access log (§8.8; owner decisions 7, 8), or in an owner-bound repo the owner's device an `EvsShare` (owner decision 126), and KF2 runs for N's devices: the granting device at once, other writer leaves after 15 s plus jitter; while none is online, N waits and nothing leaks.

**KF4. Remove a member or device X** (§7.10). The revocation's log entry n' drops X from the key holders of every repo it read, so evs refuses writes whose generation does not cover n' (10.6, §11.8), and evs and gkm refuse X's tokens (§7.8). A committer per 10.9, the revoking device first, commits the Remove with a path; any writer then rotates (10.5), staging its wraps before it claims `gen/<g+1>`, at the latest through `EnsureWritable` before its next write, so reaps batch. A wrapped X needs only the rotation, and a wrapped revoker in the config or directory group rotates first, leaving a leaf X's Remove to the next leaf commit (owner decisions 114, 144, 182). D-TRUST-10's witness stop never holds a Remove, rotation or revocation (owner decision 129).

```text
   api (§7.10)       evs               gkm               writers
1  |--entry n'------>|                 |                 |   holders_shrunk_at = n': 412 below; receivers 451
2  |                 |                 |--hint pending-->|   per-client gkm topic, the revoking device first
3  |                 |                 |<--epoch/<e+1>---|   a writer leaf: Remove + path; header (g, (n', A'))
4  |                 |                 |<--gen/<g+1>-----|   any writer: staged wraps, then the claim at (n', A')
5  |                 |<--write at g+1, auth >= n'---------|   the gate passes it
```

**KF5. Offline catch-up.** Up to 100 epochs behind, the device replays each later commit in order (each epoch derives from the previous `init_secret`). Further behind, or if commits were pruned, processing fails or its leaf was removed as stale, it opens the current sealed GroupInfo (10.6) with the key of the generation it names, its object's group_info_generation or generation, from its wrap (a device none of whose keys opens a delivery of it, its ReaderKey lapsed or past retention, publishes a new one and asks for a late delivery to it, 10.6's late wraps), and resyncs by external commit (ExternalInit, a Remove of its old leaf, GenWrap_{e+1}); else it awaits a re-add or uses its recovery code (10.8). Nothing is lost.

**KF6. Concurrent commits.** The 409 loser, having stored no Welcome, processes the winner and retries what remains. Rotations race only on `gen/<g+1>` (10.5).

**KF7. gkm unavailable.** Cached keys serve reads and deposits; evs checks the gate itself from the authorization log, so writes continue while every shrink is covered, and a removal still stops them until gkm returns and a writer rotates. Joins, catch-up and membership changes wait. gkm never answers 502 or 504 itself, its routes buffering at the lb, so its client takes one whose body is no gkm refusal as no answer from gkm, as it takes a transport error: this fallback holds, a Welcome watch stays, and a write's outcome is unknown and resolved as after a lost answer, never judged refused (owner decision 374).

### 10.8 Revocation, erasure, recovery, re-seeding, key domains

**Removed or expired holder X (owner decision 64).** X keeps what it held up to generation g and loses everything after: the generation that covers its drop is cause REMOVE (10.9), so content rewraps lazily, each file's next write a full checkpoint under a fresh object key (§11.7; Q-KEYS-10), the search index's versionless files included (its heads at their writer's next push, its shards at their next merge or roll-up; §11.14), and path tokens re-key through §11.6's path epoch, at once for a member's device or a compromise, within 24 h for other drops and for expiries (owner decision 2), or, while two source epochs stand, once one drops; §11.6 reconciles the two.

**Erasure (owner decision 61).** An entry's key lives only in a deletable slot (§11.12), so an ERASE push deleting it, cached copies and mirrors' slot copies (§11.12) shred the entry even if ciphertext survives; §11.12's CUT first fences the index's publication of it, then its CLOSURE rewrites the search index's files holding its postings without it, under fresh keys in new slots, and the ERASE destroys their old slots' keys, one of which every older stored version of those files uses, staged bytes in a batch included (§11.14); no operator copy holds slots or wraps (owner decision 90), and owner devices' mirrors hold slot copies and apply each erasure (§11.13). gkm, like evs, refuses a `deleted` repo but for a re-seed's GroupForm (below; owner decision 82); its shred (§11.12) deletes the repo's gkm objects and `{gka_}` acks, and again after 10 min for writes in flight (10.6's checks), even under a preservation hold, subject to counsel (owner decision 133), and members drop its keys.

**Recovery when M loses every device (owner decisions 62, 127, 128, 592).** §5.9's recovery code derives X-Wing and signing keys that §7.9's `RecoveryBind` binds to M, each by HKDF-SHA256 from the code's 16 bytes under its own info string, with no BIP-39 PBKDF2 step (§5.9); every rotator, agents included, wraps RK_g to every reading member's current X-Wing recovery key, a public key every config reader holds, and the ladder opens older generations. On Community those wraps live in the store, so the recovering device reads its log and wraps from its network store's holder (§7.9's Local stores), and with no store indexer, its islands having died with its devices, only a phone's restored OS backup, or an export once one can be brought back (not built, §11.13.1), brings back what the code would open (10.5's Local stores; owner decision 816 and its answer 16).
- With the code, a new device is admitted by the recovery key as §7.9's table says: at once outside the AdminSet, or at the cosign with `self_admit` off; through the 72 h window and veto for AdminSet members and k = 1 networks; meanwhile it reads only the authorization log and M's own recovery wraps (10.14). Where they apply, the window and veto bound admission, not those wraps, which the device fetches at once and opens once admitted (owner decision 367): yet a code holder with M's login holds every generation wrapped to M's recovery key and, through the ladder, each earlier one, and with the operator's ciphertext and gen/ objects reads them, whatever a veto does: a rebind or a cascade void stops new wraps, and the code keeps opening what was wrapped to it and reads the current generation until the next rotation, which `RecoveryRebind{reason: compromise}` makes a remove rotation with a path epoch at once; revoking the device it admitted does not retire the code (§2.10). Before admission it fetches its recovery wraps under `recovery:<member_id>`, keeping the newest per group whose b8 names its code's binding (10.6); once admitted, when `gen/<g>` reaches it, it opens its config-group RecoveryWrap first and passes §7.9's `anchor` on it, raising §5.4's `head_alarm` (fork) and acting no further otherwise; only then does it open the rest and each group's sealed GroupInfo, self-join by external commit the config group and every group M writes (owner decision 128), join the others through KF2, revoke M's lost devices through §5.6's calls (D-CORE-20; k of n for an AdminSet member's devices, its own signature counting as one), remove their leaves and rotate (10.5), in any order: a self-join may leave revoked leaves if it carries no GenWrap (generation 0) and its next commit removes them, so no generation reaches a thief's leaves. Above 16 leaves, a self-join waits for one leaf online to write the current GroupInfo; past the first 1,000, the device reads the config and the team directory by their RecoveryWraps, then by wraps (§7.9; owner decisions 144, 182).
- M's vault on a device that is let in as M's own and was given no key of it (owner decision 1180): the code opens the newest RecoveryWrap of that one group, held to its generation's commitment as above and kept as a delivery's, at once and with no 72 h, since any holder would deliver the same key to that device; the act files, commits and rotates nothing, and from then on the device delivers to others as a holder does. A wrap older than the newest generation opens what was sealed up to it, and the act says that the newest key is still missing. Where nobody was left to give the device the key of the config repo either, its log stands unconfirmed, and the code opens that key first, from its RecoveryWrap too: it is kept only once the config head it opens chains to the genesis that the code signed (§7.9's anchor), and then the device's log stands and the vault opens.
- A cascade's void of M's binding in effect leaves M no binding and restores no earlier one (§7.9's cascade; owner decision 592): no rotation wraps to a voided code, and none of M's codes admits a device, so until a device of M's outside P binds a fresh code by `ur keychain recovery-rotate` (§5.9), whose `RecoveryBind` takes RecoveryWraps as the next bullet says, M's new device comes in only by an admin's admission, parked for owner-bound repos (owner decision 126).
- `ur keychain recovery-rotate` (§5.9) signs a `RecoveryRebind` (§7.9), re-wraps each group's current generation to the new binding at that binding's own b8 path (10.6), deletes M's old binding's wraps only once every new one exists, so a crash between leaves both and its retry finishes, and requests a `request` rotation in M's groups, or, for a code retired as compromised (`RecoveryRebind{reason: compromise}`), a `remove` one, which starts a path epoch, due within 24 h as every due is (owner decision 585), and full checkpoints (§11.6, §11.7). No rebind or void reaches a keychain backup sealed before it, whose `keychain.wrap` the retired or voided code still opens, yielding what §5.9's backup bullet lists, so after a compromise rebind or a void each device whose backups may hold such a sealing is revoked as compromised (§7.9) and enrolled anew by §5.9's procedure (owner decision 212).
- Without the code, admins revoke the lost devices and admit a new one (§7.9), moving every team repo M read to a new generation; M's owner-bound repos, which need M's consent (owner decision 126), and single-member repos are lost.

**Site loss (D-KEYS-13; order in §19.10).** On Community no URnetwork site holds gkm objects: a store's loss is its holder's, an export bringing its gkm objects back with its log (§7.9's restore row, §11.13.1), and devices' keychains keep every RK_g as below (owner decision 816). gkm objects have no off-site copy (owner decisions 90, 94), but devices keep each group's MLS state and every RK_g: a device 10.6's GroupForm rules allow, a repo admin's and for owner-bound kinds the owner's consented device, re-forms each group under a GroupForm linked to the cached RK_g, re-uploads the ladder and re-adds readers and RecoveryWraps, and members check the signer and their cached C_g. A re-formed group carries the ladder by these rules:

```text
form      a re-form draws a new 16-byte group_id, and its GroupForm names previous_group_id and generation,
          the newest g the re-former holds; it closes the old group first (10.6's fence), and a form refused
          409 with a newer generation of the old group, which a claim wrote first, is dropped, the re-former
          taking that generation and forming again at it, at most GkmSettings.ReformRedraftCount (3) times,
          then waiting (ErrGkmWait); a form gkm refuses at an older state's pin than the re-former now holds, as
          one before gkm's previous base, is dropped and drafted again at the newest state, once; a closing its re-former left with no verdict is taken over once its
          marker is ReformClosingStallAge old (owner decision 709)
bytes     the new group's gen/<k>, k <= the form's generation, holds the old Signed GenRotate byte for byte,
          naming its old group_id, from the copy each client keeps beside RK_g (10.5); GenLink's AAD and C_g
          hold no group_id, so the ladder carries over
route     POST /gkm/groups/<id>/ladder, admin scope, at most 64 Signed GenRotates a call in ascending order,
          open only while the newest GroupForm names the group and before its epoch/1 exists, and in
          re-seed mode with the form: gkm checks the order, parent_commitment against gen/<k-1> and
          k <= the form's generation, writes each If-None-Match, equal bytes answering success, and skips
          the claim checks' time and signer rows
wait      the group takes no commit, wrap or claim until gen/<form's generation> exists
members   check the form's signer by 10.6's rule at the auth pin the form carries, where their retained log
          reaches it and not before (owner decision 368), and each C_k against their cached one, a mismatch being an
          alarm and no adoption, and judge each GenRotate's signature and 10.9's rotation checks only where
          their retained log reaches, as 10.9's judged row does
delivery  for g <= the form's generation, 10.9's delivery checks compare a body's group_id with the path's
          group, not gen/<g>'s
pins      generation pins compare (g, C_g); a new group_id at an equal (g, C_g), and a new epoch pin from
          epoch 0, are taken only along a verified GroupForm chain, and evs and readers resolve a statement's
          gen/<g> through the repo's newest GroupForm (§11.8)
after     later rotations run as usual; in §19.10's groups step a re-seeded live repo's first rotation and its
          Adds come in a second call, once repo/ is active, since the form, epoch 0 and the ladder are all gkm
          takes while repo/ reads keying or deleted (10.6's checks row; owner decision 618)
```

A repo re-seeded as deleted (§11.13) takes only that GroupForm, with its epoch 0 and ladder, while deleted (owner decision 82), which leaves the re-former's keychain record at its finishing phase; the re-former's gkm client resumes that record by itself at its syncs once gkm takes the rotation's writes (repo/ active), at most once a `ReformResumeInterval` (15 min) while gkm refuses them, so once the repo is restored, however and on whichever device, its next sync rotates to g+1, staging each reading member's RecoveryWrap, then makes the pending Adds; a sync never drafts a re-form, and a call to re-seed or resume that finds no record answers the group the device pins (owner decision 663; §19.10's groups row). Devices open its files from their cached RK_g once it is restored, its readers rejoin by KF2 and late wraps, and a shred deletes the group. Slots return from owner devices' mirrors (§11.13). Repos no device holds are lost (§2.18).

**Key domains ([R:product] S4)**, each its own repo and group, take §8.5's kind defaults as readers (owner-bound kinds: owner decision 126).

| Domain | Readers (agents by wrap) | Deposits by drop key |
|---|---|---|
| Author vault ([R:product] S1, S2) | the author's consented devices; `EvsShare` recipients | the author's other devices, tagged and headless sidecars |
| Team record ([R:product] S3; X20) | admins' and auditors' devices | members' and tagged sidecars; authors keep copies |
| Shared team repos | every reading sidecar (§8) | — |
| Config (§7.9); a team network's directory (§16.11) | every admitted sidecar; member devices past the first 1,000 by wrap (owner decisions 144, 182) | — |
| Burner vault and mailbox (§15) | the user's consented devices | `tag:mail` mail indexers (owner decision 150), which cannot read the archive |

**Escrow (owner decision 63).** None by default, and never silent: Team's v1 opt-in `tag:audit` reader on a customer device (sidecar/design/improve.md:106-108; §8.5's `audit` block under a k-of-n `AuditOptIn`) gets ReaderWraps only once every member's config holds the block and each affected reader list shows it.

### 10.9 Authorization of MLS operations

In v0 only the wrap rules below apply, a delivery's check against its header, the holder set at its state and the access log, for STAGED and LATE deliveries alike; the commit rules are MLS's, Later with it ([MLS](DESIGN-DEFER.md#keys-mls); owner decision 610).

GKM sees no proposal (owner decision 59), so members verify each decrypted commit and each wrap against its header, the authorization state at its auth pin (§7.9) and the repo's access log (§8.8). On a mismatch a member alarms and never adopts or encrypts to the epoch or generation; a bad commit can stall a group until an admin revokes its committer and the group re-forms through the ladder. The `refused` alarm is evidence against a party: a committer whose own commit gkm refuses only because a newer generation stands takes that generation and commits again, raising none (10.6's refused row; owner decision 375). GKM originates nothing; no group has external senders (I-4).

**Committers (owner decisions 113, 114, 128, 144, 182).** The signed input, not the committer, carries the authority, so no membership change waits for an admin, and members reject a commit without it. Wrapped writers (agents, and the config and directory groups' wrapped member devices, 10.4) rotate by re-wrapping but never commit an Add or Remove.

```text
Add            committer  a writer leaf, the granting device first; for a first wrap (an agent's, a
                          Delegation's or a wrapped member device's), any holder but a read_only one by the
                          delivery checks' late row, gkm hinting writers first (10.6); in the config and
                          directory groups also the admission's signer, by an Add from its leaf, or by the first
                          wrap if it or the device is wrapped, and from its leaf the signer of a revocation that
                          made the device leaf-entitled (§7.9's move)
               check      a signed grant in the access log, admission or EvsShare, or owner decision 63's audit
                          assignment; in an owner-bound repo only the owner's consented devices (§8.5) and their
                          EvsShares (owner decision 126); in the config and directory groups a leaf only for a
                          leaf-entitled device (§7.9); admitted, unrevoked, unparked, outside URnetwork platform
                          networks, key pinned, KeyPackage claimed for this group
Remove         committer  a writer leaf, the revoking device first; in the config and directory groups also the
                          revocation's signer from its leaf, a wrapped signer rotating instead; never the target
                          (RFC 9420 §12.2)
               check      its signed input: a SidecarRevoke or MemberRevoke (which a server deactivation
                          follows), a park (§7.9), a Suspend, a revoked or expired grant, in the config and
                          directory groups the target's loss of leaf entitlement at the auth pin under §7.9's
                          rank (it reads on by wraps), or staleness: a stale Remove is valid iff the target's
                          credential in the prior epoch's tree has not_after - 90 days + §7.9's stale_leaf_days
                          (90), read at the commit's auth pin, <= my clock + 60 s, so a member judges it from the
                          tree alone and a day-old joiner and an old member agree; a writer leaf commits one only
                          a day past that, and only if its own record shows no later change of that leaf; the
                          value is evidence only, refusing no commit, so a leaf that inflates it delays only its
                          own stale Remove; a stale-removed device returns by resync (KF5)
Rotation       committer  any writer that holds the key, as a holder or covered by a Delegation, at a pin
  alone                   covering what it rotates for, wrapped ones included (owner decision 114); in the config
                          group also the signer of the admission or revocation (owner decision 128) or, after
                          the reap of an uncovered ephemeral agent, of its admission (§7.10), each while a holder
               check      the rotation checks below; deliveries only to key holders (10.5)
Self-update    committer  the leaf itself, by a path-only commit
               check      sidecar_id and identity key unchanged
External       committer  the sidecar itself
  commit       check      resync (same sidecar_id and key, removing at most its old leaf), or a recovery-admitted
                          device's self-join in the config group, if leaf-entitled, or in a group its member
                          writes, under the Add row's checks; it may leave revoked leaves, carrying no GenWrap
                          (generation 0), if its next commit removes them
GroupContext   committer  a repo admin's leaf (required_capabilities); rotations need none
  Extensions   check      kind and owner never change
Directory      committer  every admitted sidecar reads the team directory and all but read_only ones write it
  group                   (§16.11), so each admission makes its subject a reader there and its signer seats it
                          at once by the Add row; a revocation's signer commits by the Remove row a leaf
                          target's Remove, then the rotation, and after api's reap of an uncovered ephemeral
                          agent the device that signed its admission rotates, as in the config group; any other
                          writer leaf may commit after 15 s plus jitter (KF3; owner decisions 113, 182)
               hints      gkm hints pending there only to that signer, at once, and to the config writers, which
                          act after 15 s plus jitter; an unhinted writer rotates only for a push the gate
                          refuses, after a random wait of up to 15 s that a covering generation ends, so one
                          rotator normally stages a rotation's wraps (~1.3 KB a wrapped reader) and the gate
                          reopens within ~20 s of the first push it refuses
ReInit, PSK, external or standalone proposals: refused

rotation checks: every member, for each GenRotate
signer    in KeyHolders(R, auth, time) or covered by a Delegation in it, and a writer at auth or, in the config
          group, the signer of the statement it answers (owner decision 128) or, after the reap of an
          uncovered ephemeral agent, of its admission (§7.10)
chain     parent_commitment chains; auth is on my chain and not before my previous base
holders   holders_sha256 equals my recomputation; each staged delivery I read passes the delivery checks
          below; a leaf_wrap's epoch tree holds no non-holder leaf
cause     REMOVE iff the generation covers a shrink, an authorization expiry (10.6's expiries) or a compromise
          retirement since the parent, or its parent is poisoned (below)
time      time_ms <= my clock + 60 s and >= the parent's
drop      where R takes deposits, time_ms < drop_not_after_ms <= time_ms + DropKeyLifetime + 10 min, as
          readerkey's check is, so no signer voids the backstop with a far-future value (owner decision 357)
poisoned  a delivery the delivery checks below judge invalid: members alarm, never seal to the generation and
          rotate at once (cause REMOVE), and admins revoke the signer; at a VPN component's Forwarder, which
          cannot rotate, a DelegationWrap the checks refuse opens nothing and poisons neither its generation
          nor the one above: the generation still opens by a wrap that passes or by the ladder, the refusal is
          its cause when nothing else opens it, so config_key_waiting names it once it has waited, a wrap
          pinned off the judged chain raises head_alarm (fork), and a refused wrap where another opens the
          generation is logged only; a refused GenRotate is refused there as by every member (owner decision 777)
roster    every commit's roster lies within the key holders at its auth pin, and in the config and directory
          groups within the leaf-entitled devices (§7.9), except a recovery self-join's revoked leaves (10.8),
          whose generation-0 epoch has no GenWrap; the next leaf commit after a leaf's drop, or its loss of
          leaf entitlement there, removes it, and no leaf wrap uses an epoch whose tree holds a non-holder
window    after a compromised leaf's commit whose tree holds a party dropped at the commit's own header, a
          wrapped writer, which reads no commit, and a leaf whose seal races that commit may seal to the
          generation it carried until the refusing member's REMOVE rotation reaches them; accepted, since the
          commit needs a compromised leaf, which already holds that generation's key and could hand the
          dropped party the same content or the key itself (owner decision 369)

delivery checks: every member, for each ReaderWrap or DelegationWrap it reads (its own when it fetches it,
others' when it answers wrap-pending), judged at the delivery's own state, never at the member's later one
body      it verifies as its SignedType under the signer's identity key; group_id, generation and commitment
          equal gen/<g>'s, or for g at or below a re-form's generation the group_id is the path's group
          (10.8's delivery row); recipient and recipient_key_sha256 match its path's recipient and k8 (10.6)
staged    STAGED: no auth or time; the signer is gen/<g>'s; the recipient is in the KeyHolders set whose hash
          gen/<g> carries, and wrap_count counts it
late      LATE, a first delivery or a replacement to a newer key alike: auth (n_d, A_d) lies on my chain with
          n_d >= gen/<g>'s auth.version; gen/<g>'s time_ms <= time_ms <= my clock + 60 s; the recipient is in
          KeyHolders(R, auth, time_ms); the signer is in it or covered by a Delegation in it, and not
          read_only (§7.9)
judged    at the delivery's auth, a STAGED one's being gen/<g>'s, only from my previous base to my tip, and
          invalid if a row above fails, an auth off my chain included; one above my tip waits until I reach
          it, one I cannot reach being withheld (§7.9's retain row); one before my previous base I do not
          judge, and it counts against no one. The call of a write, a read or a deposit that meets such a one asks
          the log for its entry, waits GkmSettings.AuthPinWaitTimeout (60 s) for it and goes on, or ends saying
          which entry it needs and how far this device read; a config follow's own calls never wait, nor
          does a read of a config head, whose turn that follow needs, or the record's loop, which serves every
          log: each asks again later
history   a delivery valid at its own state stays valid after its recipient's or signer's revocation, a key
          replacement or a replay, and poisons nothing later
use       the recipient opens only a delivery to itself and to a key it holds whose body verifies and whose
          RK_g matches C_g, then judges it as any member does
```

### 10.10 Alternatives considered

| Option | Pros | Cons | Verdict |
|---|---|---|---|
| PublicMessage handshakes or a clear roster delta | GKM checks proposals or rosters | GKM reads credentials, proposals, the tree (RFC 9420 §16.4) or the roster | Ruled out (owner directive; owner decision 59) |
| Every admitted sidecar a leaf | One key path; read is membership | A commit per CI join and reap; agents share the 1,000 leaves | Rejected (owner decision 114) |
| Generations raised both by MLS commits and by wrapped writers | No separate claim object | Two paths mint g+1 and fork the ladder | Rejected (D-KEYS-15) |
| A rotation at every reap of a Delegation-covered agent | Each reap looks like a removal | Excludes nothing the Delegation's key still reads | Rejected (D-KEYS-16) |
| Suspend as a server-only control | No rotation or individual wraps when one agent pauses | A suspended agent opens what the server still delivers to its Delegation's key; the one-switch claim and §8.12's invariant would need another exception | Rejected (D-KEYS-16) |
| A time identity at each covered agent's own `not_after` | Keeps non-ephemeral admissions shorter than their Delegation | An admission landing after a rotation's pin would shorten a holder's life that the generation never saw; an ephemeral agent closes itself, or api reaps it, before any such cutoff | Rejected: §7.9 floors a non-ephemeral one at its Delegation's `not_after`, and an ephemeral one ends as a reap (D-KEYS-16) |
| 1,000 member devices per network, or a larger config tree | No member wraps | The cap refuses Teams past ~330 members; 5,000 leaves make a 7.9-14 MB tree and path commits to ~6 MB, past §18.4's budgets | Rejected (owner decision 144) |
| Proxy re-encryption (PLAN.md:223, :284-327) | The server re-wraps headers blind | Semi-honest (PLAN.md:323), against D-TRUST-1; no supported Go pairings (golang.org/x/crypto/bn256 is deprecated: bn256.go:22-23) | Rejected |
| Community's key deliveries hosted at gkm while its content is local | Recovery wraps outlive a lost store | URnetwork holds Community's membership as wrap recipients, and the control repos stay hosted | Not taken (owner decision 816: everything local) |
| Moving a merged repo's group as is, its GenRotates judged at the destination | No re-form, no rotation at the move | Their auth pins lie on another log, which no destination reader can judge | Rejected: a merge carries the group as a re-form does (D-KEYS-29) |

### 10.11 Decisions proposed

**D-KEYS-1 (proposed).** v0 distributes every group key under 10.5's hierarchy by `KeyDelivery` wraps alone; MLS, built in house, is Later, its drafted code dark (owner decisions 43, 610, the latter amending owner decision 1). *Why:* wraps already serve agents, member devices past 1,000, Delegations and recovery codes, and MLS cost about 42.5k lines, 23 decisions and 27-63 MB of heap at 1,000 leaves; against a passive keychain copy, content keys heal at the ReaderKey's not_after plus the next generation, and against an active clone only after a compromise revocation and a new enrollment (10.5); the ladder keeps §11's format distributor-independent.

**D-KEYS-2 (proposed).** In v0 every reader of a repo, member devices among them, holds per-generation ReaderWraps (owner decision 610, amending owner decision 60); with MLS, Later, a repo's group gives a leaf to each reading member device up to 1,000, other readers holding ReaderWraps, and in the config and team directory groups member devices past §7.9's first 1,000 as well, which commit there only wraps and rotations. *Why:* owner decisions 1, 7, 60, 114, 144 and 182, which owner decision 610 leaves as the design MLS returns with.

**D-KEYS-3 (proposed).** With MLS, Later (owner decision 610), member commits are PrivateMessage whose clear header adds only the generation and the auth pin, and only external commits are PublicMessage; v0 has no commits. *Why:* owner decision 59; the gate needs both.

**D-KEYS-4 (proposed).** Credential 0xF552 binds the MLS key to `sidecar_id` and the identity key under a config-repo `SidecarAdmit`; only the genesis rests on trust on first use, and owner-bound repos add only consented readers (10.9). *Why:* owner decisions 3, 5, 110, 112, 126; R-KEYS-8, R-KEYS-9.

**D-KEYS-5 (proposed).** GKM keeps no state of its own and orders, claims, delivers and retains through conditional object writes on its repo's metadata cluster, with acks as Redis soft state (10.6); on Community through its local store's, acks in its holder's memory (D-KEYS-28). *Why:* owner decisions 2, 136, 145; RFC 9420 §14.

**D-KEYS-6 (proposed).** Commit before write: an authorization-log entry that shrinks a repo's key holders, or a holder's expiry, closes evs's gate (D-EVS-18) until a generation covering it is claimed (§7.9, 10.5), which is cause REMOVE (10.9); generations also rotate on request and every 30 days. *Why:* no server transaction changes readers (owner decision 5), and an expired holder must lose new content as a removed one does (R-KEYS-4).

**D-KEYS-7 (withdrawn).** Superseded by owner decisions 113 and 128: the signed statement, not an admin committer, authorizes each membership change (10.9).

**D-KEYS-8 (proposed).** Drop keys in each generation's signed GenRotate give write-only deposits, which depositors accept only if the generation covers every shrink they know (10.5); each lives `GkmSettings.DropKeyLifetime`, 90 days, and writers renew it once under 7 days are left (owner decision 357); each key domain is its own repo. *Why:* agents deposit sessions they cannot read (R-KEYS-9).

**D-KEYS-9 (proposed).** Rotating devices wrap each generation to every reading member's current `RecoveryBind` key; Team's only escrow is a visible audit reader. *Why:* owner decisions 62, 63, with no server-guessable secret.

**D-KEYS-10 (proposed).** M2's entry fixes the delivery wire's fields (ReaderKey, KeyDelivery, 10.6's wrap and recovery paths); its exit freezes them on §22.10's evidence, with fuzz targets run as Go tests and 10.6's sizes measured (§22.8), FS-15, FS-20, FS-24 and FS-104 running on deliveries (owner decision 627). With MLS, Later (owner decision 610), the MLS wire's fields and suite 0x0010 freeze on §22.10's 0x0010 interop artifact (10.4) with 10.4's conformance plan at the milestone MLS returns in, not at M2, and the security page says that MLS on draft suite 0x0010 is not independently audited. *Why:* owner decisions 99, 101, 119 (§2.18), 610 and 627.

**D-KEYS-11 (proposed).** Tagged, ephemeral, CI and cloud sidecars read and write through ReaderWraps, and live Delegations get DelegationWraps that cover their agents (10.5). *Why:* owner decision 114: no commits, and reads with no member online.

**D-KEYS-12 (proposed).** With MLS, Later (owner decision 610), MLS is 10.4's subset on ciphersuite 0x0010, migrating through GroupForm and the ladder if IANA assigns this suite another value; v0 freezes no MLS wire. *Why:* owner decision 44.

**D-KEYS-13 (proposed).** After a site loss, repo admins' devices, and for owner-bound kinds the owner's consented devices, re-seed each group from their keychains under a GroupForm linked through the ladder (10.8): the form draws a new group_id and names the previous one and its generation, the old Signed GenRotates go up byte for byte from the copies clients keep, and pins follow (g, C_g) only along a verified GroupForm chain; a re-form fences the old group first, so no claim, wrap or commit lands there once its form stands (10.6's fence; owner decision 709). *Why:* gkm has no off-site copy (owner decisions 90, 94); a GenRotate's signature cannot be rebuilt, and GenLink's AAD and C_g hold no group_id.

**D-KEYS-14 (proposed).** With MLS, Later (owner decision 610), groups scale by 10.6's sizes: 10.4's self-update interval, KF5's resync, GroupInfo on demand above 16 leaves, daily acks, trees on disk, which the engine streams rather than holding whole (owner decision 366); in v0 a rotation costs a delivery a holder. *Why:* a full 1,000-leaf tree is 2.8 MB, which a per-epoch GroupInfo would rewrite about 143 times a day.

**D-KEYS-15 (proposed).** `gkm/<group_id>/gen/<g>`, created If-None-Match by the rotating writer, is the only place a generation is created, which a gen pack later holds verbatim (10.16), and none is created in a group a re-form closed (10.6's fence; owner decision 709); MLS commits never raise the generation, and a removal is a Remove commit followed by an independent rotation (10.5). *Why:* two paths minting g+1 fork the ladder; one claim object serializes every rotator (owner decisions 1, 114, 128).

**D-KEYS-16 (proposed).** KeyHolders are leaves (in the config and directory groups, member devices past their first 1,000 by wrap), uncovered agents, live Delegations over their reach (the config, a team's directory and the repos a grant names one of their tags for; a forwarding Delegation's, the config alone, its holder its sidecar's forwarding, which a newer one keeps; owner decision 197) and recovery keys; live Delegations get DelegationWraps keyed by delegation_id; a covered agent's reap, or an ephemeral one's own `not_after`, is no shrink, and a Delegation's key drops at its end (§7.9's delegation row), at `not_after`, and at any other revocation but a reap, or any `Suspend`, of one of its agents, which no `Unsuspend` undoes (10.5). *Why:* owner decision 114's read-at-once, bounded, with no dropped party signing the rotation that excludes it; a suspended agent must lose what the server can still deliver to its Delegation's key, and an ephemeral agent can close itself, or api reap it, before any cutoff keyed to its own expiry.

**D-KEYS-17 (proposed).** Drop keys ride each generation's signed GenRotate, only for kinds that take deposits and for a general repo whose `RepoCreate` marks it a group or admin inbox (§8.5, §8.8), rotators setting `drop_public_key` and `drop_not_after_ms` for both; a depositor seals only to a generation that covers every shrink and expiry it knows and is not below its pin, and whose drop key is unexpired and lives at most `DropKeyLifetime` past its time (owner decision 357); the deposit scope reaches only the drop-key route (10.6, 10.14). *Why:* a stale but unexpired drop key would reach a removed reader.

**D-KEYS-18 (proposed).** With MLS, Later (owner decision 610), at most 16 leaves the epoch object carries the sealed GroupInfo and `group-info` is a pointer rewritten at each Add and by gkm with any epoch 16 or more past it, resync probing to a 404, and above 16 recovery and resync need one leaf online (10.6-10.8); in v0 and with MLS, KF1 writes the group's owner marker before its form (D-KEYS-27) and its first wraps, recovery wraps included, before evs activates the repo. *Why:* a crash between two PUTs must not break code-only recovery.

**D-KEYS-19 (proposed).** `gkm:<group_id>` is versioned epoch × 2^24 + generation, and work hints go on the per-client `gkm` topic of the sidecars that must act (10.14). *Why:* same-epoch work hints and commit-less rotations must not be dropped as stale.

**D-KEYS-20 (proposed).** Retention never deletes a group's newest epoch, moves the `group-info` pointer before deleting the epoch it names, and keeps every GenRotate for the repo's life, as a gen/ object or in a gen pack (10.6, 10.16). *Why:* the next commit needs its predecessor, and code-only recovery needs no epoch history.

**D-KEYS-21 (proposed).** gkm acks are Redis soft state, and the epoch reconciler deletes only while the ack family is 30 days old; a GroupInfo above 16 leaves is written at most once per epoch, on request. *Why:* acks are rebuildable (owner decision 136), and a 1,000-leaf GroupInfo costs ~0.7 MB on each drive.

**D-KEYS-22 (proposed).** The search index's document keys derive from `ref` (RK_1), and its keyed pad from a per-generation `index` key that each shard's header names. In slot-keyed repos each versionless index file keeps one key, in a slot only that path's versions name, until a REMOVE generation, a CLOSURE or a rekey replaces it (§11.7). *Why:* document keys must survive rotations, or every rotation reindexes the repo; a removed reader must not predict new shards' sizes; and an ERASE must reach postings (owner decision 61) without a slot object per index write (owner decision 140).

**D-KEYS-23 (proposed).** In v0 the team directory's readers, member devices and agents alike, read it by per-generation wraps (owner decision 610); with MLS, Later, its group follows §7.9's leaves rule as the config group does, the first 1,000 live member devices being leaves (owner decision 182). An admission's signer seats its subject at once; gkm hints only the statement's signer and the config writers, and other writers rotate only for a push the gate refuses, after up to 15 s of jitter (10.9). *Why:* every admitted sidecar reads the directory, and §8.12's data-repo seats would leave members of a large Team keyless; every sidecar but read_only ones also writes it, so hinting every writer would race rotations that each stage a wrap per wrapped reader.

**D-KEYS-24 (proposed).** Every ReaderWrap and DelegationWrap is a typed `KeyDelivery` whose immutable identity, in its path `wrap/<g>/<c8>/<recipient>/<k8>`, its body and its wrap_aad, includes the recipient key it seals to, so a delivery to one ReaderKey never blocks, replaces or opens as one to another, and a rebind's RecoveryWraps take their binding's own path (10.6, 10.8). A STAGED delivery is its claim's and is judged against the claim's holder set; a LATE one, first or replacement, carries its signer's AuthPin and time, is judged at that state, may be signed by any holder that is not read_only, and stays valid after later revocations (10.9). *Why:* a fresh ReaderKey needs a delivery its old one's object cannot occupy, and a delivery made after its generation's claim needs its own authorization state, which neither the claim's pin nor a verifier's newer one gives.

**D-KEYS-25 (proposed).** A ReaderKey is valid at most 7 days after signing and replaced at 6 days, its private key kept 30 days past its not_after, and rotators and deliverers seal only to an unexpired one valid no longer than that; so a passive keychain copy heals at the first generation after the device's next path commit and that not_after, about 37 days after the copy (60 above 50 leaves) whatever advertisement gkm serves, and an active clone, which signs fresh keys, ends only at a compromise revocation and a new enrollment (10.5). *Why:* gkm serves one overwriteable advertisement with no authenticated retirement, so only the key's own validity bounds a stale one, and whoever holds an identity key can sign another.

**D-KEYS-26 (proposed).** gkm's routes take 10.6's scopes: a sidecar's own ReaderKey and KeyPackages under a gkm token of its own that holds an r, rw or admin scope on some repo, a token whose only repo scopes are deposit reaching the drop-key route alone, api's own deposit token for the report intake, which names no sidecar, among them (owner decision 728); reads, acks and a member device's commits under r; GroupInfo and deliveries under r from a sidecar that is not read_only; claims, Welcomes and KeyPackage claims under rw; members, not gkm, check what a commit carries (10.9). *Why:* reader-only and read_only leaves must keep their keys and leaves current (D-TEAM-24), and gkm cannot see a PrivateMessage's proposals.

**D-KEYS-27 (proposed).** A group belongs to one repo from its first byte: `gkm/<group_id>/owner`, created If-None-Match by gkm from the token before the GroupForm at a creation or a re-form, names the repo through which alone gkm resolves the group, every group route requiring that repo among the token's scopes, and a form naming a group id another repo's marker holds answers 409 with nothing written (10.6, 10.14; owner decision 201; DESIGN-DETAILS.md section 6). *Why:* a form naming another repo's group would give a reader of that repo a write position in its group, and a LIST before the form leaves a race in which two newest forms name one group.

**D-KEYS-28 (proposed).** On Community every gkm object of a network lives in its local store, and the store's holder answers gkm's routes on its `evs/store` socket with 10.6's checks and 10.9's rules, each scope's right taken from its own state and the caller's socket identity, with no capability token, `rev/` object or Redis ack; an unadmitted client of the network reaches only its own member's recovery wraps; each island keys its own groups and generations, none spanning two stores, and delivers no key to a device paired with it, whose bit-5 admission is for reach alone (owner decision 816's answer 19); RecoveryWraps living in the store, a store lost without an export loses them, which §2.18 and the storage screen say (10.5's Local stores). *Why:* owner decision 816's "Everything local" covers gkm's deliveries (816(m)), and its "Indexer runs evs" keeps gkm's code and checks; a lost store's recovery wraps can come back only from an export, since nothing else holds them, and none can be brought back yet (§11.13.1).

**D-KEYS-29 (proposed).** A migration that moves a whole store moves its gkm objects byte for byte; one into a store with a log of its own keeps each moved repo's id and keys and carries its group as a re-form does: a GroupForm at the destination's pin naming the old group and generation g, the old GenRotates by the ladder route, LATE deliveries of RK_g to the destination's holders judged at the destination's state against the form's pin, RecoveryWraps of RK_g to its reading members' current bindings, and a rotation at the destination's pin before the first write, cause REMOVE where a source holder is no destination holder (10.5's Local stores). *Why:* owner decision 816's "repos keep their ids and their keys" and its LATE re-delivery; the carried GenRotates' pins lie on another log, which 10.8's re-form already teaches readers to take by (g, C_g), and only a fresh generation at the destination covers its shrinks and drops the source's agents not re-admitted.

### 10.12 Open questions

**Q-KEYS-1.** [X12] Build MLS or fork it? **Decided by owner 2026-11-03 (owner decision 43):** build 10.4's subset in house (~5-8k lines); its audit is [deferred](DESIGN-DEFER.md#trust-external-audit) (owner decision 99). *Residual:* none.

**Q-KEYS-2.** [X12] Which ciphersuite? **Decided by owner 2026-11-03 (owner decision 44):** 0x0010 (X-Wing, Ed25519) from v0; groups migrate through the ladder if IANA assigns another value. **Amended by owner 2026-12-03 (owner decision 821):** every statement that leads to a key is double-signed, Ed25519 and ML-DSA-65, so a forgery of either alone opens nothing; MLS, dark, takes a suite with ML-DSA signatures when it returns. *Residual:* a forgery of both is retroactive through the ladder (10.5, §2.18).

**Q-KEYS-3.** [X12] At what granularity are groups formed? **Decided by owner 2026-11-03 (owner decision 60):** per repo, grants mapping onto membership; agents hold wraps (owner decision 114). *Residual:* none.

**Q-KEYS-4.** [X12] What do "GKM" and "one session key stored in GKM" mean? **Decided by owner 2026-11-03 (implied by owner decision 59):** a DS plus wrapped, laddered generations (10.5) in the file cluster. *Residual:* none.

**Q-KEYS-5.** What admission evidence must a credential carry? **Decided by owner 2026-11-03 (owner decisions 3, 5, 110):** a config-repo `SidecarAdmit` chained to the genesis, subsuming DeviceAdmit; a member's own device may sign it (owner decision 112). *Residual:* none.

**Q-KEYS-6.** Is per-entry crypto-shredding required? **Decided by owner 2026-11-03 (owner decision 61):** for record-class repos and mail, through format 1's key slots. *Residual:* none.

**Q-KEYS-7.** How does a member recover after losing every device? **Decided by owner 2026-11-03 (owner decision 62):** a recovery code receiving wraps under a signed, rotatable binding, plus admin re-add of team repos (10.8); its key counts as one of k after a 72 h veto window (owner decision 127); a binding the cascade restored admits only through that window, its device anchoring on a config ReaderWrap (owner decision 149). *Residual:* §2.10's row for an operator colluding with a recovery-code thief: the code opens its wraps at once, whatever the window or a veto, and after a rebind or a cascade void stops new wraps keeps opening what was wrapped to it and reads the current generation until the next rotation, which `RecoveryRebind{reason: compromise}` makes a remove rotation with a path epoch at once (revoking the device it admitted does not retire it), and keychain backups sealed before a rebind stay open to the old code (10.8).

**Q-KEYS-8.** Should teams get escrow? **Decided by owner 2026-11-03 (owner decision 63):** a visible audit reader on a customer-operated device, a Team opt-in in v1, never silent (10.8). *Residual:* none.

**Q-KEYS-9.** [X12] Does v0 ship MLS, or per-device wraps with MLS in v1? **Decided by owner 2026-11-03 (owner decision 1):** MLS in v0 (PLAN.md:44); agents' wraps carry its generations (owner decision 114). **Amended by owner 2026-11-17 (owner decision 610), after the complexity review:** v0 distributes every group key by 10.5's `KeyDelivery` wraps alone and MLS is Later ([MLS](DESIGN-DEFER.md#keys-mls)), its drafted code dark on the branch; keeping MLS as planned, or keeping it with wrap-only config and directory groups, was not taken. *Residual:* none.

**Q-KEYS-10.** Is 10.8 the right reading of PLAN.md:50 and :338? **Decided by owner 2026-11-03 (owner decision 64):** lazy rewrap, a full checkpoint at the first write after a `remove` generation, plus `ur evs rekey`. *Residual:* none.

**Q-KEYS-11.** How long does GKM keep epoch objects? **Closed by peer review 2026-11-04:** (a), 30 days, then until every leaf that acked in the last 30 days has applied them, on four conditions (10.6): the newest epoch is never deleted, and the `group-info` pointer moves before the epoch it names goes; nothing the ladder, resync or recovery needs lives in an epoch (generations are `gen/` objects, GroupInfo rides in the newest epoch at 16 leaves or fewer or in `group-info` above, and recovery wraps are their own objects), so a device past retention resyncs from GroupInfo; a preservation hold pauses the sweep (owner decision 133); and §19.9 sizes the family at M2's benchmark: a 10-leaf group keeps about 42 commits of 11-17 KB plus inline GroupInfo (1.2-1.9 MB), a 1,000-leaf group about 26 MB. *Residual:* §19.9's measured size.

**Q-KEYS-12.** [X12; directive residual] Which header values does gkm see? **Decided by owner 2026-11-04 (owner decision 115):** 10.6's rows: ciphertext, group id, epoch, sizes and sidecar ids (membership, as api-7 shows it; owner decision 72), never, in a member commit, a proposal, credential change, tree or key; external commits show gkm-6's values. *Residual:* none.

**Q-KEYS-13.** Does owner decision 7's "only from keys allowed to grant" bind the committer or the change? **Decided by owner 2026-11-04 (owner decision 113):** (b) the change (10.9), withdrawing D-KEYS-7. *Residual:* none.

**Q-KEYS-14.** Who commits the config group's membership changes, when only admins write config records (§8.8)? **Decided by owner 2026-11-04 (owner decision 128):** (a) also the leaf that signed the admission or revocation; recovery-admitted devices self-join by external commit (10.9). *Residual:* none.

**Q-KEYS-15.** How many member devices may one network hold, given the config group's 1,000-leaf cap? **Decided by owner 2026-11-04 (owner decision 144):** (b), with no member-device cap: from the start, member devices past the first 1,000 read the config group by per-generation wraps, as agents do, and stay leaves of their data repos, each still at most 1,000 leaves, amending owner decision 114 for the config group only; §20.4 keeps 5,000 Team admissions. §7.9's `leaves` rule ranks and promotes (10.4); wrapped devices commit no config-group Add or Remove, so a wrapped signer writes an admission's first wrap or a revocation's rotation, and the next leaf commit removes a leaf (10.9). Cost: ~1.3 KB of wrap per wrapped device per config rotation. *Residual:* none.

**Q-KEYS-16.** Cross-cutting (§7.9, §8.12). How does the team directory's group seat every admitted sidecar? **Decided by owner 2026-11-05 (owner decision 182):** (a), its own MLS group under §7.9's leaves rule, extending owner decision 144 to one more group, at ~1.3 KB a wrap per overflow device per rotation (options (b), keys derived from the config group, and (c), data-repo seats, not taken). 10.4 and 10.9 apply it with the config group's committers, gkm hinting only a statement's signer and the config writers, since every sidecar but read_only ones writes the directory. *Residual:* none.

**Q-KEYS-17.** Cross-cutting (§7.9, §11.13.1). Where do a Community network's group keys and their deliveries live? **Decided by owner 2026-12-01 (owner decision 816):** in its local stores with everything else ("Everything local"), served by each store's holder running gkm's code ("Indexer runs evs"), each island with its own groups and generations; a migration re-delivers each moved repo's keys to the destination's holders (D-KEYS-28, D-KEYS-29). *Residual:* a store lost without an export loses its recovery wraps (10.15).

### 10.13 Departures from PLAN.md

- **PLAN.md:147** ("participants are leaves"). Member devices are leaves (owner decision 60); agents hold wraps (owner decision 114 on Q-ACL-9; D-KEYS-11), as do member devices past the first 1,000 in the config and team directory groups (owner decisions 144 and 182 on Q-KEYS-15 and Q-KEYS-16).
- **PLAN.md:148.** Per-object keys are wrapped under RK_g, which the epoch KEK or a holder's wrap delivers (Q-KEYS-4).
- **PLAN.md:221.** Narrowed by the owner directive: gkm holds ciphertext plus 10.6's header values (Q-KEYS-12).
- **PLAN.md:223, :284-327.** Proxy re-encryption is rejected (10.10).
- **PLAN.md:53**, on Community: the one session key is stored wrapped in the network's local store, which its holder serves as GKM, not in a hosted GKM (owner decision 816; D-KEYS-28).

### 10.14 Interfaces

- **Provides:** `GkmClient` (`CurrentRepoKey`, `RepoKey(repoId, generation)`, `EnsureWritable`, which first commits the pending changes its device may, `DropKey`); `EvsRepoKey.DeriveKey(purpose, context)`; credential validation and pins (also for §6's `Hello`); GenRotates and drop keys, ReaderWraps and DelegationWraps (`KeyDelivery`, 10.5) with 10.9's delivery checks, and recovery wraps; 10.5's KeyHolders and 10.6's gate predicate (§7.9, §11.8, §11.12); each group's owner marker, the one binding of a group to its repo (D-KEYS-27); on Community, gkm's routes and objects in a local store, served by its holder, and a merge's group carry (10.5's Local stores; owner decision 816).
- **Consumes:** keys, bindings, keychain, recovery code, `SidecarEvent` (§5); topics, `Signed`, `HeadCheck` (§6); tokens, `rev/` (§7.8); the authorization log, `AuthPin`, causal identities, recovery, the `leaves` rule and removals (§7.9, §7.10); `RepoReaders`, seats, kind defaults, consent, `OwnerConfirm`, access logs, `audit`, `EvsShare`, and the gate cache with its network list, sidecar index and install callback (§8, §8.9); kinds, `repo/` state, `place/`, slots, manifests, path epochs, the head-CAS gate and the write budget (§11); `ServiceHost.Blobs` per cluster and Redis (§4.5, §19).
- **Subprotocol messages:** `GkmHint{group_id, epoch, kind, recipient}` in `PushHint` (§6.11, 0x1301), numbered 1 to 4 in that order, `epoch` a uint64, `kind` a `GkmHintKind` (COMMIT 1, PENDING 2, WELCOME 3, KEY_PACKAGES_LOW 4, WRAP_PENDING 5) and `recipient` bytes in the wrap path's `s:` or `d:` form: commit on `gkm:<group_id>` (version = epoch × 2^24 + generation); pending, welcome, key-packages-low and wrap-pending (a GenWrap, wrap or sealed GroupInfo is missing; for 10.6's late wraps, `recipient` names the ask's `s:` or `d:` recipient, and a hint lost or coalesced comes again at the next ask) on the per-client `gkm` topic (§6.8).
- **API routes:** Client class, under 10.6's tokens and scopes, specified in sidecar/api/sidecar.yml; on Community the same routes, bodies and codes on a local store's `evs/store` socket, by the caller's socket identity (10.5's Local stores; owner decision 816).

  ```text
  POST /gkm/key-packages                       bare KeyPackages, whose own extensions say which is last-resort
  POST /gkm/key-packages/claim                 a KeyPackage of the target for the group, 404 when it holds none
  POST /gkm/reader-key;  GET /gkm/reader-key/<sidecar_id>
  POST /gkm/reader-keys                        up to 256 sidecar_ids: each one's Signed ReaderKey, or an empty
                                               Signed, in order, under GET reader-key's scope
  PUT|GET /gkm/delegation-keys/<delegation_id> a forwarding Delegation's reader key (owner decision 202)
  POST /gkm/delegation-keys                    up to 256 delegation_ids: each stored key, or none, in order,
                                               under the GET's scope (owner decision 364)
  POST /gkm/groups                             creation (KF1): the Signed GroupForm, epoch 0's GenWrap_0 and
                                               sealed GroupInfo, and gen/1's Signed GenRotate, written after the
                                               owner marker in that order, each If-None-Match, equal bytes
                                               answering success; 409 on other bytes, a group id another
                                               repo's marker holds answering 409 at the marker with nothing
                                               written (D-KEYS-27)
  GET  /gkm/groups/<id>                        the GroupForm that names the group, and nothing else
  GET  /gkm/repos/<id>/forms                   r, rw, admin: the repo's Signed GroupForms, oldest first
  GET  /gkm/repos/<id>/holder?without=         r, rw, admin, from an Owner's own device alone: whether another device
                                               than the caller and without was given a generation or made one, and
                                               which; 503 where gkm can't tell
  POST /gkm/repos/<id>/forms                   admin: a re-form only (10.8), writing the new group's owner
                                               marker first; 409 on other bytes, and at the marker for a group
                                               id another repo's marker holds (D-KEYS-27)
  POST /gkm/groups/<id>/ladder                 admin: a re-formed group's old Signed GenRotates, at most 64 a
                                               call, before its epoch/1 (10.8)
  POST /gkm/repos/<id>/migrate?key=<key>      admin: a whole move's gkm object byte for byte, one object a
                                               call, its body the object's bytes as stored, create-once while
                                               the repo is arriving (11.13.1's copy row; QD-1547)
  GET  /gkm/repos/<id>/migrate?migration=<id>  admin: a moving repo's gkm objects, for the mover of a store it does
                                               not hold: its state and floor; with prefix= and after=, a page of
                                               one of the repo's own prefixes with each object's size and SHA-256;
                                               with key=, one object as stored. Only while repo/ is moving under
                                               that migration, read past the cache, 503 until the repo/ cache's
                                               bound is past since the cut (11.13.1's copy row)
  GET  /gkm/groups/<id>/epochs?after=          epoch objects, in order, with their sizes, to gkm's bound, a
                                               client asking again after its last until none comes
  POST /gkm/groups/<id>/epochs/<n>             200, 409 (with the winner), 403, 429
  POST /gkm/groups/<id>/gen/<g>                the claim: 201, 412 (with the winner), 403, 429
  POST /gkm/groups/<id>/wraps/<g>/<c8>         a batch of 1 to 256 staged or late ReaderWraps and
                                               DelegationWraps: 200, each item's 201, 412 (with the winner),
                                               403, 409 (stale kind, generation or key), 429 or 0 (not tried)
  POST /gkm/groups/<id>/recovery-wraps/<g>/<c8>  a rotator's 1 to 256 RecoveryWraps, answered as a wrap batch
  POST /gkm/groups/<id>/welcome/<n>            the Welcome, naming each recipient's sidecar_id beside its ref
  HEAD /gkm/groups/<id>/welcome/<n>            rw: 200 or 404, no body, whether epoch n's Welcome stands (owner
                                               decision 372)
  POST /gkm/groups/<id>/group-info (409 when its epoch does not rise), /ack (Redis)
  GET  /gkm/groups/<id>/gen?since=             GenRotates, in order, to gkm's bound, as the epochs route
       pinned=1 on the epochs, gen and drop-key reads: a device whose pin the plain answer lacked asks again before
                                               it calls that a fork: answered only over a repo gkm holds whole,
                                               read from repo/ before and after the listing (keying, active,
                                               deleted or moving), and 503 while it arrives or once it moved or
                                               is shredded, which the device takes as an outage: no alarm, its
                                               sealing not stopped, its pin where it was (owner decision 816)
  GET  /gkm/welcomes                           each pointer with its Welcome, which no other route serves
  GET  /gkm/groups/<id>/wraps/<g>?recipient=&want=<k8>&since=   the caller's deliveries of g, the object at
                                               want first, the recipient's prefix on a miss, which hints
                                               wrap-pending (10.6's late wraps)
  GET  /gkm/repos/<id>/drop-key?since=<g>      deposit, r, rw, admin: the newest GenRotate of the repo's newest
                                               GroupForm's group, up to 64 after since, with first=1 the first 64
                                               instead, by which a depositor whose pin lies further back follows
                                               the chain; api reads it for §14.8's report intake under a deposit
                                               token it issues itself
  GET  /gkm/groups/<id>/group-info?want=<epoch>  sealed; an older one also hints wrap-pending (KF5)
  GET|POST|DELETE /gkm/recovery/<member_id>/wraps  GET also under an unadmitted client's recovery:<member_id>,
                                                   for that member's own wraps only (§7.8, §7.9); POST, a
                                                   rebind's re-wrap, 201 or 412; DELETE ?binding=<b8>
  ```

  Each body is a protocol/gkm.proto message or a bare `Signed`, as `application/octet-stream`, as §6.8's `PollResponse` is.
- **Tables:** none; gkm's durable state is 10.6's objects (owner decisions 2, 21, 145), and Redis `{gka_<group_id>}` holds acks as soft state (owner decision 136); on Community the objects are files of the local store and the acks its holder's memory (owner decision 816). §6.8's per-client hints need a client id for each `sidecar_id`: gkm, which reads no Postgres, resolves them through api's internal `POST /internal/gate/sidecar-identity-clients`, on its gate bearer (owner decision 686), behind the `Push.HintSidecars` seam, with a 5-minute map in each process, and counts and passes over a failed call, the hourly resync covering a lost hint (§5.15).
- **Services and config:** `server/cli/gkm` hosts `gkmservice` from v0; root `mls_*` and `gkm_*` files and the nested `mlsinterop/` test module (D-REPO-2, D-REPO-3, D-OPS-2); the reconciler (retention, hints, staged-wrap GC) in taskworker; limits in config/all/pro.yml.
- **Assumptions about other sections:**
  - §7.9 defines the authorization log, `AuthPin`, the causal identities (a compromise retirement shrinks though a rebind keeps the holder's identity; ReaderKey lapses are no expiry, 10.5) and `holders_shrunk_at`, `RecoveryBind` and its reasons, `stale_leaf_days`, Delegations, the recovery window, `anchor` and `restored` order, the compromise cascade, the Delegations it voids and the bindings it restores, which take no wrap until re-signed, the Delegations it or a `DelegationRevoke` ends, parking their agents admitted from `since_n`, the scoped rule giving each Delegation-signed admission exactly the Delegation's tags and, unless ephemeral, a not_after no earlier than its own, with `max_admits` counted for the Delegation's life, and the `leaves` rule of the config and directory groups, refusing a not_after on a member device's admission; §7.8 gives member devices other than read_only ones gkm `rw` in the config group, every sidecar but read_only ones `rw` in the team directory, and issues the `deposit` and `recovery:<member_id>` scopes; §7.10 and §8.12 name 10.9's committers, §7.10 also the reaped agent's admission signer, §8.12 the data repos' seats, which the directory does not take, and §8.5 consent and the directory kind default (every admitted sidecar of a team network reads, every one not read_only writes; §16.11), and §8.6's ceiling passes the config kind default's read row, so ephemeral sidecars read the config as 10.5's depositor rule needs; §7.9's read_only row accepts a read_only device's own ReaderKeys, KeyPackages, path-only commits, resyncs and acks under its r scopes and refuses its wraps and GroupInfo (10.6's scopes), and §5.9 keeps ReaderKeys and their private keys as 10.5's readerkey row says; §5.4 alarms on admissions a member's devices did not sign and raises `head_alarm` (fork) on a failed recovery anchor, and §5.9 has each device re-seal `keychain.wrap` at every change to its member's current binding, a void included, with no HPKE copy while none is current.
  - §11.8 enforces 10.6's predicate at each ref's head CAS, reissuing a timed-out head PUT only within 5 s of its validation, owns `place/` and lists the first cluster's families, gkm's per-sidecar objects included; §11 owns path epochs (authorization expiries batched within 24 h), §11.7's checkpoint after a REMOVE generation, deletion (its shred deleting the group's gkm objects and `{gka_}`, again after 10 min; a re-seed's GroupForm the only gkm route it admits while deleted), mirrors, re-seeding and §11.13's write budget, whose inputs count expiry rotations and path epochs; §19.6 sets the 10 s store request deadline; §19.9 sizes gkm's objects, gen/ unpacked until 10.16's packs start, expiry rotations, the config and directory groups' rotation wraps and the first cluster's per-sidecar ones included.
  - For Community (owner decision 816): §11.13.1 lays gkm's objects out under `<state>/store/<network_id>/gkm/` and its storage service answers gkm's routes on `evs/store` with 10.6's checks by socket identity; §11.12's migration engine moves a whole store's gkm objects byte for byte and runs a merge's GroupForm, ladder, LATE deliveries, RecoveryWraps and rotation (D-KEYS-29); §7.9's Local stores define handoffs, merges, the holder's pre-admission routes and island pairing, whose bit-5 admission takes no key and whose unpairing rotates nothing (owner decision 816's answer 19); §2.18 and DESIGN-UI.md's storage screen say that a store lost without an export loses its recovery wraps; §22 tests a merge's carried group, its LATE deliveries and its first rotation, a code that opens nothing of a lost store, no delivery to a bit-5 device, no rotation at its unpairing, and the REMOVE rotation when a removal re-admits a store's devices with bit 5.
  - §11.14 derives search-index document keys under `ref` and shard pads under `index` through `EvsRepoKey.DeriveKey`, keeps each index file's key in its path's own slot in slot-keyed repos (§11.7), and destroys an erased document's index files' old slot keys by its ERASE.
  - §22.7 covers 10.5-10.9's cases, the gate's 412 (a compromise rebind's at the old generation included), an expired RepoGrant's REMOVE rotation, checkpoint and path epoch (FS-18), gkm accepting a generation-0 recovery self-join, a reap's config rotation by the admission's signer, an admin-only admission never reading its member's vault or mailbox, a recovery self-join with no leaf online, FS-20 also killing KF1's creator before activation and gkm between an epoch 16 past the pointer and the pointer's rewrite, a 1,001st member device reading the config and the team directory by wrap, the directory group's hint audience and rotation wait (10.9) and FS-87's directory Removes and rotation reaching leaves and wraps, and a Team member whose only device was stolen recovering by the restored code, its device anchoring after the window on its config ReaderWrap (a forged one raising `head_alarm`), then self-joining, KF2 adding it elsewhere; FS-6 holds a gkm commit at a barrier across a --now shred and restores a repo re-seeded as deleted; FS-103 to FS-106 test delivery identity, delivery authority, copied keychains and key upkeep under r; §22.8's M2 benchmark measures 10.6's sizes and drive costs, a 1,000-leaf group on the iOS surrogate cell and 1 h requested grants on large repos included; its schedules lose the ack family and race a repo's placement, its group landing on the repo's cluster.

### 10.15 Risks

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| The unreviewed in-house MLS misreads RFC 9420 or skips a check (owner decision 99) | Medium | Critical | 10.4's subset, conformance plan and 0x0010 gate; disclosure (§2.18, owner decision 119) |
| IANA assigns this suite another value, or X-Wing changes | Medium | Medium | Migration through GroupForm and the ladder (owner decision 44) |
| An operator substitutes a network's first device at trust on first use | Low | High | Safety numbers; genesis in invites and auth keys |
| Every app device's forwarding Delegation adds a DelegationWrap of about 1.2 KB to each config rotation, about 6 MB at a 5,000-device team's (owner decision 197) | High | Low | config rotations follow removals and the 30-day schedule, not rule edits; a newer forwarding Delegation is no shrink (10.5) |
| A copied forwarding reader key opens the config generations wrapped to it until its Delegation ends | Low | Medium | it never leaves the VPN component (§5.9); the app rotates it at every new client generation and after 90 days; `DelegationRevoke` shrinks the config at once (10.5) |
| A member stalls a group with a commit the others refuse | Low | Medium | Alarms; revocation; re-forming (10.9) |
| A rogue or compromised admin admits a device under a member | Medium | High | §8.18's row, whose consent 10.9's refusals hold (owner decision 126); team repos stay readable until revocation |
| A removed leaf stays in a repo's MLS tree until a writer leaf commits its Remove (owner decisions 114, 144, 182) | Medium | Low | Wrapped writers' rotations reopen the gate meanwhile, and no leaf wrap uses an epoch that holds it (10.5); hints wake writer leaves |
| A reaped Delegation-admitted agent, an ephemeral one past its own `not_after`, or a leaked reader seed reads later config, directory and tag-repo generations, and a leaked whole auth key admits fresh agents (owner decision 114) | Medium | High | `not_after` ≤ 90 d (30 d for CI), replaced at each CI secret rotation and after a key drop; any `Suspend` or non-reap revocation of its agents, or a cascade voiding it, drops the key; its admissions stop at its end (10.5, §7.9's delegation row) |
| Large groups strain phones (10.6's sizes); a large Team's leaves sit in two 1,000-leaf groups, the config's and the directory's | Medium | Medium | D-KEYS-14, the engine keeping trees on disk and streaming them (owner decision 366); §22.8's benchmark |
| Short grants (1 h requested grants) expire often, and each covering generation is REMOVE, so files re-checkpoint at their next write and a repo's batched path epoch recurs daily, ~17 h of copying for a 1M-file ref (§11.6) | Medium | Medium | One rotation covers every expiry up to its time_ms, and writers batch them at a pending hint or their next write (KF4); 16-diff chains checkpoint anyway; at most one batched path epoch per repo a day (§11.6); §11.13's inputs and §19.9's gen/ row count these rotations and epochs, and §22.8's fixture of 1 h requested grants on large repos reports rotations, full checkpoints and path-epoch copy operations a day |
| A config or directory rotation stages a wrap per wrapped reader and a RecoveryWrap per member, up to ~6,000 objects (~7.5 MB, ~50 MiB a drive) at §20.4's 5,000 Team admissions, and a wrap per leaf more if its rotator is wrapped; the directory, whose writers push often, rotates at nearly every shrink of a Team's sidecars, and racing rotators would multiply each | Medium | Low | A leaf rotator's one LeafWrap covers every leaf; covered agents' reaps rotate nothing (10.5); the directory group hints only a statement's signer and the config writers, and unhinted writers rotate after a jitter (10.9); §11.13 runs REMOVE rotations at once as P0, never refusing them, so many large Teams shrinking at once can wear a cluster's drives past the budget (owner decision 186; §11.21's P0 row), and §19.9's projection counts both groups' rotations |
| With no witness, shared writes stop at `witness_bound_hours` (default 72 h), a lone cloud agent's included (§2.8's bound, which a split defeats) | Medium | Medium | Agents witness (owner decision 129); 24 h alarm; up to 168 h; Removes, rotations and revocations never stop |
| After a void leaves M no binding, M loses every device before one of them binds a fresh code: no code of M's admits a device, so only an admin's admission brings one back, parked for M's owner-bound repos, and in a network where M is the only admin nothing does (owner decision 592) | Low | High | M's devices raise `recovery_rebind` at the void (§5.4), and any of them can run `ur keychain recovery-rotate` (§5.9) at once to bind a fresh code that takes wraps (10.8) |
| A device offline past its ReaderKey's 7-day not_after gets no staged wrap and, back with a new key, waits for a late delivery, longer where no writer is online | Medium | Low | Lapsed private keys kept 30 days for what was staged (10.5); any holder but a read_only one delivers, gkm hinting writers, then after 15 min up to 64 other holders (10.6); a leaf also takes the next GenWrap |
| An active clone of a keychain (its identity key and ClientKey) reads and acts as the device past any path commit or ReaderKey replacement | Low | High | `SidecarRevoke{reason: compromise}` from a since_n before the copy, whose cascade parks what it admitted, and a new enrollment (10.5, 10.8); each device's daily check of the ReaderKey gkm serves under its id raises `key_changed` for one it never signed (owner decision 358); the 37-day heal is a passive copy's (§2.10) |
| Site loss erases every gkm object (owner decision 94) | Low | Critical | Device re-seed (D-KEYS-13); owner-device mirrors |
| A Community store is lost with no export: its gkm objects go with it, recovery wraps included, so a member's code recovers nothing of it, and a member who loses every device of a network with no store indexer loses what their islands held (owner decision 816) | Medium | High | The storage screen says so and offers `ur storage export`, which carries the wraps (§11.13.1); a phone's island returns from its OS backup where its switch is on, opened by the recovery binding or the platform's keychain backup (answer 16); devices' keychains keep their RK_g; disclosed (§2.18) |
| A phone's island restored from its OS backup with neither the member's recovery binding nor the platform's keychain backup holding its keys (owner decision 816's answer 16) | Medium | Medium | Its objects stay sealed and unreadable, which the storage screen says before backup is relied on; the recovery code's setup (§5.9) |
| A Community holder withholds a delivery or GenRotate, or serves a forged one | Low | Medium | It is a device of the network running gkm's checks; members verify every delivery and C_g as from gkm (10.9) and compare generations in HeadCheck (§6.4); KF7's fallbacks |

### 10.16 Phasing

- **v0 (M2):** all of 10.4-10.9 but v1's items and MLS, which is Later (owner decision 610), every group key going by `KeyDelivery` wraps, with `directory` among `ur_group`'s kinds (§11.12), D-KEYS-10's gates, D-KEYS-14's scaling and `ur evs rekey`, a client job that re-checkpoints every file of a repo under the current generation in multi-part pushes of at most 1,024 entry writes, at most 50 files/s per repo, resumable from its last committed push, but beginning its scope anew where the repo rotated since it stopped or while it ran, so that a job finished after a removal leaves no walked file under a key the removed reader holds. On a git-mode ref a rekey is a REKEY push (§11.7): the same job, any writer's device (owner decision 540). Also at M2, with §11.13.1's islands (owner decision 816's answer 17): 10.5's Local stores, islands' own groups and a migration's key carry (D-KEYS-28, D-KEYS-29); at M5, gkm's routes on the network store holder's `evs/store`, and with island pairing (answer 19) bit 5's exclusion from every key holder set.
- **v1:** the Team audit reader (owner decision 63), and with Team at M6 the config group's wraps for member devices past the first 1,000 (owner decision 144) and the team directory's group under the same leaves rule (owner decision 182); at M10 (owner decision 169), the `index` purpose, with storage format 2's search index (owner decision 163; §11.14), and format 2's one slot key per versionless path (§11.7).
- **Later:** [MLS](DESIGN-DEFER.md#keys-mls), its subset, groups, commits and the leaves rule, with its drafted code dark (owner decision 610), on [a suite whose signatures are ML-DSA](DESIGN-DEFER.md#keys-suite-0x0020-hybrid-signatures); [SafeExportSecret](DESIGN-DEFER.md#keys-safe-export-secret) (draft-ietf-mls-extensions-11); [key transparency](DESIGN-DEFER.md#trust-key-transparency); moving a group with its repo once [a move tool](DESIGN-DEFER.md#evs-repo-move-tool) exists (owner decision 145); [gen packs](DESIGN-DEFER.md#keys-gen-packs), once §19.9's projection from §22.8's M2 count needs them: taskworker writes `gkm/<group_id>/genpack/<k>`, holding gen/<256k+1>..<256k+256> verbatim, If-None-Match with repo/ rechecked as for every gkm write, once 64 newer generations exist, then deletes those objects, a retry that finds the pack verifying it and resuming the deletes; a read falls back from `gen/<g>`'s 404 to `genpack/<⌊(g-1)/256⌋>`, and a claim still needs `gen/<g-1>` as an object, so none lands at or below a pack; packs count as gen/ for every other rule (gkm-7's life of the repo, shreds and their 10-minute repeat, re-seeds) and hold no slot, so erasure is unchanged.
- **Deferred:** DESIGN-DEFER.md holds an entry for each Later item, linked above, and for [this section's v1 set](DESIGN-DEFER.md#keys-v1) (owner decision 587).
- **Dependencies:** §7.9's authorization log and config repo, §8.5's consent, §11's format 1 and §19's conditional writes block v0; §22.8's M2 benchmark sets §19.9's epoch-retention size (Q-KEYS-11's residual).

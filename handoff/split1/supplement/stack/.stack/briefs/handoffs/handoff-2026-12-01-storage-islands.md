# The owner's handoff of 2026-12-01 (~16:00): storage islands, owner decisions 814 to 817

Pasted by the owner with the words "More changes to the design [...] pleasse incorporate these into the implementation plan". The scoped historical record follows.

---

  Sidecar: handoff to the implementer (2026-12-01)

  Read first: STORAGE-HANDOFF.md at the root of the sidecar repo. It covers owner decisions 816 and 817:
  - what changed;
  - every answer the owner gave;
  - where each topic lives in the design;
  - work packages by milestone;
  - the rules that bind the work;
  - open items.

  The full owner record is design/source/owner/DECISIONS.md, entries 814–817.

  Where things are
  - Design commits. sidecar has a65d76c1 (decisions 814–817) and 250f1cf3 (the last round of answers). Both are local on the owner's Mac and not pushed yet,
    so pull once they're pushed. DESIGN.md is rebuilt from design/source/ and validates clean.
  - Memory work (decisions 814 and 815). Streaming every path around encryption and decryption through Blobs is being integrated now. The suites pass so far:
    2,140 untagged and 2,168 tagged, plus all 33 working-set tests. It will land on sidecar as one reviewed commit. It includes a fix for a silent data-loss
    bug, where the depth sorter's on-disk spool dropped single-part pushes' changes, so the team directory's ReadCards silently skipped those files.
  - Dependency upgrade. It's on deps/upgrade-2026-12-01, cut from main, built against connect's upgraded go.mod with pion/dtls/v3 ≥ 3.1.16. It lands on main
    right after connect does.

  What changed, in one paragraph
  Community keeps nothing on URnetwork's servers.
  - Islands. Each device holds its own store, an island, with its own Genesis, config, log and keys. Two islands can pair by comparing a pairing number on
    both devices. Pairing gives reach to the other device's services, never its storage; the one exception is mail, read live through the receiver.
  - The network store. Once an Owner designates a store indexer, it runs the same evs code on a local disk backend as the network's one store. That indexer is
    an always-on daemon, a VM in the person's own GCP or AWS account, or an enclave on a persistent disk. Other devices reach it over evs/store, with a cache
    and a write queue for when it's away. They find it, and the mail receiver, through sockets' listeners list.
  - Gates. On Community, gates check only membership, and each device enforces its store's signed policy.
  - Migration. A migration bar in every app opens a wizard whenever a device holds content outside its current store.
  - Downgrades and lapses. A downgrade gets 30 days read-only. A lapse gets 90, with mail still arriving. Paying restores everything.

  Build order

  | Milestone | What to build |
  |---|---|
  | M2 | Local backend and storage service (storage_ family), islands, caps, export and import, the migration engine between islands and the hosted store, the grace pass, the Community gate rule, ur storage; reserve bit 5 and the unpaired revoke reason |
  | M5 | evs/store, sockets' listeners list, pairing, the network store, the cache and write queue, HeadCheck with the holder |
  | M7 and M9 | The one-receiver rule on smtp/25/mx, then sends from paired devices |

  The acceptance tests are FS-127 to FS-149, and the exit criteria are §23.4's.

  Code follow-ups already known
  1. sidecartest/fault/catalog.yml needs entries for FS-127 to FS-149 and the re-gated rows, or the fault catalog tests fail against the committed design.
  2. Readers still open record bodies whole. Version-3 agent signatures, which sign SHA-256(body), allow a streaming check on read, but it isn't built.
  3. The S14 scenario is registered under a new owner task, EVS1-M5-01, which needs a ledger entry when M5's tasks are cut.

  Rules that bind every change
  - evs and the storage service stay keyless. No URnetwork component sees plaintext, and no cloud credential ever reaches URnetwork's servers.
  - There is one evs code path with two backends, and the conformance suites run on both.
  - Pro and Team are unchanged.
  - Every new path streams under the 4 MiB working-set bound, with a child-probe test that fails on the code before it.
  - Storage, migration, pairing and cloud acts are the person's, never an agent tool's.
  - Change the design only through design/source/ and build.sh (HANDOFF.md section 11).

  Still proposed, awaiting the owner
  - D-QUOTA-18: what counts as a chosen downgrade.
  - D-BRIDGE-30: no address-block choice on Community.
  - D-TEAM-42: key rotation when a store indexer is removed down to one device.
  - D-MAIL-22: a paired desktop proving its own sends when the receiver is a phone.
  - No wake for a closed paired app.

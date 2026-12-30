## 11. Encrypted versioned storage: format, git service, head API, subscriptions

### 11.1 Purpose and scope

This section owns evs repos and kinds, `config` and `directory` included; the format and what the server sees (X2, owner decision 2); the file-cluster objects, their placement and the push, commit and read protocols; refs and their modes, record streams and deposits; git compatibility and the local tier (X19, owner decision 24); subscriptions; per-object versioning, the versionless purge and the drop-history action (11.7, 11.13; owner decision 173); GC and evacuation, the metadata write budget and fair share, quotas, durability, deletion and export; Community's local stores, kept on the network's own devices, or its indexer enclave's volume, with no hosted copy: the storage service and its local backend, islands, the network store and its holder, the cache and write queue, caps, migration between stores and the store export (11.11-11.13.1; owner decision 816); and the encrypted search index's placement, format, upkeep, erasure and read path, with remote search, an app host's "search more" answered end to end by a designated indexer (11.14; owner decisions 175, 178), whose search tools are §16's and §18's.

Keys come from §10, identity from §5, push from §6, tokens, the projection and grants from §7 and §8, hardware from §19 (X13), quotas from §20 and layouts from §15 and §16. The metadata clusters also store, and 11.13 budgets, §7's `proj/`, `projrows/` and `rev/`, §10's `gkm/` and §21's `hold/` objects; for a Community network a holder's store keeps its `proj/`, `projrows/` and `gkm/` itself, with no `rev/` or `hold/` (11.13.1).

### 11.2 Requirements

| id | requirement | source |
|---|---|---|
| R-EVS-1 | One directory = one git repo = one encryption domain, keyed through GKM | PLAN.md:53 |
| R-EVS-2 | Subscribe to a dir and subpath; notified by a subprotocol message | PLAN.md:55 |
| R-EVS-3 | "The storage service speaks git over https", at the sidecar | PLAN.md:57; owner decision 24 |
| R-EVS-4 | Git identity forced to the sidecar client id | PLAN.md:59; owner decision 81 |
| R-EVS-5 | Servers see only ciphertext, keyed path tokens and small headers | owner directive 2026-11-03; owner decision 2 |
| R-EVS-6 | Blobs in minio, in a new file cluster whose metadata tier grows only by whole clusters, for compute plans and Team; Community's, and Pro's without a compute plan, in local stores (R-EVS-27) | PLAN.md:61; owner decisions 18, 21, 94, 116, 136-139, 145, 816; CO-125 |
| R-EVS-7 | Diffs, with a checkpoint every N commits of a file and on a rewrap | PLAN.md:50, :63 |
| R-EVS-8 | A file's head read without a clone, in 2-3 GETs and two store round trips (three when the head is not cached), plus one range GET per uncached statement after the reader's pin and at most two cached log-page GETs when its last change is older than the head window | PLAN.md:63; owner decisions 2, 136; [R:product] S11 |
| R-EVS-9 | A local git server per dir over http and ssh, plaintext only on loopback; `git clone ur://<net>/<repo>` | cli/UI.md:31-34, :91-94; owner decisions 24, 84, 130 |
| R-EVS-10 | Real-time agent branches, tip CAS on shared git refs, a twenty-agent test, plain-git export | sidecar/design/market2.md:513-531; owner decision 141 |
| R-EVS-11 | Per-entry erasure for record-class repos and mail from the start, never deferred by a hold | REC:217-223; owner decisions 61, 133 |
| R-EVS-12 | Every server-visible field published; signed pushes; refs pinned against rollback | sidecar/design/pitch5.html:745; I-4, I-16, I-18 |
| R-EVS-13 | Hosted storage has no plan quota. Pro includes 10 GB and a Team 10 GB a paid seat without credit (owner decision 1341); beyond that the compute plans and Team pay for what they store from compute credits, whose balance and reserve bound it (§20.4; DESIGN-COMPUTE.md 48.11), in place of PLAN.md's 1/20/200 GB; Community's storage, and Pro's without a compute plan, is local, unbounded unless a device caps it (R-EVS-28); transfer debits the balance | PLAN.md:353-355; owner decisions 10, 27, 816, 911; CO-125, CO-139 |
| R-EVS-14 | Desktop, gomobile, wasm; ≤ 4 MiB in the iOS app process: bodies seal and open by 64 KiB frame, and bodies, segments, parts, lists and delta bases stream through Blobs under each operation's budget, or from the mirror, rather than being read whole, which working-set tests assert on every path (11.15) | PLAN.md:28; §18.4; owner decisions 814, 815 |
| R-EVS-15 | No Postgres or durable Redis storage state (Redis holds only rebuildable soft state); 3-5 store round trips per push: three, one more for new slots and one when the head is not cached (11.8's costs) | owner decisions 2, 136 |
| R-EVS-16 | Reader or writer grants, by repo or network admins; owner-bound readers need the owner's consent | owner decisions 7, 8, 126 |
| R-EVS-17 | Record-class repos mirrored on owner devices, indexers first, which recover site loss (`ur daemon` keeps them, in no released app, 2026-12-27; 11.13) | owner decisions 90, 94, 150 |
| R-EVS-18 | A git push of any size commits atomically; no network starves the others' store operations | derived: R-EVS-12; owner decisions 2, 21 |
| R-EVS-19 | Metadata writes other than P0's stay within 0.8 DWPD and 50% of rated write IOPS on every metadata drive, less the P0 writes the write budget's bucket held; past that, the heaviest network is refused first; P0 safety work is never queued or refused, its bytes measured and reported and its excess past the bucket forgiven, so a P0 storm can pass the bound | owner decisions 140, 186, 190 |
| R-EVS-20 | Versioning on or off per object: a versionless object keeps only its newest version's content, purged a minute after its replacement commits; never on git-mode refs or in config and mailcfg repos; git-lfs's versionless store collected once no ref tip and no commit of the last 30 days (per repo) references an object; a repo lock; a per-network rule, versionless above 64 MiB by default, applied when a path is created; the index always versionless | owner decisions 158-165, 167 |
| R-EVS-21 | A per-repo encrypted search index, on by default and turned off by any repo admin (never the team directory's), in every repo but config, mailcfg and secret ones (D-EVS-43), a locked repo keeping it, that devices download whole and search locally; each committer updates it with its commit, git-mode refs and record streams by companion pushes on `ur/index` at most once a minute per writer on 1 KiB blocks, else every 5 minutes | owner decisions 151, 156, 168, 171, 172 |
| R-EVS-22 | Two latest buckets of the repo's window (30 days by default, 7-365) and an all partition that roll-ups keep complete; search stays correct during a roll-up | owner decisions 152, 153, 157 |
| R-EVS-23 | The index is versionless, so an erasure removes its postings, within the rekey bounds and the eraser's allowance | owner decisions 61, 133, 146, 159 |
| R-EVS-24 | The index's cost per commit stays bounded for code and large-file repos, binaries skipped, within R-EVS-19 | owner decisions 140, 156 |
| R-EVS-25 | A designated indexer answers its network's app hosts' searches over repos both read, from the partitions and text it holds, in fixed-size messages, fetching nothing for them; a network has none by default | owner decisions 175-178 |
| R-EVS-26 | A repo admin can drop a path's history on a file-mode ref in v1: a signed action held 7 days for any repo admin to cancel, deleting only content that the dropped versions alone name, keeping every statement, hash and the head, and deferred silently under a hold | owner decisions 173, 183, 184 |
| R-EVS-27 | In local mode on Community and Pro, every current EVS repo and object, control repos, deposits, gkm's deliveries and the authorization log included, lives only on the network's own devices: with no store indexer each device's island, whose storage only it sees, two islands paired by a safety number the person confirms on both reaching each other's services but never each other's store, else the store indexer's network store, which retires the pairings, which every device reaches end to end with the same protocol, checks and search; the store indexer may be a cloud VM in the person's own GCP or AWS account, or the network's indexer enclave on a volume that outlives its incarnations, a cloud enclave's persistent disk or a provider's once one qualifies; the local store gives URnetwork no policy or membership graph, on Pro as on Community, so there the devices alone enforce access and api and the gates check only that both ends are the network's clients (the owner, 2026-12-22; Q-ACL-12). Count any retained hosted copies separately under §20.7. | owner decisions 816, 817, amended by CO-125 and CO-139 |
| R-EVS-28 | A held store is unbounded unless its device caps it; a device's cache holds 2 GiB by default on phones and browsers and is unbounded on desktops, evicting least-recently-used clean content, never a queued write; all per device, in the app's storage settings | owner decision 816 |
| R-EVS-29 | Away from its holder a device works from its cache and queues its writes, delivering them when the holder is back, conflicts resolving with today's version checks; a quiet sync status, never the bar, counts what waits | owner decision 816 |
| R-EVS-30 | A migration bar in every app whenever a device holds local content outside its network's current store, never for queued writes alone, opens a wizard that shows what moves, asks about each clash (keep both, merge or skip; a singleton merge or skip) and moves resumably, freeing the source only once the destination has verified every object | owner decision 816 |
| R-EVS-31 | At an upgrade to hosted storage the wizard moves local stores into the hosted store. Only in §20.7's uncharged market grace does the following clock apply. Hosted content turns read-only and stays readable while the wizard moves it down, 30 days after a chosen downgrade, warned of 7 days and 1 day ahead, and 90 after a lapsed payment, warned of 30, 7 and 1 days ahead, a lapse's grace still accepting mail deposits up to the storage limit the network had while paying, then is deleted; paying at any point restores everything, the log returning to api, and a site loss keeps the grace. Use QD-1933 for the local Pro transition and the suspension clock alone for storage on credits. | owner decision 816, amended by CO-139 and QD-1898 |
| R-EVS-32 | Deliveries to a Community network go only to an online receiver, senders retrying; nothing waits on URnetwork's servers | owner decision 816 |
| R-EVS-33 | The storage screen says plainly that Community data lives only on the person's devices, and in a phone's encrypted OS backup while that is on and holds the island (owner decision 1122), and which device holds it, and offers an encrypted export restorable through the wizard (11.13.1); a phone's island rides its iCloud or Google backup, sealed objects only, unless switched off; no other automatic backups | owner decision 816 |

### 11.3 What exists today

- **No code** exists for evs or a git server [R:server-platform] §5.10.
- **BlobStore** has an overwriting Put (server/blob.go:674-679), PutIfAbsent as one If-None-Match request (:683-697), whole-object Get, List and SetLifecycle, but "deliberately no Delete", no ranged read and no streamed put (:155-183).
- **MinIO.** The deployed build (§19.3) checks If-Match and If-None-Match under its namespace lock but proceeds when that read loses quorum (minio@v0.0.0-20251015172955-9e49d5e7a648 cmd/erasure-object.go:1261-1279); PR #21653, merged 2025-10-24, fixes it, and owner decision 18's clusters build from the final upstream source (§19.6). MinIO verifies `x-amz-checksum-sha256` before an object exists (cmd/object-handlers.go:1993-2006) and inlines shards of up to 128 KiB in xl.meta (internal/config/storageclass/storage-class.go:278-294). It stores an object as a directory and lists that directory as one object without descending (cmd/metacache-walk.go:239-264). Names are at most 1,024 B (cmd/object-api-utils.go:197-203). xl.meta up to 4 KiB is written O_DSYNC, and larger ones with O_DIRECT and fdatasync (cmd/xl-storage.go:2247-2285). An overwrite also writes the previous xl.meta, inline data included, as a backup until quorum (:2784-2800, :2874-2887). With several pools, a PUT picks its pool by free space even when its key lives in another pool, and checks its precondition only there (cmd/erasure-server-pool.go:637-656; cmd/erasure-object.go:1261-1285). Upstream's DELETE evaluates no precondition (cmd/object-handlers.go:2563-2671; cmd/object-api-options.go:273-318), so an If-Match sent with it is ignored; §19.6's in-house build honors one condition of its own, `x-ur-if-unmodified-ms`, under the key's lock (owner decision 225). A LIST asks a set's online drives and returns a key that half of those asked hold (cmd/metacache-set.go:728-733), so with three of eight drives offline it can leave out a key that five took; the in-house build answers such a LIST 503 (owner decision 226). A cancel stops a PUT on the handling host's own drives before their commit rename (cmd/xl-storage.go:2891-2893) but reaches no drive operation on another host, whose storage RPCs run under context.Background() (cmd/storage-rest-server.go:366, :708; internal/grid/handlers.go:294), and the handler's deferred unlock frees the object's lock while they run on (cmd/erasure-object.go:1269), so a cancelled write can land after a later request on its key, and holding the lock to the 30 s drive timeout would still release a commit stalled after its last check; §19.6's in-house build (D-OPS-20) closes both with its deadline and settle rules.
- **lb.** `client_max_body_size 16m` is global (warp/warpctl/config.go:1301); `streamable_paths` (warp/services/services.go:694-701) get 60 s timeouts and no request buffering (warp/warpctl/config.go:2311-2319).
- **Crypto and clients.** x/crypto v0.54.0 (connect/go.mod:30) has XChaCha20-Poly1305 (chacha20poly1305/xchacha20poly1305.go:24) and no AES-SIV. Clients are reaped after 30+30 idle days (server/model/network_client_model.go:4179, :4199), so the durable signer is §5's `sidecar_id`.

### 11.4 Architecture

```text
git, harnesses        sidecar daemon                                  evs (stateless)             file cluster (§19.6)
 push/fetch ------->  local git server (http, ssh), git-remote-ur     tokens verified offline     metadata clusters (NVMe); a
                      bare repo; sealed mirror of evs objects         head CAS: tip on git refs,  repo lives on the one its
 MCP tools -------->  sync engine --segments, signed pushes, HTTPS--> path-level on file refs --> place/ names: repo/ head/
 apps (head mode) ->  EvsClient  <--PushHint evs:<repo_id> (§6)-----  batches; lazy index folds   log/ pb/ idx/ slot/ hp/ pmap/
                      keys: §10 RK_g -> path, ref, manifest, fek      hints via §6's Redis        pidx/ drops/ gkm/; the first also
                                                                      Redis: hints, leases, push  place/ proj/ projrows/ rev/
                                                                      sequence, head cache        hold/, per-sidecar gkm/
                                                                      usage events -> §20         segment cluster (HDD):
                                                                      write budget, fair share    seg/ pack/ dropscan/
```

evs never parses git, holds no key (I-1) and keeps no Postgres or durable Redis state; Redis carries §6's hints and rebuildable soft state: leases, the push sequence, drop hints, a verified head cache (owner decisions 2, 17, 136). Its one queue, of versionless purges due a minute after their replacement, lives in each process's memory, and evacuation's sweep covers its loss (11.13).

**On Community** (owner decision 816) a holder's storage service stands where evs and its clusters stand: devices reach it end to end over the holder's `evs/store` socket (§9) rather than over HTTPS through the lb, and it keeps the same place names as files on the holder's own disk, its soft state in memory and taskworker's jobs in its own process, keyless as evs is; gkm's routes, api's verifier and sequencer of the authorization log and the hints run there too (11.13.1). Pro without a compute plan is the same (CO-125). Compute plans and Team keep the diagram as drawn.

### 11.5 X2: what the server sees

Owner decision 2 settles X2's residual (Q-EVS-1): the server sees exactly §2.8's evs rows, one per 11.8 family: each ref's token tree, push DAG, pins and per-file changes (token, time, uploader, Padmé-padded size), each client's reads and subscribed prefixes, and which pushes one evs process batched. It never sees names, contents, messages, authors, branch or display names, agent ids or entry sequence numbers, nor links equal content across or within repos (per-repo keys, random nonces, records reused only for renames and merges). It also sees each file version's versioning setting (11.7), which content rides staged inside a push, and when the purge deletes a replaced versionless version's content, about a minute after the replacement commits, staged content with its batch, at most 26 h (11.13); each drop's token-path lineages, listed entry hashes, window, cancel, the deletions its job makes and admins' dry runs (§2.8's evs-12, evs-28); of a git-mode push, its flags and changes, how many of its parts hold no change and the padded size of the history it carried, never its commits, its tips or the other refs it names as sources (11.7, §2.8's evs-4); and, in a team directory, when each sidecar's card and each request's notice change, never their contents (evs-27). Of the search index it sees only shape and fetch times (11.14's server rows), never a query, a match, or which trigrams documents share, and nothing of a remote search (§2.8's connect-5).

**Token leak bound.** A token alone shows only its place in the tree. With the server's help, a key holder can test guessed names created before the path epoch that drops it (11.6), which every drop of a key holder, a member's, a member device's, a compromise and an authorization expiry alike, makes due within 24 h, or, while two source epochs stand, once one drops (11.6's commit row), each landing when a mapper commits (writers alarm an hour past due, not while such an epoch waits), names created meanwhile included, since no due holds a new name (owner decision 585, which reversed owner decisions 229, 414 and 569); the token of a name first sent within 5 s of a cut-over, which can reach the server under the epoch just left (11.6's read row); and guessed branch names for the repo's life, since ref ids stay keyed from RK_1. A new ref starts in the newest path epoch its creator holds (owner decision 232), so no new ref's first names are tokenized under a removed key. Contents stay sealed throughout. A Delegation's reader key counts as dropped only when §10.5's live(d) ends, at one of the drops §10.5 lists. Holders follow files they knew through the map.

**Community (owner decision 816).** No server holds a Community network's storage, so no server sees the rows above for it: its holder's storage service, on one of the person's own devices and keyless (I-1), sees what this subsection says evs sees, as does whoever holds that device's disk, an export of its store or, for a phone's island, its OS backup with Apple or Google (11.13.1), and, where the network's indexer enclave holds the store, a cloud enclave in the person's own account or a provider's once one qualifies, that host sees as much, never plaintext (I-2), while the cloud under a plain cloud indexer sees as much on its disk and, as any VPS's host does, the VM's memory with the indexer's own keys (§2's TB1), the storage screen naming the cloud or provider (11.13.1's enclave and cloud rows; owner decision 817). URnetwork's servers see only sockets' metadata and the wakes: the sockets service holds each holder's live `evs/store` registration, its mark, `network` or `island`, and its store's Genesis hash, which it answers to the network's own clients' listeners list, as it answers which device listens on `smtp/25/mx` (§9.6; 11.13.1's join row; §15.4), and with the relays it sees which of the network's devices dial each holder's `evs/store` socket, a paired device's dials included (11.13.1's pair row), when and for how long, and the relayed bytes and their timing, which bound the sizes moved (§2.8's sock and connect rows), never a route, a token path or a byte of content, since the socket is end to end encrypted; and api's push sender sees each wake a holder asks for a sleeping phone, its device and its content-free `evs:<repo_id>` topic and version (§6.8, §18.7), as for any hint. Api keeps no row naming a store's holder or the network's mail receiver (owner decision 816's answer 23), and holds none of the network's authorization log, policy or membership graph (§7.9, §8.9). A downgrade's hosted copies show what any hosted repo's do until they move or are deleted (11.13.1).

### 11.6 Format: keys, tokens, records, segments

**Keys** are §10.5's `fek`, `manifest`, `drop`, `path` (tokens of path epoch p, from RK_p), `ref` (ref ids and the search index's document keys, from RK_1, since ref ids name every `head/` and `log/` key and a document's key must not change at a rotation) and `index` (the search index's keyed pad, per generation; 11.14).

**Tokens:**

```text
names    name_i is the path component's raw bytes as git stores them, never normalized, so NFC and NFD names are
         distinct paths, as in git
tokens   t_i = HMAC-SHA256(K_path_p, t_{i-1} || name_i)[:16], t_0 = 16 zero bytes, K_path_p = HKDF-SHA256(RK_p, salt
         repo_id, info "UR evs 1.0 path" || u64be(p)); 26 base32 characters in keys; at most 32 components, keeping
         keys within MinIO's 1,024 B; the root is a directory whose token path is empty in every epoch, which a
         change names only for a directory delta and a read names in any epoch with no token (owner decision 231);
         deposit and erasure refs, in every kind, whose writers hold no path key or need none, name entries by
         random 16 B ids under no K_path
ref ids  ref_id = HMAC-SHA256(K_ref, "ref" || ref name bytes)[:16], K_ref = HKDF-SHA256(RK_1, salt repo_id, info
         "UR evs 1.0 ref" || u64be(1)), so any reader derives head/<repo>/<ref> for `main`; a ref's name bytes are
         <b> for refs/heads/<b>, the whole refs/tags/<t> for a tag, and the bare name for every other ref (main,
         ur/<sidecar_id>/…, <sidecar_id> as Id.String() there, record streams' included (owner decision 406),
         ur/index, ur/lfs, cards), as sealed_ref_name holds them, so a reader maps a listed ref
         back, the local tier refusing a branch whose short name starts with refs/; deposit refs: the first 16 B of
         SHA-256(repo_id || sidecar_id); the erasure ref: the first 16 B of SHA-256("UR evs 1.0 erasure" ||
         repo_id), so no writer squats its name, evs refusing any other ref kind at that id and an erasure ref
         kind at any other (409 REF_MODE)
leaks    K_path is per repo, so one path has one token on every ref of a repo in one epoch (overlays need this);
         ref ids stay keyed from RK_1, so a removed holder can test guessed branch names for the repo's life
         (11.5, §2.8's evs-2)
```

**Path epochs (owner decision 2 item 9)** are named by the generation p that derives K_path. A ref starts in the epoch its first push names (owner decision 232): a ref that is no overlay in the newest generation at or below the push's that its creator holds whose GenRotate cause is REMOVE, else 1, so no new ref's first names are tokenized under a removed key; an overlay in its base ref's current epoch, so overlay and base share token paths; deposit and erasure refs in 1 for life (below). On a ref with no head, 5e accepts any p with 1 <= p <= the push's generation, which the new head takes as its current epoch with no sources and no due below p (11.8):

```text
due      the first commit whose generation pin crosses a REMOVE generation (§10.5: it covers a shrink, an
         authorization expiry or a compromise retirement, §7.9; a reap of an agent its live Delegation covers is
         none) records it in head.path_epoch.due with due_by_ms 24 h after that commit, a due already recorded
         keeping its earlier due_by_ms and taking the newer generation; every due is batched, whatever drop or
         expiry it covers, a member's or a member device's removal and a compromise retirement included (owner
         decision 585, which reversed owner decisions 229, 414 and 569): nothing classes a crossing, no due holds a
         creation or a new name, in the push that crosses it or after, a refusal records no due, and
         due_blocks_creation stays in the format unused, evs writing it false and every reader reading past it;
         until the epoch lands, a removed holder can test the names created meanwhile under the current epoch
         (11.5), and read none: a push seals each name it adds under its own generation (11.7), which that holder
         never gets (owner decision 1657); so the block (below) is the only creation refusal a due brings; writers alarm 1 h past
         due_by_ms, a REMOVE generation no head has recorded falling due, for a device that holds it, 24 h after it
         first held it, but not while the commit row defers the epoch, which §19.8 reports, nor within 1 h of that
         deferral's end
random   deposit and erasure refs name entries by random ids (tokens, above): evs records no due on them, sets
         no block, refuses a PATH_EPOCH there (409 REF_MODE) and keeps them at path epoch 1 for life, so
         depositors and CONSUME pushes declare 1
map      the writer that rotates, or any writer holding every name of the ref (a full-sync device, or a mobile mirror
         of under 100,000 names), wrapped agents included (owner decision 114), uploads Signed EvsPathMap parts, each
         by POST .../path-epoch with EvsPathMapRequest {path_map_sha256 1, part 2} (owner decision 408), for
         the newest generation p_new to pmap/<repo>/<ref>/<p_new>/<path_map_sha256>/<k>/_: the root's move first, an
         empty path in each epoch and no sealed name (owner decision 231), then per live path its token path in
         p_new, in the current epoch and in each listed source at or above the epoch its standing creation
         committed in, or its row's (the server was shown its token there; a source below it never held the
         path), and its name re-sealed for the new parent and child tokens, moves ascending by new token path
         within and across parts; the map binds its source head (map_source_version, map_source_chain), any version
         at or below the head (commit, below); keys name the map, and a mapper keeps its built parts and a job
         record on disk, resuming an interrupted upload from them, so no nonce is drawn twice, each part's POST
         streaming its body from disk as a segment PUT does, at most MapUploadCount at once, a phone's parts closing
         at 1 MiB, since signing a part holds it about twice, and uploading 2 at once (11.11; owner decision 815),
         and builds a fresh
         map only when its PATH_EPOCH answers 409 MAP_SOURCE or its oldest part passes 20 h, under the 24 h evs
         takes (DESIGN-DETAILS.md section 9); once p or a newer epoch commits, taskworker deletes p's
         uncommitted maps, and the nightly pass deletes a map above the head's epoch once 11.13's horizon has passed
         its oldest part's LastModified + 24 h + 2 min, each part by a DELETE naming its LastModified (owner decision
         203)
tail     paths that versions after the map's source create, through the PATH_EPOCH push's base, get moves like
         the map's, removed ones included, which the mapper builds from those pushes, their sources naming the
         current epoch alone: the PATH_EPOCH push carries them in its payload under path_tail_sha256, and evs checks
         every token path the window's versions after the source create (base_entry_version 0) against them, else
         409 naming the paths; creations between an older source and the window are the mapper's to cover, which
         the copy's end LIST and replaying readers catch (owner decision 228); so a creation costs the mapper a
         longer tail, never a fresh map, and a tail past one part goes in parts (11.8), whose seal and no part is held
         to the creations; a reader opens each sealed name and record of an unfolded version with the
         keys of the generation its own statement names, never the epoch's or a tail move's p_new, so a creation of
         a newer generation that a tail carried reads through its source before the copy runs, and every
         committed version stays readable across any cut-over (owner decision 381)
block    10 min past due_by_ms, a mapper may stop creation for at most 2 min, at most once each 10 min: POST
         .../path-epoch/block, an EvsPathEpochBlockRequest {ref_id 1, ms 2 <= 120,000} (owner decision 408), sets
         head.path_epoch.block_until_ms by one head CAS that raises only the fence (11.8); until it passes, a push
         creating a path gets 412 PATH_EPOCH_DUE after a fence (11.8's refuse row), which writers wait out, so the
         mapper's tail stops growing and its epoch commits on a ref with steady creation; it is the one creation
         refusal a due brings and 412 PATH_EPOCH_DUE's one use (owner decision 585); evs refuses a block while two
         sources stand, since the commit row defers the epoch
commit   a PATH_EPOCH push (file and git mode alike; it carries no git commit, and in git mode it takes TIP like
         every push, its mapper re-signing on a newer head or, on a busy ref, first taking the seal lease) commits
         if its map's parts exist, each under 24 h old, path_map_sha256 matches, its source is a version at or
         below the head whose statement and chain evs reads from the window or that version's log page (one cached
         GET of at most 70 KiB) and which declares the head's current epoch, so no PATH_EPOCH lies between (owner
         decision 228), else 409 MAP_SOURCE, its tail covers every creation the window holds after that version,
         and its own process's fold left nothing unfolded (11.7 (4)); the head then makes p_new current, lists the
         old current epoch first among the sources and clears due and the block; every due being batched, an epoch
         waits, 412 EPOCH_SOURCES_FULL, while two sources stand, with no block and no map built meanwhile, covering
         every removal and expiry due when it lands, so a head lists two sources at most, though the format holds
         three (owner decision 585); pushes declaring an older epoch get 412 PATH_EPOCH, part and seal checks
         included, and re-tokenize (read, below)
copy     one taskworker job per ref, for the newest map and its tail only, as P2 work (11.13), in a repo that is active or
         deleted, or while a replay still brings it (11.13.1's epochs row), first hashing the
         map's parts against the head's map_sha256 and checking their order, moving nothing and alarming on a
         mismatch (owner decision 230), then running the moves in descending token-path order, so a directory moves
         after its children and the root last (owner decision 231): each move reads the entry from the
         newest source holding it, keeps its folded versions and drop mark (11.7), rewrites a directory's name table
         from its children's moves, matching each row in that row's own epoch, PUTs the new entry (If-None-Match,
         carried) and deletes
         every source copy; on 412 a file, or a removed or fresh entry (11.7), is done, its source copies deleted
         (a source marker's carried ids first put in an orphan marker, 11.7's orphan row)
         unmoved, and a carried directory's carried rows are translated and the entry PUT If-Match, read again on
         412; after each PUT it HEADs the path's prefixes in the current epoch and, finding one removed or fresh,
         turns what it put into a marker (If-Match on that PUT's ETag, 11.7; on 412 the newer entry stands); at most
         50 operations a second per repo, 150 while two or more sources stand, and 250 in all on the repo's metadata
         cluster, its taskworker processes together through {nvb_<set>} (each cluster's copies spend that cluster's
         P2 budget, 11.13), up to 1,000 while A1 left a quarter of T unspent over the last minute; jobs whose ref
         holds the most sources run first, then the one with the oldest source; each job reports the moves it has
         left, §19.8's copy liability; it rereads the head at least every 5 s (11.7's stale rule) and stops when a
         newer map supersedes its own; at the end it LISTs
         idx/<repo>/<ref>/<p_i>/ for each source, deletes the markers there unmoved, alarms on any other entry or
         carried row the map missed and keeps that source listed; when every source is empty, a fence write drops the
         sources (11.8), and 11.7 collects the current epoch's markers; one a fold left racing a move reads as absent
read     a client keeps, per path, the lowest epoch in which it holds evidence the server was shown the path's
         token (its floor): a verified version, removal or row naming it there, a request of its own that evs
         answered, or the push a verified version names as its predecessor; it sends the path's token path in the
         current epoch, in each listed source at or above the floor, and in any other epoch at or above it whose
         statements it needs proofs under, at most 8 (11.9's request row); a path with no floor is a new name: its
         token goes only under the current epoch, on a head verified within 5 s, never in a read while sources
         stand, and no due holds it (owner decision 585); such a name is looked up through its parent's table, from
         the root, which has no token; while sources stand, evs also HEADs in the same round a path's prefixes'
         current entries, whose state (11.7) rides in object metadata, each settled by 11.7's rule: under a removed
         prefix the path is absent, and under a fresh one too unless its own current entry is fresh; else evs uses
         the current entry, else the newest source's, and if every GET of the path returned 404 it GETs the current
         one again, since a fold and the copy PUT it before deleting a source copy; the reply names the epoch that
         served (entry_epoch); changes name their source paths by the floor (the payload's source paths), and a
         delta removing a child lists its token in the current epoch and each such source, so a fold drops a carried
         row too, and the server sees no source-epoch token of a name created since the cut-over but one first sent
         within 5 s of it (11.5); a push refused 412 PATH_EPOCH makes its epoch the floor of every path it named and
         is re-tokenized on the new head with every sealed byte, receipt and slot id kept (object key, below);
         readers check a carried row under its epoch's tokens and AAD, an untagged row under the serving epoch's,
         and every statement under the path's token in that statement's own epoch (DESIGN-DETAILS.md section 9)
leases   the PATH_EPOCH hint reaches every lease holder of the ref, which re-creates its leases in p_new; a
         holder that missed it does so at its next resync, and a lease on every ref with no prefix names no
         token and matches in any epoch (11.10; owner decision 409)
costs    a 1M-file ref moves in about 17 h at 50 operations a second (3 per entry), about 6 h at 150, and one
         cluster's copies together move at most 7.2M entries a day at 250, so §19.9 plans each cluster's copy load as
         the live entries of its rotating refs times their epochs a day, under half of that; while sources stand, a
         read takes a HEAD per prefix and, for an unmoved path, a GET per listed source, in the same round
```

**Removal: tokens first, content later (owner decisions 2, 64).** Tokens re-key server-side at the path epoch, which every removal makes due within 24 h: the server sees them, a removed key holder could keep testing them, and the copy moves no content. Until the epoch lands, new names on every ref are tokenized under the current epoch, which the removed holder can test, since no due holds a creation (owner decision 585), and sealed under the generation of the push that adds them, so that with every byte of the store it reads none of them (owner decision 1657); a new ref starts in the newest epoch its creator holds (owner decision 232), so no new ref's first names are tokenized under a removed key. Content rewraps lazily: the removed reader already holds every version it could decrypt, so a file's first write checkpoints it under the new generation (11.7 (4)), or `ur evs rekey` does; moved entries keep their bodies under their old generation, which the ladder opens for current readers.

**Nonces.** Every AEAD is XChaCha20-Poly1305 with random 192-bit nonces, so writers share no counter, wasm needs no lookup tables (§10.4), and nothing is encrypted deterministically.

```text
record          header sealed under manifest (160 B): record id, kind, key ref, body length, base record id, result
                git oid (32 B with its oid_kind, SHA-1 alone in v0, owner decision 249), nonce prefix. Body: 64 KiB
                STREAM frames under its object key, nonce = 19 B prefix || 32-bit counter || final flag, as in age
                (https://github.com/C2SP/C2SP/blob/main/age.md). AAD = repo_id || file_id || record id || generation
                || frame index. The header is sealed under manifest, or on a deposit ref under K_dep (Bytes,
                below). evs checks nothing. The writer and the reader each hold one frame: a writer seals a body
                as it streams from its content's Blob (in memory while its operation's budget lasts, past it in
                the sealed store's scratch chunks; 11.15), reading only an inline chain (at most 16 KiB padded)
                whole, and a reader opens one frame at a time (owner decisions 814, 815).
segment         immutable, <= 8 MiB: 32 B public header {URvs, format 1, flags, repo_id, generation}, records,
                random padding to Padme(length); id = SHA-256 of all bytes. evs checks id, size, repo, generation.
                A kind-5 segment's header is format 2's, 48 B, adding the push_id that introduces it, which evs
                checks against the uploading or staging push, so no other push adopts its bytes (11.7). A writer
                builds it into a Blob and uploads it from there, a re-seed from the mirror, never reading it
                whole into memory (11.8's step 2, 11.13's uploads; owner decisions 814, 815).
object key      random 32 B, wrapped under fek_g. General repos: one per segment or inline chain, in its sealed
                header, which is owner decision 61's slot per segment, erased with the repo. Group inboxes: one
                per message, in a deletable slot/ object (§15.7). Record-class repos: one per entry or chain, in
                a deletable slot/ object; in group inboxes and record-class repos, one per versionless path, in a
                slot only that path's versions name (11.7). Deposits: one per deposit, HPKE to the drop key, in a
                slot/ object CONSUME deletes. Slot ids are 16 random bytes drawn per statement: a push rebuilt
                after a refusal draws new ones, and a retry of the same statement keeps them (11.8); a retoken,
                which sends a statement refused 412 PATH_EPOCH again in the new epoch with its sealed bytes kept
                (the PATH_EPOCH row), keeps them too, and evs gives it the object by a takeover (11.8's step 6). A
                slot object carries the statement that created it as its origin, in object metadata, and is that
                statement's for as long as it stands (owner decision 399; DESIGN-DETAILS.md section 14)
statements      §6 Signed by the §5 identity key only: EvsPush (purpose evs-push; a DROP by a repo admin, in an
                owner-bound repo only by a consented, not-read-only device of its owner, 11.7), EvsPathMap
                (evs-path-epoch, by a writer), EvsImport (evs-import, by a repo admin; 11.11, owner decision 241: one
                push's imported commits, tip_oid that push's new tip, oid_list_sha256 the SHA-256 over its
                carried commit oids in carried order, count their number), EvsReseed (evs-reseed, by a repo
                admin; 11.13)
kinds           EvsLocator.kind 1 (segment) and 2 (inline) ship in format 1, which also reserves kind 5 (versionless
                segment), EvsEntryVersion.versioning (14; owner decision 167 needs no field 15), EvsLocator.staged
                (6), the kind-5 segment header (above), EvsUploadReceipt.versionless (8), batch format 2 (11.8),
                EvsPush flag 256 (DROP) and field 33 (drop_sha256; owner decision 173), flag 512 (CUT) and field 34
                (index_epoch; 11.8, 11.12), flag 1024 (COMPLETION, a completion ERASE, 11.12; owner decision 658),
                the read reply's per-path states drop_pending and dropped (11.9);
                format-1 code refuses each in use as FORMAT_UNSUPPORTED {needs_format: 2} (owner decision 163), never
                as a fork, tampering or a missing segment, and ignores window bits 4 and 5, a head's index_epoch
                (EvsHead's 24, which format-1 writes carry, and EvsHeadSummary's 15; owner decision 235), and from M3
                sets and honors the push provenance's tainted bit (Records; owner decision 245); it verifies §7.9's
                VersioningRules and §8.8's RepoVersioning by signature and chain, folds the head holding the first
                and the lock of the second, and applies nothing from either, so no device stalls or forks (D-PHASE-9;
                §7.9, §8.8); repo/'s kind directory is known from M2, since the team directory runs on format-1
                streams from M6 (11.12; owner decision 171); format-1 clients refuse to write the .ur-index/
                directory on file-mode refs and the ur/index and ur/lfs refs (11.14); format 2 (v1) gives them
                meaning (11.7); kinds 3 (push-payload range) and 4 (pack range) stay reserved and refused, so either
                can ship with a format version that readers learn before writers use it
format          a repo's format is repo/'s object format: 2 from its creation in every store, hosted, a person's
                own or an enclave's (owner decision 1583), and no gate, setting or switch stands before it; a repo
                of before that, at 1, is raised at its first push that carries a format-2 value, by an If-Match on
                repo/ before its step 7 (11.8), a raise whose push then fails stands, nothing lowers it, and
                GET .../refs returns it; format-1 data is valid format 2, so
                nothing is rewritten; a reader below format 2 says the repo needs an update and refuses its format-2
                values, reading every other file; format-1 evs, as after a rollback, which is a configuration of a
                real binary, EvsSettings.InstanceFormat 1 in evs's and taskworker's block config (default 2 from
                M10's release; §19.10; owner decision 412), serves a format-2 repo's stored bytes, refuses its
                pushes (503) and purges nothing
```

**Records** are `checkpoint`, `diff` (a git pack delta against the file's previous version, https://git-scm.com/docs/gitformat-pack) or `chunk`. Trees are not stored: directory names and each child's sealed {mode, oid} rebuild them exactly, except an imported tree that does not, which travels as its bytes beside the commit that brought it (`EvsSealedCommit.trees`), the tree builder using them once git's reading of them equals the entries it built; an imported commit travels as its bytes, and only a sidecar's new commits meet the strict codec, so owner decision 81's committer rule stays as strict as it is (owner decision 236). Commits travel sealed in push records with provenance (§5.5's `agent_id`; agent-subkey signatures from v1, each with its `AgentCert`, which rides in the push's sealed metadata under the push's double signature and whose sidecar a reader checks is the pusher before the subkey's signature, an absent certificate reading `agent_asserted`; from M3, format 1 included, the writing run's `tainted` bit, so §16.6 and the search index mark files from a tainted run: a version so marked reads `trust: untrusted` and reading it taints the run first, while a push bound to no run, a person's own `git push` included, carries none; owner decision 245; beside it a `limited_use` bit, for a push bound to a run carrying DESIGN-COMPUTE.md §25.10's mark, which a reader takes into its run as it takes the tainted bit, and §11.14's index rows carry the mark as that section gives it, each with its code (owner decision 768). A file's random 16-B `file_id`, sealed in its entry, lets a rename keep its chain and stops evs swapping chains between files. From format 2 the sealed metadata also carries `index_none`, under sealed_metadata_sha256, on a push that changes no document (11.14's coverage row); nothing server-visible changes.

```proto
message EvsPush {                       // sidecar/protocol/evs.proto, inside §6 Signed, purpose evs-push; <= 5 KiB signed (owner decision 821)
  bytes repo_id = 1; bytes ref_id = 2; uint32 ref_kind = 3; bytes owner_sidecar_id = 4;
  bytes push_id = 5;                    // 16 random bytes; names this statement only (11.8)
  uint64 base_version = 6; bytes base_chain = 7;        // the head it read: v and C_v
  repeated EvsChange changes = 8;       // every change, while the signed statement stays within its bound
  bytes sealed_metadata_sha256 = 9;     // commits, messages, provenance, EvsImport
  uint64 generation = 10; uint64 path_epoch = 11;
  AuthPin auth = 12;                    // the authorization pin (n, A_n), §7.9
  bytes signer_sidecar_id = 13; bytes client_id = 14; int64 time_ms = 15;
  uint32 flags = 16;                    // 1 FORCE, 2 DELETE, 4 BASE, 8 IMMUTABLE, 16 CONSUME, 32 PATH_EPOCH,
                                        // 64 ERASE, 128 CLOSURE (an erasure's re-checkpoint, 11.12), 256 DROP
                                        // (a drop-history action or its cancel, 11.7; format 2), 512 CUT (an
                                        // erasure's index cut, 11.12; format 2), 1024 COMPLETION (with ERASE
                                        // alone: a completion ERASE, 11.12; format 2; owner decision 658),
                                        // 2048 EXACT_HEAD (file mode, formats 1 and 2, same base version and
                                        // chain at commit, 11.8)
  bytes path_map_sha256 = 17;           // PATH_EPOCH: SHA-256 over the epoch's EvsPathMap parts, in order
  uint32 part_count = 18;               // 0 for a one-part push, else 2 to 1,024
  bytes parts_sha256 = 19;              // SHA-256 over the parts' SHA-256s in part order (the list is in the payload)
  uint32 ref_mode = 20;                 // 1 git, 2 file (11.7)
  reserved 21;                          // the pin's chain lives in auth (12)
  bytes group_id = 22; bytes generation_commitment = 23;     // the generation pin with generation: {group, g, C_g}
  bytes changes_root = 24; uint32 change_count = 25;         // when changes are not inline: the root over all of them
  repeated EvsTokenPath changed_prefixes = 26;               // then: token paths, <= 512 B in all, covering every change
  bytes new_objects_sha256 = 27;        // segments (id, padded size, upload day) and slots (id) it introduces
  uint64 map_source_version = 28; bytes map_source_chain = 29;  // PATH_EPOCH: the head the map covers (11.6)
  bytes erased_sha256 = 30;             // ERASE, CLOSURE: SHA-256 of its payload's (slot id, key index) list (11.12)
  bytes path_tail_sha256 = 31;          // PATH_EPOCH: SHA-256 of the tail's moves in its payload (11.6), or empty
  bytes source_paths_sha256 = 32;       // while sources stand: SHA-256 of the payload's source paths (11.6), or empty
  bytes drop_sha256 = 33;               // DROP: SHA-256 of the payload's EvsDropHistory; else empty (format 2)
  uint64 index_epoch = 34;              // a CUT, or a push other than a CLOSURE creating or replacing an index
                                        // file: the head's index_epoch it was built at, the ref's erasure set at
                                        // that epoch applied (11.8's 5d, 11.14); else 0 (format 2)
  uint64 consumed_through = 35;         // CONSUME: the highest version of this deposit ref at or below which its
                                        // ingester's read left no unconsumed deposit; else 0 (11.12's deposits)
}
message EvsTokenPath { repeated bytes token = 1; }            // 16 B per component
message EvsChange {
  repeated bytes token_path = 1;        // 16 B per component, in the push's path epoch
  uint64 base_entry_version = 2;        // 0 creates; the path-level CAS condition (directories merge, 11.7)
  bytes entry_sha256 = 3;               // SHA-256 of the new EvsEntryVersion; empty deletes
}
message EvsPushPart {                   // unsigned; parts_sha256 binds it
  bytes push_id = 1; uint32 part = 2;
  repeated EvsChange changes = 3;       // at most 1,024 entry writes; a path appears in one part only
  repeated bytes entry_versions = 4;    // EvsEntryVersion bytes, as each change's entry_sha256 names
  repeated bytes inline_records = 5;    // empty in format 1: an inline record rides its entry version (Bytes)
  bytes sealed_metadata = 6;            // a slice; sealed_metadata_sha256 covers the slices in order
  bytes changes_root = 7;               // root over this part's changes; the statement's root is over these roots
  bytes sections = 8;                   // its slice of each payload section past fields 3-6, framed as a payload
                                        // is; joined in part order, the slices are a one-part push's (Bytes, below)
}
message EvsEntryVersion {               // what entry_sha256 hashes; in the push record, and folded into idx/
  uint64 version = 1;                   // base_entry_version + 1; a creation's max(the push's effective base
                                        // version, an overlay's chain included, a standing removal's) + 1, so it
                                        // never restarts (11.7)
  bytes push_id = 2; uint64 base_version = 3;            // the push that wrote it and the head it read
  bytes prev_push_id = 4; uint64 prev_commit_version = 5; // the version it replaces, for history walks
  int64 time_ms = 6; uint32 kind = 7; uint64 padded_size = 8;
  bytes sealed_fields = 9;              // file: {file_id, mode, git oid, size}, plus content_sha256 (the
                                        // plaintext's SHA-256) for a versionless file; directory: none
  repeated EvsLocator chain = 10;       // file: at most N+1 records
  repeated bytes slot_ids = 11;
  EvsNameTable names = 12;              // directory: a push's delta; in idx/, a fold's table (11.7)
  uint32 layout = 13;                   // directory: 0 single; other values reserved and refused
  uint32 versioning = 14;               // file: 0 every version kept, 1 versionless, 2 a versionless file of the
                                        // search index (11.7); directory: 0; format 1 refuses any value but 0
}
message EvsNameTable { repeated EvsName names = 1; repeated bytes removed_tokens = 2; }  // a fold's table removes none
message EvsName {                       // sealed as 11.7's name row
  bytes token = 1; uint32 kind = 2; bytes sealed_name = 3;
  uint64 epoch = 4;                     // 0, or the source epoch whose token and AAD a carried row keeps (11.6)
  uint64 generation = 5;                // 0: the row's epoch; else the generation, above it, that seals its name
}
message EvsLocator {
  uint32 kind = 1;                      // 1 segment, 2 inline, 5 versionless segment (format 2, 11.7); 3
                                        // (push-payload range) and 4 (pack range) reserved
  bytes id = 2;                         // kinds 1 and 5: segment_id, at seg/<repo>/<id> (kind 1 also through
                                        // spidx/, 11.13)
  uint32 offset = 3; uint32 length = 4; bytes inline = 5;
  bool staged = 6;                      // kind 5: the segment rides in this version's push (11.7); format 1
                                        // refuses true
}
message EvsPathMap {                    // purpose evs-path-epoch; at most 8 MiB per part
  bytes repo_id = 1; bytes ref_id = 2; uint64 path_epoch = 3; uint32 part = 4; uint32 parts = 5;
  repeated EvsPathMove moves = 6;
  uint64 source_version = 7; bytes source_chain = 8;    // the head whose paths the map covers
}
message EvsPathMove {
  repeated bytes new_token_path = 1;
  repeated EvsSourcePath sources = 2;   // the path in the current epoch and in each listed source
  bytes sealed_name = 3;                // re-sealed under AAD with the new parent and child tokens
}
message EvsSourcePath { uint64 epoch = 1; repeated bytes token_path = 2; }
message EvsImport {                     // purpose evs-import, in one push's sealed metadata, over that push's
                                        // own imported commits: tip_oid its new tip, oid_list_sha256 over
                                        // their oids in carried order, count their number (owner decision 241)
  bytes repo_id = 1; bytes ref_id = 2; bytes tip_oid = 3; bytes oid_list_sha256 = 4; uint32 count = 5;
}
message EvsReseed {                     // §6 Signed, purpose evs-reseed, by a repo admin (§8.8); §19.10
  bytes repo_id = 1; bytes ref_id = 2;
  uint64 version = 3; bytes chain = 4;  // the re-seeded head: v and C_v
  bytes incident_id = 5;                // the recovery's identity (§19.10); an import's, its migration's id
  EvsReseedImport import = 6;           // an import's alone (11.13.1's older row), over the whole repo: ref_id, version
                                        // and chain are then empty, and no ref's head is re-seeded by it
}
message EvsReseedImport {               // what an export brought into a store with a log of its own held of the repo,
                                        // by the import's driver, a repo admin there: a reader whose pin lies past it
                                        // takes the older history as a loss, once (11.13.1's older row)
  bytes source_genesis_sha256 = 1;      // SHA-256 of the Signed Genesis of the store the export was taken from
  int64 export_time_ms = 2;             // when the export read every ref's head
  uint64 ref_count = 3;                 // the refs the export held a version of
  bytes refs_sha256 = 4;                // SHA-256 over EvsImported.refs
  AuthPin auth = 5;                     // the destination log pin at which the driver signs as a repo admin
}
message EvsMoved {                      // §6 Signed, purpose evs-moved, by a repo admin in the destination
                                        // (§8.8): a merged repo's boundary (11.13.1; owner decision 816)
  bytes repo_id = 1; bytes ref_id = 2;
  uint64 version = 3; bytes chain = 4;  // the moved head: v and C_v as the source held them
  bytes migration_id = 5;               // the migration's identity, 16 random bytes
  bytes source_genesis_sha256 = 6;      // SHA-256 of the source store's Signed Genesis
  AuthPin auth = 7;                     // the destination log pin at which the driver signs as a repo admin
  EvsMerkleProof refs_proof = 8;        // from this ref's leaf to the root over the repo's moved refs, which the log's
                                        // merge entry names (HostedMergeRepo.refs_sha256); its leaf stays empty, since a
                                        // reader hashes the fields above. Absent where no entry names the repo
}
message EvsDropHistory {                // a DROP push's payload body (format 2; 11.7)
  bytes drop_id = 1;                    // 16 random bytes drawn per statement; a retry of the statement keeps it
  uint32 action = 2;                    // 1 drop, 2 cancel
  bytes cancels_drop_id = 3;            // cancel: the drop it ends, committed on this ref
  uint64 cancels_version = 4;           // cancel: that drop's ref version
  int64 not_before_ms = 5;              // drop: time_ms + 604,800,000 (7 days), or time_ms with now (owner
                                        // decision 183)
  repeated EvsDropPath paths = 6;       // drop: 1 to 1,024 lineages, sorted by their newest token path's bytes;
                                        // the body at most 256 KiB as bytes (owner decision 396)
  bytes preview_id = 7;                 // drop: the dry run its signer confirmed (11.13), or empty
}
message EvsDropPath {                   // one lineage: one path name on this ref, as far as evs can follow it
  repeated EvsSourcePath lineage = 1;   // its token path per path epoch, newest first; each older entry a source of
                                        // the next in that epoch's committed map or PATH_EPOCH tail (11.6)
  repeated uint32 map_parts = 2;        // per older entry, the map part (1 to parts) holding its move; 0 the tail
  uint64 through_version = 3;           // the path version that stays; every listed version is older
  uint32 boundary = 4;                  // 1 written: this push writes through_version, the head's content again;
                                        // 2 removed: through_version is the path's standing removal
  uint32 count = 5;                     // listed versions, 1 to 1,048,576, and at most that many over all of a
                                        // DROP's paths (owner decision 396)
  bytes listed_sha256 = 6;              // SHA-256 over the listed entry_sha256 values, ascending, which follow the
                                        // body in the payload, spread over the push's parts past one part's 1 MiB;
                                        // a check of the signer's enumeration, which the job's resolve and a
                                        // replaying reader recompute and no reader is sent (owner decision 396)
}
message EvsUploadReceipt {              // unsigned; evs MACs it (11.13), the push carries it back
  bytes repo_id = 1; bytes segment_id = 2; uint64 padded_size = 3; int64 upload_ms = 4;
  bytes uploader_sidecar_id = 5; uint32 key_id = 6; bytes mac = 7;  // HMAC-SHA256 over fields 1-6 and 8, first 16 B
  bool versionless = 8;                 // the segment's header is a kind-5 header naming the receipt's push
                                        // (11.7); format 1 issues false
}
message EvsPlace {                      // where a batch record's bytes are (11.8); assigned by evs, 20 B packed
  uint32 minute = 1; uint32 instance = 2; uint32 seq = 3; uint32 offset = 4; uint32 length = 5;
}
```

```text
size     a signed statement is at most 4,334 B, 1 KiB grown by what the double signature adds (owner decision 821),
         so log pages hold statements; big change lists move to the payload under changes_root
payload  in the push's batch record for a one-part push, else spread over its parts and its seal: entry versions,
         sealed metadata, inline records, the change list when not inline, the part hashes, the new-objects list
         (segment id, padded size and the UTC day of its upload, from its receipt, or a staged mark for a staged
         segment, whose bytes follow the payload outside every payload hash, 11.7; slot ids), new slot bodies
         (section 7, covered by no hash, which evs writes to slot/ at step 6 and empties from the record it stores,
         as idx/ elides inline records, so the slot object is the one stored copy of each key and an ERASE leaves
         an erased key nowhere a reader can fetch; a push in parts carries them whole in its seal request and in
         none of its parts, within a format setting, a part's 1 MiB by default; owner decision 400), the
         erased list, a DROP's EvsDropHistory, whole in part 1, and then its sorted lists, across the push's parts
         when large in each part's sections field, in parts that hold no change once the changes end (slices,
         below; 11.7, 11.8's parts row), a PATH_EPOCH's tail moves, the source paths (per change, an EvsSourcePath
         for each listed source that may hold it, 11.6's read rule, in change order), the reuse list of committed
         versions whose segments a new version cites ((ref, token path, entry version), 11.8) and, per entry
         version, its Merkle proof to changes_root (empty when inline)
checks   at push time evs checks that each entry version hashes to its change's entry_sha256, that the change list
         matches changes_root, is sorted (merkle, below) and changed_prefixes cover it, that the payload lists
         match new_objects_sha256, parts_sha256, erased_sha256, path_tail_sha256, source_paths_sha256 and
         drop_sha256, each drop list its listed_sha256 and count, sorted and unrepeated (409 DROP_LIST), a DROP's
         body within 256 KiB and its counts within 1,048,576 in all (owner decision 396), that each staged segment
         hashes to its id and names this push in its header, and that versionless versions keep 11.7's rules (409
         VERSIONING); a statement over its bound (size, above) is refused
merkle   RFC 9162 hashing: leaf SHA-256(0x00 || bytes), node SHA-256(0x01 || left || right); changes sort by
         their token paths' bytes, each part a contiguous run in part order, so inclusion proofs of two adjacent
         leaves show that no path between them changed (11.9); every proof is repeated, part level last, the leaf
         in its part and then the part in the statement's root, so a change in a push in parts proves as one in a
         one-part push (owner decision 378); the root covers only the parts that hold a change, so a changeless
         part joins no level of it and absence proofs name changed parts only, and a statement in parts may state
         no change at all, change_count 0 and changes_root RFC 9162's empty tree (SHA-256 of the empty string),
         with no changed_prefixes and every part changeless, as a git-mode push whose net change is empty but whose
         commits and history blobs pass one part does (owner decision 376)
```

**Bytes.** protocol/EVS-FORMAT.md writes format 1's bytes out in full, pinned by testdata/evs/ vectors, for M2's entry review; the rows below fix what it rests on:

```text
integers  big-endian throughout
enums     ref_kind 1 shared, 2 owned, 3 deposit, 4 erasure; EvsEntryVersion.kind and EvsName.kind 1 file, 2
          directory; a record's kind 1 checkpoint, 2 diff, 3 chunk; a batch record's type 1 push, 2 part, 3 seal,
          4 reseed; repo/'s kind acl.proto's RepoKind, general 1 to secret 9, and its state 1 keying, 2 active, 3
          deleted, 4 shredding, 5 shredded, a migration's 6 arriving, 7 moving and 8 moved (11.12's Migration;
          QD-1580), a merge's hidden copy 9 merge arriving and 10 merge sealed (QD-1555) and a whole arrival's 11
          whole arriving and 12 whole sealed (11.13.1's boundary row); a moved repo's destination mode
          EvsStoreMode 1 hosted, 2 network, 3 island, and its frees EvsMovedFrees none until they delete its history, 1
          begun, 2 done
codes     EvsRefusal.code is an EvsRefusalCode, each with a fixed status: 1 SCOPE 403, 2 TIME_STALE 409, 3
          REPO_KEYING 409, 4 REPO_DELETED 409, 5 QUOTA_PAYMENT 402, 6 QUOTA_LIMIT 403, 7 CLUSTER_FULL 507, 8
          GATE_CLOSED 412, 9 INDEX_EPOCH 409, 10 MAP_PARTS 409, 11 EPOCH_SOURCES_FULL 412, 12 PATH_EPOCH_DUE 412, 13
          DIRECTORY_FULL 409, 14 SEGMENT_GONE 409, 15 VERSIONING 409, 16 SLOT_UNKNOWN 409, 17 SLOT_STALE 409, 18
          NOTHING_TO_ERASE 409, 19 DROPPED 409, 20 DROP_PATH 409, 21 DROP_CONSENT 409, 22 DROP_STATE 409, 23
          DROP_BOUNDARY 409, 24 DROP_LIST 409, 25 FORMAT_UNSUPPORTED 409, the rest as EVS-FORMAT.md numbers them,
          final 76 REPO_PLACED 409 and 137 UNAUTHENTICATED 401 among them (owner decision 411), with 11.12's
          Migration's 77 MOVED 409, final, the source's tombstone for good, and 138 MOVING 409, which refuses
          nothing, so the write queue's same statement, sent on after an abort, is judged anew (QD-1714), so every
          answer but a 200 carries a code;
          QUOTA_LIMIT is 403 and never 429, since a 429 refuses nothing (11.8)
objects   proto3: EvsRepoObject {repo_id 1, kind 2, owner_member_id 3, state 4, state_ms 5, state_signer 6,
          deletion_id 7, format 8, sealed_name 9, network_id 10, migration_id 11, moved_to 12 (11.12's
          Migration; QD-1580), and 11.13.1's cross-log and whole-move fields: migration_source_genesis 13, the
          source Genesis's SHA-256, in the two cross-log arrival states alone; migration_witness_update 14, a
          staged witness replacement's ref id, SHA-256 and prior ETag; moved_gkm_floor 15, the last carried
          generation; migration_witness_revision 16, changed at each whole arrival's registration;
          migration_group_forms 17, the frozen source's GroupForm count and digest once bound;
          migration_activation_receipt 18, an active cross-log arrival's migration id and expectation, Genesis,
          GroupForm and signed boundary digests, and on one still hidden the first two alone, as its own device
          filed them before the merge entry; and migration_source_cut 19, a cross-log source cut's random
          identity (QD-1555); moved_frees 20, an EvsMovedFrees, how far a moved repo's frees have come (11.12's
          Migration); and move_proof 22, an EvsMoveProof, how far a mover proved its copy (11.13.1's proof row)}; EvsRepoPlacement {cluster_id 1,
          creator_sidecar_id 2}; EvsSlotObject {keys 1} with EvsSlotKey {key_index 1, generation 2, wrapped 3}, an
          erased key leaving the list and no index shifting; EvsIndexEntry {versions 1, names 2, names_through 3,
          marker 4, drop_mark 5}, with 11.7's leaf places (owner decisions 200, 233)
sealed    sealed_fields (EvsSealedFields {file_id 1, mode 2, git_oid 3, oid_kind 4, size 5, content_sha256 6}) and
          sealed metadata (EvsSealedMetadata, whose erasure_note is 8 and written_over 9; owner decisions 384, 415)
          are proto3, sealed as 24 B nonce | ciphertext | 16 B tag under
          manifest_g, AAD "UR evs 1.0 fields" or "UR evs 1.0 metadata" || repo_id || u64be(g)
keys      in object keys, repo, ref, slot and parcel ids are lowercase hex with no dashes, segment ids lowercase
          hex of their 32 B, tokens 26 lowercase RFC 4648 base32 characters unpadded, and versions, epochs, page
          numbers and parts decimal zero-padded to 20 digits; the deepest idx/ key is 956 B, within 11.3's 1,024
header    a record's 160 B header is 24 B nonce | 120 B sealed | 16 B tag, XChaCha20-Poly1305 under manifest_g (a
          deposit's under K_dep, below), g the segment header's generation or an inline record's push generation,
          AAD "UR evs 1.0 record" || repo_id || u64be(g); the 120 B: record_id 16 | base_record_id 16 (zero unless
          a diff) | oid 32 | slot_id 16 (zero unless key_ref_kind 1) | generation 8 | body_length 8 | key_index 2
          | kind 1 | key_ref_kind 1 (0 the container's own key, 1 a slot) | oid_kind 1 (1 SHA-1, left-aligned and
          zero-filled; 2 SHA-256) | nonce_prefix 19
wrapped   a general repo's kind-1 segment holds a 72 B wrapped-key block at byte 32, right after the public header:
          24 B nonce | 32 B object key sealed | 16 B tag, XChaCha20-Poly1305 under fek_g, g the header's
          generation, AAD "UR evs 1.0 object key" || repo_id || u64be(g); its records follow at byte 104, and a
          kind-5 segment puts the block at byte 48; an inline chain's first inline record's EvsLocator.inline bytes
          open with the same block, and the chain's later records use that key (key_ref_kind 0); slot-keyed repos
          and deposits have no block; the public header, padding and evs's checks are unchanged; a record-class
          slot holds a record entry's 104 B row block: 24 B nonce | its 32 B key || its 256-bit salt sealed | 16 B
          tag, under fek_g, AAD "UR evs 1.0 record slot row" || repo_id || u64be(g), so key and salt die together
          in one ERASE (owner decisions 61, 90), neither in the entry file; evs takes a slot of 72 B blocks, 104 B
          blocks or a deposit's HPKE length, one width a slot, and opens nothing (owner decision 401)
deposits  K_dep = HKDF-SHA256(object key, salt repo_id, info "UR evs 1.0 deposit") seals a deposit's record header
          (key_ref_kind 1), its EvsEntryVersion.sealed_fields and, under its first entry's K_dep, its push's
          sealed metadata, with the AEAD and nonce rules above; bodies stay under the object key, and §15.7's
          sealed header is a trailer of the body; sealed_ref_name stays empty and deposit entries carry no name
          row, their tokens being random ids; a reader takes the slot from the entry's cleartext slot_ids, opens
          it with the drop private key, then derives K_dep
payload   sections of type u8 | length u32 | bytes, ascending, each at most once, absent when empty: 1 entry
          versions, 2 sealed metadata, 3 inline records, 4 change list, 5 part hashes, 6 new objects, 7 slot
          bodies, 8 erased list, 9 DROP body, 10 DROP lists, 11 tail moves, 12 source paths, 13 reuse list, 14
          Merkle proofs, 15 the sealed ref name, 16 the overlay base (an EvsOverlay {ref_id, version}), the last two
          carried by a push that creates its ref, or the first after a DELETE, and repeated in its sealed metadata
          so its signature covers them, the name sealed under manifest of the push's generation with AAD "UR evs
          1.0 ref name" || repo_id || ref_id; evs copies them into EvsHead's sealed_ref_name and base at step 7 and
          refuses them on any other push 409 REF_MODE, and a reader compares the head's copies with the sealed ones,
          alarming on a mismatch; an inline record travels only inside its entry version's kind-2 locator, so
          entry_sha256 covers it, section 3 and EvsPushPart.inline_records staying empty in format 1 (a push or
          part setting either refused INVALID), held for a format readers learn first (owner decision 405);
          repeated items u32 length | bytes, part hashes bare 32 B values, and each *_sha256
          statement field hashes its section's bytes; a new-objects item is kind u8 (1 segment, 2 staged segment, 3
          slot) | id (32 B, a slot's 16 B) | padded_size u64 | upload_day u32 (days since the Unix epoch, 0 for
          staged and slots); staged bytes follow the last section, outside every hash
slices    a part's sections field carries its slice of every section beyond EvsPushPart's fields 3-6 but section 7,
          which rides the seal request (a part carrying it refused INVALID; owner decision 400), in the
          payload's order and framing, the slices concatenated in part order equalling what a one-part push
          carries; a DROP rides as sections 9 and 10, its EvsDropHistory bytes, then each EvsDropPath's list in
          paths order as bare 32 B values, a slice splitting anywhere; parts_sha256 covers the field, which counts
          against the part's 1 MiB; the seal, never a part, runs the DROP's body and list checks, streaming the
          slices, so lists are not capped to one part, and format 1 needs no new refusal, flag 256 refusing a DROP
          as FORMAT_UNSUPPORTED before the field is read
http      bodies are evs.proto messages, application/x-protobuf, but a segment PUT's raw bytes: EvsPushRequest
          {statement 1, payload 2, receipts 3, staged 4, part_places 5, slot_bodies 6}, statement the Signed EvsPush
          bytes as received, a seal setting part_places and slot_bodies and no payload (owner decision 400);
          EvsPartRequest {statement 1, part 2, receipts 3, staged 4}; EvsLeaseRequest {ref_id 1, base_version 2, ms
          3}; EvsPushReply {version 1, place 2, deposit_head 3}; EvsRefusalReply {push_id 1, code 2, recorded 3,
          retry_after_ms 4, paths 5, outcome 6, needs_format 7, quota 8, deposit_head 9, moved_to 10, arriving 11}; the
          read reply is a stream of u32 length | EvsReadFrame (11.9)
```

```proto
// sidecar/protocol/evs.proto: what a push's sealed metadata opens to (sealed, above)
message EvsSealedMetadata {
  reserved 1;
  EvsProvenance provenance = 2;
  repeated EvsSealedCommit commits = 3; // git mode: the carried commits, parents before children (11.7)
  bytes signed_import = 4;              // a Signed EvsImport over this push's own commits
  EvsGitUpdate git = 5;                 // git mode, every push but a PATH_EPOCH: the ref's update
  bytes ref_name = 6;                   // a creating push: payload section 15's signed copy
  EvsOverlay base = 7;                  // a creating push of an overlay: payload section 16's signed copy
  bytes erasure_note = 8;               // an ERASE's or a CLOSURE's note (11.12; owner decision 384)
  repeated bytes written_over = 9;      // a repair form's: the push ids of the ignored versions it writes over,
                                        //   16 B each, for ur evs log alone (owner decision 415)
}
```

### 11.7 Diffs, checkpoints, index entries, reconstruction

**Mapping to git.** Each ref has a mode: git-mode refs, which the local tier writes, commit only on their tip; file-mode refs land by path (owner decision 141). One evs push carries one git ref update, in parts when large (11.8); its cleartext changes are the net change of the ref's path state, and its sealed metadata states the update (`EvsGitUpdate`: its shape, the ref's value before and after, and any annotated tags) and carries every commit and blob that the ref's readers do not already hold: each commit's object with its changes against its first parent, any tree that does not rebuild from them as its bytes (owner decision 236), any annotated tag as its bytes, and each blob that no entry carries as one sealed history record (a checkpoint, chunks, or a diff against the same path's blob in the commit's first parent, which readers hold by then) in a segment the push introduces, found by `EvsSealedBlob {git_oid, size, base_oid, file_id, records}` and named by no entry version's chain (owner decision 237); what readers hold is what the ref's previous tip, its overlay base and the push's named sources reach (owner decision 238), so export and every syncing device rebuild every original oid and every blob (DESIGN-DETAILS.md section 8).

```text
mode  written by                commit condition                       on a lost race                  export
git   the local tier: ur mount, TIP: base_version = v, a whole-ref     409; git reports a stock        the original commits
      git-remote-ur, ur evs     CAS for every push, FORCE and          non-fast-forward; the client    and oids
      import, and evs_write     PATH_EPOCH included                    fetches, merges or rebases
      through it (§16.2)                                               (new commits) and pushes again
file  evs_write on file-mode    path-level CAS: each changed file      evs lands a disjoint push at    one deterministic commit
      refs, head mode, record   path's newest committed entry version  the next version itself; a      per version: tree = the
      streams, deposits, mail,  equals its base_entry_version, and     shared path answers 409 with    state, parent = the previous
      config, mailcfg           base_version >= v - 63                 the paths                       version's, committer
                                                                                                       <client_id>@ur.invalid of the
                                                                                                       signer, time time_ms, message
                                                                                                       "ur push <push_id hex>"
exact     an authorized file-mode writer may also sign EXACT_HEAD to require the current version and chain at
          commit (11.8 step 5f). A reader replaying the chain checks that such a statement names its immediate
          predecessor's version and chain. The ordinary file-mode path rule above still admits disjoint pushes.
overtaken a file-mode write by a person, an approval, an agent's tool or a store's move that the ref's other writers
          overtook at every plan, an index file or a parent directory moving under each and none of its own paths,
          starts over up to 8 times (`PushOvertakenCount`), held to the versions its first plan found, so it never
          replaces another writer's version; a move whose write stays overtaken pauses, and is no clash
set       the ref's first push sets ref_mode in its statement and the head; another mode is refused (409 REF_MODE);
          only git-mode refs take overlays (below), which are git mode
replay    replaying readers of a git-mode ref check TIP; that the update's stated old tip is the ref's; that every
          carried commit hashes to its oid with its parents held or carried, and that the new tip is their top;
          descent, except on a FORCE push the refs table allows or when the ref has no tip; each tree against its
          commit and each blob against its oid; that the changes are exactly the net change to the new tip's tree;
          and that every carried commit is canonical with the committer <client_id>@ur.invalid of the push's
          client or of a client of its signer (owner decision 81), or is listed by the push's own EvsImport, so
          the forced identity is a property of the stored history, not only of the hook; a commit reached through
          a named source was judged where it was carried; PATH_EPOCH and REKEY pushes carry no commit and move no
          tip
shapes    a git-mode push is an UPDATE (commits and the net change; FORCE when it does not descend), a DELETE, a
          REKEY (no commit; file entries re-checkpointed, modes and oids unchanged; any writer's device, owner
          decision 540) or a PATH_EPOCH; a tag ref (refs/tags/…) holds no path state and its pushes carry no change
sources   a push names up to 16 committed versions of the repo's other git-mode refs (EvsGitUpdate.sources),
          chosen from tips its writer's mirror has applied, whose tips its readers replay first; a commit a source
          reaches is not carried and not judged again; a carried commit is new, and its committer is the signer's
          or it is one of the commits the push's own EvsImport lists; a version is applied only after the versions
          it names, a cycle of waits is refused, and a ref whose source cannot be replayed waits with no alarm of
          its own (owner decision 238)
history   a carried blob that is no entry's content is one sealed history record in a segment of the push: a
          checkpoint, chunks, or one diff against a blob named by oid that readers hold by then; no entry's chain
          names it (owner decision 237)
kinds     a git-mode push may write a file where a directory stands and a directory where a file stands, as a
          creation, removing what was below by its own changes; a gitlink is a file entry with no chain
head mode mobile and wasm read both modes and write only file-mode refs; the SDK's Write on a git-mode ref returns
          EVS_GIT_REF, since a head-mode client cannot build a git tree, which needs every sibling's oid; the
          bundled git, a minimal git in Go, writes git-mode refs on every leg, so a Harness with no system
          git commits there (owner decision 740; DESIGN-COMPUTE.md §13.4)
scope     tags are git-mode refs pushed IMMUTABLE that hold no path state and have no base: a tag's one push
          carries no change and names as sources the refs whose tips already reach its commit, carrying what its
          commit reaches beyond them as commits and history blobs, so a tag of what a branch reaches is one push
          with no commit, change or upload, and writers and replaying readers refuse a change on a tag ref (owner
          decision 244); git-mode refs refuse versioning off (versionless files, below);
          LFS (v1: 11.11's versionless store), replace refs, notes other than export's refs/notes/ur, partial-clone
          filters and atomic multi-ref pushes are outside v0 (11.11)
why tip   a path-disjoint landing gives a git ref a tree no git commit has, so export could not keep the original
          oids, and a server-made merge would merge shared branches automatically, which sidecar/design/market2.md:519-520
          forbids; tip CAS costs a client retry only when two merges meet (about 2% in the twenty-agent test)
```

**Checkpoints (PLAN.md:63)** are written when (1) the chain has N = 16 diffs; (2) its diffs exceed 50% of the file's size (Mercurial's revlog rule, [R:ext-storage-crypto] §2.10); (3) the file is new, or the delta outgrows it; or (4) a REMOVE generation (§10.5's GenRotate `cause`: it covers a shrink, an authorization expiry or a compromise retirement) is newer than the chain's key, which is PLAN.md:50's rewrap rule (owner decision 64); or (5) a DROP writes the path's kept head (Dropped history, below); every checkpoint draws a fresh object key, except that a slot-keyed repo's versionless path keeps its key until (4), a CLOSURE or a rekey replaces it. A versionless file's every version is a checkpoint or a chunk set: (1)-(3) do not apply to it, and (4) makes its next write re-encrypt every chunk.

**Large files** over 8 MiB are 4 MiB `chunk` records, rewritten only where touched; fixed sizes avoid content-defined chunking, whose chunk sizes leak and whose keyed variants were broken in 2025 (ePrint 2025/558). A writer encodes a diff into a Blob (11.15), within the same 8 MiB and under its write's one budget, and seals it from there, so no delta waits whole in memory for its seal (owner decision 815). A file is capped at 2,147,483,648 B of plaintext (512 chunks) through M10, versionless files and git-lfs objects included: writers and the git-lfs agent refuse a larger one by name (`EVS_FILE_TOO_LARGE`), so `git push` fails before the ref moves, and a later raise to about 8 GiB is a settings default and tests, with no format change (owner decision 248).

**Versionless files (owner decisions 158-165).** A file version whose `versioning` is 1 or 2 is versionless: its path keeps only its newest version's content, and the purge deletes a replaced version's content once its replacement commits (11.13). Format 2 (v1) carries it (11.6).

```text
setting   per file version: 0 keeps every version (the default); 1 versionless; 2 versionless, marking the search
          index's own files, which readers accept only under the index's roots (.ur-index/ on a file-mode ref, or
          the repo's ur/index ref; 11.14; owner decision 168); in format 2 only 11.14's mechanisms write under
          .ur-index/ and on ur/index, and readers ignore any other version there and alarm; directories carry 0;
          a path's setting is its newest version's, and a new version keeps it unless its writer sets another
choose    a writer sets a new path's setting from the rules in force at its creation (owner decision 167): the repo's
          own, from its access log's RepoVersioning (§8.8), else its network's VersioningRules (§7.9), else the
          platform rule, versionless above 64 MiB of plaintext; first match wins; a present rule set replaces the
          next source entirely, so a path none of its rules matches is created versioned (0), and the platform rule
          applies only where neither the repo nor the network has a record (owner decision 164); an owner-bound
          repo's own rules are sealed to its generation, so only that repo's readers read them (§8.8); the index
          writes 2, 11.11's git-lfs store 1 (its settings file 0) and §15.7's mail component s/model 1 (each 0 in a
          locked repo, the index excepted), and the team directory 1 on its cards ref's d/, r/ and q/ paths from its
          format 2 (format 1's notices are versioned files; §16.11), whatever the rules say; a writer changes an
          existing path's setting only explicitly (ur evs versioning, MCP's and the SDK's argument), as a new version
          that rewrites nothing stored; evs never reads rules
refused   409 VERSIONING for 1 or 2 in config and mailcfg repos, whose replaying readers verify authority from
          every version (§7.9, §15.7), on git-mode refs, and on creates-only refs (record-class streams, deposit
          and erasure refs); for 1, not 2 (owner decision 168), in a repo whose access log holds a lock §8.8's
          signer filed (a repo admin or a config writer; in an owner-bound repo only a consented device of its
          owner) in the authorization state evs validates against (5d), so a write validated before the lock
          serializes before it; readers refuse a 1 in a push whose auth pin includes the lock; the directory kind
          refuses every RepoVersioning (§8.8)
content   one checkpoint record, or 4 MiB chunk records above 8 MiB, never a diff or an inline record (readers
          check; evs sees only locator kinds): kind 5 for what its push writes and for unchanged chunks its path's
          previous version named as kind 5; kind 1 for chunks that version named as kind 1 (versioning just turned
          off; never purged); content_sha256 in its sealed fields
kind 5    a segment holding exactly one record of one versionless version, its 48 B header naming its introducing
          push (11.6), at seg/<repo>/<id> or, while staged, in that push's batch record; read and verified as kind 1
          (id, AEAD, then content_sha256 and the git oid); an upload whose header names another push than its
          ?push= gets 409 VERSIONING, and its receipt marks it versionless (11.6), so equal bytes are only ever the
          same push's retry and no push adopts another's segment as its own upload
staged    a record that pads to at most 16 KiB, but an ur/lfs object's, which is always a kind-5 upload so a touch
          always cites it, rides in its push's or part's payload as a one-record segment
          (Padmé-padded) instead of PUT .../segments: its new-objects entry carries a staged mark and its locator
          staged = true; no receipt; evacuation moves the record without the staged bytes and writes them to seg/
          only while their version is retained (11.13), so content replaced within about a day of its write never
          reaches the HDDs; packs and parcels never hold it, and pidx/ lists the staged segments a record
          introduced, as it lists uploads
cite      a kind-5 segment is named only by the version that introduced it and then, in turn, by its path's next
          version on the same ref, or, in the push that removes the path, by a version that push creates (a
          rename); never by another path, ref or repo, nor through a reuse source (a copy re-uploads); a staged
          segment only by its introducing version, a later version re-staging its <= 16 KiB
keys      general repos keep each kind-5 segment's key in its sealed header, so it goes with the segment; slot-keyed
          repos (record-class repos, group inboxes) keep a versionless path's one key in a slot that only that
          path's versions name and, in turn, the rename target of the push that removes it, reused by each next
          version until checkpoint rule (4), a CLOSURE or ur evs rekey
          draws a fresh one in a new slot, so an overwrite writes no slot; a slot that a versioned version names stays
          for the repo's life with it (I-EVS-9), so a versionless version names one only beside a kind-1 locator, the
          versioned content it goes on with (off, below), and its own new records go under a key of the path's own,
          drawn fresh once no such content is left (409 VERSIONING), in the write that also seals anew each chunk it
          keeps of the path's own, whose slot stood beside that content; what a version with a kind-1 locator leaves
          when it is replaced or removed never includes a slot, since nothing in it says which one is the versioned
          version's
removal   a push removing a directory, and a ref's DELETE, list each versionless file below as a file removal (the
          client holds the tree), so the commit names every version it replaces and the purge deletes their content
          a minute later, at most ~26 h when its queue is lost (11.13's sweep); a versionless file below that the
          push did not list goes at its marker's collection: the removal fold alarms and carries its kind-5 segment
          and, unless it has a kind-1 locator (keys, above), slot ids in its marker, and the collection deletes them
          (collect, below; §2.8's evs-4, evs-5)
off       version k+1 written versionless keeps the path's earlier versions, written on, for the repo's life unless
          a drop lists them (Dropped history, below; owner decision 173); if its content is unchanged and k's chain
          holds no diff or inline record, it cites k's records as kind 1, with no upload; else it writes one
          checkpoint as kind 5
on        version k+1 written with versioning on starts history there; k's content is purged once k+1 commits,
          unless k+1 adopts k's uploaded kind-5 segments as kind 1 (no re-upload; then kept for good); staged
          content becomes inline again
history   a removed path's earlier versions and earlier lives read by number (11.9's reply row; owner decision 380);
          a replaced versionless version keeps its statement and entry version for the repo's life: history shows
          its hashes, padded size, time and signer, and answers `collected` for its content, which nothing restores;
          a dropped version keeps its statement likewise (Dropped history, below)
reads     head reads are unchanged: every path's newest version has its content (I-EVS-1); a staged locator
          resolves by id in its push's record while that record is batch-resident, else at seg/, which evacuation
          writes before deleting the batch; a version replaced mid-read stays readable at least 60 s after its
          replacement commits, after which its reads answer `collected` and the client re-reads the head fresh and
          restarts on the newest version
writers   a racing write to a versionless path gets path-level CAS's 409 like any write; the SDK, MCP and the sync
          engine surface it and never retry by rebasing blindly, since the loser's content would replace the
          winner's with no history to recover it from (the index's heads, which hold only what their writer wrote,
          are the one exception, 11.14)
git       git-mode refs hold no versionless version: a git commit names every blob, and exact oids (owner decision
          141) and export need every blob of every commit; a repo's git-mode refs keep their search index on its one
          ur/index file-mode ref (11.14), and large git files use 11.11's git-lfs store (v1)
root      no Merkle root: a 2 GiB file's 512 chunk locators (~23 KiB) sit in one entry version, which the statement
          signs through entry_sha256; per-frame AEAD covers ranged reads
cli       ur evs versioning on|off <path|glob>... [--ref r] writes new versions with the same content; ur evs ls -l
          shows each path's setting; ur evs log marks replaced versionless versions `collected`; ur status reports
          each repo's versionless bytes, its search index's bytes apart from content (§20.7; D-QUOTA-10) and the
          versioned paths whose history holds most of its storage; ur history drop|drops|cancel (below)
```

This is Perforce's rule, applied per version: each version's own setting says whether it is kept once replaced, so no later write destroys history written under the keep-forever default.

**Dropped history (owner decisions 173, 183, 184).** A repo admin may drop a path's history on a file-mode ref: content that only its earlier versions name goes, and every statement, hash and the head stay. Format 2 (v1) carries it.

```text
action    a DROP push (flags 256) on the path's ref carries EvsDropHistory (11.6), at most 262,144 B with at most
          1,048,576 listed values in all (400 INVALID and 409 DROP_LIST past them; a larger drop goes in several DROP
          pushes cut at lineage boundaries, each previewed and confirmed once as one command, each counting in
          evs_drops_per_day, and one lineage alone past a bound is refused locally; owner decision 396): per lineage
          of the path's token paths across epochs, its versions with an entry_sha256 below through_version, by entry
          hash, a removal having none, so it is never listed or counted; not_before_ms is time_ms + 7 days, or time_ms
          with now, as RepoDelete's (owner decision 183); one repo admin signs it, in an owner-bound repo only a
          consented, not-read-only device of its owner (owner decision 126), never MCP (§16.6); any repo admin
          (owner-bound: such a device of the owner) cancels it by a DROP with action 2 committed before not_before_ms
          less 60 s by evs's clock; a lock standing when its job starts voids it (§8.8); 11.13's job deletes nothing
          before not_before_ms + 25 min, and marks only once evacuation's horizon has passed by 12 min the time evs
          saw the drop committed, which covers a citation validated on a cached head, so a now drop's deletions start
          25 h 12 min to 26 h 12 min after it (owner decisions 204, 397)
lists     a DROP's lists, up to 32 MiB at 1,048,576 values, are built by their writer and read by every reader
          through Blobs in sorted runs, never whole in memory (11.15; owner decision 815)
rule      once it executes: kind-1 segments and slots that only listed versions name, on any ref and path, are
          deleted, each once evacuation's horizon has passed its LastModified + 24 h + 2 min (owner decision 397);
          listed versions' statements, window entries, log pages, chain values, times, signers and entry hashes stay
          for the ref's life, so history verifies, and their entry versions stay where their chains name no inline
          record; ids a live version (11.13) names (a rename, a copy on another ref, a revert, the kept head's chunks)
          stay, kind-5 segments stay the purge's (I-EVS-9), and the pushes' sealed metadata stays; inline records in
          batches, parcels and packs, and packed segments, stay unserved until a later compaction, unscheduled (owner
          decision 247), though deleting a slot makes slot-keyed inline content unreadable at once; the DROP's index
          rewrites remove listed versions' postings (11.14); devices delete their copies
boundary  1 written: the DROP writes through_version, the path's next version, with the head's plaintext, mode and
          git oid: up to 8 MiB as one checkpoint under a fresh object key (an upload, or inline when it pads to at
          most 16 KiB; a new slot in slot-keyed repos), above that the head's chunk set cited as it stands; evs
          checks one locator naming an upload or inline record of this push, or chunk locators each an upload of
          this push or a kind-1 locator its base names, all but the last a whole 4 MiB chunk, and versioning 0;
          readers check record kinds, oid and mode; 2 removed: through_version is the path's standing removal,
          which stays, nothing is written, and a re-creation continues from it (owner decision 148); beside the
          written lineages' changes evs takes a DROP's index rewrites (11.14's drop row): changes of versioning-2
          versions under .ur-index/ on the DROP's own file-mode ref, each a rewrite of a standing index file,
          never a creation or a removal, held to 11.14's own rules (5d's index_epoch, padding to the replaced
          length); ur/index is another ref and never rides the push; every other change is 409 DROP_BOUNDARY
          (owner decision 619)
why       a diff chain's checkpoint and early diffs are older versions' content, so a head still citing them would
          keep listed versions reconstructable; the fresh checkpoint leaves those records named only by listed
          versions, and chunk records hold only the head's bytes
not       no boundary below the head: a drop keeps one version's content, and nothing keeps the newest n (owner
          decision 165)
fence     from its commit, 5h refuses (409 DROPPED) as a base, deleted path or reuse source any version a DROP
          lists: a window version a DROP in the window lists (window bit 5), or one below its entry's drop mark
          (index entries, below); a reuse source's head may come from the cache, which serves a head only
          within 10 min of that head's own write (11.9's cache row; owner decision 397); a seal reruns this
          against the heads it rereads; a cancel lifts nothing, so a later copy re-uploads
states    drop_pending: a listed version before not_before_ms by the reader's clock, with no cancel seen and evs not
          reporting the drop refused: readable, shown "drop pending until <time>"; dropped: after not_before_ms or at
          any 404 of its content, unless a committed cancel names the drop or evs reports it refused: nothing fetched
          or shown, history keeping its version, time, signer, entry hash and, where served, padded size; no alarm for
          a listed version, while a 404 on a version no live drop lists alarms as a missing segment does; a DROP
          failing a reader's checks (its signer's role at its auth pin, for a drop no lock there (§8.8), drop_sha256
          over a body of at most 256 KiB, not_before_ms equal to time_ms + 604,800,000 or time_ms, each entry of the
          path's lineage the path's token path in its epoch, the boundary where the reader reads the kept version,
          and, replaying, the count and SHA-256 of the lineage's versions with an entry below through_version,
          computed from its own history, equal to count and listed_sha256, which only a replaying reader can compute,
          so a DROP whose own list disagrees with its body is invalid to a replaying reader, taken by its body at a
          head reader, which fetches at most 257.1 KiB a drop, once, and refused by the job either way; owner decision
          396) raises SidecarEvent history_drop in state invalid, naming the signer (§5.4), and drops nothing for that
          reader; a replaced versionless version in range stays collected; D-TEST-18's observe mode changes only
          whether the server, and so each device (11.11), deletes; a version is listed for a reader when the DROP's body covers it, its token path
          in its statement's epoch in a lineage and its version below that lineage's through_version, and the reader
          judges the name and version it asked for, neither of which the server chooses (DESIGN-DETAILS.md section 10)
holds     a hold never refuses the DROP push; its deletions wait while a hold covers the repo, and the drop reads,
          lists and bills as finished (owner decision 184; 11.13)
refused   409 DROP_KIND in config and mailcfg repos; REF_MODE on git-mode refs, overlays included, and creates-only
          refs; DROP_PATH, recorded, for a lineage whose head is a directory entry or at versioning 2; VERSIONING,
          recorded, for one at versioning 1 or a locked repo (a drop, never a cancel); the reserved names, which X2 hides from evs (ur/index, ur/lfs and .ur-index/),
          refused by name at honest clients and by readers, a DROP whose lineage resolves to one raising
          history_drop in state invalid, naming the signer, and its written version there ignored, as the setting
          row ignores any version under an index root no 11.14 mechanism wrote, though an admin on a modified client
          can drop old versions of a versioned file there (<root>/settings, ur/lfs's settings, or an ur/lfs object
          written at versioning 0 under a since-lifted lock), the head staying each time; DROP_CONSENT for
          an owner-bound repo's other signers; DROP_BOUNDARY for a written version that is not the path's next,
          versioning 0 and self-contained, or a removed one that is not the standing removal; DROP_LIST for a list
          whose count, order or repeats are wrong, past 2^20 values in all the DROP's lists (and 400 INVALID for a
          body past 262,144 B; owner decision 396), or, written, lacking the base step 4 read; DROP_STATE
          for a drop whose not_before_ms is neither time_ms + 604,800,000 nor time_ms (a cancel carries 0), a cancel
          of no pending drop on this ref, or one within 60 s of its not_before_ms; 403 below admin scope;
          429 past evs_drops_per_day (§20.4), which counts drops (EvsDropHistory action 1) only: a cancel never
          counts and is never refused by it, so one admin's drops cannot block another's cancel (owner decision 183;
          D-QUOTA-12); at the storage limit or while spent a kept checkpoint that needs an upload spends the
          network's evs_drop_upload_bytes_per_day (§20.7's drops row), and past it 429 with when that goes on
cli       ur history drop <repo>:<path>... [--ref r] [--follow] [--recursive] [--now] [--dry-run] [--confirm
          <path>] [--detach | --resume <preview_id>] [--json] files the mandatory server dry run (11.13), stops on a
          list mismatch, prints what frees and what stays, then asks for the typed path (and the word now with
          --now); --follow adds rename ancestors, each named in the preview, and --recursive a directory's files, each a lineage in one push;
          a head-mode device builds a DROP's list only by walking the path's versions through 11.9's history
          reads, each statement verified, within HeadDropFetchByteCount (4 MiB, about 1,000 to 1,200 versions
          across the drop's lineages), taking only map_parts from the dry run, so the signed list stays the
          signer's own enumeration; a longer history answers EVS_DROP_TOO_LARGE, naming ur history drop on a
          device that mirrors the repo (owner decision 396);
          ur history drops [<repo>] lists drops and their states; ur history cancel <repo> <drop_id>; the command
          that files a repo lock (§8.8's RepoVersioning) lists the repo's pending drops and offers to cancel each,
          since the lock voids them at their start (11.13); ur evs log marks each listed version drop pending or
          dropped
```

**Index entries** cache each path's committed versions, folded from committed pushes; push records hold every one:

```text
version   an EvsEntryVersion (11.6): a file's sealed fields, its chain (at most N+1 locators, inline when it pads to
          <= 16 KiB) and slot ids; a directory's names
holds     only committed versions, written by folds: per file up to four folded EvsEntryVersions with their push id
          and commit version u, the newest with its inline records and older ones with inline records elided (evs
          restores them from the push record before serving the signed bytes); per directory one name table, as of
          the newest delta applied; per removed path its marker (removal, below); per dropped path its drop mark
          {drop_id, through_version}; beside each folded version, table and marker the place of its change in its
          own statement's list (leaf_part, leaf_index; owner decision 200), an inline list's as leaf_part 0 and
          leaf_index the change's index plus 1, 0 meaning only not recorded, so evs serves every committed version
          of an older path epoch in one round (owner decision 233); a fold never drops the newest folded version,
          and drops older ones only for newer
newest    a path's newest committed version at a head H is the newer of its entry's newest folded version, a marker's
          removal included, and the newest version after h that changes the path or a prefix holding it (the digest
          first, then the statement's change list), h being the folded_through of a head evs read before the entry: a
          fold's PUTs precede the commit that raises folded_through over them, so the entry holds every version
          through h; H's window must hold every version after h, else evs reads the entry again after H, and a folded
          version committed after H's v sends evs to a newer head; head reads, listings and 11.8's path-level CAS,
          reruns included, all use this rule
versions  a write's version is base_entry_version + 1; a creation's (base_entry_version 0, naming the path absent,
          never written or removed) is max(b, m) + 1, m the version of the newest removal its marker or the window
          holds, else b, and b its push's effective base version: its base_version, plus, on an overlay, the base
          versions along its chain of EvsOverlay bases, which evs reads at the ref's creation and caches, so a
          path's versions never fall below any it held on a base ref; a removal is one of the path's versions, one
          past its last, which its marker keeps (owner decision 148), and for a directory whose newest delta is
          already folded, which the fold finds by a LIST below a removed directory or a prefix removal with no
          delta of its own in the fold's range, names_through + 1, an upper bound that versions only ever skip past
          (owner decision 380); evs (5g, 409 for any other version) and
          replaying readers (alarming) check both rules, so no version exceeds the effective ref version it commits
          at; an honest creation's base shows the path absent, so every earlier version is at most b, and a removal
          after b is in the window (b >= v - 63): a path's versions never restart, whether its marker stands, was
          collected or was dropped by a path-epoch copy, and a push based on one from before a removal fails 5g; a
          client refused creating (409) reads the removal (11.9) and retries
fold      for a ref's window versions (f, u]: read their statements and entry versions (the process's cache, else
          batch ranges); per changed file path, its newest version or removal (its own or a prefix's) in (f, u],
          skipped when a window version after u changes that file again; per changed directory, every delta in (f, u]
          past the version its entry holds, applied in version order, since a newer delta never replaces an older
          one; GET each entry (404: create it, once a cluster read of the ref's head in this fold succeeds, 11.13's
          skip rule), merge (a file's folded versions, the newest four kept; a creation, or a DROP's written version,
          replaces what the entry held, carrying nothing, a marker's carried ids first put in an orphan marker
          (orphan, below), the DROP's setting the entry's drop mark {drop_id, through_version}, and a DROP at a
          removed boundary setting it on the path's marker entry while that entry holds folded versions, so its fence
          outlives the window, as DESIGN-DETAILS.md section 10 has it), PUT If-Match (If-None-Match to create), on
          412 read again and merge; an entry that already holds a version is not written, and a marker takes only a
          newer one (collect, below); while sources stand, once the current entry holds a path's change the fold
          deletes each listed source copy its pushes' source paths name, and under a removed directory LISTs and
          deletes everything below it in those sources, its range counting as folded only when the deletes answered,
          so a source holds only what still has to move (owner decision 227); folds are idempotent, and any evs
          process may run one
stale     each fold and copy write carries a store deadline 15 s after it issued the cluster read of the ref's head
          it relies on (§19.6's settle rule: past it the store neither takes the write nor begins a drive commit of
          it, and one it began lands before the next request on its key or never), a page-out's fold reading the
          head from the cluster when step 4's came from the cache; a fold relies only on a read whose
          folded_through is at most its f, stopping at one above it (another folded its range), and a copy only on
          one still listing its sources, so no write planned before the horizon rose or the sources dropped is
          taken past 15 s, or lands after a later request on its key
when      (1) after a commit that leaves 96 or more versions unfolded, the committing process folds the oldest 64,
          off the reply path, at most once per ref per 10 s; (2) 10 min after a ref's last commit, the process that
          made it folds the rest; (3) a commit that pages versions out of the window first folds any of them still
          unfolded (11.8 step 6); (4) a PATH_EPOCH push's process first folds every unfolded version, as step 6
          does for a page-out (on a busy git-mode ref under the seal lease), and its step-7 head sets
          folded_through = v, so an idle ref whose folded_through trails v still commits its epoch; a fold that
          cannot finish by then answers 503, and the process goes on with it off the reply path at the page-out's
          rank, the retries leaving it to that one until it ends
horizon   folded_through: every file change at or below it, a removal as its marker, is in its path's entry or
          replaced by a newer window version of that file, and every directory delta at or below it is applied to its
          name table; it rises only with a commit by the process that folded, so folds add no head write, and a stale
          value costs readers only statement reads
lag       if a page-out's fold cannot finish within 11.8's 5 s rule, the commit proceeds without paging, the window
          growing to at most 255 versions; past that, pushes to the ref get 429 FOLD_BEHIND with retry_after_ms; the
          process goes on with that page off the reply path, and until it is written its commits on the ref leave the
          page to it rather than fold the same entries beside it, except at 255 versions
epochs    a fold writes the current path epoch's entries, each, while the head lists sources, with its state in its
          object metadata: carried, as the copy writes, when the change's source paths (its push record) name a
          source still holding the path, keeping that source's folded versions and drop mark and tagging its
          untagged rows with its epoch, rows already carried keeping theirs until the copy translates them (11.6);
          fresh when the path is new to the current epoch, a re-creation replacing a marker and carrying nothing;
          or removed:
removal   a fold never deletes an entry (owner decision 148): a removal at r gives the path and, for a directory,
          every current-epoch entry below it (LIST) a marker {removing push id, r, the path's version (versions,
          above), and, for a versionless file the removing push did not list, its kind-5 segment and slot ids, with
          an alarm}, in version order with the versions below it, by PUT If-Match on the entry it read (If-None-Match
          on a 404) only while that entry holds a version older than r, a marker staying as it is; on 412 it reads
          again; the path's own marker precedes that LIST, so while sources stand no read or copy falls back to a
          source at or below it (11.6), and no repeated, queued or late removal fold writes over an entry a later
          fold wrote, which holds a newer version
collect   markers whose removal r the horizon has passed by a base range (folded_through >= r + 64, so no push based
          before it can commit, 11.8) are collected while the head lists no source, by taskworker's nightly pass from
          the removals the ref's statements name after head.collect.done (a removed directory's markers by LIST), in
          windows: one head CAS raising only the fence sets collect {through: the window's newest r, until_ms: 30 s
          on}, opening only 150 ms after the last window lapsed by the opener's clock; 15.3 s later, every fold and
          copy write planned on an older head having landed or never landing (stale, above: a 15 s deadline the
          store host checks by its own clock, plus up to 50 ms of slew in each of the folder's, the opener's, the
          collector's and that host's clocks, which §19.6 holds within 50 ms of UTC), it GETs each marker of a
          removal at or below through, deletes the kind-5 segments and slot it carries that no hold keeps (a 404 is
          done), and DELETEs the marker once, unconditionally (11.3), unless a hold kept part of what it carries,
          which leaves the marker for a window after the hold ends, each DELETE carrying a deadline 50 ms before
          until_ms by its own clock, or cancelled at once if that clock turns unsure, so the store takes none after
          until_ms in UTC, and once all have answered sets done to through, or below the oldest marker it left, by
          another such CAS; a fold that read a head whose until_ms is ahead writes over no such marker until 150 ms
          past it by its own clock, at least 100 ms past in UTC, nor does one on a process whose clock is unsure
          (11.8's fence row), and a 404 needs no wait, a window deleting a key once; each margin needs only those
          clocks and §19.6's deadline and settle rules, never a measured lag, and on a cluster whose build has not
          passed §22.9's settle cases (FS-114) taskworker opens no window, markers staying
orphan    carried ids never leave with their entry: before a write or delete would drop them (a fold's creation over
          a marker with carried ids, a fold's creation over an entry whose newest versionless version a prefix
          removal in the same fold range did not list, so no marker was ever written, or a copy's unmoved delete of a
          source marker with carried ids), the fold or copy first PUTs an orphan marker idx/<repo>/<ref>/_o/<r as 20
          digits>-<first 8 B of SHA-256(ids) in hex>.e (If-None-Match, equal bytes on 412 success) holding {removing
          push id, r, token path, kind-5 segment ids, slot ids}, then proceeds, so a crash only repeats the PUT; the
          collection LISTs idx/<repo>/<ref>/_o/ once per ref and collects each whose r is at or below the window's
          through exactly as a marker, by the same margins, clock and hold rules, a hold leaving it for a window
          after the hold ends, deleting only ids the path's newest version does not name; its key sits outside any
          epoch, so copies never move it, and evs-4's and evs-5's ttls hold
directory a push's directory change is a delta {names added, child tokens removed} that merges without a path-level
          CAS, since each child's own path is checked, except that a child directory D is checked both ways: a push
          removing D gets 409 with D's path if a delta to D committed after its base, and a push changing D gets
          that 409 if D's removal committed after its base; a fold applies committed deltas to the name table {child
          token, kind, sealed name}, in commit order, each delta at the version its writer read plus one, so a
          directory's own versions may repeat and fall when writers overlap, its newest being the delta committed
          last, and readers hold it by that delta's commit version (11.9's reader row; owner decision 685); at
          most 4,096 children and 448 KiB of name table (its EvsName rows: tokens, kinds, sealed names with nonce
          and tag; a carried row counted at its size with neither its epoch nor its generation, so the bound holds
          through a copy, each adding 2-5 B, under 484 KiB at the bound, within idx/'s 512 KiB), checked in step 5g against the folded table
          plus the deltas after h (newest, above; 409 DIRECTORY_FULL), which is v0's git limit; the bytes bind
          first, at 3,584 children whose names are under 64 B; `layout` reserves paging; §15 and §16 shard by
          sequence and size directories by these bytes
name      sealed alone: the name, then 0x80 and zeros to the next multiple of 64 B, under a random 24 B nonce with
          a 16 B tag, by the manifest key of the generation of the push that adds it, which the row names, 0 where
          that is the path epoch's own (owner decision 1657); AAD repo_id || path epoch || generation, unless 0 ||
          parent and child tokens; so what a push names between a removal and its epoch is read by nobody removed.
          evs refuses a push naming a generation above its own, or at or below the epoch, and so does a reader; a
          fold and a copy carry the number, and an epoch's map seals every name again under the epoch's generation,
          its row then 0. A removal seals no name. With its token, kind and framing, an untagged row takes 128 B for a name under 64 B, 194 B under 128 B, and 64 B more per further 64 B
repair    an entry that lacks its path's newest committed version older than the window is refolded from that push's
          record; a version a newer one replaced is reached by the history walk, a dropped one as `dropped` (11.9);
          push records, log pages, packs and parcels are the record, idx/ the cache
keys      idx/<repo>/<ref>/<p>/<t1>/.../<tn>.e: the entry of path t1..tn sits beside the directory t1/.../tn/ that
          holds its children's keys, and the root's, its token path empty, at idx/<repo>/<ref>/<p>.e beside
          idx/<repo>/<ref>/<p>/ (owner decision 231), so no key is a path prefix of another (11.3, 11.8's keys
          row), and a file entry takes one directory and one file on each drive instead of two directories and a
          file; LIST by prefix still lists a subtree
```

Readers check each name against its token, so evs folds committed directory deltas itself, and pushes adding different files to one directory never conflict on a file-mode ref.

**Overlays.** Only git-mode refs take overlays: a ref created from one (an agent branch) records its base (ref, version) and writes only the paths it changes, its first push taking its base ref's current path epoch (owner decision 232), so overlay and base share token paths at its creation, each cutting over by its own PATH_EPOCH afterwards. The base is chosen at creation as the nearest version of another branch whose tip the new tip descends from, and never changes. It holds a directory whole or not at all: its first push that adds or removes a child of a directory writes that directory as a creation whose delta lists every child it has in the new tree, later pushes sending deltas, so a path reads as the overlay's own standing entry, else absent if any ancestor directory the overlay holds does not list the next name, else the base's, and a removal of an inherited path stands as long as the table does (owner decision 243). A path it has not changed has the base ref's version at that base version, which its writers (the local tier) and its readers settle and check by replaying both refs; head mode reads no overlay (§18.5's `ReadHead` names no ref). So 5g checks an overlay only on paths its own entries or window hold, TIP settling the rest, a chain citing the base's segments names that base version as a `reuse` source (5h), and 11.9 answers `base` {ref, version} for any other path; §22 covers overlays by FS rows, not the model.

**Reconstruction:** check the entry version against its statement (11.9), read the chain, unwrap its keys, apply the deltas and check the blob oid. A delta base is a Blob under the read's budget, past it in the sealed store's scratch chunks, a history diff's base blob at export included (11.12), so no base over 1 MiB is whole in memory (11.15; owner decisions 814, 815). Only a delta's own errors are tampering, refused as a seal failure; a failure of the device's own sealed store applying it is an error, never a refusal or a tamper alarm.

### 11.8 The evs service: objects, push, commit, reads

**Objects.** `ServiceHost.Blobs` (§4) gives stateless evs an unversioned bucket on each cluster, so a DELETE or overwrite keeps no prior version (owner decision 90); on a Community network's local store the local backend gives a holder's storage service the same families as files on its own disk, the first cluster's network objects among them (11.13.1):

```text
metadata cluster (NVMe)                    holds                                            written             size       lifetime
place/<repo_id>                            the repo's metadata cluster (placement, below);  If-None-Match       <= 256 B   the repo and its
                                           first cluster only                                                              tombstone
repo/<repo>                                kind, owner_member_id, state and deletion_id     If-Match            <= 4 KiB   the repo; a shredded
                                           (11.12), object format, sealed name, its                                        tombstone stays
                                           network_id, set at creation and never changed
head/<repo>/<ref>                          the commit point: fields, 64-byte window         If-Match; created   <= 9 KiB   the ref; DELETE leaves
                                           entries                                          If-None-Match       (17 while  a tombstone head
                                                                                                                folds lag)
log/<repo>/<ref>/<n>                       versions 64n..64n+63: their window entries and   If-None-Match;      <= 290 KiB history; packed after
                                           Signed EvsPush, C_{64n-1} and C_{64n+63}          equal bytes on 412             24 h (11.13)
pb/<yyyymmddhh>/<mm>/<instance>-<seq>      a batch: push, part, seal and reseed records     If-None-Match and   <= 256 KiB 25-26 h, then evacuated
                                           of one evs process (below), with their staged    its checksum        (one record: 1 MiB) whole (11.13)
                                           versionless segments
idx/<repo>/<ref>/<p>/<t1>/.../<tn>.e       index entry in path epoch p: folded committed    If-Match; created   <= 512 KiB the path; a
                                           versions, or a removal's marker, its state in    If-None-Match                  marker until
                                           object metadata (11.7); orphan markers at                                       collected (11.7)
                                           idx/<repo>/<ref>/_o/ (11.7's orphan row)
slot/<repo>/<slot_id>                      up to 64 sealed object keys: under fek_g, or     If-None-Match, with <= 8 KiB   until erased, consumed,
                                           HPKE to the drop key for deposits, 72 B blocks,  its origin;                    shredded or dropped
                                           or 104 B for a record entry's key and salt       rewritten If-Match,            (11.13); a dead
                                           (11.6's Bytes; owner decision 401), one width a  origin kept                    push's own, <= ~26 h
                                           slot; its origin in object metadata (11.8's step                                once evacuation's
                                           6; owner decision 399)                                                          delete of them is on
                                                                                                                           (owner decision 399); a
                                                                                                                           versionless path's
                                                                                                                           until a minute after
                                                                                                                           no retained version
                                                                                                                           names it (11.13)
hp/<repo>/<parcel_id>                      a small repo's records older than 24 h (11.13)   If-None-Match       <= 256 KiB until packed, <= 7 d
pmap/<repo>/<ref>/<p>/<map>/<part>/_       a Signed EvsPathMap part (11.6); <map> is its    If-None-Match       <= 8 MiB   the committed map:
                                           map's path_map_sha256                                                           the ref's history;
                                                                                                                           others go (11.6)
pidx/<repo>/<ref>/<v_first>-<id>           a pack's records and log pages, or a parcel's    If-None-Match       <= 1 MiB   as its pack or parcel
                                           records (none of its log pages), and the
                                           segments they introduce; <id> is that
                                           container's (11.13)
spidx/<repo>/<n>/_                         reserved (11.13): offsets of segments in a pack  If-None-Match       <= 1 MiB   as its pack
hold/<network_id>/<case_id>/_              §21.9's preservation hold, written by api;       api                 <= 1 KiB   its kind's (§21.9):
                                           first cluster only; UTF-8 JSON {version,                                        90 d, renewable
                                           network_id, case_id, kind, scope,                                               once, or 1 year for
                                           place_time_ms, expire_time_ms}, unsigned;                                       report_2258a
                                           scope "network" or 1 to 16 repo ids, each
                                           covering its repo's objects on every cluster and
                                           its gkm group (owner decision 527)
held/<repo>/<removal>/<name>               segment cluster; what a hold covers of a repo    If-None-Match       as the     until no hold
                                           whose copy here is removed: the object's bytes                       original's covers the repo
                                           and metadata, <name> its key without <repo>/,
                                           or record/<place> for a batch's record;
                                           <removal> the migration or deletion (11.12)
drops/<repo>/_                             the repo's drop table, each drop with the time   If-Match; created   <= 64 KiB  the repo; an entry
                                           evs saw it committed, the running drop job with  If-None-Match                  at most 30 d after
                                           its round and horizon, and dry runs (11.13)                                     its drop or dry run
                                                                                                                           ends, a void record
                                                                                                                           the repo's life
                                                                                                                           (11.13)
segment cluster (HDD)
seg/<repo>/<segment_id>                    one segment; segment_id = SHA-256 of its bytes   If-None-Match and   <= 8 MiB   while a retained
                                                                                            its checksum                   version names it; a
                                                                                                                           kind-5 segment until a
                                                                                                                           minute after the push
                                                                                                                           replacing its version
                                                                                                                           commits; or until an
                                                                                                                           executed drop's job
                                                                                                                           deletes it (11.13)
pack/<repo>/<pack_id>                      records and log pages older than 24 h, >= 256    If-None-Match and   >= 256 KiB history
                                           KiB or 7 d old (owner decision 136); reserved:   its checksum        or 7 d
                                           segments
dropscan/<repo>/<id>/<f>                   a drop job's or dry run's file: snap, cand,      If-None-Match                  30 d after its job
                                           mark, del, held, list, ask or res (11.13)                                       or dry run ends;
                                                                                                                           list files and
                                                                                                                           snap-0 the repo's
                                                                                                                           life
Redis (soft state, owner decision 136)     {evsq_} push sequence, {evsl_} leases, {evsh_} head cache, {evsd_} drop hints
                                           (11.9, 11.10, 11.13)
C_0 = SHA-256("UR evs 1.0 ref" || repo_id || ref_id);  C_v = SHA-256(C_{v-1} || push_id_v || SHA-256(Signed EvsPush_v))
```

```text
decides   head/ alone: a ref's state changes only by a head If-Match (If-None-Match to create)
immutable place/ log/ pb/ hp/ pmap/ pidx/ spidx/ seg/ pack/ dropscan/: created once; a 412 on equal bytes is
          success; never overwritten; deleted only whole, by evacuation, packing, orphan GC, consumption, retention,
          shred, a drop's job for kind-1 seg/ objects and its own dropscan/ files (11.13) or, for kind-5 seg/
          objects, the versionless purge (11.13) or a marker's collection (11.7), and place/ never in v0
cache     idx/: If-Match (owner decision 2), written only by folds of committed versions and removals (markers), each
          also in its push record, and deleted only by a copy (its sources), 11.7's collection or a shred; none
          decides an outcome
fences    repo/ (lifecycle CAS, 11.12), slot/ (created If-None-Match with its creating statement as its origin; a
          412 success only on that statement's own object, from M2 only under 23 h old, or after a retoken's
          takeover of its refused statement's object, step 6, and on a re-seed bytes compared after stripping
          erased keys, 11.13; rewritten only to drop erased keys, its origin kept; deleted for a dead record only
          as that record's own, 11.13 (owner decision 399); a versionless path's deleted by the purge or a
          marker's collection, 11.7, 11.13; deleted by a drop's job when only listed versions name it), drops/
          (the drop job's state, If-Match, 11.13)
keys      no key is a path prefix of another, an existing key followed by / at the new key's next byte or the
          reverse, which MinIO's directory-object listing needs (11.3; owner decision 234), so a byte prefix such
          as §10.6's gkm/kp/<sidecar_id>/<ref>.claim beside gkm/kp/<sidecar_id>/<ref> stands: entries end in .e
          beside their children's directory; map, spidx, hold and drops keys end in /_, pidx/ keys under a ref
          have fixed lengths, and no dropscan/ name is a path prefix of another; sentinel/_, each file cluster's
          readiness object, which xops writes once (§19.4; evs-30; owner decision 258), prefixes no family's
          key, none starting with sentinel
```

**Placement (owner decision 145).** The metadata tier grows only by whole clusters, never MinIO pools, whose PUTs can pass a precondition in a pool the key is not in (11.3):

```text
place     PUT /evs/v1/repos/<id> first creates place/<repo_id> {cluster id, creator sidecar_id} on the first
          metadata cluster (If-None-Match), naming the cluster that takes new repos (§19.9); on 412 it reads the
          object: the same creator continues on the cluster it names, and for the kinds a network holds one of
          (config, whose id the Genesis fixes, listeners, a Team's directory and its team record), so does any
          sidecar whose admin of the repo evs's guard honored (in config every config writer, owner decision 352),
          place/ keeping the cluster and creator it names, so another admin places such a repo whose creator is
          gone with its repo/ unwritten, its create stopped between place/ and repo/ or a restore having brought
          back place/ alone (owner decision 567); a move's driver, a repo admin, continues any repo's, moved whole or
          one after the other, since a storage coming back meets the placements it left, whichever device created
          the repo, and repo/ takes it only into its own tombstone (11.13.1); a store that merges brings repos of
          another log, which left no placement, and continues none; any other gets 409 REPO_PLACED and picks
          another id (owner decision 411); only then does it write
          repo/<id> there (If-None-Match), so of two racing creates exactly one places the repo, and a retry never
          moves it
resolve   evs and gkm read a repo's place/ once and cache it for the process's life, since it never changes (a 404
          for 5 s); every metadata object of the repo and its gkm group, batch records included, lives on that
          cluster, so each ref keeps one commit point
first     the first cluster also holds §7's proj/, projrows/ and rev/, §10.6's per-sidecar gkm/ objects (ReaderKeys) and
          §21's hold/
form      each cluster's drives and erasure set are §19.6's and §19.9's (owner decisions 116, 139); a repo's
          cluster changes only with a later move tool that keeps one commit point
```

**Authorization.** The daemon's §7 service token (aud `evs`, scope `repo:<id>:deposit|r|rw|admin`, 15 min) never leaves it (I-7). evs verifies it offline, checks §7.8's `rev/` objects for its three subjects, honors a scope only while its newest verified state agrees (D-ACL-21), read from §7.9's verified `{acl_}e` cache, which only api writes, else from `proj/`, and takes the token's (`ur_sidecar_id`, `ur_client_id`) pair as §5's binding, as the exchange bound it when it minted the token, checking in its own state only that `ur_sidecar_id` is an admitted, unrevoked sidecar of the token's network, so a rebind's old client reads for at most the token's 15 min and its writes meet the `rev/` object every write reads (owner decision 377); `admin` covers FORCE, DELETE, BASE, ERASE, CUT, CLOSURE and its uploads (in the team directory too, whose `admin` §7.8 mints only to its consented, not-read-only admins; 11.12), DROP pushes, their cancels and dry runs, re-seeding, deletion and restore, and in §19.10's re-seed mode only `/reseed` (§7.8). evs-7 is evs's 7-day service log (§19.8). A local store takes no token (owner decision 816): its holder authenticates each caller by the sidecar identity of its `evs/store` socket and computes the scopes the exchange would mint from the store's own log, which the guard honors as it honors a token's, so api mints nothing for it and no `rev/` object is read (11.13.1).

**The head** (D-EVS-29) is server-internal, never a client wire format:

```proto
message EvsHead {                       // head/<repo>/<ref>; written only by If-Match (create: If-None-Match)
  uint64 version = 1; bytes chain = 2;  // v, C_v
  bytes push_id = 3;                    // the push committed at v
  uint32 ref_kind = 4; uint32 ref_mode = 5; bytes owner_sidecar_id = 6; bytes sealed_ref_name = 7;
  EvsOverlay base = 8;                  // an overlay's (ref_id, version)
  AuthPin auth = 9; reserved 10;        // authorization pin (n, A_n), §7.9: never falls (below)
  bytes group_id = 11; uint64 generation = 12; bytes generation_commitment = 13;  // generation pin: never falls
  EvsPathEpoch path_epoch = 14;         // 11.6
  bytes window = 15;                    // 64-byte EvsWindowEntry records, versions v-w+1..v, oldest first;
                                        // w in 64..127, at most 255 while folds lag (11.7)
  uint32 fence = 16;                    // raised by every write that changes no version (below, 11.13)
  EvsSealLease lease = 17;              // git mode: {push_id, until_ms}, or empty
  bool deleted = 18;                    // DELETE committed; a later push to the name continues the versions
  bytes window_base_chain = 19;         // C at version v-w, so the window's chain is computable forward
  uint64 folded_through = 20;           // 11.7's horizon: file changes folded or replaced, directory deltas applied
  int64 written_ms = 21;                // evs's clock at this head's write
  int64 fence_ms = 22;                  // its writer's clock at the newest evacuation fence (outcomes)
  EvsCollect collect = 23;              // 11.7's marker collection: done, through and a window's until_ms
  uint64 index_epoch = 24;              // on a ref holding an index: its newest CUT's version, else 0 (11.12);
                                        // never falls; a re-seed sets it from the newest CUT it replays
  bytes refused = 25;                   // 16-byte EvsRefusal records, at most 8, oldest first (outcomes)
  int64 refused_ms = 26;                // its writer's clock at the newest refusal fence
  uint64 consumed_through = 27;         // a deposit ref's newest CONSUME mark, never falling (11.12's deposits)
  uint64 absent_from = 28;              // the first version a re-seed brought back without content (11.13), or 0
}
message EvsOverlay { bytes ref_id = 1; uint64 version = 2; }
message EvsSealLease { bytes push_id = 1; int64 until_ms = 2; }
message EvsPathEpoch {
  uint64 current = 1;                   // p: the generation whose RK derives K_path
  repeated EvsEpochSource sources = 2;  // at most 3 older epochs still holding entries, newest first; 2 while
                                        //   every due is batched (11.6's commit row)
  uint64 due_generation = 3;            // a generation that requires a new epoch, or 0
  bool due_blocks_creation = 4;         // unused: written false, read past (owner decision 585)
  int64 due_by_ms = 5;
  int64 block_until_ms = 6;             // a mapper's creation block (11.6), or 0
}
message EvsEpochSource { uint64 epoch = 1; bytes map_sha256 = 2; }
message EvsCollect { uint64 done = 1; uint64 through = 2; int64 until_ms = 3; }
```

```text
entry     EvsWindowEntry, 64 B, fixed layout: push_id (16) | statement_sha256[0:16] (16) | place (20) | paths_digest
          (8) | flags (4: bit 0 the push creates a path; bit 1 its change list is in the payload under changes_root;
          bit 2 PATH_EPOCH; bit 3 FORCE, DELETE, BASE or ERASE; bit 4 it replaces or removes a versionless version,
          its record listing the purge's candidates (11.13); bit 5 a DROP push (11.7); bit 6 a version that a
          re-seed brought back without content, which its record names (11.13's re-seed row); bits 16-31 its change
          count, saturating)
refusal   EvsRefusal, 16 B, fixed layout: push_id[0:8] (8) | statement_sha256[0:2] (2) | code (2: the refusal's
          status and reason, from evs's fixed code table) | until_s (4: UTC seconds, rounded up); only outcomes'
          refuse row adds one, and any head write drops each whose until_s its writer's clock has passed, but
          one by a process whose clock §19.6 finds unknown or over 50 ms off drops none
digest    a 64-bit Bloom filter, k = 2, over each changed token path and, when the change list is not inline, each
          covering prefix: indexes from SHA-256("UR evs digest" || token path)[0:4] mod 64 and [4:8] mod 64; evs
          queries a path and each of its prefixes: a match only sends it to the statement's change list, and a miss on
          all of them proves the push changed neither the path nor a prefix holding it
size      at most ~0.85 KiB of fields, 127 entries and 8 refusal records: ~8.9 KiB, typically ~7 KiB with no
          record, so its xl.meta is one 4 KiB block (or three 1 KiB blocks) on each drive; a log page holds its 64
          versions' entries and Signed EvsPush statements and C at both ends, at most ~290 KiB
fill      at step 7 evs appends P's entry from the statement it checked and the place its batch write returned;
          readers never parse the head object (they get 11.9's head summary)
etag      every head write raises the version or, for a write that commits nothing (a refusal record, a fence, a
          seal lease, a creation block, dropping drained path-epoch sources, a collection window), the fence, so an
          ETag never repeats; only evacuation's fences also set fence_ms, and a refusal fence sets refused_ms
          (the outcome rules below)
trust     a wrong place, hash or digest can only produce a missing or mismatched statement, which breaks the chain
          and alarms; the digest cannot hide a change, because readers check every returned statement's change list
```

**Batches (D-EVS-30):**

```text
key       pb/<yyyymmddhh>/<mm>/<instance>-<seq>: the UTC hour and minute the batch was opened, the evs process's
          random 32-bit id (8 hex) and its counter within that minute (8 hex)
bytes     header {"URpb", format 1, or 2 for a batch holding staged segments or purge candidates, instance, minute,
          seq, created_ms, record count} | records | index | trailer {index offset, SHA-256 of all bytes before it};
          at most 256 KiB, or one record of up to 1 MiB; an evacuator that does not know a batch's format leaves it,
          alarming
record    {type, repo_id, ref_id, push_id, signer_sidecar_id, time_ms, length, body}; push: the Signed EvsPush and its
          payload (11.6); part: the Signed EvsPush, EvsPushPart k, its receipts and the head version evs checked it
          at; seal: the Signed EvsPush, its parts' places and each part's changes_root and first token path, the root's
          empty path a 52-byte item of place and changes_root alone (owner decision 376);
          reseed: a re-seeded push or part (11.13); a push's or part's record carries its staged segments
          after its payload, and a push's or seal's record replacing versionless versions lists the purge's
          candidates, a part's never (11.13; owner decision 405)
place     an EvsPlace (11.6), 20 B: where a record's bytes are
open      each evs process holds one open batch per metadata cluster, for repos placed there; a request's record
          joins it at step 6 (a part or seal at its own step), and the request waits for that batch's write
flush     a process writes an open batch when it reaches 256 KiB, when its oldest record has waited 20 ms, or at once
          when it has no batch write in flight there and took fewer than 50 records in the last second; at most two
          batch writes in flight per process and cluster; a record over 256 KiB is a batch alone
write     PUT If-None-Match, the SHA-256 as x-amz-checksum-sha256; a 412 reads the key back: equal bytes are success,
          others a fault that alarms; an unknown outcome GETs the key: equal bytes written, 404 written again with the
          same bytes; with the store unreachable, every waiting request gets 503, retryable, since nothing it carried
          reached a head
bind      step 7 adds P's window entry with the place, so a record is committed only at the place its version's entry
          (window or log page) names; another copy of P (a retry on another process, a part posted twice) is dead
          weight that evacuation drops (11.13)
read      evs reads a record by range at its place; on 404 (evacuated) it finds the version in pidx/ (11.13) and
          caches the record, every reader of a window version's record doing so: the newest rule, fold, purge,
          collect, step 4 and the log route (owner decision 383); readers
          verify what evs returns as before: statements by signature and chain, payloads by the statement's hashes
cache     each process keeps the records it wrote or read by place; they never change
latency   under light load a push's record is written at once, in step 6's round: no added round; under load it
          waits at most 20 ms, ~10 ms on average
```

**Push (owner decision 2):**

```text
client 1  choose push_id P; seal the changed content, each record's body streaming from its content's Blob into
          its frames and only an inline chain (at most 16 KiB padded) read whole (11.6's record row;
          owner decisions 814, 815); build the statement on the head it read (v = b, C_b)
       2  PUT each new segment (chains over 16 KiB; at most 4 at once; a versionless record padding to at most 16 KiB
          is staged in the payload instead, but an ur/lfs object, which is always an upload, 11.7) with ?push=P,
          streamed from its Blob with its exact length as Content-Length; every attempt, a retry or the
          resend under a new token after a 401, reads it again from its start, so none holds it in memory, and a
          local read failure ends the upload with that error (11.13's uploads, body row; owner decision 814): evs
          streams it with If-None-Match and its id as x-amz-checksum-sha256 and answers 200 {receipt} (11.13's
          uploads); the client posts only after every 200
       3  POST .../push {Signed EvsPush, payload, receipts}
evs    4  the head first: its verified cache entry (11.9) when that version is at least b, else a cluster GET, a
          round (any refusal rests on a cluster read, outcomes below), with the head of any other ref a `reuse`
          source names; then one round on the repo's cluster, after it, so that 11.7's rule combines what it reads
          with that head's folded_through: repo/<repo> (cached at most 5 s), every changed entry (while the head
          lists sources, by 11.6's read rule, with the source copies the payload's source paths name), each `reuse`
          source (committed in its ref's entry, or, with its statement, in that ref's window) and, from the
          process's cache or batch ranges, the statement of each window version after that folded_through whose
          digest matches a changed path or a prefix holding it, and for a PATH_EPOCH, of each window version after
          its map's source that creates a path, and the statement and DROP body, never the lists, of every window
          version with bit 5 set, whatever its digest and folded_through, which 5h's DROPPED check reads; for
          versions older than the window, the log pages that settle them
          (cached); the authorization state and the generation record from evs's caches (§10), the gate view read
          again at every run of step 4, the first and each rerun after step 7's 5 s window passes or a 412 (owner
          decision 377); the round's store reads at most EvsSettings.EntryReadConcurrency (64) in flight, a read
          past it waiting for a slot under the attempt's ctx (11.15's fan-out; owner decision 780)
       5  checks:
          a  retry: P already committed (the head window, or the log pages of (b, b+64]) -> 200 {its version}; a
             committed P with another statement hash -> 409 PUSH_ID_REUSED; P in the head's refusal records ->
             their status and code with recorded: true (outcomes' refuse row), and 409 PUSH_ID_REUSED when its
             record's statement prefix differs
          b  signature by the token's sidecar and client; time_ms within 10 min (parts and seal: 30 min), a time_ms
             further ahead of evs's clock getting 429 TIME_AHEAD with retry_after_ms, which refuses nothing, so a
             refusal record lasts at most twice that bound and 1 s; statement within its bound; payload hashes (11.6)
          c  scope, ref kind and ref mode rules (the refs table below), 11.7's versioning refusals and lock, and the
             repo's format (11.6), else 409 VERSIONING, a format-2 evs's answer outside §19.11's gate, while
             format-1 evs answers a format-2 construct in a push, part or seal 409 FORMAT_UNSUPPORTED
             {needs_format: 2}, and a format-2 repo/ on a format-1 binary 503 with Retry-After before step 4,
             writing nothing; a DROP's kind, path, consent and cancel rules and, for a
             drop but never a cancel, its network's evs_drops_per_day (11.7's refused row); the erasure ref's id
             only with ref_kind erasure, and ref_kind erasure only at that id (409 REF_MODE; 11.6's ref ids row);
             repo/ state active; 11.13's storage limit
          d  pins (the gate below): the auth pin (n, A_n), generation and C_g satisfy §10.6's gate predicate against
             the newest authorization state evs holds, the gate view this run of step 4 read, the view bound at
             arrival serving only 5b's identity check (owner decision 377), and neither pin is below the head's; a
             config repo's first push alone carries auth {0, A_0}, since it is signed before base 1, whose A_1 hashes
             that head's C_1 (§7.9's Bootstrap), and evs takes that pin on no other push; index epoch: a CUT, and a
             push other than a CLOSURE that creates or replaces an entry version with versioning 2 (an index file,
             11.14), names index_epoch equal to the head's, else 409 INDEX_EPOCH (11.12's cut row)
          e  path epoch: the head's current one, or on a ref with no head the epoch its first push names, which the
             new head takes as its current epoch with no sources and no due below p, a due counting from p (owner
             decision 232): on a ref that is no overlay any p with 1 <= p <= the push's generation, on an overlay its
             base ref's current epoch, and on a deposit or erasure ref 1, else 412 PATH_EPOCH; PATH_EPOCH: a shared
             or owned ref (deposit and erasure refs: 409 REF_MODE), a newer generation, its map's parts present and
             under 24 h old, its source a version at or below the head with a matching chain and of the head's current
             epoch (owner decision 228; else 409 MAP_SOURCE), its tail covering every creation the window holds after
             it (else 409 with the paths), nothing unfolded after its process's fold (11.6, 11.7 (4)); a creation
             before block_until_ms, a mapper's block, -> 412 PATH_EPOCH_DUE, the one creation refusal a due brings
             (owner decision 585)
          f  base: git mode b = v (TIP) and no live lease of another push; file mode b >= v - 63, so the push lands
             within (b, b+64], and C_b matches the history, else 409 BASE_STALE, carrying EvsDepositHead from the
             cluster head on the caller's own deposit ref (11.12). With EXACT_HEAD, additionally require the signed
             (base_version, base_chain) to equal (v, C_v) for this ref, including (0, C_0) at creation. A mismatch
             is final 409 BASE_STALE. The head If-Match in step 7 binds this check to commit. Repeat it on a lost
             CAS, also at the seal of a multipart push. Step 5a still returns the original success for an already
             committed identical push. Git-mode pushes carrying EXACT_HEAD are invalid.
          g  path-level CAS on each changed file path, from the caller's read when its write named a version
             (11.20's `Write`; owner decision 407): its newest committed version (11.7's rule: the entry, or a
             newer version after the folded_through of the head read before it) equals base_entry_version, 0 naming
             it absent, each new version following 11.7's versions rule (a creation's max(b, m) + 1, b the effective
             base version, an overlay's chain included; else 409), on a rerun
             too; directory deltas merge, but for 11.7's two-way check of a removed directory and its bound (409
             DIRECTORY_FULL); git mode: implied by f, still checked on paths the ref holds a version of (an overlay's
             others rest on TIP, 11.7)
          h  new segments: each receipt valid, for this repo and this signer, under 24 h old; every other segment a
             new version names appears in a committed version evs read in step 4 (the path's base, a path the push
             deletes, or a `reuse` source); evs does not HEAD segments, and a locator to an upload that never
             completed fails only that file's reads, which readers alarm on; kind-5 locators only in versionless
             versions, each naming a staged segment of this push, an upload of this push whose receipt is marked
             versionless, or an unstaged kind-5 locator of its path's base version or of a path this push removes,
             never a reuse source's; a versionless version's kind-1 locators only from its path's base version or a
             path this push removes, and no kind-2 locator; no slot a versionless version names named by another
             path's version, but a version the push creates may name the slot of a path this push removes (a rename),
             and no slot that its base or a removed path's version names, where that one is versioned or has a kind-1
             locator, named by a versionless version without one (11.7's keys row), each kind-5 segment or slot of a
             removed path named by at most one new version of the push, checked across parts at the seal; else 409
             VERSIONING; no base, deleted path or reuse source a DROP lists (11.7's
             fence; 409 DROPPED); from M2 (11.22), every slot a new version names introduced by this push or named by
             a version step 4 read, and on a deposit ref only by its own push (409 SLOT_UNKNOWN, recorded, as an
             unknown slot is; owner decision 399); a DROP's written boundary and its lists' base (409 DROP_BOUNDARY,
             DROP_LIST; 11.7); then the push's purge candidates (11.13)
       6  for a push with new slots, one round PUTs each slot first (If-None-Match), with its creating statement as
          its origin (push id, statement hash prefix, ref, signer sidecar, base version, path epoch, mode: at most
          190 B) in object metadata, which no client is shown; a 412 takes the existing object only under its own
          statement's origin (equal bytes, from M2 (11.22) only if a HEAD shows it under 23 h old, else 409
          SLOT_STALE, as a re-upload gets SEGMENT_STALE; unequal ones send evs to a cluster read of the head, where
          5a finds P committed if an ERASE rewrote it, else alarm); a retoken meeting the slot its refused statement
          created (an origin naming a push on this ref by this signer in a lower path epoch that the head does not
          show committed, equal bytes, no hold) takes it over, deleting that object by a DELETE naming its
          LastModified once it is past SlotSettleAge (2 s) and creating its own, a CLOSURE uploaded and charged once
          across it; any other origin, or none, is 409 SLOT_STALE (owner decision 399); then one round appends P's
          record, which keeps no slot body (11.6's payload row), to the process's open batch, a batch opening only
          while the process's clock is sure (§19.6), and awaits its write (batches, above), so a crash between
          leaves at worst a slot no record names, which that statement's retry takes and which otherwise stays, at
          most 8 KiB, unless a later pass over slot/ collects it (owner decision 400); if the
          window would pass 127 versions, fold any of its oldest 64 still unfolded (If-Match) and PUT log/<n> for
          them (If-None-Match; equal bytes on 412), or, if that cannot finish within the 5 s rule, page nothing (up
          to 255 versions; then 429 FOLD_BEHIND)
       7  PUT head {v+1, C_{v+1}, P, the push's pins, window + P's entry (P, statement hash, place, digest, flags)
          - any paged out, window_base_chain, folded_through, written_ms, lease cleared, and for a CUT index_epoch
          v+1} If-Match step 4's ETag: the commit point; issued only within 5 s of step 4's reads, else steps 4
          and 5 (a-h) run again first, reading all but the entries again: 5g keeps those with the folded_through
          they were read after, as after a 412 (11.7), so a push whose entries alone take a store more than the
          5 s to answer still commits
       8  outcome (below): 200 -> reply 200 {v+1}, with EvsDepositHead on the caller's own deposit ref (11.12);
          then the push sequence and hints (11.10), usage events (11.13),
          the head cache entry (11.9), a DROP's or cancel's append to drops/<repo>/_ with the clock read after
          step 7's 200 as its seen_ms (If-Match, retried on 412; owner decision 397) and its {evsd_} hint to
          taskworker (11.13), the fold of the oldest 64 if 96 are unfolded, and, 60 s later, the purge of its
          candidates (11.13), off the reply path
parts     a push over 1 MiB or 1,024 entry writes goes in n <= 1,024 parts within both bounds, and so does one whose
          payload leaves its statement no room, since evs appends a payload, or a part with its receipts, beside the
          push's statement as one batch record of at most 1 MiB: a builder leaves each record that room, and evs
          answers one past it 400 INVALID before its budget and slots, never 503; a part holding no
          change only when it holds a slice of a spilled section such as sealed metadata or, in format 2, a DROP's
          lists (owner decision 376): such parts come after
          every part that holds a change, carry no changes_root and are no leaf of the statement's root, and
          parts_sha256 covers them, evs recording and hashing them with no entry check (owner decision 239), each
          part's sections field carrying its slice of the payload's other sections (11.6's Bytes), a DROP's body
          whole in part 1 and its lists after it in part order, in parts that hold no change once its changes end,
          and a DROP with no change at all stating the empty change list (owner decision 376; DESIGN-DETAILS.md
          section 10); the client builds each part into a Blob (11.15; owner decision 815), signs the statement
          with part_count, parts_sha256 and changes_root, then POSTs
          .../push/P/<k> {Signed EvsPush, EvsPushPart k, receipts}, at most 4 at once; evs runs steps 4, 5 (a-e, g,
          h) for that part's entries, appends the part, its receipts and the head version it checked as a batch
          record (a batch alone above 256 KiB) and answers 200 {place}, a re-seeded part being an EVS_BATCH_RESEED
          record read where a part is (owner decision 402), which Resolve, as its seal, judges with the fence in
          place of the time clause (below; owner decision 564); a part posted twice is two records, and the seal
          names one; git mode first takes the seal lease
lease     git mode: POST .../push/P/lease {ref_id, base_version, ms <= 120,000} (rw), after the push's segments and
          before its parts: it reads the head as step 4 does, and one head CAS sets lease {P, until} and raises the
          fence without changing the version, only if v = base_version and no other push's lease is live (P's own
          -> 200; P in the head's refusal records -> their refusal, as 5a); on 412 it rereads the head from the
          cluster: the version still base_version with no other live lease -> the CAS again on the reread ETag, at
          most 8 times, then 429 BUSY; another push's live lease -> 429 with retry_after_ms; another version, read
          from the cluster -> 409 non-fast-forward; other pushes to the ref get 429 with retry_after_ms until the
          lease ends or the seal clears it; reads never wait; an expired lease is ignored, and the seal still
          commits only by TIP and the head If-Match, so a stalled holder cannot commit over a newer tip
seal      POST .../push {Signed EvsPush, the parts' places, its slot bodies} within 30 min of time_ms, a retry
          carrying the bodies again and a client splitting a push whose bodies pass the seal's bound (owner decision
          400): evs reads the parts at their
          places and, in that round, the head from the cluster, since a git-mode push's own lease left the cached
          ETag stale (one part missing -> 409 PARTS_MISSING, which records and refuses nothing: the client posts
          that part again and seals P again, as it does, in 11.13's reseed mode, for a part place whose batch minute
          is older than an EvsSettings bound, 24 h by default, under the 25 h after which evacuation can judge a
          part, so no seal names a part evacuation may have judged; owner decision 564), checks them against
          parts_sha256, runs a DROP's body and list checks, which no part runs, over section 9 from part 1 and
          section 10's slices in part order, streaming (owner decision 396), lists the push's purge candidates from
          every part's replaced versions less every id any part's versions name (11.13; owner decision 405), and
          runs step 5 (a-f, h's age check on every part's receipts, and h's DROPPED check of each part's bases and
          sources against their refs' heads, reread from the cluster) against that head; in file mode, if the head
          moved after the earliest version a part was checked at, it reruns 5g's rules for each part against every
          statement after the version that part was checked at (a statement's prefixes sending it to that push's
          change list): a later change to one of its file paths refuses it (409 with the paths), and directory
          deltas merge, except that a later removal of a directory D refuses a part changing D or a path below it, a
          later delta to D refuses one removing D, and the parts' deltas are checked against D's bound by 11.7's
          rule (409 DIRECTORY_FULL, once recorded); then step 6's record (the seal) and step 7, so a git seal fails
          412 only on a write after its read; a failed seal leaves its parts to evacuation; an import is cut at
          commits of its tip's first-parent line into ordinary descending pushes, each within 512 parts and each
          carrying an EvsImport signed for that push's own commits (owner decision 241); where one step of that
          line is too large for a push, the import first brings the merged side into a helper ref of its own,
          which the step's push names as a source (11.11's import row; owner decision 242)
costs     steps 4, 6 and 7 are three sequential store round trips, 40-80 ms (owner decision 2), with the head from
          the verified cache and step 4's statements in its round; an uncached head adds one, new slots one, a
          retry after a 412, of a push, seal or lease in either mode, two (its reread and new PUT; three when a
          file-mode rerun reads statements or entries again), a recorded refusal one, each part three, a seal four,
          a lease one; the batch write adds at most 20 ms under load and none when light
```

**Linearizability.** A ref's history is its head's sequence of successful If-Match PUTs, evaluated under MinIO's namespace lock with quorum reads (strictly since PR #21653) and read-after-write consistent (§22's suite checks both), and a PUT whose answer was lost, cancelled or timed out takes effect before the next request on its key or never (§19.6's settle rule, D-OPS-20), so the lock's order is the history even when answers are lost. Nothing a push writes before step 7 is visible: readers and writers use only versions whose push the head history names, at the place it names; unfolded versions are themselves in the head. A push linearizes at its step-7 PUT, where its checks hold: each reads an object that PUT's If-Match covers (head pins, path epoch, index epoch, tip, base window), a state evs read in step 4, at most 5 s before it, from a cache at most 5 s old (repo/ state; the authorization state, as fresh as §8.9 delivers it), or a receipt's age. `idx/` entries are read state outside the If-Match, sound by 11.7's rule: each was read after a head whose folded_through it is combined with, and every later version is in the window that PUT's If-Match covers; while sources stand, a path that no epoch's GET found is read again in the current epoch, which the copy writes before it deletes a source copy, and a removed or fresh prefix entry stops any fall-back to a source (11.6). File-mode pushes commit only if their paths are unchanged since their base, as in a serial order; git-mode pushes only on their tip. A refusal the head does not settle linearizes at the head CAS that records it (outcomes), after which no attempt of its push id commits.

**Outcomes (D-EVS-23):**

```text
retry id  a push id names one statement; the client retries with the same push id and statement, one attempt at a
          time, until it gets 200, 409 or 412, and the lb re-sends a POST whose upstream erred, answered 503 or sent
          nothing for 30 s to a sibling while its client waits (warp/warpctl/config.go:1317-1320), so attempts may
          overlap, and one may reach its evs handler at any time, even after another's answer reached the client;
          a committed push id returns its original version from the head window or from the log pages of
          (b, b+64], packed or not, however many commits followed, and a recorded one its refusal (refuse, below);
          evs's client reads a 502 or 504 whose body is not an evs refusal as the lb's, no answer from evs at all,
          and sends the same bytes again after ReadRetryWait, so a streamed segment PUT an lb drain cut retries and
          lands once, the lb streaming those PUTs unbuffered (owner decision 410), each attempt reading the
          segment again from its start rather than holding it in memory (11.13's uploads; owner decision 814)
fence     evacuation's fences raise the head's fence and set fence_ms (GC raises none, 11.13); refusal records,
          leases, blocks, source drops and collection windows set no fence_ms and end nothing; an attempt that may
          issue step 7 (a push or seal, never a part) and reads a head whose fence_ms, from a write it did not
          make, is later than its own
          arrival less 100 ms ends with 503 {push_id, outcome: unknown} and no further step 7, so a fence ends every
          such attempt that arrived before it, whether it read the head before the fence or after, and one arriving
          after it fails the time or receipt-age check the fence waited out (Resolve, below; 11.13's orphans); the
          margin needs every clock that writes fence_ms or an arrival within 50 ms of UTC: chrony on the evs, gkm
          and taskworker hosts, alarmed past 25 ms (§19.6); an evs process whose offset is unknown or over 50 ms
          answers pushes 503 before step 4, and a taskworker in that state raises no fence and GC deletes nothing,
          so a pending record or an unadopted segment simply stays
refuse    every refusal rests on a head read from the cluster (a cached step 4 that would refuse reruns with a GET),
          and one on a repo/ that is keying, arriving or deleted on a repo/ read from it, since another process may
          have opened or restored the repo within the 5 s that this one keeps what it read, which holds for the
          segments and the path-map parts that go before a push too;
          one the head or a terminal repo/ state settles for good (5a, 5c's shredding and ref rules, DROP_KIND and
          VERSIONING from a config or mailcfg repo, a git-mode ref or a creates-only ref, 5d's pins and an
          index_epoch below the head's, 5e's epoch and tail, 5f, 5g's path and removal checks, 11.12's rekey rule) is
          final, and a part's needs nothing more, since only its push's seal commits; before answering any other
          (5b's time, 5c's scope, keying, deleted state or storage limit, VERSIONING from the lock, §19.11's gate or
          a DROP's versionless head, FORMAT_UNSUPPORTED, DROP_PATH, DROP_CONSENT and DROP_STATE, 5d's predicate and
          an index_epoch above the head's, 5e's map parts, EPOCH_SOURCES_FULL and a block's PATH_EPOCH_DUE, 5g's
          DIRECTORY_FULL, 5h with DROPPED, DROP_BOUNDARY and DROP_LIST, step 6's SLOT_STALE, 11.12's
          NOTHING_TO_ERASE), evs records it: one head CAS, the push's refusal fence, raises the fence and adds {P,
          its statement prefix, the code, until} to the head's refusal records, until being time_ms plus P's bound
          (10 min, a seal's 30 min) and 1 s, retried after a 412 at most 8 times until it lands, P shows committed
          (-> 200) or P shows recorded (-> that refusal), else 503 {push_id, outcome: unknown}; then an attempt of P
          that read an older head fails its step 7 on the new ETag, one that reads the record gets it from 5a, and
          one that reads the head after the record lapsed fails 5b, the dropping writer's clock being within 50 ms of
          UTC, so no attempt of P, however late it reaches evs, commits after the answer, a stale over-limit list
          included; with 8 records live, or a refusal fence under 1 s old (refused_ms), evs answers 429 with
          retry_after_ms instead; a 429 refuses nothing, and the client retries P
first     a push creating its ref, whose head is absent, records a refusal in a placeholder head created
          If-None-Match at version 0 with no window, kind or mode, which reads, listings and GET .../refs treat as
          absent and the ref's first commit replaces by If-Match, as a later push continues a tombstone head's
          versions; a creating attempt then fails If-None-Match and meets the record on its reread; the
          placeholder stays, as a tombstone head does; evacuation fences a ref with no head by creating the same
          placeholder with its fence raised and fence_ms set (11.13; owner decision 203), and a creating attempt
          then fails its If-None-Match and ends at the fence
412       reread the head from the cluster; P committed -> 200; P recorded -> that refusal (5a); else, since an ETag
          never repeats, the old PUT can never apply: a fence after the attempt's arrival ends it (above); otherwise
          step 5 (b-h) reruns against the reread head, pins and path epoch included, then step 7 on its ETag: in git
          mode only while its version is still b, another push's live lease answering 429 with retry_after_ms and a
          higher version 409 non-fast-forward; in file mode at the next version, 5g keeping the folded_through its
          entries were read after (11.7); at most 8 times, then 429 BUSY with retry_after_ms, since another attempt
          of P may still land; or 409 with the conflicting paths
unknown   a timeout (evs waits at least the store's request deadline), EOF or 5xx on step 7 deletes nothing: evs
          rereads the head from the cluster (3 tries, 200 ms apart), a read §19.6's settle rule orders after the PUT,
          which has then landed or never will; P committed -> 200; P recorded -> that refusal; the ETag still the
          one step 7 named -> within 5 s of step 4's reads reissue the identical PUT, else rerun steps 4 and 5 (b-h)
          and issue step 7 anew if they pass, or refuse by the refuse row, whose recording CAS on that ETag also
          fails the first PUT; another ETag -> as 412; the store unreachable -> 503 {push_id, outcome: unknown};
          the client's retry resolves it
cleanup   none at answer time: a refused or unknown push's record and the slots it created stay until evacuation's
          Resolve finds it dead, which no attempt, earlier or later, survives (11.13), and a slot it listed and
          did not create is not its to clean up (owner decision 399); nothing in idx/ was written
evacuate  hourly, 11.13's evacuation resolves every record of batches over 25 h old, fencing a ref, one with no head
          by a placeholder head, before it drops a pending record, and finds orphan pushes without trusting the log
Resolve   head window, then at most two log pages of (b, b+64]: P is committed at u, with its place, iff they name P
          at a version u in (b, b+64] (file mode) or at b+1 (git mode); dead iff not committed and the head is at or
          past b+64 (git mode: b+1), or its statement can no longer pass the time checks (time_ms + 35 min) and the
          head's fence_ms is later than that; otherwise pending; log pages never change while their repo stays, so
          evs caches them until a record that one names is found nowhere: a repo that left and came back has the
          same versions in other batches; a re-seed's records, a one-part push's, a re-seeded part's and a reseed
          seal's, take the fence in place of the time clause, dead only on a head whose fence_ms is at or past the
          time the evacuation run held the record, never because time_ms + 35 min has passed (11.13's resolve row;
          owner decisions 404, 564)
```

Invariants (§22 model-checks them):

```text
I-EVS-1  a committed head's dependency closure (statements, payloads, entry versions, segments, slots) stays
         readable, except keys a committed ERASE or a shred destroyed, the content of versionless versions that a
         committed version replaced (11.13's purge), and the content of versions an executed drop lists (11.13's
         drop job)
I-EVS-2  no answer deletes anything: a slot goes with a push only once Resolve finds that push dead and only if
         that push's statement is the slot's origin (owner decision 399), and a batch record only once Resolve
         finds its push dead or committed at another place
I-EVS-3  a push id commits at most once; its retry returns the original version; once any attempt of it is
         answered a refusal, no attempt of it commits, however late it reaches evs, save one validated before
         its repo's shred began, which the shred destroys (11.12): the head settles the refusal for good, or
         records it until the statement can pass 5b nowhere
I-EVS-4  pending state never evicts the newest committed version of a path, and a reader finds that version in its
         entry or its push payload
I-EVS-5  no segment becomes reachable after GC decided to delete it: a push, or a seal for its parts, adopts only
         an upload under 24 h old at its last check and writes its batch record before its head write; evacuation
         settles every record before its batch goes, a committed one behind a pidx/ entry that names its
         segments and a pending one by a fence on its ref, a ref with no head by a placeholder head; and GC
         deletes a segment only once no batch is left from before its LastModified + 24 h + 2 min, no pidx/
         entry read after that names it, and by a DELETE that names its LastModified (owner decision 203)
I-EVS-6  a file path's newest committed version is in its idx/ entry or the head window: a file version leaves the
         window only once it is folded or a newer window version of that file replaces it, and a removal only once
         its marker is written, which stays until collected past the horizon (11.7); a directory delta leaves only
         once it is applied to its name table; older versions are reached by the history walk
I-EVS-7  a batch is deleted only after each committed record it holds is in a pack or parcel that a pidx/ entry names
I-EVS-8  a file-mode push commits at u only if each file path it changes has, through u-1, newest version equal to
         its base_entry_version (0 naming it absent, a removal one of its versions), each creation's version
         max(its push's base_version, the newest removal its marker or the window holds) + 1, so a path's versions
         never restart, however folds, reruns, copies and collections interleave, and 11.7's two-way directory
         checks hold; a head read or listing at v serves each path's newest version through v and none newer
I-EVS-9  a kind-5 segment, or a slot that only a versionless path's versions name, is deleted only once every
         version naming it is versionless and replaced by a committed version at least 60 s earlier by the
         deleting process's clock, and no hold keeps it; every path's newest version keeps its content
I-EVS-10 no committed version names a kind-5 segment except the version that introduced it, that path's later
         versions on the same ref in turn, and rename targets in the push that removes the path; a staged
         segment only its introducing version; a versionless path's slot only that path's versions and, in turn,
         the rename target of the push that removes it
I-EVS-11 at a ref version, each document key has at most one version in the all partition and at most one in each
         bucket's shards, and a reader's merged view holds each document's newest indexed version or nothing; the
         push that removes an expired bucket adds each of its documents to all or, for one a newer bucket holds
         only older entries of, to that bucket's shards (owner decision 385)
I-EVS-12 a roll-up commits only from the lock version its runner took, so two roll-ups of one bucket never both
         commit
I-EVS-13 in a slot-keyed repo, once an erasure completes, no stored index file version holding the document
         has a key a reader can obtain: current versions were rewritten under fresh keys by its CLOSUREs, every
         older version still stored, staged copies included, shares a slot key its ERASEs destroyed, and after
         its CUT on that ref no push but a CLOSURE wrote it into an index file version (I-EVS-17), a CLOSURE
         only into a file whose replaced version held it, which the erasure's list or path CAS then covers;
         this holds whatever pushes were prepared, delayed or sealed late, with no indexer and every hint lost;
         it speaks of evs's storage, and a device's search cache, which keeps a kept record's wrapped slot key
         block, drops every record whose slot key an ERASE destroys at that ERASE's hint (§5.9's holds and
         delete rows; owner decision 289)
I-EVS-14 every directory card, repo file and notice a reader accepts was written by the sidecar §16.11's path rules
         allow at the version's auth pin, and, where the format signs inside, signed by the same key; a card's or
         notice's signer passes §16.11's card row, admitted and not revoked, reaped, suspended or parked at the
         card's pin and, for a member device, consented, and a repo file's held the right at its push's pin, judged
         by retained history (§16.11's repo file row); any other version is ignored and alarms
I-EVS-15 a drop deletes a kind-1 segment or a slot only once every committed version naming it is listed by a drop
         whose window passed with no cancel and whose list its job proved exact; the job's two scans, at snapshots
         taken after evacuation's horizon had passed by 12 min the time evs saw each such drop committed, found no
         other version naming it, a git-mode push's new-objects list counted as naming what it introduced; the
         horizon had passed the object's LastModified + 24 h + 2 min; no hold keeps it; and the DELETE names its
         LastModified (owner decisions 204, 397). No push validated more than 10 min after a drop's commit cites a
         version it lists, and one validated before then left its record in a batch the horizon waited for. The job's
         candidates are the ids listed versions' chains name and no others. Every path's newest version keeps all its
         content
I-EVS-16 in a directory repo evs takes ERASE, CUT and CLOSURE pushes, ?closure=1 uploads and slots/delete only at
         admin scope, which §7.8 mints only to the directory's consented, not-read-only admins, refusing them below
         it before any commit or slot rewrite, so a refused erasure leaves every slot as it was
I-EVS-17 a CUT, or a push other than a CLOSURE creating or replacing an index file version, commits only at the
         head's index_epoch, which only a CUT moves, to its own version: so no such push built before a CUT commits
         after it, its honest builder has applied the ref's erasure set at that epoch, and a CLOSURE, which only
         replaces committed versions, never puts a document into a file whose replaced version lacked it
I-EVS-18 a slot object has one origin for its life, the statement whose create stored it; an attempt passes step 6
         only on an object of its own statement's origin, a retoken taking over its refused statement's object by a
         settled DELETE and a create of its own; so no two committed pushes introduce one slot object, and a slot
         is deleted only when its origin's statement is dead or can never commit, when the version that
         statement committed is removed by a CONSUME, purge, marker collection or drop, or with its repo's shred
         (owner decision 399; DESIGN-DETAILS.md section 14)
```

**Refs.** evs (step 5) and replaying readers check:

| Ref kind | Mode | Writer | FORCE, DELETE and DROP |
|---|---|---|---|
| `shared` (`main`, …) | git or file | `rw` scope | `admin` only, DROP on file mode; an IMMUTABLE ref takes only DELETE |
| `owned`, general repos (`ur/<sidecar_id>/…`, `<sidecar_id>` as Id.String(): 36 characters, lowercase hex in the 8-4-4-4-12 form, which replaying readers check against owner_sidecar_id; `ur/<sidecar_id>/import/…` holds an import's helper refs, which its daemon updates only by the import and a client only deletes, 11.11) | git or file | its sidecar | its sidecar; DROP `admin`, on file mode |
| `owned`, record-class: a per-writer stream, `ur/<sidecar_id>/record`, `<sidecar_id>` as Id.String() as in every `ur/` name, ids in paths inside a repo staying 32 lowercase hex (so a requester derives a decider's ref_id from `decider_sidecar_id`; owner decision 406) | file | its sidecar, creates only, a directory taking add-only deltas, with no removed token, on its entry's newest version, the entry staying a directory (owner decision 406) | refused; BASE (`admin`, flag 4, the directory's included): only removals, each naming its path's newest version, with no entry version, segment, slot or inline record, changes_root and parts allowed past 1 KiB, else 409 with the paths; it commits at the next version with window bit 3, its statement kept, leaving the live set, and readers take a removal on a creates-only stream only from a BASE a repo admin signed at its auth pin, reading the gap in that writer's seq chain as expired, not withheld; keys go by ERASE first, and BASE deletes nothing itself; erasure by ERASE pushes |
| `deposit` | file | its depositor, creates only, by random ids at path epoch 1 for life (11.6) | refused; a reader with `rw` deletes ingested entries with CONSUME |
| `erasure` (per repo; its id SHA-256("UR evs 1.0 erasure" ‖ repo_id)'s first 16 B, 11.6) | file | `admin`, the team directory's included (11.12), creates only, by random ids at path epoch 1 for life (11.6) | refused |

**Gate (D-EVS-18):**

```text
pins      every statement declares the authorization pin auth = (n, A_n) (§7.9's AuthPin) and the generation pin
          {group_id, generation, C_g}; the head records the newest committed ones; generation pins compare
          (g, C_g), a new group_id at an equal (g, C_g) being taken only along a verified GroupForm chain, and
          evs and readers resolve a statement's gen/<g> through the repo's newest GroupForm (§10.8's re-form);
          a reader judges a statement's auth pin by 11.9's judged row: by its own verdict at or below its ref
          pin, after waiting for its log above its own state, and not at all before its retained window,
          where only the refs table's rules that no right at the pin excuses still apply (owner decisions
          706, 707, 722)
fence     step 7 commits only if (1) the push's pins pass §10.6's gate predicate against the newest authorization
          state evs holds, and (2) neither pin is below the head's (equal versions need equal chains and
          commitments); the head If-Match makes (2) atomic with the commit, so once any commit carries a newer
          state, no commit under an older one follows on that ref, retries included
timing    evs issues step 7 within 5 s of reading the authorization state it validated against, and reissues a
          timed-out PUT only within that window (outcomes, below); api's notification brings a new projection to evs
          within 5 s (§8.9), at worst at its 5-min poll; a local store's holder appends the log itself, so its next
          commit validates against an entry it appended, with no notification between (11.13.1; owner decision 816)
contract  a removal takes effect, per ref, at the first commit validated against a state that includes it; a write
          validated before then serializes before the removal; so no write sealed to an excluded generation commits
          more than about 10 s (worst case 5 min) after api stores the dropping projection, plus one store request
          deadline for a PUT already sent (§19.6's 10 s, under the lb's 30 s read timeout), or, for a PUT whose
          drive commits began within that deadline and stalled, until §19.6's settle rule releases the head,
          which no read or commit passes meanwhile (§22's suite checks both); the writers' own rule never to seal
          to a generation a non-reader holds (§8.12) stays the primary control; expiries close the gate too,
          through the predicate's time identity (§7.9)
refusals  412 GATE_CLOSED to pushes and deposits below the requirement; receivers answer 451 (§15); new refs are
          fenced by the same check on their creating push; a push that creates or re-creates a shared ref carries an auth
          pin at or above the log position of the repo's newest rule set (owner decision 416)
```

No gate object exists, and no gate write precedes a commit.

**Readers verify** against a malicious server (I-4, I-16). The signed head of owner decisions 2 and 7 is C_v over Signed `EvsPush` statements: a head is accepted only if a writer signed every push since the reader's pin, each covering its parts through `parts_sha256` and its segments through `entry_sha256` and segment ids, wherever evs read them:

```text
replay    syncing devices replay pushes from their pin, checking signers against their config's writer set, ref
          rules, the 64-version bound, path-level CAS, C_v, pins, generations, path epochs and tails (no reader
          downloads a map: the copy checks it whole, 11.6; owner decision 230) and,
          decrypted, git oids, descent, TIP and the forced committer on git-mode refs (owner decision 81), imports,
          and stream chains (§16.8); they pin (ref, version, C_v) and alarm on any head not
          extending it; a push in parts is taken one part at a time, each part read, hashed and checked in turn
          against parts_sha256 and changes_root, as strictly as all its parts at once and failing in the same
          cases, the ref rules judged over its changes in one pass that tracks admin and writer rights together,
          so the verdict is the whole change list's, and its decoded changes stay on disk, callers walking them
          with a visitor, with no new limit (11.15; owner decision 815)
head      head readers verify every statement after their pin and the statement behind each entry they read (11.9)
witness   §6's HeadCheck, which any admitted reader may witness (owner decision 129; D-TRUST-10), compares
          authorization, generation, epoch and ref pins (§6.4-§6.5's RefHead); a lower side reads the ref's
          statements from its version up (11.9) and recomputes C forward
```

### 11.9 Head-read API

```text
request   POST /evs/v1/repos/<repo_id>/read (r): {ref_id, pin_version (0 if none), fresh (no cached head), up to 64
          paths, each with its token path in the current epoch and in the other epochs 11.6's read row allows, at
          most 8, matched by epoch, a path named in no current-epoch token path answering stale_epoch with nothing
          read, the root's empty in every epoch (owner decision 231), ranges (64, <= 32 MiB), wanted slots, maps, log
          pages, push records and parts by push id, and the DROP pushes whose body the reader already holds and has
          checked, by ref version, at most 64 (held_drops)}; this, the refs and log routes and 11.10's subscription
          routes answer a deleted repo 409 REPO_DELETED and a shredding or shredded one 409 SHREDDING, from the 5 s
          repo/ cache the upload route uses (11.12's refused row; owner decision 379); its store reads, both
          rounds in either form, are at most EvsSettings.EntryReadConcurrency (64) in flight, as step 4's are
          (11.15's fan-out; owner decision 780)
exact     An authenticated fresh single-ref read of a file-mode or uncreated ref reports whether this host enforces
          EXACT_HEAD in 11.8 (EvsHeadSummary.supports_exact_head, bool field 18). Listings, streams and cached
          reads omit it. Missing or false leaves the native ACL client at its preview (§7.9). Older hosts reject
          the signed flag. Older readers of either format need an upgrade to replay past a flagged version.
writes    Beside the head of a fresh single-ref read, the reply tells a device of the repo's own network for how many
          milliseconds at least the store has refused no write of the network's for its plan or its payment
          (EvsReadFrame.takes_writes_ms, uint64 field 9), so that a device waiting for a session's claim sees a
          read-only period it was refused nothing in (DESIGN-COMPUTE §7.10, QD-2094). An elapsed time, so no two
          clocks are compared, and never longer than is sure: 1 while the over-limit list names the network, and
          then the time since the first list without it, or since this process's first list where that is later,
          less QuotaGateSettings.OverLimitSpread (30 s), since another host may go on by the list before. A
          Community holder, which judges its store alone and at every write, takes nothing off. 0 or missing where
          evs can't say: before its first list, to another network's device, on any other read, and from an older
          evs. While api gives no list the last one stands here as it does for refusals (§11.13), so a host that
          can't read it again for longer than those 30 s may still refuse what another says it takes (QD-2094 names
          what that leaves open). It is evs's own word, unsigned: a reader may only wait longer for it, never less
streams   POST .../read {refs: up to 64 (ref_id, pin_version)} (r) reads a record-class repo's owned streams: per
          ref, the head summary and the Signed EvsPush of every version after its pin with the entries those
          versions create, their records and slots, in one framed stream of at most 4 MiB, a ref past it
          answering more with its next version and a pin older than its window behind (the client pages GET
          .../log for it); the team directory's daemons read the streams a sync finds moved 64 at a time (§16.11)
moved     GET .../refs?moved_after=<push sequence> lists only the refs whose last commit raised the repo's push
          sequence (11.10) past that value, from {evsh_<repo_id>}, which keeps each ref's value beside its head;
          a value from before the sequence's restart, or a hash that lacks a ref, answers every ref, as GET
          .../refs does; a commit whose raise a crash lost (11.10's sequence row) is listed only at its ref's
          next commit, so a reader also lists every ref, with no moved_after, at its first sync each UTC day;
          while the host's reseed gate is on (§19.10) either answer carries the header Evs-Refs-Reseed: on, since what
          other devices still have to send back may be missing from it
reply     one framed stream of u32 length | EvsReadFrame, each frame one of these parts by its set fields, with no
          oneof (§22.5's lint), the last with end true: the head summary (v, C_v, push id, pins, path epoch, index
          epoch); the Signed EvsPush
          of every version after pin_version, from the window's places, or `behind` with the first missing
          version when the pin is older than the window (the client pages GET .../log?ref=&since=, <= 1,000
          statements a page); per
          path, the newest committed version (older ones on request, by number, a removed path's too, a number the
          path holds no version at answering its newest version below it, so History walks a removed path's
          versions and, across a removal, the life it ended, and stops with an alarm on a walk that does not
          descend (owner decision 380); a standing directory keeps no versions and answers any number as it stands,
          where History ends with no alarm once a head read shows it there; below what the path's entry and the
          window hold evs reads the ref's statements, newest first through their log pages, in the epochs the request
          names the path in and in older ones by what evs keeps of each cut-over (epochs, below), at most
          EvsSettings.ReadVersionScanCount versions (16,384, about 256 log pages), past which it answers 503,
          unfinished, never "nothing", History then ending with BelowUnknown, Lookup answering unknown and a mailcfg
          reader keeping the record unknown to Resolve, as one past its replay bound; where the request doesn't name
          the older epoch, the scan ends at a cut-over that no version or removal of the path stands between and a
          creation above it, so a fresh reader judges a re-creation across a cut-over on its new life alone, and from
          the review phase
          mailcfg's readers replay as §15.16's row says, so no evs answer below a creation decides a mail
          record (owner decision 568); a replaced versionless version
          answering `collected` for its content, a listed one `drop_pending` {drop_id, not_before_ms} or
          `dropped` {drop_id, version} with the DROP's statement and body, each once a reply and none for a DROP the
          request's held drops name, at most 1 MiB of bodies in one reply, a path past that carrying its state alone
          for the reader to read again, and no list byte, from which a head reader decides membership alone (owner
          decision 396): V is listed iff some EvsDropPath's lineage holds V's token path in V's epoch, V is below
          through_version and V has an entry, every reader checking drop_sha256 over the body; for a removed path,
          its removal's push id, version and path version, from its marker or the window, and once its marker is
          collected from the window version at or below folded_through that removed it, which the read scans for a
          path it would serve absent (owner decision 380), and plain absent once that version has paged out of the
          window, which the reader checks against its own walk (reader, below; owner decision 566); on an overlay,
          `base` for a
          path it holds no version of; 11.7), with the statement
          that wrote it (when not among those returned) and its Merkle proof, found by the version's recorded place
          when its statement is of an older epoch (11.7's holds row),
          and for each later statement of an epoch the request named the path in, whose change list is not inline
          and whose covering prefixes match the path, the adjacent-leaf proofs (11.6's order) that neither the path
          nor a removal of a prefix holding it is among its changes, with the inclusion proof of a prefix's delta
          that is (present, in place of the two leaves), and, for a path it serves no version, removal or base,
          the present of the path's own change, a write or a removal, and of a strict prefix's removal where such
          a statement holds one, from the record it reads for the leaves, one inclusion proof each, so the
          reader's walk shows a removal under changes_root as it shows an inline one (owner decision 601); a reader
          pinned further below the window than an EvsSettings bound, 2,048 versions, which re-pins past its budget
          and walks none of them, gets the proofs of the window's statements alone; a
          listing's deltas each with its inclusion proof
          (delta_proofs, empty for an inline statement),
          past the first each in a frame of its own (continues), so any directory within its 448 KiB lists in any
          fold state while a frame stays within 1 MiB + 64 KiB, and a frame evs cannot encode is logged and ends
          the stream with an error frame, never silently (owner decision 378); then the records and slots it names
epochs    a request names a path only in epochs at or above its floor (11.6's read row), so once the copy dropped a
          source, a reader with no evidence of that epoch names the current one alone, while an older version stands
          only in a statement under its own epoch's tokens; evs then finds the path's token path there itself: the
          oldest version its entry holds was recorded with its place in its statement (11.7's holds row), and right
          above the last statement of an older epoch stands the PATH_EPOCH that ended it, whose committed map or tail
          (11.6) moves the path from each epoch before. It searches the map's parts by their order and a tail in
          parts one part after the other, holding one at a time and reading at most
          EvsSettings.ReadPathMapMaxByteCount (128 MiB) of both a request, past which, as where a part is missing, it
          answers 503, unfinished; one network's reads make at most EvsSettings.ReadPathMapConcurrency (4) such
          searches at once in a process, a further one waiting for its turn, so they hold back no other network's. No
          request names more than before and evs keeps nothing more; a reader still derives the token path of the
          served statement's epoch and refuses a change of another, and evs judges a version found so, or one that
          the entry holds, for drops and collected content as one of an epoch the request names. A path removed
          before a cut-over and not made again is in no map, so a reader with no evidence of the older epoch reads
          it absent, as it does any removed path while a source stands (11.6), while a device whose record of the
          path is of that epoch still names it there
client    the reading client takes a reply's objects, its records, slots, ranges, statements and proofs, into Blobs
          that share one budget for the read (11.15), never a buffer of its own for each object, so a read of 64
          paths and 32 MiB of ranges holds at most that budget in memory beside the frame it decodes (owner decision
          815)
newest    a path's newest committed version follows 11.7's rule: each entry combines with the folded_through h of
          the head read before it, also when a folded version above v sends evs to a newer head, whose window then
          supplies the versions after h, else evs reads the entries again after that head; a reader checks the
          version against its statement either way; a listing is the directory's folded table plus, in version
          order, the deltas after h past the version the table holds
cache     {evsh_<repo_id>} maps each ref to its head, the time evs cached it (the committed head's own written_ms,
          never later than the caching process's clock, so a process paused between a commit and its put cannot
          stretch a stale head past 10 min; owner decision 397) and the push sequence its commit
          raised (moved, above), written after each commit only if its version rises, the sequence raised first;
          evs serves an entry within 10 min of that time (the key's TTL, which any ref's write
          extends, only bounds memory) when its version is at least pin_version and any version a hint named and
          the request is not fresh, else the cluster's; readers verify as always; pushes use it only as 11.8's
          step 4 and outcomes allow, where a stale ETag fails step 7 and costs a cluster read and a second PUT,
          and a seal reads the cluster's head
rounds    the head first, from the cache; then the entries and, for a path a version after its folded_through
          changes, that version's statement and payload range in one round; records, any log page, the
          change-list ranges its proofs need and one range GET per uncached statement after the pin in the next:
          2-3 GETs, plus those statements, in two store round trips, 20-50 ms (owner decision 2); one more round
          when the head is not cached, its cluster GET preceding the entries; plus at most two cached log-page GETs
          when an entry's push is older than the window, and a read by number below the path's entry its scan's
          log pages, at most about 256 (reply, above; owner decision 568), and the map parts it searches (epochs,
          above); segments up to 256 KiB are read whole and
          larger ones in 64 KiB-aligned ranges
reader    checks each returned statement's signature against its config's writer set and the ref rules, and the
          chain from its pin to C_v; for each entry version, that it hashes to its statement's entry_sha256
          (directly, or by its proof to changes_root), and for a removal, that its statement removes the path or
          a prefix holding it; that no statement after the version's own changes the path, or a prefix holding
          it, again, each statement checked under the path's token path in its own epoch, which the reader
          derives, asking once more for an epoch it did not name (a prefix sends it to that push's change list:
          inline, or by its adjacent-leaf proofs, never the whole list, taking a present proof for a strict
          prefix whose change writes an entry, a delta, which leaves the path standing, and, beside a reply that
          serves the path no version, removal or base, for the path's own change, a write or a removal, or a
          strict prefix's removal, which it judges in the walk's order (owner decision 601), refusing any other
          present for the path itself or a removal; owner decision 378), a removed path staying removed through a
          later removal of a prefix holding it: after a served removal of the path, a walked removal of a prefix
          agrees with the reply, in the inline form and the rooted one, and only a walked write of the path, or
          of a prefix that writes an entry over it, refutes it; a path served plain absent, a collected removal
          paged out of the window among them, agrees with the walk when the newest walked change of the path, or
          of a prefix holding it, is a removal, so the walk's signed statements prove the absence, at any
          distance behind the window and with no further read, and only a walked write of the path with no walked
          removal of it or of a prefix after it refutes absent; a refuted reply raises the tamper alarm, and a
          creation on an absent reply takes max(b, m) + 1 with no m, b being past any collected removal (11.8;
          owner decision 566); then it pins (ref, v, C_v) durably, and keeps, sealed under §5's AEAD, one record
          per path read (ref_id, path, entry version, pin at last read), at most HeadReadRecordCount = 65,536 a
          network, least recently used out (§5.9), each also keeping the commit version of the entry it read,
          which a verified EvsReseed reads (11.13's re-seed row; owner decision 403); a read of a recorded path
          sets pin_version to the record's pin, not the ref's (a request of several paths takes the oldest of
          their pins), checks every statement after it as above, refuses and alarms if the served version is
          below the record's or a later statement changes the path, then raises the record (owner decision 209);
          a directory is held to the ref version of its newest delta: its deltas merge without a path-level
          CAS, each at the version its writer read plus one (11.7's directory row), so its own versions may
          repeat and fall, and it is below its record only where its newest delta committed below the commit
          version the record holds, which only rises, the position of a delta committed below the statements
          the read walks being evs's word, as the folded table is; a file keeps the entry-version rule, since
          5g makes its versions rise; two records of a path merge by commit version once both hold one, and a
          directory's record stored before the commit version was kept stays on the entry-version rule,
          failing closed (owner decision 685); on a gap head, a re-pin past the budget (below), it takes a
          recorded path that evs serves absent, or serves its removal, with no alarm and drops its record, the
          gap having marked the versions before the re-pin as evs's word, so the path reads as a never-read path
          does (Q-EVS-6) and its later versions are held to the walk alone, while a version served below the
          record, a directory's by its newest delta's commit, is still refused, gap or not (owner decision 600);
          a head below its pin is refused unless a verified EvsReseed covers it (11.13, §19.10), which it shows
          as a loss
judged    (owner decisions 706, 707) each statement's authority is judged at its own auth pin, the `admin` that
          a push takes (11.8) as evs honors it there, by the repo's row, its kind or the policy (8.6, 8.12), so a
          branch that a person's other device deletes under the implicit document is no tampering: at or below this
          device's pin for the ref it stands as verified, judged when it was new, I-16 still refusing a lower
          pin; above the reader's own config state it waits for the log to reach the pin, within
          EvsSettings.AuthPinWaitTimeout (60 s), on every walk, and is judged there, withheld past the bound,
          the read answering as before, a subscription's round holding only that ref, one waiter a subscriber
          waiting for the lowest pin; pinned before the reader's retained window and above its ref pin, as a
          device that started at a base or one long offline meets, it is not judged and counts against no one:
          it stands where it lies on a walk whose chain reaches the head the reader verifies and pins, needing
          no judged statement after it, its signature checked against the signer's identity key in the oldest
          retained rows that admit it, which refuses a forged statement, a never-admitted signer, one admitted
          after its pin and one revoked at or before it; only a pin off the chain, one no state of the log
          reaches, or a signature that does not verify refuses, as §10.9's judged row has it for gkm; accepted:
          where every statement from a reader's pin to the head is pinned before its window, the reader judges
          no writer, so a malicious evs holding the key of a sidecar the rows once admitted could serve such a
          device a history of old-pinned statements no writer signed, which a reader whose pin lies past that
          history refuses, its pin's chain refusing a fork, as every reader does once a current writer writes;
          such a statement still meets 11.8's refs-table rules that refuse it whatever rights its signer held
          at its pin, the repo's kind read from the reader's newest state, which no state after the repo's
          creation changes, and a repo that state does not hold refused: the ref kind known, a deposit ref at
          its depositor's id and the erasure ref at the repo's, an owned ref signed by its owner except a BASE
          or CLOSURE on a record-class stream, a deposit signed by its depositor, a CONSUME's and a BASE's
          changes removals, and a deposit's, the erasure ref's and a stream's changes creations, a stream's
          directories also taking add-only deltas, with no FORCE or DELETE; the rules that ask a right at the
          pin it does not judge: a shared ref's writer and the admin its FORCE or DELETE needs, an owned
          ref's owner still writing, an admin's BASE or CLOSURE of another's stream, a CONSUME's writer, an
          erasure push's admin, format 2's CUT signer, the config repo's genesis writer and the lock rows; a
          statement that breaks a rule no right excuses is refused and alarms as tampering (owner decision
          722); a merged repo's history at or below its ref's verified EvsMoved (11.13.1's boundary row) is
          taken as a statement pinned before the window is, its pin, which lies in another store's log, never
          judged, its signature checked where this store's rows admit its signer and otherwise vouched for by
          the EvsMoved's signer, a repo admin judged at the EvsMoved's own pin (owner decision 816), or at the
          reader's newest state once the reader no longer retains that pin: both ask whether that device administers
          the repo there, by its row or the policy, so a revoked device's word ends with the pin, and another repo
          admin signs it again (11.13.1's vouch row); this row judges
          the statement, and a record entry it carries has a right of its own, which §16.8 judges at such a pin
          (owner decision 1125)
collected from T, the end of the UTC minute in the replacing record's EvsPlace plus 60 s, every read of a replaced
          versionless version answers `collected` by evs's checked clock, whether or not its bytes remain (staged in
          a batch, purge: observe, or kept by a hold), evs serving it before T and never using time_ms, which may
          trail the commit by 10 min (30 for a seal), so client reads stay version-addressed; any version whose
          kind-5 segment or staged range 404s answers `collected` too; its reader re-reads the head fresh and
          restarts on the newest version, and a 404 of a listed version's content
          reads `dropped`, with no alarm, unless its drop was cancelled or refused (11.7's states); for a path's
          newest version it alarms as a missing segment does (11.7)
dropped   a reader shows a listed version by 11.7's states, which the DROP's signed body, window and cancels decide:
          the reader checks that the body covers the name and version it asked for, by a lineage that is that name's
          in every epoch, and a replaying reader also checks the lists' count and hash against its own history
          (owner decision 396); evs's refused report is unsigned and only lets a reader show content still stored,
          so a lying server can at most hide content; a read of its content answers EVS_DROPPED (§18.5; MCP
          FAILED_PRECONDITION)
serve     from not_before_ms, unless the drop is cancelled or refused (its void record, 11.13's table row; a drop
          absent from the table with none reads executed, the safe default), evs serves for each listed version, found
          by the body of a drop still in the table or by its entry hash in the job's list files, which stay for the
          repo's life (owner decision 398), its statement and `dropped`, its entry version only when its chain names
          no inline record, never an inline record of its chain (its entry version's bytes zeroed, same length, in any
          record evs serves, every other entry version keeping its own hash), and, once the job's delete set exists,
          no byte of a deleted, held or packed id in it (404, as if deleted), so a held drop reads as a finished one
trusts    for a path it has never read or no longer remembers (its record evicted, or its record's pin past the
          budget), which writer-signed version is current at its first pin, and, after a
          re-pin past the budget, for every path, is evs's word (it could serve an older version or a refused
          push's entry); every later change is verified; its next HeadCheck with a replaying peer confirms the pin
          (v, C_v), not those versions (§2.8)
states    a path entry's state is EvsReadPathState {0 unspecified, 1 collected, 2 drop_pending, 3 dropped, 4
          provisional, 5 lost}, the last two a version's that came back without content after a site loss (11.13's
          re-seed row): provisional while its content, or what explains that it is gone, may still come, lost once
          nothing can; a reader answers each as an error of its own, no fork or tamper alarm raised, takes a lost
          version as gone for good and waits for a provisional one; with the states' payloads (drop_id, not_before_ms, version) as ordinary fields of that entry; format-1 code
          refuses each as FORMAT_UNSUPPORTED {needs_format: 2}, and the enum joins D-PHASE-9's reservation lint
budget    a mobile catch-up fetches at most 4 MiB of statements and proofs (1,000-1,200 versions); further behind,
          the reader re-pins at the head and marks the gap, shown as "verified since <time>": the pin record
          holds the time of the newest re-pin past the budget, each such re-pin raises §5.4's evs_gap, and
          EvsRepo.VerifiedSince(refId) answers that time, zero when nothing was skipped (§18.5 mirrors it); a
          DROP's statement and body, at most 257.1 KiB, count against it once a drop (owner decision 396)
```

```proto
// sidecar/protocol/evs.proto: the read reply's frames (reply, above)
message EvsReadFrame {                  // u32be(length) then this, one part by its set fields, the last with end set
  EvsHeadSummary head = 1;              // first, and in a streams read first for each ref
  EvsReadStatement statement = 2;       // each version after the pin, in order
  uint64 behind = 3;                    // the pin is older than the window: the first missing version
  uint64 more = 4;                      // a streams read stopped at its 4 MiB: this ref's next version
  EvsReadPathReply path = 5;            // a path's, then each of a listing's deltas past the first in its own frame
  EvsReadObject object = 6;
  bool end = 7;
  EvsRefusalReply error = 8;            // the reply could not be finished: the last frame, in end's place
                                        //   (owner decision 378)
  uint64 takes_writes_ms = 9;           // beside a fresh single-ref read's head (writes, above); 0 where evs can't say
}
message EvsReadPathReply {              // one path: its version, its listing, or what stands for them
  repeated bytes token_path = 1;
  EvsIndexVersion version = 2;
  bytes statement = 3;                  // the one that wrote it, when not among those this reply returned
  repeated EvsMerkleProof proof = 4;    // to that statement's changes_root, part level last; empty when inline
  repeated EvsAbsenceProof absences = 5;  // later statements that left this path and its prefixes alone
  EvsRemovalMarker removal = 6;         // a removed path's
  EvsOverlay base = 7;                  // an overlay's path it holds no version of
  EvsNameTable names = 8;               // a directory's folded table
  uint64 names_through = 9;
  repeated EvsIndexVersion deltas = 10; // the directory's deltas after names_through, in version order
  EvsReadPathState state = 11;          // format 2 (states, above), with the five fields after it
  bytes drop_id = 12;
  int64 not_before_ms = 13;             // drop_pending
  uint64 drop_version = 14;             // dropped: the DROP's ref version
  bytes drop_statement = 15;            // the DROP's Signed EvsPush, when this reply returns it nowhere else
  bytes drop_body = 16;                 // its body, which its drop_sha256 covers, on the first path naming the drop
  uint64 entry_epoch = 17;              // the epoch whose copy served it; 0 the head's current one
  bool stale_epoch = 18;                // the request named no token path in the head's current epoch
  repeated EvsDeltaProof delta_proofs = 19;  // one per entry of deltas, in order (owner decision 378)
  bool continues = 20;                  // the next of the path's deltas after the frame before, with its proof alone
}
message EvsDeltaProof {                 // a delta's proof to its own statement's changes_root, part level last
  repeated EvsMerkleProof proof = 1;    // empty for an inline statement
}
message EvsAbsenceProof {               // two adjacent leaves with a path between them (11.6's merkle row)
  uint64 version = 1;                   // the statement this speaks for
  repeated bytes token_path = 2;        // the path or the prefix shown absent
  repeated EvsMerkleProof below = 3;    // the leaf sorting just below it; empty when none does
  repeated EvsMerkleProof above = 4;    // the leaf sorting just above it; empty when none does
  repeated EvsMerkleProof present = 5;  // in their place, for a strict prefix the statement changes by a delta:
                                        //   that change's inclusion proof (owner decision 378)
}
```

### 11.10 Subscriptions

The sidecar reads the statements after its pin (11.9), fetching payloads only for what it syncs, and raises a change event (ref, version, matching paths, signer) to MCP sessions and §18's `SidecarRepoChangeListener`; §18 wakes phones a hint cannot reach (owner decision 88).

**Go apps receive change events too (DESIGN-COMPUTE.md §58.5.1; being built, 2026-12-25).** A layer between the subscription and the Go app names the files: it matches each signed change's path tokens to the names that this device can already read, and says which were created, written or removed. So the servers learn nothing more than from any subscription.

```text
lease    POST /evs/v1/subscriptions, an EvsSubscriptionRequest {repo_id 1, ref_id 2 (empty for *), path_epoch 3, <= 16
         token prefixes 4} (r), and GET ?repo_id= answering EvsSubscriptionsReply {subscriptions 1} of EvsSubscription
         {ref_id 1, path_epoch 2, prefix 3, expires_ms 4} (owner decision 408), writes one lease per
         prefix into Redis {evsl_<repo_id>} (holder, ref, path epoch, prefix -> expiry; an empty prefix is the
         whole ref) and raises {evsl_<repo_id>}v in the same script, then answers 200; DELETE removes them; the
         sidecar retries until 200, keeping the subscription in its sealed store across restarts, and rereads the
         head fresh (11.9) 5 s after the 200; the sidecar API subscribes by dir and subpath (PLAN.md:55) and
         computes the prefixes
renew    the sidecar renews each lease once it is over 24 h old, at a random time within the next hour, never
         because it reconnected; a lease expires 7 d after its last renewal, and a daily sweep drops expired ones
match    after each commit, the statement's changes, or its covering prefixes, are matched against the repo's
         leases from a copy each evs process keeps until a GET of {evsl_<repo_id>}v after the commit shows a new
         value; a lease matches if its prefix and a changed path are on one branch of the tree; holders a rev/
         object names, or the newest projection no longer lists as readers, are skipped; a commit whose GET
         preceded a lease's write precedes its 200, so the holder's fresh reread covers it, whatever the head cache
         holds
epochs   leases name their path epoch and match only in the ref's current one, since their tokens are that epoch's,
         but for a lease on every ref (*) with no prefix, which names no token, so evs matches it for a commit on
         any ref of the repo whatever that ref's epoch while its holder still reads the repo, a device leasing a
         whole repo keeping one such lease, created with main's current epoch, and hinted on every ref at once
         (owner decision 409); a PATH_EPOCH commit is hinted to every lease holder of the ref, whatever its
         epoch, which re-creates its leases in the new epoch (11.6)
sequence after a commit, evs raises the push sequence {evsq_<repo_id>} in Redis by one script: if absent, SET it to
         the master's TIME, read inside the script as server/model/subscription_redis_admission.go:225 reads it,
         in µs x 1,000: the reply's seconds, its microseconds zero-padded to six digits and "000", joined as
         strings, so no arithmetic touches it; then INCR, PEXPIRE 30 d, and a reply of GET's bulk string, never
         INCR's integer, which Lua holds as a double (near 1.8 x 10^18, a multiple of 256); evs parses it with
         strconv.ParseUint and hints with the new value: one past a client's names the only commit between, and a
         skip sends it to the window; GET .../refs returns it; a crash before the raise leaves that commit to the
         hourly resync; the hint's delta also lets a client compare the ref's version with its pin
hint     §6.8's PushHint{topic "evs:<repo_id>", version: the push sequence, delta} per matching client, delta
         EvsHeadChanged{ref_id, version, chain, push_id}, numbered 1 to 4 in that order, version the ref's while
         PushHint.version is the repo's push sequence, coalesced to 10 per second per repo
gap      hints are lossy (§6): a client catches up at once on repos whose versions moved in §6.8's PushReset,
         reading the window or GET .../log?ref=&since= (<= 1,000 versions a page); its full resync of every
         subscribed ref, fresh, runs hourly at a random offset, and once more as its process starts, after an
         incomplete reset and after a notice its queue dropped, when a background daemon first waits a random
         0-10 min: a client keeps a version as applied when it hears it (§6.8), not once it read what moved, so no
         page names again what an app that was closed in between had yet to read
loss     leases and the sequence are soft state outside the rdb bundles (owner decision 136); after a loss or
         expiry the sequence restarts above every earlier value, which clients see as a gap, provided the new
         master's clock trails the old one's by less than the lost family's age less 1 µs per 1,000 raises
         (§19.6's chrony on the Redis hosts); holders re-create their leases at their next hourly resync, which
         reads every subscribed head
slots    every script touches one hash tag ({evsl_<repo_id>}, {evsq_<repo_id>}, {evsh_<repo_id>} or
         {evsc_<client_id>}, whose script runs before the lease script), and hints use §6.8's per-client script,
         so no command crosses Redis Cluster slots
caps     pro.yml's sidecar_abuse: evs_subscribers_per_repo, 1,000 subscribed clients per repo, the distinct holders
         of {evsl_<repo_id>} the lease script counts, except the team directory, up to the network's
         config_admissions, whose readers poll the cards ref (§16.11) and lease only notice prefixes q/<h>/<tgt>/;
         evs_repos_per_client, 500 repos per client, counted in {evsc_<client_id>}, a sorted set of repo ids scored
         by last subscribe or renewal ms: one script drops members older than 7 d, refuses if the repo is absent and
         the set holds evs_repos_per_client, else adds it, and sets EXPIRE 8 d; a DELETE removes the repo once the
         client's last lease on it goes; a loss fails open, and renewals rebuild the set within a day; evs writes the
         family that evs-8 names, its cap script before the lease script (owner decision 409); past either cap the
         route answers a QuotaRefusal whose limit_key names the key (§20.7)
```

On a Community network's local store (owner decision 816) the same routes run over the holder's `evs/store` socket and the rows above run in its storage service's memory: leases and the caps' counts are in-process, lost at its restart, and so is the push sequence, which restarts above every value it sent before: seeded at start from the larger of the holder's clock, in µs x 1,000 as above, and a ceiling the service keeps in the store ahead of the values it hands out, synced before the sequence passes it and raised by 2^20 each time, so neither a crash nor a clock set back repeats a value; a device re-creates its leases whenever its hints stream to the holder reconnects after the holder restarted, a handful of devices making no storm of it; a commit's hints go as the same PushHint bytes on each matching device's open `evs/store` hints stream (§9.9), and for a device whose lease is live and whose stream is closed, a sleeping phone, the holder asks api by `POST /sidecar/hint` for the same content-free `evs:<repo_id>` hint hosted evs sends, api's push sender waking it (§6.8, §18.7); the gap and hourly resync rows hold as written (11.13.1).

### 11.11 The local tier

**Hosted repository names (QD-1758).** In `ur://<net>/<repo>` use a network label or alias when one exists. For an unlabeled hosted network, `evs_repos` gives `ur://<network-id>/<repo>` using the canonical network ID, and the daemon’s git resolver accepts that ID. The ID grants no access. The listing and resolver are separate implementation steps.

**Git access (owner decision 24).** `ur mount add <dir> --repo=<repo_id>` serves an existing repo over http and ssh, and makes none; only the sidecar talks to evs. A person makes a new one as the next paragraph says. An agent learns how to work in a repo from the `sidecar-git` integration skill, which `ur install` writes beside its MCP entry (owner decision 819; §16.7): clone with `ur://<net>/<repo>`, then plain git, leaving the author settings alone; `ur mount add` for a served folder; and `evs_read` and `evs_write` for a repo whose ref mode is file, as `evs_repos` names it. The server is the system git on a plain bare repository: `git http-backend` (https://git-scm.com/docs/git-http-backend) behind the daemon's authenticating HTTP front, `git-upload-pack` and `git-receive-pack` behind x/crypto/ssh; the bare repository is plaintext like the working tree (owner decision 47), while evs mirrors stay sealed. `git-remote-ur` serves `ur://<net>/<repo>` wherever a sidecar runs. Repos use git's SHA-1 object format only in v0, the oid's width reserved (11.6): the daemon creates its bare repository with `--object-format=sha1`, and `ur mount add`, `ur evs import` and `git-remote-ur` refuse a sha256 repository, naming it, before any evs write, head mode's codec and export staying SHA-1 only (owner decision 249), sha256 being [Later](DESIGN-DEFER.md#evs-sha256-object-format). An agent's git name and address are to be the person's, by default the network's name and `git@<you>.ur.network`, asked once (owner decision 1146); the committer stays as follows. For git hosts outside URnetwork a person has one SSH key for all their devices (owner decision 1147), and a host they listed may have its SSH on another port than 443, which git then reaches over the device's own connection alone (owner decision 1157). DESIGN-COMPUTE.md §57 has the design, which is in the core and in no app yet (2026-12-24). The pre-receive hook enforces owner decision 81:

**A new repository (owner decision 1176; in the core and in `ur`, 2026-12-24; no app has the button yet, and a fault still keeps `ur`'s daemon from making one).**
- *Where.* “New repository” on the Storage page of every app; `ur repo create <name> [--team]`; or `ur git init ur://<net>` in the person's own shell, which takes the folder's name.
- *What the person gives.* A name, and in a team whether the team sees it. The default there is private: the directory then holds a private marker and no name. “Show it to the team” lets teammates see the repository in the directory and ask for access, and gives nobody access. In a personal network there is nothing to choose.
- *Without a directory.* A device whose directory is switched off makes the repository all the same (owner decision 1487; in the core). That the team isn't shown it is then a note in the person's vault: a file for each repository, `harness/unshown-repos/<repo id>`, with no name in it, written before the repository is filed. No teammate and no agent's tool writes there. Once a directory stands, the first of the person's own devices with the right to sync writes the private marker in its place. The note goes when the person shows the repository to the team, or, once it is deleted and can't be restored, with the next note. “Show it to the team” is refused until a directory can hold it. In a personal network nothing is noted.
- *Which devices.* Any of the person's own that may write: a phone, a computer or a browser. Not a cloud computer, a tagged server or a device that only reads. The device that makes the repo becomes its admin (§8.8).
- *Whose act.* The person's own, as the calls of 5.8 are. A program below an agent's is refused. So is an agent's git tool in the first version, and it tells the agent that the person can make one, and where. `ur`'s daemon serves `git_repositories.list` and `git_repositories.create`, the second as a Confirm method (5.8).
- *When it fails.* A name the person already has is refused, with that repository's address. A full store, or a device that can't reach its network, refuses with the reason. A try that was cut short is finished by the next one with that name on the same device, so nothing is made twice. Another device can take over a name that was left unfinished for ten minutes. A deleted repository's name is free at once.
- *The name* is a note of the person's, not a label (11.12). Two names that differ only in upper and lower case count as the same. All the person's devices list their repositories by name, and the address keeps the id.

```text
helper      git-remote-ur (§4.10) answers capabilities with connect (gitremote-helpers(7)) and pipes its
            stdio to §5.8's git hello; the daemon runs the system git-upload-pack or git-receive-pack on
            the bare repository behind the same hook
names       <net>: a label or alias (§12's ResolveNetworkLabel); <repo>: a display name from the config
            repo, or id:<repo_id>; the first use creates an implicit mount under <state>, with no listener
fresh       a git session, over git-remote-ur or a mount's own http or ssh front, begins with the refs it follows and
            those the store lists as moved since replayed, so another device's new branch is there with no hint; a
            front that cannot read the store serves what the device last read, and ssh says so; on a device that knows it is
            out of the network it serves nothing then, as git-remote-ur does, and says why
            a read that the device that keeps the store began to answer and didn't end, as when it restarts, goes once
            more, from where it was cut for long ranges, before git hears of it
first key   a device given a repo a moment ago holds no key of it until another device delivers one, seconds after
            the log says so (§10): ur mount add and a git session wait for it, FirstKeyTimeout (20 s) at most, and
            past that say what they wait for; the mount replays by itself once the key comes. A chat a person starts
            waits the same way for the first key of their vault, whose instructions it reads. So does what a person
            opens, saves, erases or drops of a repo in an app: the call is made again once the key comes, and past
            the bound the app is told what is waited for. With the store away no key can come, and the app is told of
            the store at once
new commit  one that no ref of this repo's local mirror reaches
committer   a new commit's email is <client_id>@ur.invalid, where §5's binding log maps client_id to this
            sidecar_id (any generation); the name is the agent label, free-form; author fields stay free
set by      ur mount add, ur mount share and git-remote-ur write committer.name
            and committer.email into the clone's config (git >= 2.22, within §22.9's matrix); a refusal prints both; ur jj setup writes jj's
            two, user.name and user.email, into a jj repository's own config (DESIGN-COMPUTE §52.3)
import      ur evs import <dir> [<ref>]: a repo admin's daemon fetches <dir>'s history into the bare
            repository and publishes it itself, not through the hook, as ordinary updates cut at commits of its
            tip's first-parent line (11.8), each with an EvsImport a repo admin's device signs over that push's
            carried commits (owner decision 241), into a ref that has no tip and keeps no files or an owned ref of
            this sidecar;
            imported commits are held to no committer rule and travel as their bytes, trees that do not
            rebuild from names, modes and oids included (11.6; owner decision 236), so history stock git holds
            imports with its oids; a tree entry name with a slash, a tree naming one entry twice, a tag of a
            tree or blob and a sha256 repository are refused before any evs write; where one first-parent step
            would pass a push's bounds, the import brings the largest merged side into a helper ref,
            ur/<sidecar_id>/import/<id>/<n>, an owned ref of the importing sidecar filled by the same cut
            pushes, and repeats until the step fits, the step's push then carrying its merge commit alone and
            naming the helpers as sources (owner decision 242); a side with such a step of its own gets a
            helper inside its helper, to 8 levels and 64 helpers an import; when the import ends it deletes
            its helpers, whose history evs keeps, so the pushes that name them stay replayable; one commit that
            changes more than 1,048,576 entries and a step that needs more than 16 sources are refused, naming
            the commit; a rerun, by the ref it began with or another name of the same commit, resumes from each
            ref's tip and the import's record of its helpers, and forces no
            push made since off its target, shared or owned: past the source's tip it is done, short of it refused,
            and --force is for the tip the target had as the import began; ur evs
            import --abandon deletes the helpers of an import that will not be finished; a large merge into a
            busy shared ref takes the seal lease (11.8); from v1 it
            first uploads, through the agent, each git-lfs object the imported tips require (R, below)
            that <dir>'s own git-lfs store holds, wherever git-lfs keeps it for a linked worktree or by lfs.storage, the person's own git configuration's too, and touches a stale one ur/lfs alone holds, so a prune
            running meanwhile keeps it and the tip check refuses only what neither store holds
```

**Binding (owner decisions 84, 130; D-TRUST-8).** Listeners bind all interfaces unless `--listen` narrows them (cli/UI.md:11). Plain http with Basic auth, which git needs before 2.46 (https://github.com/git/git/blob/v2.46.0/Documentation/RelNotes/2.46.0.txt), answers only on 127.0.0.1 and ::1; beyond loopback the mount serves only ssh, whose host key `ur mount` prints, or https with the device's §13 certificate, else a self-signed one whose fingerprint it prints (§15.10). Off loopback both take post-quantum key exchange alone (D-TRUST-14): ssh ML-KEM-768 with X25519, https TLS 1.3 on X25519MLKEM768. A git whose TLS library lacks it, macOS's own among them, fails at the https handshake; `ur mount` says so and names ssh. HTTP checks Host; an ssh key maps to the sidecar or an isolated agent (§5.5). The http front, on loopback and off, takes Basic with username `ur` and a per-mount secret, 32 random bytes `ur mount add` draws and keeps in the sealed store (§5.9), compared in constant time, else 401; `git-credential-ur` (§4.10, §7.17), which `ur mount add` and, once it is built, `ur mount share` set as the clone's `credential.<url>.helper`, dials the daemon's control socket, whose peer-uid check (§5.8) is the real authentication, and prints the username and secret for a host and port the daemon serves, nothing for any other. The secret never enters a remote URL, an environment variable, MCP output or a log, and grants only what the daemon grants its OS user, as §15.10's credential does (owner decision 47); no service token is involved, so I-7 takes no exception.

**An agent's mount is served by no listener (owner decision 1593).** Only a mount that the person made themselves is served by git's http and ssh listeners. A mount that an agent's program asked for, or that is made on the way to something else, opens no listener, is served by none that stands and gets no secret; git on that computer reaches it by its ur:// address. The mark is the daemon's: it sets it for a call in control mode without an agent's label and with no agent's program above the caller, and keeps it with the mount. `ur mount listen [--all | <ip>...]` shows where both listeners listen and narrows them at once after the person's yes; it stays after a restart, and a record that can't be read means loopback alone. A daemon started with `--listen` keeps that.

**One directory, one repo.** A directory is mounted for one repo, by whichever name (a link, other letter case). An agent can't mount another repo in a person's place, nor move the person's mount. The person's own `ur mount add` takes the directory over and says which repo isn't mounted there any more. Where only an agent mounted it, `ur mount add <dir>` without --repo asks first, with the repo's id. `ur mount share` names the repo in its question, and nothing is shared if the directory has another one by then.

**Git over ssh (owner decisions 84, 130; D-TRUST-8):**

```text
who       a device's own registered SSH key alone (KeyRegister, purpose ssh; DESIGN-COMPUTE.md §12.5), live, of a
          standing sidecar; a member's sshsig key signs commits and opens nothing here. The verified config is asked
          at the handshake and again as each command starts
ends      the config is asked again of what runs at each entry the daemon's follower applies, and each
          Local.GitSshRecheckInterval, 1 min, for a right that ends by its time: a revoked device's connection
          closes, and a command its key may no longer run, a push held open included, ends and starts no hook
fetch     git-upload-pack: a device the config lets read the repo now, whoever's it is; this device must read it still
push      git-receive-pack: this device signs the push as its own, so only a member device of this device's own
          member, neither ephemeral nor paired, and both must be writers. Another person's device writes from its own
          daemon, under its own name
opens     once a mount names a directory and another device could fetch it with a registered key: until then the port
          stays closed, `ur mount` says why, and the daemon opens it as its follower applies the first such key
wire      ML-KEM-768 with X25519 alone (OpenSSH 9.9 and later); a handshake ends within the evs request timeout, and
          at most Local.GitSshConnCount connections, 32, stand at once, each with at most
          Local.GitSshSessionCount sessions, 10. An accept that fails for now, as while the daemon is out of
          descriptors, waits Local.AcceptRetryDelay, 100 ms, at every local service, and ends none
```

**Refs (D-EVS-28):**

```text
receive   the daemon sets receive.procReceiveRefs to refs/heads and refs/tags and receive.advertiseAtomic to false
          (git >= 2.29; §22.9's matrix starts at 2.34), so `git push --atomic` fails before any write and each ref
          update reports its own status; it sets core.fsync, so that git syncs a push's objects and refs before it
          answers, as the journal and the queue sync what they say of the push (git >= 2.36; an older one leaves both to
          the system); the pre-receive hook keeps owner decision 81's committer check for all;
          before any evs write the local tier refuses a branch named erasure, ur/index or ur/lfs, one under ur/
          whose second component is not this sidecar's id, and one whose short name starts with refs/ (11.6)
journal   per ref update, before any evs write, the daemon records {old, new} in a sealed journal, and before each
          attempt's first POST its {push id, statement hash, base version, time}; from v1 it runs the git-lfs tip
          check on a git-mode tip (below), whose refusal drops the update (an owned ref's waits); the proc-receive
          hook answers `ok` only after the push is in the ref's history and the local ref has moved; `ng <ref>
          non-fast-forward` only when the ref's tip moved and no attempt of the update is in the history; the
          daemon itself signs again when only commitless versions (PATH_EPOCH, a rekey) moved the head,
          re-tokenizing on 412 PATH_EPOCH (11.6), re-uploads on SEGMENT_GONE, re-posts on PARTS_MISSING, builds
          again under a new push id on GATE_CLOSED, and waits on 429 and a mapper's block's PATH_EPOCH_DUE for up
          to 3 min; unknown -> `ng <ref> remote outcome pending`; any other refusal, a gate still closed after its
          rebuilds among them -> `ng <ref> <code>` (DESIGN-DETAILS.md section 8)
restart   the daemon never sends a statement again: an attempt in the ref's history committed, one whose base
          the head has passed never will (TIP), and one that is neither is pending, as `ur status` says, until
          its time bound; settle then runs for every ref whose local ref is not at the tip applied, raising §5.4's
          evs_conflict, an ordinary event naming the repo, the path and the local conflict ref, where it makes one
apply     a device's refs move only by applying evs's versions in order, its own pushes included: the mirror's
          record of the ref first, then, under the ref's apply lock, the local ref, by settle; the desktop's sync,
          and the bundled git's fetch and lazy fetch, apply each diff to its base from a Blob (11.15), never reading
          a base whole, while the bundled git's worktree, merge, diff, grep, reset and branch read bases whole
          until a later track streams them; a malformed history delta, one the delta codec refuses as invalid or
          too large, refuses its version, and the ref stops there (owner decision 815)
settle    whenever evs's tip for a ref changes, the local ref follows it when it is the tip last applied or an
          ancestor of evs's, and stays when it is ahead by an owned ref's queue; otherwise its commits go, in the
          git ref transaction that moves it, to a conflict branch ur/<sidecar_id>/conflicts/<ref's name>/<time>,
          <time> UTC yyyymmddThhmmssZ at the next free second, an owned ref of this sidecar that the queue
          publishes as an overlay of the conflicted ref, EvsConflict names both, and the local ref follows evs;
          only settle makes one, the daemon never merges, moves or deletes one, its owner does with stock git, ur
          status lists each until it is deleted, and a ref with 64 stops settling, its local ref left alone, until
          one goes (owner decision 240)
owned     ur/<sidecar_id>/… refs are accepted at once (the journal, the local ref, `ok`; the queue pushing within
          250 ms, then at most once per 2 s, one push for everything queued; sidecar/design/market2.md:518);
          offline pushes queue, and on reconnect the engine seals to the generation then current; a final refusal,
          the token exchange's refusal for good among them whether evs's client or gkm's asked it, shown as
          token exchange <code> (owner decision 729), holds the queue and is shown until the local ref moves or
          ur evs retry; ur/<sidecar_id>/import/… is an
          import's: the daemon takes no client update of a ref there but its deletion
locks     a publish lock per ref serializes one device's pushes to it and is held across the network; the apply
          lock covers only local state and is never held across a request; the sync engine takes only the apply
          lock, so receive-pack and sync never race on a ref and neither waits on evs for the other
prefix    under §8.8's prefix rules (owner decision 345) a device checks each push it applies: on a git-mode ref one
          that breaks them fails the mount's check like any refused push, every mount stopping at it with
          evs_alarm prefix_rule naming the signer, the recovery being an admin's act, `ur evs rules
          reset` or the app's: it deletes the ref and makes it again at the last tip that the rules allow, as this
          device's own replay says, writing or removing every tainted path. A device with a mount does it through its
          receive path, every other in a store of the bundled git made for the act. The good tip is noted before the
          deletion, so an act that was cut in between goes on; a branch whose first push was refused has none and is
          deleted. No mount skips the push, git mode keeping one tip rule; a re-creating push states nothing at a tainted
          token path the stopped span left removed and its new tree lacks, the reader keeping beside each tainted
          path whether the span's last change there was a removal, which clears the taint; in file mode, after a
          device ignores a write, a desktop or the daemon that mirrors the ref and may write the path writes the
          accepted state back unasked, the names 5 min plus jitter after it ignored the event, a removed file
          re-created and a versionless one rewritten from its own copy, a versioned file left alone until 8
          ignored versions lie over it, at most RepairPushCount (60) pushes an hour and RepairByteCount (1 GiB) a
          day per repo and device, a person doing the rest by hand from any app, a phone's and a browser's
          too, for the breaches that the device read; a repair form's sealed metadata names
          the push ids of the ignored versions it writes over (written_over, 16 B each, in ref-version order, for
          `ur evs log`'s marks only, its absence reading as no list); the lasting answer to a writer that keeps
          breaching is its revocation, which the alarm names (owner decision 415)
new refs  under prefix rules a push that creates a shared ref is judged from a shared branch's tree: a new shared
          branch from its base when that is a shared branch, else from the empty tree, and a tag passes only when
          it tags a commit that is or was a shared branch's tip, which its push names, so a held writer may branch
          off a shared branch with changes under its prefix or tag a commit a shared branch held, but publishes no
          unchecked tree under a new shared name; a filer's no-change pin push goes only, also from a device without a mount, to shared branches with a
          tip, never a tag, a deleted ref or a ref stopped at a refused version on the filer's device, a deleted
          branch bound from the push that re-creates it and listed unbound by `ur evs rules show` until then; and
          evs's gate refuses a push creating or re-creating a ref at an auth pin below the log position of the
          repo's newest prefix rule set (11.8's gate; owner decision 416)
merges    a push of a held writer that merges changes outside its prefixes into a shared branch that exists is refused,
          EVS_PREFIX_RULE detail merge: it is pushed as a new branch, whose base is the merged tip, or to an own
          branch, or merged into the shared branch by somebody who may (owner decision 1595)
index     after each git push commits, the daemon journals the index entries of its changed text files and pushes
          them to its head on ur/index at most once a minute on 1 KiB XFS blocks, else once every 5 minutes (owner
          decision 172; 11.14); a ref DELETE journals a ref tombstone
```

The bare repository hides `refs/ur/` (`transfer.hideRefs`), where the daemon keeps each ref's tip as evs holds it, and runs no automatic gc. It is also the device's one store of its repo's pushed history, which every `ur git` worktree of that repo on the device borrows (DESIGN-COMPUTE §52.2). So the daemon packs and prunes it itself, at most daily, and never with `git gc`, which would drop what a borrowing worktree still reaches (DESIGN-DETAILS.md section 8).

**Git and versionless content (owner decisions 141, 162).** Git-mode refs hold no versionless version (11.7). A repo's git-mode refs keep their search index on its `ur/index` file-mode ref, written by companion pushes after git pushes commit (11.14). Export skips `ur/index` and `ur/lfs`, so git history stays exact. From v1, git-lfs carries large files:

```text
store     one per repo: the shared file-mode ref ur/lfs, each object at <oid[0:2]>/<oid[2:4]>/<oid> (names sealed and
          tokenized), versioning 1, or 0 in a locked repo (§8.8); its content is uploaded once, and later versions
          (touch, below) only cite it; pointers stay ordinary git blobs, so oids stay exact
agent     ur mount and git-remote-ur configure a standalone custom transfer agent (lfs.standalonetransferagent,
          lfs.customtransfer.<name>.path; git-lfs-config(5), https://www.mankier.com/5/git-lfs-config), so git-lfs
          moves objects through the daemon with no LFS server; uploads run in git-lfs's pre-push hook, before the
          ref update
touch     for each object git-lfs asks it to upload, the agent writes the object's path: a creation, or a new
          version citing the stored content (no re-upload); a creation's 409 means another writer stored it
requires  R(c), the objects a commit or tag c requires: each blob of c's tree (a tag peeled to it) at a path whose
          filter attribute, under that tree's own .gitattributes files (gitattributes(5)), is lfs and whose bytes are
          a git-lfs v1 pointer (under 1024 bytes; https://github.com/git-lfs/git-lfs/blob/main/docs/spec.md), read as
          leniently as git-lfs reads one, with no line end at its last line, say, since it checks that object out; a
          commit of git stash's shape (its second parent's one parent is its first, a third parent a root commit),
          which reaches evs as a branch's or a tag's tip, also requires what those two parents hold, the untracked
          files judged under the stash's own .gitattributes, since `git stash apply` checks both out
tip check git-lfs uploads only objects of commits the remote's old tip does not reach, so a force push to an
          ancestor, a new ref or tag at old history, an import, or a push that skips the pre-push hook (--no-verify,
          GIT_LFS_SKIP_PUSH) uploads nothing; so for every git-mode update from old to new, through any listener or
          git-remote-ur, the daemon takes R(new) less R(old), old being the tip the push's TIP CAS names (none for a
          new ref or the first push after a DELETE), by git's tree diff unless a .gitattributes file differs, and
          reads each object's newest ur/lfs version, by a head read (11.9) wherever its cache does not show one:
  fresh   a creation or touch signed under 5 days ago: nothing to write
  stale   older: a protecting touch, all in one ur/lfs push (parts as needed) retried as the journal's pushes are,
          whose 200 precedes the git push's POST, each naming the version read, so a prune that read it fails
          path-level CAS; a 409 rereads the path, a newer version counting as fresh
  missing absent or removed: `ng <ref> lfs objects missing`, nothing published, the hook printing
          `git lfs push --object-id <remote> <oid>...`, which uploads them through the agent, and up to 20 oids, each
          with a path that needs it and when its prune committed, if one did
  again   before a push id's first POST when the check is over 1 h old; an owned ref, accepted at once, is checked at
          receive when online, else before its first POST, where a missing object holds its entry, `ur status` naming
          the objects and the command, until an upload or a later tip that does not need them
  why     an object R(old) also names is safe, since the push commits only while old is the tip, so a prune's start
          read finds old or new (or a later tip, checked in turn); a fresh one is under N days old (N >= 7) at any
          prune start up to 2 days after the check, by when the tip has committed and a start reads it; ordinary
          pushes write nothing more, their objects just uploaded, and an object takes at most one protecting touch in
          5 days
smudge    checkout reads objects through the agent; ur mount sets lfs.skipdownloaderrors, so a commit whose objects
          were pruned checks out with pointer files in their place, and ur names each such object and when its prune
          committed; the tip check keeps every current tip's objects present, so only history checks out pointers
prune     daily, any device holding every ref that may write ur/lfs, whatever its service list, an unretired and
          unparked IndexerSet subject (§7.9) starting at 00:00 UTC plus its offset and any other at 12:00 UTC plus
          it, the offset u64be(SHA-256(sidecar_id || repo_id)[0:8]) mod 43,200 s, a device asleep then running at
          its next wake that UTC day; it reads every ref's head from evs at its start s (syncing a tip it lacks,
          else refusing) and removes, in one push (parts as needed), each object that no tip of that read and no
          commit of the last N days requires (R), a commit counting when its committer date or the time_ms of the
          first push that introduced it falls in [s - N days, s], or when it was a ref's tip at s - N days, so a
          file taken out, or a branch deleted or forced back, within the window comes back whole however old it is;
          and whose newest version, its last upload or touch, is older than N days at s; N comes from the settings
          file (below); each removal names the
          object's version, so a
          concurrent touch wins at path-level CAS and the prune reruns; the purge deletes the content a minute after
          the prune commits (11.13)
  built   `ur daemon` runs it for each repo mounted on the device, a mount being what holds every ref, one repo at a
          time and off its foreground work; the run that ended writes its UTC day to the evs component's sealed
          store, so no restart runs that day twice, a run cut short runs anew, and a device that missed a whole day
          runs at its next wake whatever the hour; the pushes of the window are read from every git-mode ref's
          verified log, deleted refs' among them, and git's own gc in a mount keeps what nothing reaches for the
          window beyond its 14 days, so a commit forced away stays readable while it counts
  refuses with nothing removed, asked at the start and again before each removing push of 256 objects at most: storage
          format 2 not known to stand; no api answer yet, or a device clock over 5 minutes from api's; no verified
          state, or one in which the device may not write the repo; the repo locked; a window it cannot tell
          (settings, below); a ref without its tip at evs's version and chain, or one the mount holds that evs does
          not list, or lists at an earlier version than the mount's; a host whose reseed gate is on (11.9's moved row),
          since the ref of another device whose tip needs an object may not be back; a log that does not verify to the tip; a commit of the window its repository lacks; it is tried
          again after a minute, doubling to 4 hours, that day staying open; the mount's git reads commits as evs
          holds them, whatever git-replace(1) keeps there
  told    `ur status` and the daemon's log give each repo's last run in counts and bytes, a refusal since with its
          reason, and `ur status` when the next is due: never a path; `ur status` also names each repo with a git-lfs
          store that the device may write and has no mount of, since a repo mounted on no device is never pruned
settings  a versioned file `settings` at ur/lfs's root, one path component of those 8 bytes, which no object's
          2-character first directory can collide with, at versioning 0 though the store's objects are 1, an inline
          record whose body is EvsLfsSettings {uint32 window_days = 1}, marshaled deterministically and sealed as
          any file, so it needs no §2.8 row; N is 30 when it was never written, an admin removed it or window_days
          is 0, 1 to 6 read as 7, and 7 or more as written; a version, a removal among them, counts only if its
          push's signer held repo admin (§8.8) at its auth pin, else devices alarm and use the newest version such a
          signer wrote, a removal such a signer wrote reading as
          absent; where that cannot be told, the version's bytes not parsing, its signer's rights at its pin being
          out of the state's rows or the history ending before such a version, no prune runs until an admin sets it
          again; where versions stand and none of them is found or read, a prune removes nothing, since the
          window an admin set may be longer than 30 days; a prune reads it at its start s, and
          `ur evs lfs window <days>` writes it, 7 to 365
```

**Mobile and wasm** run head mode: the evs core with its own git codec and delta code (about 1k lines) reads and writes single files on file-mode refs (git-mode refs are read-only in head mode) and commits only changed entries; mobile never diffs files over 1 MiB, runs at most 2 transfers, 2 segment uploads and 2 path-map uploads at once, closes map parts at 1 MiB, and fetches versionless content only on an explicit open, except the search index's, which follows the index's fetch policy; iOS and Android builds set these phone values (§18.4; owner decision 815). A browser Worker keeps the desktop's evs values but runs one upload of each kind at a time, segments, path-map parts and push parts, since Go's js/wasm fetch transport reads a request body whole before it sends it, and every js leg takes §18.4's caps, which fit the Worker's heap budget (§18.8; owner decision 815). They write their own index entries in the push that changes a document, keep the latest buckets of the repos they sync, fetch the all partition under §18.4's policy, and merge only when out of slots or on Wi-Fi while charging (11.14).

**Drops.** Every cache and partial mirror applies an executed drop, one whose window has passed with no cancel and that evs reports done (11.7): it deletes from its sealed store the segments and slot copies that only listed versions name, and every decrypted copy of a listed version it manages (index caches, the restore points of the same file of the same repo and ref, and the other decrypted local copies §5.9 lists; D-CORE-19), and never a git store, which holds no file-mode ref (owner decision 1373; DESIGN-COMPUTE §52.2), keeping statements and served entry versions. Content small enough to travel in the push record itself, up to about 16 KB, isn't deleted: the storage keeps it encrypted and no longer serves it (11.7). A device offline at the drop keeps its copy until it syncs, as with an ERASE (§2.18). A device deletes nothing while evs only observes the drop (§19.11's `observe`), or before evs reports it done, since a push that crossed the drop may still land and name what it lists. So a drop made to start now reaches a device a day or more after it was signed, at the device's next sync. It also takes a list of the repo's heads that evs marks whole, and every version up to those heads. A ref that the list leaves out, and that the mirror holds or the device has pinned, counts as one that may still use the content. One case can't be known: a ref this device has never seen, left out of a list that evs calls whole. **How a device learns of it (2026-12-27; in no release).** A device with a full mirror applies it at its next sync. Any other device follows the drops of the repos it holds content of, behind the reads it makes anyway, and asks evs for them at most once in a while per repo (`evs_drop_executed.go`): it takes each version the DROP covers from its disk cache, the small ones too. What a device that was away more than 30 days holds goes when a read meets the drop or the cache lets it go. On the device that made the drop, and where the file itself is deleted, this device's own kept version of that file and its older unsent writes of it go once evs reports the drop done (owner decision 1469; `evs_queue_drop.go`): exactly those that the dry run named and counted and that are still here as it named them, so what was made or changed after the dry run stays. A full mirror applies a drop to its own copies too: the segments and slots that evs no longer serves, and the small content inside its push records, which it writes again without it. A re-seed then sends the versions without that content and names the DROP (11.13). Content that evs still serves stays, since evs's own job, which sees every ref, left it for one. Restore points still keep every copy, until each records which evs file it is a copy of (DESIGN-COMPUTE §52.10). Away from the holder, a cache shows no version it read before a drop whose list it has not read; a cancel that a mirror's sync has verified holds nothing back. `ur history` (11.7) sits beside `ur evs`.

**The cache and the write queue (owner decision 816; D-EVS-76).** In local mode a device whose current store another device holds keeps a cache: its sealed mirror (11.4, §5.9), extended to keep whatever the device reads and writes in that store, head mode's reads included, so there is no second mirror; the holder reads its own store and keeps none. The pushes it has made and not yet delivered, its write queue, stay in the journal above. The cache's cap and eviction are a local store's: on a hosted store a device's mirror keeps the rules above as written.

```text
cache     every object the device fetches or writes stays in the mirror, sealed under its own keys, and counts
          against its cache cap: 2 GiB by default on phones and browsers, unbounded on desktops, set per device in
          the app's storage settings or by `ur storage cache <size>|none`
evict     past the cap the least recently used content that is clean, its version committed at the holder, and not
          pinned goes first: segments, inline records and slot copies; pinned are statements, heads, pins and read
          records (11.9), the config and the other control repos, what a mount or a full sync holds, what an app
          mirrors for durability (11.13's Durability), the search index's latest buckets and each repo the person
          keeps offline, per repo on any caching device (DESIGN-UI.md's Keep offline); a queued write's content is
          never evicted, so a queue may pass the cap, as the storage screen shows
erased    what an ERASE names leaves the cache when its device next connects, and where it stays connected as soon as
          the device learns of it, within the hour at the latest: the slot copy, the versions read with it, and what
          of them no other cached version uses, a pin of any kind keeping none of it but a queued write's content,
          which no holder has yet (11.12's after row); the rest of the repo's cache reads offline again once that is
          done, and not while the device knows of an ERASE it has not applied
queue     a push made while the holder is unreachable is accepted locally and kept in the journal, a shared ref's
          update as an owned ref's is (the journal, the local ref, `ok`; the owned row), and all are delivered once
          the holder answers, a repo's in the order made, a revocation its device signed going ahead of every other write
          (§7.10), and one that passes its 7-day not_after while it waits re-signed at expiry, the same body
          under the original confirmation, keeping its place first (QD-1564), a deposit and the outbox's
          writes (§14) among them, each sealed to the generation then current;
          a device that knows it is out of the network takes nothing into its queue, for it could deliver none of it:
          a git push, a file or a deposit whose sending its own removal cut off is refused, in the words its next one
          gets, unless its statement went out and only the answer was lost;
          a holder that is there and refuses the device, as it does one that its log has removed or suspended (§7.10),
          is not away: a git push it refuses so is refused at once and never queued, though the device may not have
          read of its removal yet, and git says that the device that keeps the repo doesn't let this computer in;
          a store that moved whole keeps its Genesis, its repos' ids and their histories (11.13.1's move row), so what
          waits for it is delivered to the device that holds it now, and a push that the old holder refused as moved
          goes again there as it is; a git push that is on its way as its device goes over to another store, nothing of
          it taken yet, is taken for that one, and git hears nothing of the change, nor does it of one that comes while it
          reads a repo; a device that took the store over itself delivers what it had waiting to its own
          store, and the files, git pushes and record pushes it writes meanwhile go behind that until the last of
          it is in, while a new deposit, an entry of its own that needs no change before it, goes in at once; a
          record push that a device made while it held the store itself goes to the next holder too, once that
          store's Genesis and the push's pin are both on the verified log, and a journal entry that no store took is
          dropped at once, its push built anew under the same push id;
          a push that was sent and lost its answer waits until the verified history shows whether it landed, and one
          that found the holder gone before it was sent goes again as it is once the holder answers;
          conflicts resolve with evs's version checks as today: a git-mode update whose base the tip passed gets 412
          TIP and settle moves its commits to a conflict branch, a file write whose IfVersion a newer version passed
          gets PATH_CONFLICT (11.20's Write) and is kept as the kept row says, and merges stay the device's own
waits     what can pass ends no change (owner decision 1458): the holder or evs answering 503, 429 or 507, a cap or a
          disk that is full, a payment that is due, a token or a key missing for the moment, a rotation that waits, a
          stop of sealing, a locked device. The change waits, its rounds a growing pause apart, 30 s to 5 min, and a
          round starts at once when the holder comes back, the device is unlocked or the holder says it has room again.
          The status says why where one cause holds all of them up: the storage is full, or this device is locked.
          Only a failure nothing explains is counted, and ends the change EVS_QUEUE_FAILED at the eighth; a file write that other writers overtook at every plan (11.7's overtaken row), or at a read
          its plans are made of, is no conflict and no failure: its round ends and counts nothing against it, it keeps its place, and the next round plans
          it again, a path it names no version of held to what the first plan of the round found there, a version or its
          absence
behind    a change that waits holds up only what must come after it (owner decision 1464). What the whole store or the
          device meets stops the round: the holder away, no room, 429 or 503 of the store itself, a locked device, no
          token, another store in use, a revocation that goes first, a stop of the network's own log. Anything else,
          as a key that is missing, a rotation, a closed write gate, a fork, a move, an attempt not yet resolved or an
          answer that didn't come, holds up the later changes of its own repo, and the round goes on with the others. A
          stop of one group's sealing holds that group's repos. Within a round a request that is asked to wait goes
          again a few times at most, as a read does. Each held repo is tried again after a pause of its own,
          and a new write to another repo goes to the store at once, neither waiting for it nor queued behind it. So
          what a device writes to one repo can land before what it wrote earlier to another. One thing is written in
          an order across repos: a built Go app's program goes to the project's repo, and the record that names it to
          the person's vault after it. Where the record lands first, another device doesn't run the program until the
          file is there: it takes no file but the one whose hash the record names
kept      what was written here and ended in a conflict, or was refused for good (403 SCOPE, a repo that is gone, a
          request the store never takes), stays on this device with its content until the person decides, over restarts,
          past the time an outcome is kept and past a share's end (owner decisions 1458, 1466 and 1480): a file in a repo
          where people keep files, a message to send that was refused, and a deposit. evs_conflict names it with the
          reason, the storage status counts it, and one list has them all, on the app's Storage page and in
          `ur storage conflicts`: mine, theirs or both for a file that changed there too, and for a refused one another
          try or a deletion, each the person's own act, and either saved as a file first. Another try never writes over a
          newer version: one that meets it becomes a file with two versions. A deposit that was sent and whose outcome
          can't be told any more may arrive twice when it is sent again, which the list says beside it. Where opening a
          file is recorded at the store (§9.8), no copy is offered. A content that doesn't read on this device ends
          nothing at once: it is tried again as an unexplained failure is, and then kept with what there is of it. A
          record's change waits until it lands, a git-mode update moves to its conflict branch, a message in a conflict
          is planned again from the copy that MAIL has, and what a device writes by itself, as a setting or a listener's
          file, is written anew and not kept
room      what waits and what is kept count together against one limit, 8 GiB, on phones 4 GiB and in a browser 1 GiB.
          A write past it is refused where it is made, EVS_QUEUE_FULL, and nothing of it is kept; a queue that holds
          nothing takes one write of any size
offline   while the holder is unreachable reads come from the cache, as verified when fetched and as of the device's
          pins; a read of uncached content waits for the holder, the apps showing it as "on <indexer>, offline",
          <indexer> the holder's name, and a caller that asks not to wait, an MCP tool among them (§16), gets at once
          EVS_HOLDER_OFFLINE naming the holder, which a tool may hand its model
list      an ordinary directory listing away from the holder uses the listing verified at the newest
          head for that ref, with the same store, holder, read record, pins and erasure checks as a cached
          read. Overlay the files that this device's own pushes wrote and removed since that head, in the
          order they committed: the client remembers the newest of them for each ref, a bound that is a
          setting, and a listing older than one it does not remember is invalid, as is one past which this
          device learned of another device's change to the directory. By ref name, then overlay
          this device's waiting changes in order. A list by ref id has no such overlay. A missing or invalid listing gives EVS_HOLDER_OFFLINE unless its verified parent
          proves absence. Fresh, versioned and settings requests require the holder. Another device's
          writes can make a list stale. IfVersion catches the conflict at delivery (QD-1886).
send      for internet delivery alone, a desktop queues its sent copy, o/ entry and initial or/ outcomes
          as one change. Deliver them in one push. A conflict refuses the entire change (§14.5, QD-1885,
          QD-1897). For any same-network deposit require the copy at the holder first (§15.10, QD-2010).
status    a quiet sync status counts the queue, "N changes waiting for <holder name>", in the apps, `ur storage
          status` and §18's Storage().Status (its queued count, why they wait, how many weren't saved, and whether the
          holder is reachable); it is never the migration bar, which shows only for 11.13.1's migrations. The question
          before a sign-out counts both, since they go with this device's data. A queued file or deposit
          that ends refused with no caller waiting for it and isn't kept (the kept row) is told by `ur status` and
          `ur storage status` for 7 days: how many, the newest by name with its code, and whether to make it again or,
          for a deposit nobody answered for, to ask first. A file is told of no more once a later change of the same
          path in the same branch, made on this device, is saved
```

### 11.12 Repos: kinds, naming, grants, deposits, lifecycle, export

**Kinds** are fixed at creation and bound into §10's `ur_group`; §8's `*` matches only `general` and `record`:

```text
kind         one per                            class          read and written by
general      any: git repos, group inboxes      general        grantees
record       any: ledgers                       record-class   grantees
config       network (§7.9)                     general        every admitted sidecar reads; config writers write
directory    team network (§16.11): the team    record-class   every admitted sidecar of the team reads; each one
             directory, also its coordination                  that is not read_only writes only its own paths and
             log                                               stream
team_record  network (§16.8)                    record-class   grantees
mailcfg      network and Team scope (§15.7)     record-class   grantees
vault        member, owner-bound                record-class   the owner's consented devices (below)
mailbox      member, owner-bound                record-class   the owner's consented devices (below)
secret       any number a member, owner-bound:  record-class   the owner's consented devices (below)
             one secret, such as a custom
             domain's ACME account key (§13.8)
agents       member per network, owner-bound   below          the member's consented devices and every agent
                                                               the member runs; no depositor
agent        an agent, owner-bound              below          the agent's sidecar and the member's consented
                                                               devices; deposits from the network's sidecars
listeners    network                            below          every admitted sidecar reads; each that is not
                                                               read_only writes only its own s/<sidecar_id>
```

DESIGN-COMPUTE.md's three kinds (owner decisions 744, 747, 770; DESIGN-COMPUTE.md §20.4, §26.6) join each under its feature (§7.9), `agents` and `agent` under `agent_repos` and `listeners` under `listeners`, with the classes, labels and readers those sections give, `RepoKind` in acl.proto declaring them as 10, 11 and 12 (§8.8); in a Team the policy's default lets members' devices and their agents deposit into `agent` repos, another tagged subject only where a rule names it; `RepoAdmin` adds, `RepoGrant`, `RepoRevoke`, `RepoVersioning` and the search index are refused on `listeners`, whose versionless files only the config writers delete, and only for removed sidecars (§8.5).

**Owner-bound** repos carry `owner_member_id` (D-EVS-11). The first consented, not read_only device of member M to stand files RepoCreate{kind vault} (§10's KF1), with no entry waiting: a program, a thread and a setting write to the vault and spool nowhere, and an agent's deposit waits for a vault it may not make. M's vault is M's live vault repo whose RepoCreate has the lowest log position, live as RECORD.md section 4.2 reads it, by which writers, depositors and readers all judge at their pin; once its RepoCreate lands, and before its first write, a device reads the log, and if another repo is the vault it ingests any deposit into that one and files RepoDelete{now} for its own empty repo. Only the owner's consented devices (§8.5) read and write them, so one admin signature never makes a reader; each files RepoAdmin{add} for itself in the vault once it holds the key, as in a mailbox (§15.7), so erasure and retention never wait on the device that made it, and once in the vault's life, so a device whose RepoAdmin was removed stays out until another admin adds it (a new enrollment on the same computer is another device, and files itself); a vault evs never took as active holds nothing (the activate row), and where its maker leaves it so for 2 minutes, lost before anybody had its key, another of these devices adds itself as its admin and files RepoDelete, without now, and the first to stand makes a new one: evs refuses to delete a repo it still keys, and a deletion it takes is restored at once; a device seals nothing for its member's vault before it knows evs to have it as active, since a sealed entry names its vault for good and could go to no other, so what it writes meanwhile waits in its spool for whichever vault stands (a device that only deposits there, an agent's, doesn't ask: what it sent off for a vault that is then put away stays in its own queue); a vault older than its store's copy of the config is left alone, since a lost site's re-seed (§19.10) may be bringing it back; until the vault stands and evs has it, a program, a thread or a setting is refused as `vault_not_ready` on a device that makes it, which ends by itself, and as `vault_other_device` on any other, which lasts until one of those runs; a device that was given no key of the vault yet answers `vault_key_waiting` while another of M's devices that held it, an admin of the vault by its own filing, stands, until such a device runs, and `vault_key_no_device` where the rows name no such device at two looks 30 s or more apart, `vault_key_waiting` till then since a new vault's maker files itself moments after making it, until a key arrives: a hint that the key may be lost, for the recovery code, which opens the vault there in both cases (5.6; owner decision 1180), and on which nothing is erased or started over, since a device that held the key and stopped before it filed itself isn't named; it says neither where the server wasn't reached; others read through a consented device's `EvsShare` or as a Team's visible audit reader, the only reader admins may add, though they may revoke (owner decisions 63, 126); the owner's other sidecars deposit into its vault and mailbox, and a `secret` takes only read receipts; MCP's evs tools reach no `secret` repo and never read the config's contents (§16.6). Members refuse, and no writer commits, any other Add or wrap; KF2 parks such a device with `approval_pending`, and the owner's devices alarm on admissions under the owner they did not sign (§10.7, §5.4).

**Naming and creation.** `repo_id` is random, URLs carry only ids (I-13), display names are sealed, and labels exist only in the config repo (owner decision 59). The name a person gives a repository (11.11, “A new repository”) is no label. It is a note of theirs, sealed in the owner-bound repo their git setup is in, so all their devices list the same names. It stands in no address, no rule and no log entry, and nothing is resolved by it. In a team, the directory's announcement carries it as its title where the person chose to show the repository; otherwise the private marker stands there without it. A repo's display name is a row of the config head's names file, `ConfigRepoName{repo_id, name}`, one line of at most 128 bytes, beside the devices' and the auth keys' names: an Owner's or Admin's device gives, changes or takes it back as the person's confirmed act (`ur evs name`, the SDK's `SetRepoName`), several in one base, and every reader of the config shows it. It is text for a person and never an authorization input, so two repos may have one name, a policy still names a repo by its label or id, and a name matches no rule; a creation signs no config, so a repo has no name until it is given one, a team network's directory item aside. A sidecar files §8.8's `RepoCreate`, becoming repo admin, but for an agents' enclave's agent repo, which its sponsor's devices administer and the enclave places with `rw` (DESIGN-COMPUTE.md §16.6); `PUT /evs/v1/repos/<id>` then places the repo (11.8) and writes `repo/<id>` (If-None-Match) with kind and owner from the projection and network_id from the token's network, checked against the projection's AclRepo, never changed and kept in the shredded tombstone, `keying` until §10's KF1, or, while §19.10's reseed gate is on, `deleted{deletion_id, its entry's time, signer}` at creation for a repo whose projection ends in an unrestored, dated `RepoDelete` without `now` whose 7 d restore window holds the time, one past restoring answering 409 SHREDDING, so a re-seed's segment uploads and calls meet it deleted from its first object (owner decision 602); taskworker matches `hold/` and reports stored bytes by that network, a re-seed writes it from the projection, and a reader that finds it absent treats the repo as held and keeps everything. A config repo's `repo/<id>` follows its network's first projection base, whose sidecar alone holds the first `admin` token (§7.9). A team network's one `directory` repo and its `team_record` repo are filed as §7.5 says (D-TEAM-28; owner decision 303), refused and given admins as §8.8's directory and team_record rows say, api alone seeing the tier (§20.5's `NetworkTierOf`). `RepoKind` numbers the kinds from 1 in the order written, 0 being unspecified (§7.9's record bytes). On Community (owner decision 816) the holder's service places a repo in its own store, `place/` naming that store's one cluster, kind and owner coming from the store's own log, and an island's config repo follows its device's own first-use base 1; each store holds its own singletons, an island its own config and listeners and its member's vault and agents repos, and `mailcfg`, the mailbox and group inboxes only on the network's one mail receiver's island (§15.4's D-MAIL-19), which a merge offers only to merge or skip (Migration, below; 11.13.1). The team kinds, `directory` and `team_record`, are never created in a local store, Team being hosted only; a lapsed Team's two move down with the rest of its store in its grace (11.13.1's downgrade row; owner decision 816's answer 18), kept as they stand, nothing on Community writing them again.

**Grants (owner decisions 7, 8, 60, 114, 144, 182).** Every reader, member devices and tagged, ephemeral, CI and cloud sidecars alike, holds per-generation `ReaderWrap`s or a covering Delegation's wrap (§10.5); the directory's readers are fixed by kind, which refuses `RepoAdmin` adds, `RepoGrant` and `RepoRevoke` (§8.5, D-ACL-24); RecoveryWraps hold recovery copies (owner decision 62). Writers are sidecars whose pushes readers accept. Repo admins and config writers sign the access log (§8.8), which clients verify from the config repo and the token exchange mirrors as scopes, or, for a local store, its holder computes them from the store's own log by the same code (11.13.1). `ur mount share` files a grant, or an `EvsShare` for owner-bound kinds; `ur share` is §9's (D-SOCK-16).

**Deposits.** `Deposit(name, reader)` checks the drop key against §10's `GenRotate_g` and §10.5's depositor rule, then appends entries under random ids, each body under a random key that a slot holds HPKE-wrapped to the drop key (below), to the depositor's `deposit` ref (11.6); entries may span segments, so 50 MiB messages pass the lb (§15). Receivers and tagged or headless sidecars deposit; a reader with `rw` ingests in version order, then commits a CONSUME deleting the entries and their slots. A depositor learns its own ref's version and chain, so it can infer that and when a reader consumed, and nothing else of the head: EvsDepositHead {version, chain, consumed_through} rides a push's 200 on the caller's own deposit ref (the version committed, or for a 5a retry the current head) and 5f's 409 BASE_STALE there, read from the cluster head and final, so nothing is recorded; every read route stays closed to it (FS-23). It keeps the newest in its sealed store and builds each push on it, rebuilding after BASE_STALE under a new push id and new slot ids and keeping receipts under 24 h old; a new ref's first push uses version 0 and C_0, which it computes. The ingester's CONSUME declares consumed_through, the highest version of the deposit ref at or below which no unconsumed deposit remains by its own read, which evs copies to the head, never falling, so a depositor, receipt-only readers included, learns when its deposits were ingested: it prunes its spooled deposits at or below the mark and keeps the rest within §16.7's 1 GiB, oldest dropped first and coverage naming spool_drop, with no age bound, since ingest lets no outcome hold a ref back. A reader of an owner-bound repo that is not its writer deposits only `read` receipts (§16.8): at most `evs_read_receipt_bytes` (8 KiB, QD-1809) each and `evs_read_receipts_per_repo_day` (256) a day per repo, which evs counts through `Quota.CountRate` on the repo's network under a key naming the repo and no day, the push id its debit id, so a retry counts nothing twice, else 429 with `retry_after_ms` to the next 00:00 UTC (§20.4; owner decision 519); evs sees only sealed bytes, so the owner's ingest enforces the kind, taking from such a depositor only entries of kind `read` with source `observed` and consuming any other without ingesting it, with an alarm. Receipts come only from an owner-bound repo's readers: in a general repo, a group inbox among them, a depositor holding deposit or write deposits mail even while it reads, and ingest classes it so (§15.7; owner decision 711). A read refuses a deposit its depositor did not sign, at any pin, one pinned before the reader's window included (11.9's judged row; owner decision 722), and ingest holds each deposit's signer to its ref's depositor as a second check, consuming one another sidecar signed with the depositor alarm (owner decision 712). On Community a deposit comes only from a sidecar of the network that its store admits, since a depositor reads the store's config (§10.5's depositor rule, D-KEYS-17), and goes only to the store's holder while it is online, over its `evs/store` socket (§9.9), the depositor's write queue (11.11) retrying until the holder answers; a mail receiver is itself its mail's holder, the store indexer or, with none, the network's one mail receiver, whose own island holds the mailbox, and commits its deposits in process, so inbound mail waits only on its senders' SMTP retries (§15.4), and nothing waits on URnetwork's servers (owner decision 816). The one exception is a lapse's grace: its mail repos stay hosted until they move and still take the receiver's deposits there, up to the storage limit the network had while paying (11.13.1's downgrade row; owner decision 816's answers 14 and 22). A deposit's address names its holder by the holder's sidecar_id, which the depositor's `evs/store` dial names, the name itself in plaintext (§9.4, §9.9). No deposit crosses networks on any plan: mail between networks goes as internet mail through the edges (§15.4).

**Erasure** (owner decisions 61, 133) is key destruction:

```text
push      POST .../slots/delete (admin) commits an ERASE push on the repo's `erasure` ref (shared, file mode, creates
          only, admin writers): its statement binds erased_sha256 over [(slot id, key index)], its payload lists them,
          and its sealed metadata's erasure_note says what they covered: the erasure's id (16 B) | flags (1 B, 1
          when this push ends the erasure, 2 where a stretch follows) | the stretch, a path and the versions of it
          whose every key is gone (closure, below) | the caller's bytes, a record's SealedNote or mail's documents,
          naming each document whose last key it destroys (reconcile, below); a reader that doesn't know a flag
          refuses the note as a missing feature, with the repo and "update ur", and never as damage
          (EVS-FORMAT.md's erasure notes); it changes nothing on the ref, a creates-only
          push of no change (owner decision 384); evs reads the named slots in step 4, refuses one naming no key they
          still hold (409 NOTHING_TO_ERASE, once recorded, 11.8), commits it (steps 4-7), then rewrites each named
          slot object without those keys (If-Match, its origin kept) before answering 200, under a preservation
          hold too (owner decision 133); a crash between leaves the client's retry, then taskworker's reconciler,
          to finish the rewrites; in a format-2 repo evs also takes from the erasure's admin a completion ERASE,
          flag 64 with 1024 COMPLETION and no other, which destroys nothing and whose note says complete, only
          where no slot still holds a key it names (else INVALID), an earlier committed ERASE of the erasure
          ref named each of its keys, looking back from the head over at most
          EvsSettings.CompletionLookbackCount ERASEs (1,024), and the newest such ERASE of each key carries
          no COMPLETION, else 409 NOTHING_TO_ERASE, recorded; an unflagged ERASE keeps the rule above;
          readers refuse an ERASE whose flag and note's complete flag disagree, take a completion as
          completing its erasure only where an earlier ERASE of its erasure id named each key it names, and
          read it as destroying nothing (owner decision 658); a network's ERASE, CUT and CLOSURE pushes past
          60 a minute queue as P1, their slot rewrites staying P0 (11.13)
closure   the erasing device names every key of the entry's representations: each retained version's slot keys,
          from a walk of the path's history, a page at a time however many versions it has, taken as whole only
          where its last version is 1 or a creation below which evs answered nothing, and never where it ends at
          BelowUnknown, since a path first created by a ref's Nth push starts at version N (11.7), so nothing
          says complete on less (owner decision 642); the keys go newest first, in portions of at most
          EvsSettings.ErasePortionKeyCount an ERASE (256), older versions' before a CLOSURE or a removal, each
          portion's note naming the stretch of versions whose keys are gone, below which any device goes on, once
          the path's history shows both its ends, and only the last saying complete; a call takes the versions that
          stood when its walk of a path began and at most one portion of those written since, the next call taking
          the rest, so a writer who never stops neither holds a call up nor keeps a version; where evs doesn't show
          the oldest versions, an erasure that has begun destroys what evs shows, nothing says complete and each
          later try reads again, a message's or a login's holding up no other erasure, while a message's or a
          login's that hasn't begun, with no ERASE committed, is refused with nothing destroyed if its history
          ends short within the first portion;
          each derived-field chain (§15.7's i/ segment holding the message's IndexEntry, and each search-index file
          holding the entry's postings, 11.14), which it first re-checkpoints without the entry under a fresh
          object key by a CLOSURE push, then lists the old chain's keys; and an unconsumed deposit's slot (the
          deposit id is the message id); in a format-2 repo that may hold an index, a CUT (below) on each index ref
          of its documents precedes every list of index files, and for a record entry the ERASE of its body
          precedes that CUT (§16.8; owner decision 460); its first ERASE carries at least the entry's own keys and
          deposit slot, which re-key nothing, so at the storage limit and while spent its body goes at once and its
          derived chains follow in CLOSURE and ERASE pairs (rekey, below; 11.13's wait); a record entry's erasure
          is then noted by §16.8's `erasure` entry, a new record, which its device holds while the network is at
          the storage limit or spent (11.13), the committed ERASE, with its erasure_note of what the keys covered,
          standing as the record meanwhile
rekey     a CLOSURE push (flag 128, admin) on the entry's ref, or on `ur/index` for its search-index files (11.14),
          carries in erased_sha256 and its payload the list of the ERASE that follows it, and an erasure_note of its
          erasure's id and no caller bytes (owner decision 384); it needs no index_epoch (11.8's 5d), since it only
          replaces versions; evs takes one only if each change replaces a committed file version (no creation,
          deletion or directory delta), the list names every slot the versions it replaces name, and each new chain's
          record lengths sum to at most Padme of the replaced chain's summed record lengths, so an entry-removing
          re-checkpoint passes when its merged record crosses a padding step; else 409 with the paths; at the storage
          limit and while spent (11.13) it takes ?closure=1 segment uploads (admin), each at most 1,088 KiB, a padded
          segment of one padded record of a 1 MiB file, §15.7's largest i/ segment and 11.14's largest index file
          (larger: QuotaRefusal), and CLOSURE pushes' inline records only within their eraser's own limits (the
          token's ur_sidecar_id; owner decision 146): its uploads within 60 a minute and within its turn of §20.7's
          network pacing (k erasers asking at once each get one ?closure=1 upload every k/4 s, at most 4 a second a
          network, evs_closure_uploads_per_s, fixed, a refused eraser counting in k until its turn), and its closure
          bytes, uploads and inline records, within its evs_closure_bytes_per_day a UTC day, which §21 may tighten but
          never below evs_closure_bytes_floor (§20.4); §20.7's {sq_} counts these per eraser, and an upload past any,
          or a CLOSURE push past the allowance, gets 429 with retry_after_ms (the allowance's at the next 00:00 UTC),
          so no admin's closures spend another's; a CLOSURE push past the push row's network rate still queues as P1
          and commits; the bytes count and debit as usual, and an upload no CLOSURE push adopts is an orphan (11.13)
cut       a CUT push (flag 512, format 2; admin, and in a directory repo the authority the directory row gives an
          ERASE) on an index ref of its documents (their file-mode ref, under .ur-index/, or the repo's ur/index,
          which a CUT creates if absent), the index on or off, changes one file only, the ref's erasure set
          (11.14's x), created or replaced, staged, at most 16,208 B: per erasure its id, its eraser, the
          index_epoch its CUT named, its time and, per document of it the ref indexes, the doc_key and the newest
          version erased, and for a run card every version through the epoch the CUT names (owner decision 459);
          the CUT keeps every erasure still pending and every one whose CUT named an epoch at or above the set's
          listed_since, drops a complete one, its newest ERASE saying complete, a completion ERASE's included
          (reconcile, below), only by raising listed_since past the epoch that one's CUT named, and adds its
          own, or, where the set still lists its erasure, joins its documents to that entry, which keeps the
          epoch its first CUT named, so another erasure's CUT may still drop it while it reads complete, and
          a CUT of an erasure the set has dropped adds it again under the epoch that CUT names (reconcile,
          below; owner decision 675); an erasure that no ERASE of its own will end, since a purge, a drop or a later
          erasure took its content and keys, is taken off by its own device once no index file holds its documents,
          by a CUT that lists nothing and raises listed_since past it, without which it would keep its place in the
          set for good; evs takes a CUT only at the head's index_epoch, which its step 7 sets to
          the CUT's version (11.8's 5d), else 409 INDEX_EPOCH, or 409 with the paths past those bounds; so no
          index push but a CLOSURE built before it commits after it, and a list of index files taken at or
          after it is complete (11.14's epoch and erase rows); at the storage limit and while spent it is
          maintenance, spending no allowance, since its one staged record replaces its ref's set; an erasure
          that finds the set full cuts once pending ones complete, its first ERASE (closure, above) not waiting; an
          eraser lists at most 256 documents a CUT and an erasure of more goes out in parts: its documents by doc_key,
          256 a CUT, each CUT but the last under a part's id, SHA-256("UR evs 1.0 erasure part" || erasure_id)[:12]
          || the first 4 bytes of the last doc_key it lists, and rewritten to its end, its ERASEs the part's, before
          the next CUT, which drops it; the last CUT is under the erasure's own id, so its ERASE says complete only
          once every part has ended; at most 64 parts, 16,384 documents, more being refused before anything is
          erased, in words; no byte of the wire changes (DESIGN-DETAILS.md 15.2.13)
deposits  a depositor draws a random object key per deposit, seals the body under it and the record header, the
          entry's sealed fields and, under its first entry's, the push's sealed metadata under K_dep from it (11.6's
          Bytes), and puts HPKE-XWing(drop key of g, object key), info "UR evs 1.0 deposit" and aad repo_id ||
          u64be(g) || slot_id (§10.5's HPKE-XWing), in a slot its deposit push introduces, so the drop private key,
          which every reader derives from RK_g, opens a deposit only while its slot exists; CONSUME deletes the
          consumed entries and their slots, each created by its deposit's statement alone (11.8's 5h and step 6),
          so the delete needs no check of its own (owner decision 399); segments of consumed deposits go after 7 d
after     readers mask in search, from its CUT or first ERASE, each document an erasure lists (11.14); readers and
          mirrors, as they learn of an ERASE, one they missed when they next connect, delete their cached object keys,
          slot copies (a cache's, 11.11's erased row) and every decrypted copy of the erased entries (decrypted local
          copies of mail and IMAP caches, record and index caches; §15.7, §16.8, §5.9's index cache, D-CORE-16), and
          refuse those keys; a re-seed uploads slot copies after the history replay, minus every key an ERASE in the
          replayed history names (§19.10); stored, served and mirrored records keep no slot body, so the slot object was
          the one stored copy of each erased key (11.6's payload row; owner decision 400)
residual  a mirror or cache offline at the erasure keeps its copy until it connects again; if the site is lost and no
          surviving device holds the ERASE, a stale mirror can re-seed the key; any device holding the ERASE (each device
          keeps, with its keys and note, every ERASE it committed or read; after an import, 11.13.1's older row, it sends
          those past the export's erasure ref again, oldest first, if it is a repo admin, and until then keeps them)
          re-applies
          it; keys a former reader cached are beyond recall (§2.18); a ref's erasure set shows its current readers an
          erased document's doc_key until a later CUT drops it, and a short dictionary block a CLOSURE left (11.14's
          shrink row) shows them roughly which key ranges only the erased document held, until the next merge; an
          erasure no device that may finish it runs stays pending, masked and fenced, its remaining keys live
          (reconcile, below)
file      a person erases one file, standing or removed, of a general repo's shared file-mode ref, in the app
          (§18.5's EraseFile) or with ur evs erase, never an agent (§16.6): a repo admin's act, refused in an enclave
          and while the repo is locked, judged as a DROP's signer is (11.7), at the preview and again as it runs. A
          record's entries, mail's families in an inbox, the Team inbox, .ur-index/, ur/index, ur/lfs, a directory, a
          git-mode ref and every other kind of repo are refused, each having an eraser of its own or none. The preview
          changes nothing and names what goes and the devices below; the person types the path and the word erase.
          The path's removal goes first, at the version the person was shown, so a write that landed since refuses the
          erasure with nothing changed. Then its content: in a group or admin inbox, whose keys are in slots, by a CUT
          of its search documents, one ERASE of every key any version names, and its index files' CLOSURE and ERASE
          pairs (closure, above); in any other general repo, whose keys ride its segments, by a DROP with now over the
          removed path (11.7's boundary 2), after which evs serves none of them, within the 5 s it keeps a repo's drop
          table (DESIGN-DETAILS.md section 10), and deletes their segments 25 h 12 min to 26 h 12 min later (11.13),
          inline records staying sealed and unserved until a compaction. The
          latter needs format 2, and a file with versioning off has it turned on first, since a DROP lists no
          versionless history; the preview's dry run refuses either before the removal, and a DROP that would take
          more than the versions below that removal, the path having been written and removed again since, is not
          sent. The erasure's id is the first
          16 B of SHA-256 over a label, the repo, the ref, the newest version erased and the path, so a run again of
          one erasure is that erasure. Before the removal the eraser's device keeps the erasure in its sealed store,
          until its content is gone and its index rewritten, so one cut off after the removal goes on by itself at
          that device's next start (the reconcile row below), under that id: at once, or after a try that failed
          EvsSettings.FileEraseRetryInterval (10 min) later, doubling to 6 h. A try goes on only where the act would be
          let through now and the path is still removed at the version confirmed. Where the file was written again, the
          repo is locked or the device administers it no more, the erasure is held and shown stalled, no later right
          resuming it, until a later erasure of the path, any device's, has taken its versions, which its device looks
          for at least every 6 h, whether it may still erase there or not; and where the removal never committed
          nothing is done. Until then only that device can list it, and erasing the path again finishes it from any
          admin's. A file written again holds back only content that still stands: once the erasure's ERASE committed,
          a try names the keys of each ERASE of it, those of its index files' old versions and of its parts too, to evs
          again, all together, at most EvsSettings.FileEraseKeyCount (512) an ERASE, since evs keeps a record of each
          answer that nothing is left and has room for few, which
          finishes any slot a commit left unwritten, then rewrites the index files that hold the erased versions,
          leaves the new file as it is, and ends the erasure, as it does where a directory took the path or the new
          file was erased since, whose own ERASE leaves out the keys an earlier erasure's named, so that each keeps one
          its completion can name. Where every key was named again all the same, by a try that finished a slot, by an
          older build's erasure of the path or by two devices at once, its completion names one that no completion has
          named since. A lock or a lost right puts such a try off for as long as it lasts, or until another device
          ended the erasure. A device that erases the path takes up each earlier erasure of it that evs lists
          unfinished, and so does one that may erase there and lists the repo's erasures for a person, once an erasure
          has had no ERASE for 25 h: each ends though the device that began it is gone, and no file made at the path
          since need be erased for it. An erasure whose content something else deleted with its keys, a versionless
          file's purge or a drop's job, commits no ERASE, and is over once its index is rewritten and its erasure set
          lists nothing of it (cut, above); a slot missing under
          a version that stands ends none, since a re-seed may bring it back. A removed file whose versions wait for
          their drop opens until then, so erasing it drops them at once. The ERASE's erasure_note, and the DROP's, the
          one DROP that carries one, name in sealed metadata the ref, that
          version, the removal's ref version and the path, by which every reader lists the erasure with the drop's
          state: rewriting until evs reports the drop done, stalled where a lock refused it; a DROP whose note names a
          path its lineages do not is listed as no erasure. What the path no longer names is not erased with it: a life
          of it removed before a path epoch's cut-over and made again after is another lineage (11.7), and a copy or a
          rename of the file is another path
holders   which devices may still hold a copy is derived when asked and stored nowhere: every sidecar that read the
          repo at the auth pin of any ERASE of the erasure or of its DROP, or reads it now where a device no longer
          keeps that pin, less the newest one's eraser, the device that asks, and each one shown to have read past the
          erasure: past its newest ERASE on the erasure ref, or past its DROP on the file's. The file's removal, which
          comes before the ERASE, shows nothing of the keys a device holds. Two things show it: a verified statement of
          its own over a base that holds that version, whatever its clock says; and a ref head it named in a HeadCheck
          exchange (§6.4) at or past it, its own word about itself, which each device keeps per peer and ref, sealed,
          for repos the peer reads. Either shows that the device read past the erasure, not that its copies are gone:
          UR there deletes them as that sync ends, which no device reports, and the words shown say so.
          Presence shows nothing and is not read. A device that lost its access since stays listed, marked so.
          The list errs toward listing: at most EvsSettings.HolderStatementCount (512) of a ref's newest statements
          are read, and a device that signs nothing there and exchanged no HeadCheck stays on it. No list can name a
          copy made outside UR, a stock git clone's, a saved file's or a screenshot's, nor what a device removed before
          the erasure had read, so every list is shown beside words that say a copy made outside UR cannot be known or
          taken back. Record and mail erasures list their holders the same way
reconcile an erasure resumes from evs's state, not one device's memory: its CUTs' sets list it until it is complete,
          which it is while its newest ERASE says so: where no ERASE with a key is left to say it, an index rewrite
          finding no file that holds a listed version, a resume finding an orphaned CLOSURE, or mail's erasure
          finding no i/ segment that holds the message, its device sends a completion ERASE (push, above), and a
          late copy's ERASE reopens a complete erasure, whose rewrite runs again and which a later completion
          ends again, a racing runner's second completion being refused (owner decision 658); as no ERASE
          before its CUT says complete, neither does a format-2 directory erasure's record ERASE of its M6
          entries, the directory telling the record's eraser that its format-2 half follows under the same
          erasure id; every reader of an erasure's progress reads its newest ERASE, the directory's index
          binding among them, whose resumed orphan ERASE says complete where nothing else is left; and a
          rewrite that a CUT of its call listed documents for again, a late copy's or the 30-day sweep's
          later-signed card's, lists before it trusts a complete it reads (owner decision 673); where such a
          rewrite of the directory's finds its erasure dropped from the ref's set, another erasure's CUT
          having read it complete between this call's CUT and the list, it says so, and the directory CUTs
          the same documents once more, which adds the erasure again under the head's epoch, and rewrites
          again, a second drop putting the documents back as uncut in its ledger, owed at its next sync as
          a CUT a full set holds back is (owner decision 675); past a revocation request's 30-day sweep
          window, which bounds only how long the directory's erasure runner catches new copies, the runner
          still finishes what its ledger owes the request, a ref's rewrite waiting on the allowance (11.13's
          wait) or on a history it could not yet walk whole, a cards ref CLOSURE whose ERASE a kill cut off
          and documents a second drop put back uncut, and cuts nothing it newly finds, a ledger mark telling
          those documents apart from new finds (§16.11's runner row; owner decision 676); past the window it
          also closes each path its ledger met inside it once the path no longer holds the document, ending
          the erasure (owner decision 681), and a request an ERASE names has what its ledger owes finished
          whatever the request's check reads now, lapsed, voided or superseded (owner decision 682), its met
          paths closed the same way, and where every one reads rewritten and nothing else is owed, a ref
          rewrite's completion ERASE ends the erasure (owner decision 683), as it does once the copy no
          longer holds the request's entry, expired or refused after its signer's compromise revocation, the
          ERASEs naming the request being evs's state, its ledger row keeping the repo id and marker version
          the work's file reads need (owner decision 684);
          its CLOSUREs' and ERASEs' erasure_notes name its id (for the directory's erasure runner the
          DirectoryErasureRequest's request_id, which racing runners and the 30-day sweep share, as RECORD.md's
          ErasureBody.request_id does, so the note's id is that request_id), and its ERASEs' notes name its documents
          and each one whose last key went, so a derived chain of a document whose own keys are gone is still owed;
          its eraser's device resumes it at its next start; 25 h after its CUT or its last ERASE, whichever is later,
          with none since, another device of the eraser's member that may erase it (owner-bound: a consented device
          not read_only) finishes it, and once its eraser is revoked, reaped, suspended or parked any device that may
          erase it does, each within its own allowance, from a head at or after its CUT, which it commits itself where
          a crash or a full erasure set left it missing: first an ERASE for each CLOSURE of it no ERASE followed (that
          CLOSURE's payload lists it), then the remaining pairs; a duplicate CLOSURE gets 409 and a duplicate ERASE
          NOTHING_TO_ERASE, both counted done; an erasure that committed nothing, or whose ERASEs all found their
          keys already gone, as the erasure ref confirms, never began and lists nothing, and its device's journal
          retries it; `ur status` and §5.4's erasure event show each one's state, what is left, its next turn
          (11.13's wait) and, where a part couldn't be reached, when that was last tried
retention a record-class BASE or retention expiry erases keys as above; export renders an erased or expired entry
          as a stub {token path, entry hash, erased}, the blob `ur-erased <token path hex> <entry hash hex>\n`
          under its entry version's mode, a git-mode ref's erased blob included, whose commits from the first
          one holding it export under new oids (Export, below; owner decision 671)
bytes     ciphertext stays in batch records (at most 26 h), parcels, packs and segments until a later compaction,
          unscheduled, so erased and dropped inline ciphertext and packed segments stay stored and billed for the
          repo's life, unreadable once their keys are gone (owner decision 247), except
          a versionless version's, which the purge deletes a minute after the push that replaces or removes it, and a
          staged one when its batch is evacuated (11.13); slots are their own objects, so erasure is immediate; a
          drop's listed inline records stay likewise, never served (11.7), slot-keyed ones shredded with
          their slot
versionless a slot-keyed repo's versionless path keeps its key in its own slot (11.6), so an ERASE destroys it at
          once, under a hold too; an erasure's CLOSURE rewrites a versionless derived file (the search index's) in
          place under a fresh key in a new slot, its staged bytes counting as inline records for the rekey row's
          limits, the ERASE destroys the key of every slot a stored version of each rewritten file names, a version
          a hold kept from before a REMOVE generation or ur evs rekey re-keyed the path included, and the purge
          deletes the old ciphertext and slot a minute after the CLOSURE commits; in general repos a versionless
          segment's key goes with the segment
drops     an ERASE's slot rewrite that meets a slot a drop deleted (If-Match answering 404, cmd/erasure-object.go:
          1281-1285) is done, since every key it held is gone; a drop's DELETE of a slot an ERASE rewrote removes
          the rewritten object, only once no live version names it; a CLOSURE landing on a path with a pending drop
          is a later version, kept; a drop writes no CLOSURE, spends no eraser's allowance and takes no ?closure=1
          upload, so it never delays an erasure at the floor (owner decision 146)
directory the team directory's ERASE, CUT and CLOSURE pushes, their uploads and slots/delete take admin, as every
          repo's: evs cannot see whose copies a key covers, so it checks the authority before any key mutation,
          refusing a caller below admin, a push at step 5c before any commit and an upload or slots/delete with 403
          at arrival, and §7.8 mints the directory's admin only to its consented, not-read-only admins; a repo
          owner's revocation reaches the keys through an erasure_request that the directory's erasure runner, a
          directory admin's indexer or daemon, checks and erases (§16.11; owner decision 181); readers count a
          directory ERASE only from a directory admin and alarm on any other, which only a server breaching this rule
          commits; a format-2 directory erasure whose announcements' M6 entries stand ERASEs those first through
          the record's eraser, which then says nothing complete, the erasure completing only after its CUT, by
          the directory's last ERASE or a completion (reconcile, above; owner decision 673)
```

**Deletion (owner decision 82)** is a state of `repo/<id>` (D-EVS-19):

```text
state      keying -> active (KF1) -> deleted{deletion_id, time, signer} -> shredding{deletion_id, time}
           -> shredded{deletion_id, time}; every transition is If-Match on repo/<repo>
activate   POST /evs/v1/repos/<id>/activate (admin), no body: evs reads repo/ from the cluster; keying: it lists
           gkm/repo/<id>/, reads the newest GroupForm, HEADs gkm/<group_id>/gen/1 and CASes repo/ to active by
           If-Match, no GroupForm or no gen/1 answering 409 GROUP_NOT_READY; active: 200, so a retry is harmless;
           any later state: that state's refusal; the write is P1 for the creating network; evs cannot see
           whether wraps are complete, so KF1's order on the creator stays the guarantee (§10.7); an agents'
           enclave activates the agent repo its own RepoCreate made with rw (DESIGN-COMPUTE.md §16.6)
log first  the device files §8.8's RepoDelete{repo_id, deletion_id, now} or RepoRestore{repo_id, deletion_id} into
           the access log, then calls the route, which requires that statement in evs's newest projection
           (AclRepo) and takes deletion_id, now and time from its entry, else 409 STATEMENT_MISSING; taskworker's
           reconciler applies a projected statement repo/ lacks, so a device killed between the two leaves a
           state the log records, and a re-seed after a site loss can trust the log (§19.10); it also queues a
           moved repo's frees again until they have written done, and the last pass of each folder under held/
           (Migration, below); a person who asks
           again before that walk needs no second statement, which the log would refuse: a device whose state holds
           the deletion, or its restore, already calls the route alone
delete     DELETE /evs/v1/repos/<id> (admin; ur evs delete): active -> deleted; members get a hint and stop syncing,
           and stored bytes count until the shred (§20.7); with now (?now=1, --now): active, or deleted under a
           newer RepoDelete{now}, -> shredding at once, never restorable; deleted under a later RepoDelete without
           now -> deleted{the later one}, whose own 7 days run: the log takes that statement only after the
           RepoRestore of the one before it, which repo/ never got, and an entry time no later than repo/'s, a
           projection that trails it, changes nothing; a keying repo refuses it (409 REPO_KEYING),
           and one never placed (404): evs holds no content of either, so the device takes its RepoDelete for done
refused    evs and gkm refuse every route but restore and DELETE with now while deleted, reads and subscriptions
           included (11.9; owner decision 379), except /reseed, its segment uploads and gkm's
           GroupForm in §19.10's re-seed mode for a repo re-seeded as deleted (the re-seed exception, below; 11.13),
           and all while shredding or shredded; the token exchange mints only admin for a deleted repo, whose
           standing admins keep that right alone, which evs's guard honors for DELETE with and without now (§8.8;
           owner decision 351), each guard honoring a route's rights only whole, so that admin passes only the
           routes that take admin alone (§8.8's Repo rows, §10.6's checks row) and evs's one marked pass below
re-seed    PUT .../segments, the one route of the exception that takes more than admin, says so in its route entry;
           on it, when the
           state refuses the whole right set evs's guard asks, the host's reseed gate is on and the state honors the
           bare admin right, the guard passes the request holding admin alone, marked as admitted by the exception,
           and the upload takes a marked request only while reseed is on and repo/ shows deleted under the
           unrestored RepoDelete the projection ends in, inside the 7 d restore window, the request holding admin,
           else 403 SCOPE, as the guard would, a keying or active repo/ before repo/ shows deleted included; every
           other route keeps the whole-set rule, so that admin reads, writes and deposits nothing, and a repo
           re-seeded as deleted takes its segments back in a recovery (11.13; owner decision 565)
restore    POST /evs/v1/repos/<id>/restore (admin; ur evs restore): deleted -> active by If-Match on the deleted
           object read, under the restored deletion or one before it; a repo past deleted answers 409 SHREDDING; §19.10's groups step sends it, the route alone,
           for a repo its state shows restored, so a repo/ a recovery's place created deleted while evs's
           projection trailed the RepoRestore returns without waiting for the reconciler's daily walk (owner
           decision 618). A device asks the route before it files the RepoRestore too: a store that the storage moved to
           since the deletion holds nothing of the repo, 404, and then nothing is filed, nor where no store answers. In the
           middle of a move to the hosted store the log is there already, and the old holder judges by it, so where that
           holder gives the device no answer the RepoRestore is filed, and the holder restores the repo once it reads it
start      taskworker, 7 d 10 min after the RepoDelete's entry, once the newest projection holds no RepoRestore of its
           deletion_id, which api takes only within 7 d (§8.8): deleted -> shredding by If-Match; exactly one of
           restore and start wins, as the log says; members get a hint, drop RK_g and caches, and mirrors drop the
           repo (11.13)
phases     each step rereads repo/ and runs only while it shows shredding with the job's deletion_id, so a stale
           job of an earlier incarnation deletes nothing; steps are idempotent and resume after a crash:
           1 wait 20 s, two of 11.8's 5 s validation windows plus §19.6's 10 s request deadline, so a push
             validated before the CAS has landed or never will, or holds its keys until §19.6's settle rule
             decides it, which the later phases' requests on those keys wait for
           2 delete slot/<repo>/* (keys first)
           3 delete the repo's gkm objects, its group's recovery wraps (§10.8) among them
           4 under a preservation hold, stop: the ciphertext a shred leaves stays until the hold ends, evacuation
             still moving its batched records into packs and parcels (11.13; owner decision 133)
           5 delete every other family: idx/ head/ log/ pmap/ pidx/ spidx/ hp/ drops/ and the repo's Redis families
             ({evsq_}, {evsl_}, {evsh_}, {evsd_}), and seg/, pack/ and dropscan/ on the HDDs; its records in shared
             batches go with them, at most 26 h after each batch was written (11.13)
           6 after 10 min, longer than the issue-time recheck of repo/ (cached at most 5 s) that 11.13's P2 writes
             and every gkm write make (§10.6), plus the store's request deadline, so no fold, evacuation or gkm
             write lands later, repeat 2, 3 and 5 once for stragglers; a DELETE's settle copy (§19.6's settle row,
             evs-10) is gone by then, since §19.6 keeps the settle sweep's interval inside this pass
           7 rewrite repo/<repo> as shredded{deletion_id, time}, a tombstone kept with its place/ for the
             network's life
gone       a repo of a network whose own deletion is on record goes to shredding from any state it is open in
           (keying, active, deleted, or left open by a move or a merge), with no signer, under the deletion id
           SHA-256("UR deleted network" || network_id)[:16] (EvsRepoShreddingOfGoneNetwork); this is no edge of
           CheckEvsRepoTransition, so evs refuses it for every network that exists, and §19.4's
           network.deleted_storage alone calls it; as evs's own transitions do, it clears
           migration_activation_receipt; a repo/ that names no network id and is neither active nor deleted stays,
           with the log that names it, looked at daily and logged (owner decision 1167; the step is in the core,
           the job that calls it not joined yet, 2026-12-24)
drops      a drop's job pauses while repo/ shows deleted, resumes at a restore and ends at shredding, the shred
           deleting everything (11.13)
```

**Export** (`ur evs export`) rebuilds plain git: git-mode refs with their original oids, rebuilt from each push's sealed commits, raw trees, tags and history blobs, replaying a push's sources first, a version a replaying reader refuses reported and skipped to the ref's next DELETE, and, from the first commit holding a blob a committed ERASE destroyed, with new oids: that blob is the retention row's erased stub, named by the first entry version in the replay that carried it, and the trees, commits and tags holding it, and every later commit of the ref, are written with every other byte their own, the replay going on in the original oids, each rewritten commit's note naming its original (`rewritten <oid hex>`) and the note of the push that wrote a stub naming the stub's token path and entry hash (`erased <token path hex> <entry hash hex>`), while the local tier's replay still meets such a blob as erased, since a mount pushes on its tip's original oid, and a history blob so erased still ends the export (owner decision 671), file-mode refs with one deterministic commit per version (11.7), leaving out the search index's `.ur-index/` files (its roots and erasure set) and the `ur/index` ref, which are derived (11.14), the `ur/lfs` store (11.11), and a mailbox's saved logins, every file of its `vault/` family in every version (15.8), no tree, commit or note naming one and none of their contents, stubs or pointers written, a login since moved out of the family among them, the export saying "Saved logins aren't in this export." with how many stand, checked by `git fsck`, with signed provenance in `refs/notes/ur`; every replaced versionless version exports as the git-lfs pointer to its content_sha256 and size, noted there, whether or not its bytes survive in a store, batch or cache, and only a path's newest version exports its content, and a dropped version as the stub blob `ur-dropped <drop id hex> <entry hash hex>\n`, its mode from its entry version, or a plain file's where the content stood in that entry, which evs withholds whole once the drop ran (10.2.9 of DESIGN-DETAILS.md), each such version on a `mode-unknown <token path hex>` line of its note and counted in the export's answer, the drop noted there; a pending drop's versions export with their content. A history diff is applied to its base blob from a Blob, as reconstruction applies a delta to its base (11.7), so export stays within 11.15's working set, and a malformed history delta refuses its version, the ref's export stopping there (owner decisions 814, 815). Git can leave no file out without changing every commit's id, so a mailbox is neither cloned, fetched nor mounted: `git-remote-ur`, `ur evs mount` and `ur git` refuse it and name `ur evs export`. A mailbox's export stops before it writes anything, with no alarm, where evs withholds a dropped version from the first push that wrote under `vault/` or from a later one: only that version's sealed fields told whether it was a login, or a copy of one, so another file holding the same password could not be told from mail. The export says so, and that Burner, the exports of other repos and `ur storage export` go on; [leaving out only what can't be told](DESIGN-DEFER.md#evs-export-withheld-logins) comes later. A withheld version older than any login leaves its stub. An export that fails or is cancelled leaves nothing at its target, so the next one may go there; one whose process was killed leaves no `HEAD`, and the next one refuses what it left, since an object there may have been erased since.

**A mailbox's `vault/` family is closed to the general reader.** Whatever opens a file's version by its path, a head, an older version, the offline cache, a change waiting for its store's holder, a search or an export, first asks what the path is: one under a mailbox's `vault/` opens to `MailVault`, to the merge of two stores' mailboxes and to a write that rewrites the same path (the planner, a rekey, a history drop's kept version, a prefix repair, a change of versioning), and to nothing else, whichever process asked and through whichever call. A file of a mailbox whose path the reader does not know is refused alike, a deposit under its random id aside. So a new call is closed until it is named a reader. What stays sealed, the store export, a replica and a backup, is untouched, and names, versions and sizes stay readable: a login's file is named by a random id. The gate stops a call from handing a login out; a program that reads `ur`'s own keys and store files as the same user is past it (owner decision 47).

**Migration and the store export (owner decision 816).** A repo changes stores only by a migration through the wizard (11.13.1), keeping its id, kind, owner and keys, its readers under the destination's config receiving RK_g by LATE deliveries (§10.5). It gains three states beside the deletion states above, each an If-Match CAS on `repo/<repo>` (D-EVS-77): in the destination it is placed `arriving{migration_id}`, which refuses every route but the migration's, as `keying` does, and turns active through the activate row once its group and history have landed and verified; in the source a cut-over takes it from active to `moving{migration_id}`, which answers pushes 409 MOVING, the device's write queue holding them (11.11), and serves reads as before, and, once the destination has verified every object, to `moved{migration_id, destination}`, which answers every route 409 MOVED naming the destination's mode (hosted, network or island), the source then freeing its objects by the shred's phases 1 to 6, which no hold stops, and keeping `moved` as its tombstone for the store's life in phase 7's place; its keys live on in the destination's slots. Before the first of phase 5's deletes the frees write `begun` into `repo/`, and their final pass writes `done`: a repo that moves back meanwhile gets 429 BUSY until `done`, so it arrives either with every head, log page and index entry it left or with none, and it waits for no hold. Where `done` was written less than 20 s before, a delete that the frees sent may still land: a returning repo gets 429 BUSY with 20 s and its tombstone stays as it is until those 20 s have passed, so a driver that lost the answer hears the same when it asks again. With no `begun` yet the call that turns the tombstone arriving answers 429 BUSY with 20 s, once. After that a returning repo waits for nothing, since a storage brings its repos one after another and each wait would add to its move, and no process of evs or gkm answers by a `moved` that it read before, since the mover's first file may reach any of them; frees that run once more, because something was left, write `begun` again before their first delete. What a hold covers of phase 5's families is copied into `held/<repo>/<migration>/` before it is deleted, and the copies go once no hold covers the repo. No route serves them and no count takes them. Its records in shared batches go with the frees (11.13). A deleted repo moves deleted, its restore window running on, and a shredding one does not move. The migration routes, which the hosted services and a holder's service answer alike (11.20; §9.9 carries them on `evs/store`):

**What a hold keeps moves aside (owner decision 1284; in the core, its tests not run yet, and moving home isn't switched on, 2026-12-25).** The removal of a repo that moved away doesn't stop at a preservation hold (§21.9). It copies each object that is left into `held/`, which no route serves and no quota counts, deletes the original and goes to its end. So a repo that moves back waits no longer than for any removal, where it once waited as long as the hold stood (owner decision 1279). Hourly evacuation puts the repo's last batch records there too. The copies are deleted when the hold ends. The last batch records of a held repo that was deleted for good are to go there as well. Until counsel has answered (§21.9) a setting that is off keeps them where they are, and such a batch, which holds other repos' records too, waits for the hold's end (owner decision 1293). *Not built yet, and needed before moving home is switched on:* where a repo leaves and comes back within about a day under a hold, the last batch records of the history that left aren't kept yet.

```text
place     PUT /evs/v1/repos/<id>?migration=<migration_id> (admin, destination): places the repo arriving, with the
          kind and owner the source's repo/ gives, its id kept, in a merge only once the driver has filed its
          RepoCreate in the destination's log (§7.9's merge row); a moved tombstone, a repo moving back up within
          a grace, turns back to arriving by If-Match, and the whole history copies (QD-1559); a whole move's
          returning repo does so once a listing finds nothing left of its earlier copy, answering 429 BUSY until its
          frees are done, and keeps the generation floor it moved with. The 409 REPO_KEYING of a repo a whole move has
          placed says so in arriving: the repo is on its way from its store, which a keying repo's, or one arriving from
          another log, does not say
take      POST /evs/v1/repos/<id>/migrate (admin, destination) EvsMigrateRequest: one push, part, seal, slot or
          EvsMoved a call, as /reseed takes EvsReseedRequest (11.13's re-seed row), only while repo/ is arriving
          under that migration, but for one EvsMoved that another repo admin signs again (11.13.1's vouch row);
          11.13.1's copy row gives the order and the mode; its body is EvsReseedRequest's seven fields, moved (8),
          drops (9, /reseed's 8) and imported (10), an import's Signed EvsReseed with its refs, alone in its call
          (11.13.1's older row), a Signed EvsReseed riding alone in statement as /reseed takes one, and the migration
          riding ?migration= as the place row's does (QD-1714)
list      GET /evs/v1/repos/<id>/objects?after=<key> (admin, source): a page of up to 1,000 of the repo's objects
          by logical key in the mirror layout's names (stmt, rec, seg, slot, pmap, reseed), each with its size and
          its SHA-256 as served, so stores of either kind compare (QD-1558), which 11.13.1's verify row compares,
          in pages of EvsListedObject {key, byte_count, sha256}, ascending by key, after the next page's key and
          empty on the last, as the store row's pages are (QD-1714)
cut       POST /evs/v1/repos/<id>/move (admin, source) {migration_id, to: moving | moved | active}: the cut-over,
          the completion once the destination answers the repo active, or an abort back to active from moving;
          EvsMoveRequest also takes moved_to (3), the destination's mode, which a move to moved keeps and every
          route's 409 MOVED names (QD-1714), and which is refused until the mover's proof is whole (11.13.1's proof
          row; POST .../move/proof). At the destination of a whole move, moved with the source's mode gives back
          the place of a repo that its migration left behind, and of no other migration's: what was copied is freed as a
          moved repo's is, and a later whole move can bring the repo
store     on a local store only, for an Owner's consented device: GET /evs/v1/store/objects?after=<key>, a page of up
          to 1,000 of the store's object keys with their sizes and SHA-256, and GET /evs/v1/store/object/<key>, one
          object's bytes as stored, by which a device whose store another holds exports it (11.13.1's export).
          That device is one whose signature counts as the Owner's (16.6's config_signer), so no read_only device,
          paired device or agents' enclave, and it signs no export unless the snapshot's log holds the newest
          position it had verified before it asked;
          ?snapshot=new on the list has the holder take one consistent snapshot for that device and name it in
          Evs-Store-Snapshot, with the time it was taken in Evs-Store-Snapshot-Time, and every later page and
          object read names it, ?snapshot=<id>. A store keeps one snapshot at a time, its holder's own export's
          among them, 503 while another stands; it ends 10 min after the device's last read, at its next one, or
          when the store's writes outran it, and is 404 from then on, so the export runs again, writing only what
          it lacks. An object whose header the holder's disk doesn't give is in its page by its key alone, marked
          damaged, and ?check=<key> beside the name answers one object's line after the holder read it whole, by
          which the caller tells a damaged object from a connection that broke. GET /evs/v1/store/status for any sidecar the store admits (11.13.1's status row)
```

A repo whose id the destination already holds is no clash where its history extends the destination's on every ref: only the versions the destination lacks move, as when repos moved down meet the hosted copies a payment restored in their grace (11.13.1's restore row); one that diverged on any ref, as an island's copy of a repo it took from the store (11.13.1's move row), is a clash. A clash is otherwise a repo being moved that meets one of the destination's of its kind and display name, or a singleton, which a network or a member has one of by kind: config, mailcfg, listeners, the mail repos (a member's mailbox, a group inbox by its address) and a member's vault and agents repos. The wizard asks about each clash in turn, none chosen ahead: keep both moves the repo whole beside the destination's, its display name suffixed with the source's name, the device's, as "notes (Pixel)", or "(hosted)" or "(`export <date>`)" where the source is no device, while into a store an export brought back (11.13.1) the repo that moves keeps its name and that store's own takes the export's, "notes (`export <date>`)", so the copy from the export is the dated one whichever way the merge runs; merge writes the source's content into the destination's repo by kind, through a device that reads both; skip leaves the source's copy where it is, never freed, and the bar with it, until the person deletes it there, readable and writable at its source, the device routing that repo to the old store's holder, its own island or the old holder while it lives (QD-1572). A singleton offers only merge or skip, another record repo or a `secret`, which have no merge, only keep both or skip, and a diverged repo of the same id only merge, which delivers the source's later pushes as a write queue (11.11), or skip. Merge by kind (D-EVS-78):

```text
files      every file from both: each source path's newest version written into the destination's ref, and a path
           both changed keeping both versions, the source's beside it under its name suffixed with the source's, as
           a source's file goes beside a directory the destination has at its path; a file that would go below one of
           the destination's files refuses the merge, whose clash is asked again without it, the source in use again;
           older versions stay with the source, which keep both or an export carries; a file a section gives its
           own merge follows it (§16.7's harness config)
git        the source's git-lfs objects, one the destination holds already touched
           where its newest version is LfsFreshAge old, so that the destination's own prune keeps it for the branch
           that needs it, one that prune took written again, and all of them looked at again where a same-id repo's
           replay brings a git ref; then its branches and tags imported
           beside the destination's (ur evs import, oids kept), a same-named branch with a different history coming
           over as <branch>-<device>, refnames taking no spaces; ur/index never moves
mail       a mailbox or group inbox: every message and saved entry from both, once, each source message deposited
           into the destination's repo and ingested there (§15.7), one already present by message id skipped; the
           merging device deposits on its own ordinary ref. MailDeposit.merged carries the source
           IndexEntry. Ingest checks the signer's rights at the push's pin before accepting its id,
           time and labels (§15.7, QD-1552, QD-1878)
mailcfg    the source's addresses and per-use addresses join the destination's, one both hold keeping the
           destination's record, as mailcfg's records are created only if absent (§15.7)
vault      the member's one vault: every entry from both, in time order, each source entry, a deposit not yet
           ingested among them, written again by a device that may write the destination as a deposit on a ref used
           only for the merge, which the ingester files in a stream of its own that the merge's EvsMoved closes
           (11.13.1's boundary row), so a reader can tell a merged entry: it keeps the source's log_id, bytes,
           signature and writer's chain under a new key slot, its right judged with no pin check, and its stream ends
           at the EvsMoved; an entry the source erased stays erased (§16.8; RECORD.md section 4.1). One device
           deposits, ingests and closes, so it keeps the deposits in its own sealed store and evs holds none. The
           stream is its owned ref ur/<sidecar_id>/merge/<migration_id>, which a reader finds by the log's merge
           entries, its own migrations and what a close names. Its last push, whose id begins with a mark of the ref,
           files one body file, s/<1>, with the EvsMoved and the keys of the writers vouched for, and names the head
           before it; nothing that comes after it is read. Another repo admin's vouch for it (11.13.1's vouch row,
           vaults) is that admin's own owned ref, ur/<sidecar_id>/merge-vouch/<migration_id>/<the ingester's
           sidecar_id>, of one push in the same form, which `ur evs export` leaves out as it does the stream. A
           program that registers no such merge offers skip alone where two vaults clash
agents     the member's one agents repo: the union of both repos' paths, an agent whose name the destination holds
           for another agent_id taking DESIGN-COMPUTE.md §20.5's next free suffix, its card, status and summary
           moving to that name and its agent/<name> repo's label with them, its threads keeping their paths
           (DESIGN-COMPUTE.md §20.12)
listeners  both lists together: each sidecar publishes its own entry into the destination's listeners repo, as it
           does anyway (DESIGN-COMPUTE.md §26)
config     the source's device names, tags and rules offered to a config writer for review, and what is approved
           signed into the destination's config
```

The store export (`ur storage export`) is the other export: a store's sealed objects as they are with a manifest, restored only through the wizard as a migration source (11.13.1), where `ur evs export` above writes one repo's plain git for use outside URnetwork. It is always of the storage in use. A device that gave the storage to another, or only gets it, exports through the holder, though a store of its own is still open there, and where the holder doesn't answer the export ends with that and writes no manifest.

### 11.13 Backend, IOPS, GC, quotas, durability

**Store needs (X13):**

```text
needs     ServiceHost.Blobs declares, on every cluster, quorum-evaluated conditional PUT, consistent reads, a LIST
          answered only when it is whole, else 503, as §19.6's list row has it while a set has three or more drives
          offline, or one while another heals (owner decision 226), and whole too for a key whose overwrite is in
          flight, a key an asked drive holds whose xl.meta read failed other than not-found being read again under
          the key's lock, else 503 (owner decision 382), so evacuation's horizon, the nightly pass and
          uncached pidx/ lookups wait in that state, streamed and ranged I/O, object metadata on PUT and HEAD (11.7's
          entry states), a Delete, unconditional or naming its object's LastModified (11.3, §19.6; owner decision
          225), and §19.6's deadline and settle rules: a request refused once its x-ur-deadline-ms has passed, and a
          PUT or DELETE that takes effect before any later request on its key or never (D-OPS-20; 11.7's stale and
          collect rows), each metadata cluster in one pool (11.8) and no lifecycle rule on any bucket, which §22's
          suite checks;
          segment PUTs ride streamable_paths: ["/evs/v1/repos/[^/]+/segments/[^/]+"]; pack/ PUTs stream too,
          with no deadline header, settled 40 s after their last byte, taskworker cancelling one whose last
          byte has not gone 8 min after issue (§19.6's deadline row)
address   a segment is addressed only by segment_id = SHA-256 of its bytes, never by cluster, bucket, pack or
          offset; locators are signed (inside entry versions), so packing never rewrites them; readers GET
          seg/<repo>/<id>, and on 404 look the id up in spidx/<repo>/ (LIST-cached, packs never change); records
          authenticate by AEAD, so a range read from a pack needs no segment hash
```

**Operation budget (owner decisions 21, 116, 140).** Every drive takes every metadata write, an overwrite twice (11.3), so drive writes bind before IOPS; inferred from §19.6's inputs until §22.8 measures them:

```text
inputs   §19.6's pushes and hints; one sidecar per Community network, 3 per Pro and 20 per Team (~28,000 in year
         one, ~150,000 in year two), Community's still counted though owner decision 816 keeps its storage off the
         clusters (11.13.1), so the mix overstates the hosted load by Community's share, a margin this sizing
         keeps until §19.6 restates it; rotations from
         removals, holder expiries (1 h requested grants, not_after) and reaps of agents no Delegation covers, each
         followed by full checkpoints at files' next writes and a batched path epoch, at most one a repo a day,
         all measured at M2 (§22.8); ~2 projection changes a second (then ~20); a segment in 1 push of 5; 0.2 new
         slots a push
event                               GET            PUT                    LIST   DELETE   counted
push of k = 3 entry writes          k + 2, + the   1 head; 1 batch share; -      -        head (the verified cache spares most
                                    unfolded       ~0.9 folded entries;                   reads), entries, rev/ subjects;
                                    statements     0.2 slots                              unfolded statements from the
                                    it matches                                            process's cache or batch ranges;
                                                                                          log/ 1 in 64
  its hints, 3 each (§19.6)         ~3             -                      -      -        the head summary from the cache;
                                                                                          one statement range a receiver,
                                                                                          outside the GET/s below
  evacuating it after 25-26 h       1 batch share  ~0.01 parcels, pidx/   -      1 batch  a pack PUT on the HDDs per ~300
                                    + a HEAD per                                 share    pushes
                                    slot of a dead
                                    record
a part of a large push              <= 1,029       1 batch record         -      -        steps 4-6; the seal reads parts by
                                                                                          place
a segment upload                    -              -                      -      -        a receipt; nothing on this cluster
lease, renewal, push sequence       -              -                      -      -        Redis (owner decision 136)
gkm commit, rotation, Add           as §10.6       as §10.6               as     as       acks in Redis
                                                                          §10.6  §10.6
a path-epoch copy, per live entry   1              1 entry                -      1        P2, <= 250 operations a second a
                                                                                          cluster (11.6)
a removed entry, with its marker's  2              1 marker (an           -      1        its fold's (P2), then the collection's
collection (owner decision 148)                    overwrite, or a                        GET and DELETE, and a window's two
                                                   create on a 404)                       head CAS (11.7)
a versionless replacement           X's newest     -                      -      <= 1     the candidate slot in slot-keyed
                                    version and                                  slot     repos; candidates from step 4's reads,
                                    hold/, cached                                         listed in the record; each kind-5 one
                                                                                          an HDD DELETE a minute later and a
                                                                                          HEAD at the sweep; staged ones
                                                                                          dropped at evacuation, after one GET
                                                                                          of their path's newest version
projection base or delta            1 a proc.      1                      -      -        api writes it; evs, gkm, gates read it
an indexed push (11.14)             -              its head staged in its -      -        ~2-4 KiB a drive in its batch; the
                                                   batch; the head's                      head's entry once a fold; a seal per
                                                   entry once a fold                      ~14 pushes adds one; a merge per ~128
                                                                                          KiB of entries (one push, a <= 1 MiB
                                                                                          HDD shard)
  its companion push (git refs,     as a one-change push, at most one a minute per writer on 1 KiB blocks, else one
  streams)                          every 5 minutes (owner decision 172)
a team directory push (§16.11)      as a push, per drive on 4 KiB blocks: a card's content change ~55 KiB (its index
                                    head's entry at folds included), a renewal ~37, a notice created ~46, rewritten
                                    ~37 and removed ~53 (its marker); about half on 1 KiB blocks
a drop (11.7, below)                its DROP push as a push (~27-43 KiB, its written version's fold included) and
                                    its index rewrites as an indexed push's; drops/<repo>/_ ~14-22 KiB an append
                                    and at most one overwrite a minute a running job (~1.3 MB a job-hour); a slot
                                    DELETE ~3.5 KiB; scans read only; ~0.3 MB a drive in all for a 10-minute job
load                                GET/s          PUT/s     LIST/s   DELETE/s   drive writes, busiest drive
twenty-agent test, 4.3 pushes/s     ~50            ~15       < 1      ~5         ~0.2 MiB/s
year one, 200 pushes/s              ~2,400         ~670      ~25      ~240       ~8.5 MiB/s, 0.40 DWPD; ~2,800 write IOPS
year two, 2,000 pushes/s            ~21,000        ~5,000    ~250     ~740       ~69 MiB/s, 3.3 DWPD on one set at
                                                                                 ~5 records a batch, 3.7-4.0 DWPD at
                                                                                 the ~1-1.6 records a batch of a set
                                                                                 near capacity; ~21,000 write IOPS
a restart, every reset incomplete   +~930 GET/s in year one, +~5,000 in year two, for 10 min
reads    per drive, GET/s + 10 x LIST/s uncached: ~2,650 in year one and ~23,500 at year two's one-set load, 0.3% and
         2.9% of 800k random-read IOPS, under 4% with the receivers' statement reads (+~600 and +~6,000 GET/s), so
         reads are not metered
cost     per drive, objects under ~14 KiB on 4 KiB XFS blocks: a create ~9 KiB, an overwrite ~14 KiB (its old
         xl.meta written again), a delete ~3.5 KiB, a GET or LIST nothing; ~43 KiB a push at about one record a
         batch (year one, and a set near capacity at ~8 evs processes) and ~35 at five, ~33 and ~27 on 1 KiB
         blocks; the head's overwrite alone is ~14 KiB (~10.5 on 1 KiB blocks); a removed entry's marker and its
         collection's DELETE ~17.5 KiB, ~14 more than the DELETE they replace, and ~12.5 where the fold met a 404
```

Owner decision 140's binding limits are the drive budget: at most 0.8 DWPD and 50% of rated write IOPS at the design load, met at ~27-43 KiB a push before owner decision 148's markers, which add ~12.5-14 KiB a removed entry (§22.8's fold row counts them); the head's If-Match overwrite alone (~14 KiB, owner decision 2) sets the floor (Q-EVS-9). §22.8's M2 exit runs this mix at 2× year one with the write budget on, refilled at 0.8 DWPD for the run, a restart included: p99 ≤ 25 ms per operation, at most 43 KiB per push per drive (owner decision 140), no push refused by the budget, no ref at FOLD_BEHIND and no batch past 26 h, after FS-116's exact-cost run, with P0's bytes by kind measured against the refill to set §19.8's P0 warn line (D-TEST-11); that sizing bounds the drives' wear at the admitted mix only, since P0 work past the refill writes past it (owner decision 186). Batches are per process and cluster (11.8), so a set near its capacity sustains the pushes §19.9's sets row gives, not the ~490-650 owner decision 145 records, which assumed batches shared across the whole load; §19.9 sizes year two's sets from §22.8's records per batch per cluster. Each next cluster starts at §19.9's triggers, the second at about 1.25× year one (about 1.2× with v1's index on 4 KiB blocks, at owner decision 172's cadence; §19.9), and takes new repos (owner decision 145). v1's search index (11.14) adds to this mix at owner decision 172's cadence: on 1 KiB blocks one companion push a minute per writer, about 4 KiB a push, ~34-37 KiB a push at 2× year one, inside D-TEST-11's 43; on 4 KiB blocks one every 5 minutes, about 2 KiB, ~42-45 KiB; year one stays under the ~0.45 DWPD that one a minute would cost on 4 KiB blocks, and §19.9 gives the indexed set's pushes and year two's sets.

**Fair share and the write budget (owner decisions 140, 186).** No network can wear or take a metadata cluster, or the segment cluster's drives, from the others by P1 or P2 work, and no count cap applies (owner decision 66); P0 safety work runs at once whatever its volume, so P0 work past the refill, from one network or many, wears a cluster's drives past the budget and holds its other classes while it lasts (gates, below):

```text
budget   every metadata write spends its cluster's one budget: 0.8 DWPD and 50% of rated write IOPS on the busiest
         drive not under heal (§19.6), a bucket B that every measured drive byte drains, P0's included (§19.6's
         counters), refilled at r = 0.768 DWPD (0.8 x 24/25) with a depth D of 1 h of r and floored at zero: P0's
         bytes past what B holds are P0's excess, forgiven, counted and reported by kind and never repaid (owner
         decision 190); every class but P0 issues only while B holds it (gates, below), so no 24 h window passes
         0.8 DWPD but by P0's forgiven excess, and P0, which never waits, passes the budget whenever it alone outruns
         r (owner decision 186); the other classes' IOs are bounded, not metered: each drive write moves at least one
         512 B sector, so the refill caps their sustained writes at ~33,000 a second, 39% of 85,000, while P0's follow
         its bytes
price    each write is priced before it is issued in drive bytes: the cost row above (§22.8's measurement) times k,
         the measured over the priced bytes of the last 10 min; each nvme run's measured table lands as a code
         change, replacing the default 1 KiB and 4 KiB price tables, PriceBlockByteCount's default taking the block
         size D-TEST-11 chooses, reviewed at M2's exit and before M3's pilot, k absorbing a constant error, and a
         live config value comes only if production's measured over priced bytes drifts past D-TEST-13's 10%
         (owner decision 413)
classes  P0, never queued, refused or paced, bounded only by its classes' own rate limits (§10.6's 60 commits an hour
         per uploader and group, which each gkm process counts for itself; §7.9's per-network append limits; 11.12's
         ERASE rate), never by the budget: rev/, proj/ and projrows/ (kinds revocation and log), hold/ (kind
         lifecycle), repo/ lifecycle (deletion, restore), shred steps, ERASE, CUT and CLOSURE pushes within that rate
         and every slot rewrite, gkm's REMOVE rotations, a staged delivery or claim of generation g+1 being
         P0 only while gkm's newest verified state shows a shrink, an authorization expiry or a compromise retirement
         since gen/<g>'s auth pin and time (the causes of §10.9's REMOVE that gkm can see), else P1; P1, queued per network by evs: place/, a repo's creation writes
         (repo/, its first head) and activate's CAS, per-sidecar gkm/, pushes, parts, other rotations,
         ReaderKeys, LATE key deliveries (§10.6), path maps; P2: folds, evacuation, packing,
         GC, copies, retention, fences, drop jobs and dry runs
accounts every 5 s §19.6's loop publishes in {nvb_<set>} B and the allowance T: 5 s of r, times 1 while B is at least
         D / 2 and falling linearly to 0.2 as B falls to zero, less P0's measured writes of the last 5 s, and never
         more than B holds less the priced bytes in flight, so T is zero while P0 takes the refill or B is at
         zero; T is the only account P1 and unfunded P2 debit, split as A_U, what unfunded P2 can issue in the next
         5 s within its own rates, at most 40% of T while its backlog lasts, and A1, the rest, T - A_U; a P1 admission
         debits A1 at full price, its own writes plus the P2 work it causes (fold share, batch delete, evacuation,
         parcel and pidx/ writes, its purge), and moves that deferred part into W, so shedding a push sheds its P2
         work; funded P2 spends W alone, through A2 = min(W, B - T - the priced bytes in flight), none while that is
         not positive, and never T, so a push's P2 work is paid once; conservation: the priced bytes issued in any
         window are P0's, A_U's, the immediate part of what A1 admitted, and A2's, A2 spending only what P1 moved into
         W, and the drives write k times them, so at a steady load P1 admits all of T at full price and the drives
         write T and P0's bytes, r while P0 stays under it
wallet   W, per metadata cluster in {nvb_<set>}, funds the P2 work a P1 admission caused (funded P2); P2 with no payer
         (copies, GC, nightly passes, dry runs, a lapsed credit) is unfunded; each process adds in its 5 s report the
         deferred part it admitted and subtracts the funded P2 it issued; the loop clamps W to the priced cost of the
         funded backlog the processes report, a ref's folds counting one entry write for each change of its unfolded
         versions (their window entries' change counts), so the credit of a push that aborts, of a deduplicated retry
         or of a record evacuation drops lapses; a retry is priced again only for the writes it repeats; a process killed
         before its report loses at most 5 s of credit, whose work then runs as unfunded P2, paid once from A_U; a
         lost {nvb_<set>} restarts W at zero, the backlog unfunded until admissions refill it; priced and measured
         bytes differ only through k, and B, which measured bytes drain, carries any difference into its level and so
         into T's factor, never into W
gates    P0 issues at once, never queued, refused or paced (owner decision 186); its bytes drain B as any class's do,
         down to its floor, and come off the next T; every other class issues only within its account, and no account
         passes what B holds less the priced bytes in flight, so only P0 empties B (one interval's issue times the
         pricing error aside); while P0 takes the refill T is zero and pushes are shed, and funded P2 spends only what
         B still holds, so folds and evacuation stop once P0 empties B, within an hour from a full bucket at the
         stress below; when the storm ends, P0 back at its ordinary rate, B refills by the difference, P0's excess
         forgiven (owner decision 190), and the other classes restart within one interval: funded P2 at once on what B
         holds beyond T, evacuation's oldest minute directories first, up to four-fifths of r while its backlog lasts,
         and pushes at a fifth of r less P0's own, T rising with its factor once that backlog is spent and B refills;
         with pushes then taking all of T, T reaches half of r ~18 minutes later and 90% after ~78, the ramp holding
         back D / 2, 30 minutes of r, in all; P0 is bounded only by its classes' rates, per uploader, group and
         network, never per cluster: 100 large Teams on one cluster, each shrinking every 5 minutes within every rate,
         ask ~57,600 config and directory rotations a day, ~2.9 TiB a day a drive, about twice r, which the drives
         write past 0.8 DWPD and their 1 DWPD rating while it lasts (11.21; §19.8's P0 page)
reports  every evs, gkm, api and taskworker process reports in {nvb_<set>} every 5 s its queued P1 priced bytes, its
         unfunded P2 demand and backlog, its funded backlog by P2 rank (evacuation, page-out folds, other folds,
         copies, packing, retention, GC, drops), its priced bytes issued by class (P1, unfunded P2, funded P2) and
         in flight, the credit it moved into W and spent from it, and its P0 priced bytes by kind (revocation, log,
         lifecycle, shred, erasure, remove, rotation); k is measured bytes over all priced bytes issued in the last
         10 min, P0's included, so P0's measured writes are its bytes times k; T and A2 subtract what is in flight,
         and A2 is handed out rank by rank; {nvb_<set>} also carries a per-cluster at_limit flag, which the budget
         loop sets from FileClusterAdminInfo at 80% summed raw use or 70% inodes (§19.9) and evs reads with its
         allowance, keeping the last value while the key is absent; §19.6's loop splits A1, A_U and A2 across
         processes by the reports, with no network or repo id: A1 by the P1 demand each reports, the smallest first
         and none past an even part of what is left, so that no flood at one process prices out the pushes at the
         others, and what that demand leaves of it evenly over all of them, so that while the cluster has room no
         burst of a process that was idle, a person's first pushes or a new group, waits for the next interval
order    P2 runs by deadline: evacuation, oldest minute directory first; the folds a page-out needs; other folds,
         path-epoch copies, packing, retention, GC and drops; a fence goes with the work that raises it, a refusal's
         record with its request
queue    each evs, gkm and taskworker process queues P1 work per network (the token's) and serves the queues by
         weighted fair queuing on priced bytes, with tier weights in pro.yml (<tier>.sidecar: store_weight; 1, 4 and
         16, Community's 1 reaching only a downgrade's hosted copies in their grace, 11.13.1), within its A1 share;
         admission is fair over time too: a write admitted at once, the queue empty,
         advances its network's virtual finish tag as a queued one does, and a network past its weighted share of
         the interval's P1 queues behind the others even while the queue is empty, so a flood cannot spend the
         share before the lighter networks' pushes arrive (owner decision 617)
shed     past 100 ms of queueing delay it refuses, 429 RESOURCE_EXHAUSTED with retry_after_ms (§6.5's codes), one
         network at a time, three ways: first the heaviest flood, a waiting network past its weighted share of
         the share window, while a served network of that window, waiting or not, has less queued priced bytes per
         weight; while no flood waits, a network only while it is strictly heavier than the lightest one waiting,
         so equal light loads are kept; and while floods wait with none lighter served and every waiting network
         equally loaded, a flood by id, the larger first, keeping the last network waiting, so a uniform overload
         still sheds; only floods are refused by id, a network alone in the share window is never refused, a
         light network is never refused while a flood holds more than its weighted share, and its pushes are
         served within the interval, while a burst past a network's weighted share, other networks of the window
         holding theirs, gets 429s with retry_after_ms of one interval even when those shares go unused, so a
         burst spreads over intervals (owner decisions 617, 668); a write priced above a whole interval's share waits
         while each interval's unspent P1 is kept for it, within what B holds, until together they cover it, and what
         was kept lapses with it, or with an interval that has no share; meanwhile it holds back no other network's
         write below its weighted share that the interval's own share covers with something left over, so none waits
         behind it past the delay for the shed to refuse it as the heaviest
fallback a process without a fresh allowance for 60 s runs P1 and unfunded P2 at half its last shares and funded P2 at
         most at its last minute's rate, and one that never had an allowance, at start, runs them within the refill
         over twice the process count unless the loop's saved state shows B at zero; P0 runs at once throughout;
         §19.6's loop resumes B and W from their saved state, else W at zero and B at zero, its floor, which is
         conservative
backlog  §19.8 exports per metadata cluster, with no network or repo label, P0's bytes by kind and their share of the
         last hour's refill, B and P0's forgiven excess by kind, the busiest drive's wear against its rating, and the
         outstanding work by class: queued P1 priced bytes, W and the funded backlog, the unfunded backlog and the
         path-epoch copy moves left (11.6), each with its drain time at the last hour's rate
bound    no request does more than a part's ~2,060 operations, so an import interleaves with other networks
outside  §19.5's W2 zones still count per address
hdd      per-network fair queues admit segment PUTs on each segment cluster against its drive operations a second
         (its HDDs' reads and writes completed) and its measured capacity, both read from {nvb_<cluster>}, which
         §19.6's hdd row publishes every 5 s with a 15 s ttl, the figures Q-OPS-2's trigger and the drop job's pause
         read; past 50% of that capacity evs refuses the heaviest network's uploads first (503, Retry-After), never
         authorization, deletion, shredding, erasure or closure uploads within their own bounds; §19.8 counts
         refusals by cluster, with no network label
```

**GC and evacuation (owner decision 136)**, all P2 work under the write budget:

```text
gc        folds keep up to four folded versions a path, and markers go in 11.7's collection windows; history stays
          forever by default, except replaced versionless content (purge, below) and executed drops (Drop history,
          below), and record-class repos follow §16's retention through an admin BASE that re-lists the live set and
          keeps every push statement (11.8's refs table), their expired ciphertext staying, keyless, until a later
          GC, which would delete, 7 d after a BASE, only segments that no entry of its live set and no later version
          names, by a mark and verify like the drop job's, under holds (owner decision 246), and that no BASE's word
          alone may free while a key of theirs stands: a reader takes nothing from a BASE that a removed device signed
          at a pin no longer retained and reads the files on (evs_base.go); a deposit's version is
          retained until a committed CONSUME removes it, and its segments go 7 d after that once no other version
          names them; no GC takes a segment a retained push introduced, history records included (11.7; owner
          decision 237); taskworker works from the log, the hourly
          evacuation and one LIST of each repo's prefixes a night, and skips held networks' in-scope objects (§21.9)
when      hourly (so each day everything older than 24 h leaves the batches; owner decision 136), taskworker
          evacuates each minute directory pb/<h>/<m>/ of each metadata cluster once that minute is over 25 h old:
          batches leave NVMe within 26 h, and a small repo's history leaves its parcels within 7 d (move, below),
          except while P0 holds the write budget's bucket empty, when evacuation waits with every class but P0 and
          batches pass 26 h within the hour; it restarts as the P0 storm ends, oldest minute first, while the bucket
          refills (owner decisions 186, 190; 11.21); a run passes over at most 1,440 minutes that wait, and a minute
          that waits only for a preservation hold isn't one of them (owner decision 1279)
resolve   per batch, GET it whole; per record, Resolve its push id on its ref (11.8): committed at this place ->
          keep; committed at another place -> drop; dead -> drop, deleting of the slots its record lists only
          those whose origin, read by a HEAD after the repo recheck, is that record's statement and whose
          LastModified is SlotSettleAge (2 s) old by the run's checked clock, each by a DELETE naming that
          LastModified (a 412: changed since the HEAD, kept), the only cleanup (11.8), a slot of another origin,
          of none or of an unparseable one, an unsettled one and a held one staying, and only on a storage build
          that passed the suite and while the live switch format2.deletes (§19.11) is open, asked again as each
          delete goes out; a kept slot is a leak of at most 8 KiB and loses nothing (owner decisions 399, 1593); pending -> raise the ref's fence (one head CAS, or for a ref with no head one placeholder head
          created with its fence raised, 11.8's first row), then Resolve again; parts follow their seal; a reseed
          record, a one-part push's, a re-seeded part's or a reseed seal's (re-seed, below), resolves by its
          statement as a push record does, the fence in place of the time clause: committed at this place -> keep,
          at another -> drop as a duplicate, else pending, the ref's fence raised, and dead -> drop if the push is
          still not committed on the fenced head, a head whose fence_ms is at or past the time this run held the
          record, never because the statement's time_ms + 35 min has passed, a reseed record listing no slot
          (owner decisions 404, 564); Resolve tells a reseed seal from a pushed one by its parts' record type, or
          takes the fence rule for every seal, which only moves a pushed seal's drop from its time clause to a
          fence, and FI-6's oracle takes the same rule
move      per repo, the kept records, one pack or parcel per repo a run across all the minute directories it
          evacuates: once its aged material (these, its parcels, and its log pages older than 24 h, which wait at
          log/ until a pack takes them) reaches 256 KiB, one pack/<repo>/<pack_id> on the segment cluster
          (If-None-Match, its SHA-256 as checksum) holds all of it, then a pidx/ entry per ref, then its parcels
          and those log pages are deleted; below 256 KiB, one parcel hp/<repo>/<parcel_id> (If-None-Match) of the
          records alone and its pidx/ entries, the log pages staying at log/; a repo's aged material
          also packs once its oldest (parcel content or unpacked log page) is 7 d old: in the run that evacuates
          the repo, or, for an idle repo, in the nightly pass, which packs any whose oldest would pass 7 d before
          the next pass
delete    once every repo of a minute directory is moved, DELETE each of its batches, whole (I-EVS-7)
skip      every P2 write for a repo (folds, moves, packing, copies) rereads repo/ when issued, not when queued (cached
          at most 5 s), and proceeds only while it shows active or deleted, or, for moves and packing, a migration's
          arrival or cut-over (11.12), or shredding or moved (11.12's Migration) while a hold/ has the repo in scope
          (§21.9); so an unheld repo in shredding or shredded loses its batched records here, a moved one, whose
          records stand at its destination, once its frees have begun on its history, its minutes waiting until then,
          and no write re-creates its objects after its shred or its move's frees; a deleted, restorable
          repo keeps them; a held network's records, a shredding repo's included, are moved as usual and nothing
          deletes them while the hold stands; phases 5-6 remove a shredding repo's once it ends (11.12). Where a
          held repo's removal has taken its history or may have, nothing tells what committed: a moved one's record,
          its removal begun, goes to held/ as it stands (11.8), and its batch waits for no hold; a shredded one's,
          or a shredding one's whose ref has no head any more, stays in its batch as long as the hold stands, and
          minutes that wait for a hold alone end no run, so those after them are still taken
index     pidx/<repo>/<ref>/<v_first>-<id> (v_first zero-padded to 20 digits, <id> the container's pack_id or
          parcel_id, the first 16 B of SHA-256 over its bytes; nothing extends it, and containers never share a
          key): {container kind, versions v_first..v_last with each record's kind, offset and length and the 20 B
          place it had in the batch it left (11.8's EvsPlace), by which a seal, naming its parts by place, finds
          a part once evacuation has deleted the batch (evs-17; owner decision 256), the log pages a pack holds
          (a parcel's entry lists none), the segment ids its records introduce}; a push whose parts
          and seal evacuate in different runs has an entry in each container; a parcel is replaced by its pack's
          entries first, then the parcel and its entries are deleted
readers   a record whose batch is gone is found by LIST pidx/<repo>/<ref>/ (cached; entries never change), a pack's
          entry taken over a parcel's for a record both name, and a range read
negative  a reader whose cached pidx/ or spidx/ lookup misses or names a deleted container, and so gets a 404, drops
          the cache and lists again; a container precedes its index entries, and both precede the deletion of what
          they replace, so one retry finds the object
resume    a run first lists the repo's pidx/ entries and moves only what no container holds (from a parcel, what no
          pack holds); a container with equal bytes on 412 is reused, entries are create-only, and a batch is
          deleted only after its minute's moves finished, so a killed run restarts the minute; the nightly pass
          deletes a pack or parcel with its entries once newer containers' entries name its every record, and one
          no entry names after 25 h
cost      at year two ~6 HDD PUTs a second (busy repos' packs); on the metadata cluster ~3 parcel and pidx/ writes a
          second in year one and ~30 in year two at 10 records a parcel (§22.8 measures records per parcel), and one
          DELETE per batch; NVMe residency 25-26 h for batches, and for a small repo's history at most 7 d after its
          commit plus an hour
purge     a versionless version V of path X is replaced at the first committed version u of X's ref that writes X
          or removes it (directly, as a listed file below a removed directory, or by the ref's DELETE); u's
          candidates are V's kind-5 segments less every segment a version of u's push names, and, in slot-keyed
          repos, V's slot when no version of u's push names it and V has no kind-1 locator, whose versioned version
          may name the slot too (11.7's keys row); evs computes them in step 5 from the versions step
          4 read, and for a push in parts at the seal, from what each part's record carries of the versions it
          replaced, whole, in a list marked replaced that no purger or sweep deletes from, less every segment and
          slot any part's versions name (owner decision 405), and lists them in the record of the push, or of a
          push in parts' seal, no part's record listing any (at most 2,048 ids and within the record's 1 MiB,
          which counts its staged tail too, else a mark from which the sweep recomputes them, whatever the id
          count) and sets window bit 4 (11.8)
who       the evs process that commits u: once its step-7 PUT answers 200, or a reread shows u committed, it
          queues u's candidates in memory; 60 s later, the readers' allowance, it rereads X's newest version and
          the network's hold/ objects (cached at most 5 s, a bound held at the DELETE itself: a cover read older
          than it is read again once, and one that comes back past it answers unknown and deletes nothing; owner
          decision 629), and DELETEs each candidate that the newest version
          does not name and no hold keeps: kind-5 segments on the segment cluster, slots on the repo's metadata
          cluster (204: done, MinIO answering 204 for a missing object, cmd/object-handlers.go:2678-2691); a staged
          candidate whose version's time_ms is under 23 h old is left to its batch's evacuation, an older one
          deleted at seg/; at most 200 deletes a second and 1M queued a process (§22.8 tunes both); a stopping
          process drains its queue for up to 70 s, a local store's service for 1 s (11.13.1's work row), leaving
          at once what falls due only after the drain's end, and under observe, which deletes nothing, counts it
          at once and ends; what it cannot delete within 10 min, or while its clock is unsure (§19.6), and what a drain
          left, is the sweep's; it reports as stored-byte deltas in its usage batches (§20.6) each kind-5
          segment at seg/ that it deletes or that only a hold now keeps, at its stored size, a staged one only once
          its batch was evacuated, leaving batch-resident ones to evacuation's report; slots, outside §20.7's stored
          count, report nothing
holds     a hold whose scope covers the repo keeps each candidate that existed at its placement: a staged one whose
          push's batch predates it, an uploaded one whose LastModified (a HEAD, only then) does; content created
          after placement is purged as usual, since a hold collects nothing new (owner decision 133, §21.9); an
          ERASE still destroys keys at once
staged    evacuation decides each staged segment of a committed record as it evacuates the batch: written to
          seg/<repo>/<id> (If-None-Match, its id as checksum; equal bytes on 412 are success) before the batch's
          DELETE when its version is still its path's newest committed version, was replaced under 60 s earlier, or a
          hold keeps it, and, while §19.11's purge is observe, when it was replaced, logged as a candidate for the
          turn-on pass to delete, reads still answering `collected`; dropped otherwise; a dead or duplicate record's
          staged segments go with it; taskworker reports the staged content it drops, or writes only for a hold, as
          negative stored-byte deltas in its usage batches (producer taskworker, §20.6)
sweep     evacuation, resolving each committed push or seal record that lists candidates, never a part's, HEADs each
          candidate that its path's newest version does not name and no hold keeps, staged ones at seg/, and DELETEs
          only a present one (most are already gone, the committing process or an earlier evacuation having removed
          them, and MinIO answers a DELETE 204 either way, cmd/object-handlers.go:2678-2691), counting each as
          deleted or absent for §19.8's urnetwork_evs_versionless_sweep_deletes_total and
          purged_bytes_total{by="sweep"}, recomputing a marked list from the replaced versions, before the minute's
          batches are deleted, so a lost queue or a failed delete leaves content at most ~26 h; it reports nothing,
          the nightly pass counting what it frees; when a hold ends, one pass rereads the repo's versions flagged
          from 26 h before its placement to its end (log pages, then their records) and deletes what the hold kept;
          when §19.11's purge turns on again after a time in observe, one pass per repo rereads its versions flagged
          with window bit 4 and deletes what observe mode kept, as at a hold's end; the side that
          ends each condition queues its pass, both idempotent: AbuseHoldPass schedules EvsSweepHoldEndTaskRequest
          for each hold it ends, before it deletes the hold/ object, and `sidecarctl evs purge-turn-on`, run in the
          runbook step that ends a time in observe, schedules EvsSweepTurnOnTaskRequest, a monitor row watching
          for observe's retained count staying flat while purge is on (owner decision 206), whose start reads the
          purge mode of the taskworker running it and, while that host reads anything but on, returns ErrSweepRetry
          for server/task's backoff, queueing one scan per metadata cluster only once it reads on, and each repo's
          run waits the same way on the taskworker that takes it, so a turn-on never finishes under observe having
          deleted nothing (owner decision 412); neither pass takes a version that reads do not answer `collected`
          yet, a minute after the end of the minute that replaced it: such a version stays for its readers in
          flight, and the pass runs once more, from the first of them to the same end, when the last of them is
          past it; what another hold keeps gets that next pass too, when the last hold that keeps it ends, since
          that hold's own pass starts 26 h before its placement and content replaced earlier would stay for good
          (§21.9's overlap row); a hold/ that does not answer the sweep or a pass is a retry, never a hold, as is
          an object there that no reader can read, for a pass; §22.8's testHookBarrier sites include the purge's
          hold/ reread and evacuation's staged decision
budget    the purge is P2 work that u pays for at admission (accounts, above); HDD DELETEs spend no NVMe budget,
          and a candidate slot's DELETE writes ~3.5 KiB a drive
```

**Drop history (owner decisions 173, 183, 184)** runs 11.7's drops as taskworker P2 work, paid at the DROP's admission:

```text
who       a job per repo, covering every drop whose start has passed, from drops/<repo>/_ (the drop table, the
          running job and the dry runs; each drop's state one of pending, cancelled, executing (with its phase),
          done, refused {locked, mismatch, verify}, held (its deletions waiting on a hold) or observed (§2.8's
          evs-28); GET .../drops (11.20) reports held as done, as owner decision 184 requires; evs writes it at each
          DROP, with the time it saw the DROP committed (seen_ms), and at each cancel and dry run, the job at most
          once a minute) and the {evsd_<repo_id>} hint, whose loss the nightly LIST of drops/ bounds to a day;
          evacuation appends a committed DROP the table lacks; an instance takes the job by If-Match on drops/ (none
          running, or the owner's lease lapsed 30 s ago by its checked clock), as owner until now + 2 min, renewed
          at each checkpoint, and stops at once on a lost If-Match
start     pending -> executing at the start CAS once not_before_ms + 25 min has passed (owner decision 183), with no
          cancel of the drop after it in its ref's history (read at the CAS); a lock then standing makes it refused
          {locked}; pending -> cancelled when a cancel commits; neither deletes anything. A DROP with a window that a
          re-seed brought back starts only once re-seeding is off, and no sooner than 25 min after it came: its cancel
          lies in a later version of its ref, comes after it, and can cancel only a pending drop. One that ran at once
          (not_before_ms = time_ms) took no cancel, and waits for nothing. In a person's own store every pending drop
          with a window waits so (seen_ms before not_before_ms): the store may have been a full copy, whose table is
          the lost holder's and says nothing of a cancel after the copy. Its re-seed gate stands before its first job runs
resolve   check each lineage's older entries against the map part or tail map_parts names, and each list against the
          ref's statements: the count and SHA-256 of every version with an entry_sha256 of the lineage's token paths,
          each in its epoch, below through_version, a removal never listed, itself the DROP's write or the standing
          removal, must equal count and listed_sha256, else refused {mismatch}, which pages (§19.8), the lists read
          only to describe a mismatch; each covered drop resolved and refused alone; then write to dropscan/ the
          listed versions' entry hashes, sorted (the table row's list files), and the candidates: every segment and
          slot id a listed version names through a kind-1 locator or a slot id, less ids listed versions name only
          through kind-5 locators, and nothing else: the job never lists seg/ (owner decision 237; DESIGN-DETAILS.md
          section 10)
table     drops/<repo>/_ holds fixed-size records within 64 KiB: a drop at most 128 B (ids, ref, push id, version,
          place, not_before_ms, seen_ms (owner decision 397), state, its high bit set where a cancel may still come
          with the ref's history (the start row), phase, freed and held bytes, preview_id and
          ended_day, a UTC day number to 2149), a dry run at most 64 B, holding its run's lease in until_ms while it
          runs and its end after, the running job's 128 B record in the table's one job slot, and each held job's
          own 128 B record in the same layout after it, flags bit 0 set, a header count giving their number, a held
          job resumed in the slot setting flags bit 1 (owner decision 654); a dry
          run's paths, lists and results and a job's snapshots, covered drops and sets go in dropscan/<repo>/<id>/<f>,
          <id> the job's or dry run's 16 B id in lowercase hex and <f> the file's kind (snap, cand, mark, del, held,
          list, or a dry run's ask and res, its EvsDropPreviewRequest's and EvsDropPreviewReply's bytes), a hyphen and
          a 10-digit zero-padded decimal sequence from 0 (mark-0000000042), a checkpoint writing the next, never
          overwriting; the job's resolve writes its exact listed set sorted by entry hash to list files with a small
          index and a bloom filter, kept for the repo's life, 36.5 B a listed version on the segment cluster outside
          any network's stored bytes, so evs finds a listed version by its entry hash wherever it serves one and
          answers dropped for it, after the table forgets the drop too (owner decision 398); the job's snap-0, each
          covered drop's ids, version, place and seen_ms (84 B a drop), is kept for the repo's life too, every
          other dropscan/ file going 30 d after its job or dry run ends, so `sidecarctl evs drop-reindex` rebuilds
          an older job's corrupt list file from it: with no drop named and no list file reading whole it takes
          snap-0's drops, printing their ids, and it refuses named drops that differ from snap-0's, writing
          nothing (§19.8; owner decision 570); an entry leaves 30 d
          after its ended_day, or sooner when a write would pass 64 KiB, ended entries oldest first but never one
          whose DROP committed under 27 h ago, since evacuation re-appends a committed DROP the table lacks; pending,
          executing and observed entries never leave; a held entry leaves neither by age nor by the bound until its
          deletions finish, since the job resumes a held drop from its entry and its held files, and sits outside
          the bound's count, so it never makes a later DROP fail, which would reveal a hold; GET .../drops lists it
          as its done twin, leaving it out once the retention an ended drop gets, counted from the day it moved to
          held, has passed, and its move to done counts its retention from that same day, so it goes at once past
          those 30 days and no count or listing shows a hold (owner decision 643); while it is listed the bound's
          eviction counts and orders it as its done twin, and where the bound would evict that twin it is unlisted
          instead, its ended_day set to 1, so its retention has passed, leaving the listing at once and going at
          its move to done, and neither it nor the record of a job whose twin has ended, held or resumed, counts
          toward a refusal, so the table passes 64 KiB by them alone, the listing, admission and evictions
          matching the twin's but within 27 h of a DROP, when the twin would refuse (owner decision 654); a cancelled
          or refused drop leaves a 17 B void record {drop_id, state} for the repo's life, so an absent entry with no
          void record reads executed; 5c answers a drop 429 when pending, executing and observed entries and void
          records would pass 48 KiB, held entries never counting, a cancel never refused, and dry runs only evicting
horizon   every round first takes the horizon of the repo's metadata cluster (the orphans row), before any LIST of
          head/, and the job marks only once it has passed each covered drop's seen_ms, the appender's clock read
          after the answer that showed it the commit, by 12 min (10 min of head cache, step 7's 5 s window, the
          clocks and slack), so every push validated before a drop, on a cached head too, has committed on a head
          the round's scans read, or is dead (owner decisions 204, 397); short of it the job waits in its horizon
          phase, its lease released, until its retry time
mark      at snapshot M, taken after the round's horizon: the repo's refs listed and each ref's head read from the
          cluster, a held key waited out and never skipped, over every ref of the repo (file and git mode, shared
          and owned, creates-only, deposit and erasure refs, overlays and DELETE tombstones; owner decision 173),
          each live version (every committed version no executing or done drop lists) marks the candidates it names,
          and a git-mode push those in its new-objects list (owner decision 237), comparing locators and slot ids
          from log pages, windows and records and decrypting nothing; a dry run's marks for the same paths stand, so
          mark reads only later versions; marks only grow, checkpointed with the cursor
verify    at snapshot V >= M, the refs listed again and their heads reread from the cluster, a separate
          implementation (§22's oracle, shipped in taskworker) looks every id each live version at or below V names
          up in D, the unmarked candidates; a hit in a version at or below M refuses the job {verify}, which pages
          too, and one in a later version is marked and counted, paging as drop_late_mark when the horizon had
          passed its bounds (§19.8); it rereads each drop's ref for a cancel and the repo for a lock
delete    per id of D: reread hold/ and repo/ (cached at most 5 s, the hold/ bound held at the DELETE itself, as the
          purge's is; owner decision 629), a covering hold moving the rest of D to held;
          HEAD seg/<repo>/<id>: a 404 with a spidx/ entry is packed (withheld until compaction), any other 404 done,
          one whose LastModified + 24 h + 2 min the round's evacuation horizon has not passed young (owner decision
          397); else DELETE naming that LastModified (§19.6; 204: done; 412: stored again since the HEAD, so no
          longer this drop's, replaced); slots likewise on the metadata cluster; the job reports each seg/ object
          once, at its stored size, when it is deleted or moves to held, a held object's DELETE after its hold
          reporting nothing, and slots, outside §20.7's stored count, report nothing; the cursor advances by CAS
          only past answered ids, and usage batches keyed by (scan id, cursor range) count freed bytes once (§20.6);
          refused, cancelled and observed drops delete nothing
young     candidates whose LastModified + 24 h + 2 min the round's evacuation horizon has not passed, both
          settings, wait for a later round (owner decision 397), whose mark and verify read only versions after V
holds     no hold refuses the DROP, since a refusal would reveal a sealed hold (owner decision 93); the job deletes
          nothing a hold keeps, rereads hold/ before each batch of DELETEs, one already issued completing, and
          withholds held ids from reads (404) and stored bytes, so a held drop reads, bills and lists as finished;
          once every covering hold ends it deletes them after an incremental mark and verify (owner decision 184);
          a job a hold stops moves its record to the held jobs and gives up the slot, so a new job may start,
          cover the drops made during the hold, run them through resolve, mark and verify and move their
          candidates to held under the same hold, listing them done and dropping their bytes from the stored
          count once, as their no-hold twins would; when the holds end the held jobs take the free slot back
          oldest first, before any new job, each a round over the ids its own files hold, ending only its own
          covered drops, the rest due at once behind it (owner decision 654)
bound     one running job a repo, in the table's slot, held jobs keeping their own records beside it (holds, above),
          and one a segment cluster at a time, others queued; at most 32 MB/s of reads and 10
          deletes a second a job; paused while the cluster's drive operations a second exceed 50% of its measured
          capacity, both from {nvb_<cluster>} (§19.6's hdd row); a repo/ deleted pauses it, a restore resumes it,
          shredding ends it
clock     an instance whose offset is unknown or over 50 ms starts and deletes nothing (§19.6); one whose lease is
          under 1 s away issues nothing, and it cancels each DELETE 50 ms before until_ms by its own clock
observe   under §19.11's format2.drop: observe, which the live switch format2.deletes sets, executing ends after verify with D recorded and nothing
          deleted; when drop turns on, an observed drop runs again from mark
preview   a dry run (11.20's preview route, admin) is P2, one at a time a repo and at most
          evs_drop_previews_per_day (20) a repo (§20.4): resolve and mark at a snapshot, reporting per path
          list_match against the client's count and listed_sha256, whether its lineage is linked and the map parts
          that link it, and the versions, freed, shared, inline, packed and young bytes; a job reuses its marks.
          A person who waits for it changes nothing of its priority, so `ur history drop`'s first look can take
          20 to 30 s
```

**Uploads (D-EVS-34):**

```text
body      the client streams a segment PUT's body from where the segment is held, its Blob (11.15) or, on a
          re-seed, the mirror (re-seed, below), never reading the segment whole into memory, and sends its exact
          length as Content-Length, on a re-seed the new-objects item's padded_size; every attempt, a retry after a
          429, a 503 or no answer (owner decision 410) or the resend under a new token after a 401, reads the
          segment again from its start, so each sends the same bytes; a local read failure, a scratch chunk or
          mirror file failing its seal or shorter than its length, ends the upload with that error and is never
          retried as a lost answer; UploadConcurrency's 4 uploads at once, a phone's 2 and a browser Worker's 1
          (11.11), stay within 11.15's working set (owner decisions 814, 815)
receipt   a segment PUT (?push=P) that stores the segment (If-None-Match, its id as x-amz-checksum-sha256) answers
          200 {EvsUploadReceipt} (11.6), MAC'd under evs's receipt key key_id and marked versionless when the
          segment's header is a kind-5 header naming P (one naming another push: 409 VERSIONING; 11.7); nothing is
          written to the metadata cluster; equal bytes carry an equal header, so a re-upload's receipt (existing,
          below) takes the same mark with no extra read
existing  if the segment exists (412), evs HEADs it (one HDD operation, only on re-uploads) and answers a receipt
          with its LastModified as upload_ms, or 409 SEGMENT_STALE when that is over 23 h old: the client re-seals
          the chain under a new key and nonce, so a new segment id
          In a repo that is arriving a receipt of any age stands: a migration's mover sends each segment as its source
          has it, and orphan GC passes over a repo that is neither active nor deleted
          An admin's upload while re-seed mode is on (re-seed, below) gets its receipt at any age too: a device sends
          each segment of the history it kept as its statement names it and can't seal it anew, and the segment is
          there from an earlier try, or came with the copy or the export. A re-seeded version brings no receipt, so the
          24 h rule doesn't judge it, but one that brings a new segment of over 23 h is refused with 409 SEGMENT_STALE
          and nothing recorded, unless the store is raw (below) since before it: the orphan job may be about to take
          it, and the next try after that uploads it anew
push      the push request (step 3) and each part carry one receipt per new segment, unsigned and outside the
          statement; check h: each receipt's mac is valid, for this repo, its uploader is the push's signer, and
          upload_ms is under 24 h old by evs's clock; parts are checked at part time, and their records keep their
          receipts, whose age the seal checks again
keys      receipt keys are evs configuration, rotated monthly with the previous key kept 48 h (§19.4); losing a key
          only makes pending uploads re-upload
orphans   the nightly pass first takes each metadata cluster's horizon, from one LIST of pb/: the start of the
          minute its oldest batch names, or 25 h before the LIST if that is earlier or none is left; it then LISTs
          each repo's seg/ prefix on the segment cluster, as it does for stored bytes, and its pidx/ entries; a
          segment whose LastModified + 24 h + 2 min is at or before its repo's cluster's horizon and that no pidx/
          entry lists as introduced is an orphan, which taskworker deletes by a DELETE that names its LastModified
          (§19.6; owner decision 225), at most 10 a second a segment cluster, on clusters whose build passed §19.6's settle cases; it
          raises no fence and reads no batch, so an orphan goes 49 to 75 h after its upload (owner decision 203);
          an uncommitted path map above its ref's current epoch goes the same way, by its oldest part (11.6)
raw       a store that an export was brought back into, and a full copy that took the holder's place, got their
          objects in key order, each dated by the copying, and some may lack the pidx/ entry that named them; such a
          store keeps the time until which its objects came in so (migrate/raw-until), and no job that deletes judges
          an object from before it by its date or by a name that isn't there: orphans, unnamed containers, parcels a
          pack would replace, staged key deliveries, records past their ref's head
          It has no end from before the store's reseed gate goes on until just before it goes off, so what the devices
          bring is covered as well; a store restored with no device to bring anything has it end with its own log
why       a push, or a seal for its parts, adopts a segment only with a receipt under 24 h old at its last check,
          writes its batch record within 5 s of that check and before its head write, in a minute that began no
          later; so every record that can adopt the segment is in a batch from before its LastModified + 24 h +
          2 min; evacuation deletes a batch only once it settled each record: committed, behind a pidx/ entry
          naming the segment, or dead, its ref fenced after its statement lapsed, which ends every attempt however
          late its head write lands, a write that stalled holding the key included, since the fence waits behind
          it; past the horizon nothing is pending, so a segment no entry names is named by no version and never
          will be, and a later upload of the same bytes is a new object, which the DELETE's LastModified refuses
```

**Quotas (§20.6, §20.7).** A local store's holder counts its own bytes against its cap and reports none of them (§11.13.1). Count retained hosted copies separately. Keep charging and reserving for copies on credits, even after a tier change. Only uncharged copies can enter §20.7's plan-change or market grace, and only the market lapse permits bounded mail deposits. For the hosted store:

```text
bytes     a repo's stored bytes are the sizes of its seg/, pack/ and hp/ objects as LIST returns them, plus the
          record lengths its head windows and log pages give for versions still in batches, minus what only a hold
          keeps (owner decision 133) and any pack or parcel whose every record a newer container's pidx/ entry
          names (the nightly pass deletes it unless held; §20.7); usage batches move the count between passes
cost      by inference, one LIST per repo prefix a night (~6 LIST/s on the metadata clusters at year two's ~555,000
          repos, the rest on the HDDs) and one head GET per ref written in the last 26 h
limit     at the storage limit, and while the network is spent, evs refuses from its cached over-limit list
          (overshooting by up to a minute), with §20.7's QuotaRefusal, segment uploads and any push that names a new
          segment or inline record; it accepts maintenance pushes, which add no payload (CONSUME, BASE, ERASE,
          PATH_EPOCH and its maps, DELETE, deletion and restore, EvsReseed), a CUT, whose one staged record only
          replaces its ref's erasure set (11.12), and re-seed uploads, an erasure's
          CLOSURE push with its payload and ?closure=1 uploads within 11.12's rekey bounds, its eraser's own
          allowance and its turn of §20.7's pacing, a DROP push (an inline kept checkpoint within 11.12's rekey bound, a
          re-cited chunk set or a removed boundary; one needing an upload sends it ?drop=1, within §20.7's drops row)
          and a cancel, its index rewrites waiting as merges do, and config and mailcfg pushes within
          §7.9's limits, so a full network can still change policy and erase, at the floor within the wait below, a
          record entry's `erasure` note waiting until the network is under the limit and not spent (11.12), and an
          index re-entry the erasure needs, which folds its listed run cards again and holds back no file of the
          erasure (11.14's limit row; owner decision 584); their bytes count as usual; from v1, deleting versionless files adds no payload, so it is accepted at the limit
          and frees their bytes a minute after it commits; other erased or deleted ciphertext stays until a later
          compaction, unscheduled (11.12; owner decision 247)
freed     a drop's listed content counts as stored until its job deletes it or moves it to held: each seg/ object's
          stored size leaves once, in the job's usage batch within 60 s, its batch id derived from (scan id, cursor
          range), a held object's later DELETE reporting nothing; slots, outside the count, report nothing; the
          nightly pass corrects drift; inline records and packed segments count for the repo's life, until a later
          compaction (§20.7; owner decision 247); drops
          spend no closure allowance (owner decision 146)
wait      an eraser's allowance (§20.4's evs_closure_bytes_per_day: 64 MiB a UTC day, never under
          evs_closure_bytes_floor's 4 MiB whatever §21 sets) re-keys 60 full i/ segments a day, 3 at the floor; an
          erasure's work is its rekey objects, each one file version its CLOSUREs write: per i/ segment and per
          index file version holding one of its documents, and per index path whose stored version holds one
          (11.14's erase row), one ?closure=1 upload at its padded size (at most 1,088 KiB) or one staged record (at
          most 16 KiB); one message or entry is several when its text spans 1 MiB chunks, a backfill or late
          companion push copied it, a merge left it in an absorbed slot or a hold kept an earlier version, so no
          fixed wait per message holds; its first ERASE re-keys nothing (11.12's closure row), and it runs the rest
          as CLOSURE and ERASE pairs sized to what remains, since a push adopts only uploads under 24 h old
          (uploads, above): with B closure bytes left when its allowance first refuses it and allowance A, each UTC
          day but its last takes more than A - 1,088 KiB of whole objects, so its last pair commits after at most
          the ⌈B / (A - 1,088 KiB)⌉-th 00:00 UTC that follows, plus one turn of §20.7's pacing per upload of that
          day: at the floor, n full re-keys after the ⌈n/3⌉-th, and a one-document message no copy, chunk or hold
          multiplies (its i/ segment, one shard or large entry and its slots, under 3,008 KiB) after the next,
          within two turns; the eraser's device shows what is left and its estimate (§5.4's erasure event); each
          pair's entries keep their index fields openable to key holders until its ERASE commits, masked in search
          from the CUT (11.14); an erasure that finds a ref's erasure set full makes its CUT there, and so its
          list and rewrites, only once pending erasures complete (11.12's cut row), a wait this bound leaves out and
          its erasure event shows; below the limit and not spent, none waits but for such room
index     the search index's files count like any file (11.14; owner decision 10); its heads ride content pushes and
          stop with them at the limit or while spent; its merges, roll-ups and builds add payload and wait until the
          network is under the limit and not spent, search answering from its partitions as they stand; turning it
          off there deletes the index files first (a deletion, accepted) and writes the off settings version, an
          inline record, once the network is under the limit and not spent (11.14's off row); an erasure's CUT is
          maintenance, and its index rewrites are rekey objects of the wait row, one per index file version holding
          a chunk, copy or kept version of its documents (11.14's bound), so its wait follows from their bytes
transfer  evs reports transfer and payload deltas in 60 s usage batches whose batch id is their retry identity
          (§20.6), so a crash loses at most one window of one process's bytes: under-billing, never double-billing
```

**Durability (owner decisions 89, 90, 94, 116, 136-139, 150).** Erasure coding survives two of four hosts for objects whose every shard exists (§19.6), on 8 × PM9A3 1.92 TB at EC:4 (~7.7 TB usable); with two down, writes get 503 until the cold spare returns one. A site loss loses server-held data (§19.10), so owner devices keep full mirrors of every record-class repo and the config, slots included, as the customer's own copies (no operator copy holds slots or wraps; owner decision 90): first the indexers designated for `mirror` (§3.6), the owner's for vaults and mailboxes and an admin's for team records and the config. A phone-only user, on iOS or Android, has no indexer (owner decisions 12, 197), so the app mirrors `mailcfg` and the mailbox's `vault/` and `i/` and head-reads `m/` bodies, which a site loss erases (§2.18, §15.16). Unconsumed deposits and unmirrored repos are lost. Community has no hosted durability (owner decision 816): a local store lives on its holder's one disk, with no erasure coding, no cold spare and no operator copy, so its holder's loss is a site loss for that store, recovered from a full copy (Who keeps one, below) or an export (11.13.1), from a phone island's OS backup, which a switch leaves on by default, and from devices' mirrors and caches as far as they reach (11.13.1's backup row and lost holder), and lost beyond them; an island in browser storage goes when the browser clears it; the storage screen says plainly where the data lives, "Your data lives on your devices, and in your phone's encrypted backup with Apple or Google if backup is on", offers the export and mentions that compute plans and Team keep hosted copies; URnetwork backs no store up on its own, scheduled backups being Later (11.13.1).

**Who keeps one (2026-12-27; in no release).** `ur indexer add` signs a designation for `mirror`, and that device's `ur daemon` then keeps a full mirror of each repo the designation covers: it syncs it, reads it again and hashes it. `ur status` gives each mirror's coverage, full or partial and why, and names each repo that no indexer keeps. A device that no designation names holds only what it has cached. How much disk a mirror may take, and what it counts against a store's quota, isn't decided, and nothing limits it. The block below is the design.

**A full copy** (owner decision 1593). An Owner names another Owner's consented computer for a full copy of the storage, by a designation with the service `mirror` at network scope: the page Copies, `ur storage copies add`, `ur indexer add --copy`. That device reads the holder's snapshot (11.12's store row) object by object, each held to its hash and the log to what the device itself verified, into a directory of its own. It brings it up to date after each change of the log or every 15 min, more slowly for a large storage. A pass that is cut leaves the last whole copy. Every 7 days everything is read again, and what doesn't read is fetched again. What is deleted at the holder goes from the copy with the next pass. A copy that is named no more is deleted once the holder has all it holds. The devices speak about copies on their verified session, STORAGE_COPY and STORAGE_COPY_RESULT (§6), in JSON: `state` and `take_over` from an Owner's device alone, `part` and `brought` from any member's own device. Which repositories came short is answered to an Owner's device alone.

- *A copy that is ahead.* Two copies of one storage are of two moments. Once the older one took the lost holder's place, the newer one holds what is lost elsewhere. So before a pass writes anything, each repository that stands in the log has to be in the storage in use, and each ref's head there at a later version of the same history, or at the same version with the same chain. The later head's window names the copy's newest pushes at their versions; where it begins after them, the ref's log page does, at log/ or in a container. What can't be found there counts as missing, and a repository of which the log at the storage in use has no row counts as standing, since that log's own newest entries may be what was lost. A copy that is ahead isn't changed and says so, and nothing deletes a copy without the same comparison.
- *What the holder's disk doesn't give any more*, an object's header or its bytes, ends no pass (decision 1656). The holder's own disk has to say so when it is asked for that object once more, so that a connection that breaks counts for nothing. The object is left out by name, the copy keeps what it has at that key, its record names it, and each later pass asks again. The network's log is never left out: without it the pass ends. Nothing goes from a repository of which the copy lacks such an object, and nothing of pb/ while a container is lacking: the holder deletes what it put together in a new object, and the copy may be the last to have it. What pidx/ says of a lacking container stays away with it, since evacuation deletes what pidx/ says a container holds. Records at slot/ go all the same, since a person may have erased them. A copy that lacks something isn't current, the repository counts as missing in it, and an object that names no repository of the copy (keys, a batch) leaves none that is known to be whole.
- *A copy of another storage.* Where the network uses a storage with another Genesis, the copy of the old one stays, since nobody may have brought its files along. It gets no pass, and no second copy begins beside it.
- **What it has comes back** on "Bring files back", picked there in place of files on the copy's own device: the copy read as an export that this device signs, with no second copy of its objects on the disk. All that follows is an export's: the comparison, the choice, the 12 words where the copy is of another storage. Its log may have entries that the storage's lost with its holder; an export with such a log is refused, this device's own copy isn't, since the device replayed that log itself and only reads. The copy stays as it was. Who may read what comes back is judged by today's log only where that went on from the copy's. Where the two went apart, or where that can't be told any more, somebody new to the repository it comes into must have been able to read it in both logs. Else they are named and the line can't be chosen, so nobody whom a lost entry shut out reads what was written after it.
- *Deleting one that is ahead* takes an Owner's yes on their own device, to a question of its own. A copy that a yes is about to put in the holder's place can't be deleted.
- *After a move to the hosted storage* a copy goes once the network's log holds its end, it was not ahead, and the log names no other device for the storage, neither at that end, by the copy's own log, nor in an entry since. Otherwise it stays, also where the copy's own log can't be read, and the page keeps its row.
- *What no page does:* bring what a copy that is ahead, or of another storage, holds into the storage in use.

```text
contents  a full mirror holds every record and object a committed push names (statements, payloads, parts, segments,
          packs' contents), the repo's slot objects as their wrapped bytes (fek-wrapped or drop-HPKE), the RK ladder
          in its keychain (§10.5) and the ERASE pushes; the device that signs an ERASE keeps it for §19.10's 30-day
          re-seed window; for a versionless path, only its newest version's content, a replaced version's dropped
          when the mirror applies the replacing push; a segment or slot that evs serves no more counts as let go of
          only once the last version that names it is versionless and replaced, a later version often going on with
          an earlier one's chunks and key, and a re-seed judges what it lacks alike; a version of a later path epoch
          names the path by its token path there, so each such judgement follows a path by the moves of each
          PATH_EPOCH push's map and tail (11.6), and where the mirror lacks part of a map, what the map would say
          replaced stays needed; a staged segment whose record
          carries it no more, since evs evacuated the record or took it by a re-seed or a store's move, from seg/ as
          any segment, and so on to the next store; for an executed drop's listed versions, only their statements and
          served entry versions (11.11), and the DROP that took them, which a re-seed shows (below)
status    `ur status` reports each repo's coverage: full when every ref is mirrored within 1 h of its head, objects
          and slots are complete, erasures are applied and a hash check ran within 7 days, the check streaming each
          segment and map part through its hash, never reading one whole (owner decision 815); otherwise partial,
          naming what is missing; the content that each version names counts, whichever ref's push brought it: what
          evs doesn't serve is asked for again after 24 h, unless an executed drop explains it, and content
          that a version came back without after a site loss, and that nothing explains, keeps its ref from full
          and is named; an
          unmirrored record-class repo is named, as is a network no indexer mirrors, and each indexer is listed
          with its services and the newest sign of it this device holds (§3.6): the last
          HeadCheck exchange, or the time in the last statement it signed, never the time that statement was read
erasure   immediate on the server; on each mirror, which applies each ERASE push before its next sync (11.12), but one
          that nothing says a standing admin signed (its signer removed, and its auth pin older than the states the
          config retains): the server dropped its keys, so the mirror may hold the last copy. It keeps it, judges
          the ERASE again at each sync, and asks the person, whose answer stays on this device, as evs takes no
          second ERASE of a key it dropped; a storage move's copy of its source keeps the same
upkeep    `ur`'s daemon keeps the mirrors its designations ask for, a sync at once when a repo joins the plan, soon after
          a change its lease brings and at least every 20 min, and a hash check after the first sync and every 5 days;
          a personal network's one designation, network scope, covers its owner's repos too (§7.9). The device that
          holds the network's store keeps no mirror of it, so its designation covers nothing (11.11's cache row). A
          mirror no designation asks for any longer is synced no more: it goes once evs answers, of each ref it
          holds, the same head with the same chain or a later one whose history goes on from its own, each statement
          between them read and verified, so the last copy of what evs lost or replaced stays, and at once when the
          device reads the repo no longer or its deletion passed the restore window (5.9's delete row), but never
          while the repo is mounted there, which reads the same objects, and then once it is not
          mounted any more; while the device is suspended or
          parked, cannot open the designation, or the state holds the repo no longer, nothing is deleted
re-seed   by §19.10's runbook (POST .../reseed): config first, then groups, then per repo, placed afresh (11.8), the
          ERASE pushes devices hold first, then statements, payloads, parts, segments and pack contents past the
          current head in version order, a git-mode ref's versions after what they name of other refs (11.13.1's
          order row), as reseed records, and last, after every ref's history, the slots; the
          route takes one EvsReseedRequest a call, {statement 1, payload 2, parts 3, slot_id 4, slot 5, part_number
          6, part_places 7, drops 8, end 9}: a one-part push, one part of a push in parts (answered with its reseed
          record's place),
          that push's seal naming the places, one slot, one Signed EvsReseed, or the end of a ref alone, so every request stays within the
          lb's 16 MiB and evs holds one part at a time; evs runs steps 4 to 8 in a reseed mode that writes an
          EVS_BATCH_RESEED record per push and per part, a seal an EVS_BATCH_SEAL record naming its parts' reseed
          records, which every reader of a sealed push takes where a part record would be, the record type staying
          the mark the slot rule reads; the mode skips the statement's time window and TIME_STALE, the 24 h receipt
          rule and the quota gate (re-seed uploads are unbilled), and keeps the signature at the statement's own auth
          pin, the refs table, 5h's slot rules and the chain onto the current head (base_version and base_chain
          equal to it, a git-mode push's always, and a file-mode push's on a base inside 5f's window, its
          base_chain the chain at that base and no conflicting path, as 5f and 5g judge it, so a shared file-mode
          ref re-seeds as far as its mirror holds statements; 5a keeps a version from committing twice, and the
          device sends in version order and checks the version each lands at); parts written before a seal that
          never comes are evacuation's once their push is dead, which a re-seed's records are only by the fence
          (resolve, above); the mode's seal refuses 409 PARTS_MISSING, refusing and recording nothing, any part
          place whose batch minute is older than an EvsSettings bound, 24 h by default, the push route's receipt
          figure, well under the 25 h after which evacuation can judge a part, so the device sends those parts
          again, no seal names a part evacuation may have judged, and I-EVS-2 holds for re-seeded pushes in parts
          whatever the device's timing (owner decision 564); it takes segments only once PUT seg/ holds them, the
          device streaming each from its mirror, its length the new-objects item's padded_size, as the uploads'
          body row says (owner decision 814), and the Signed EvsReseed statements it keeps at reseed/<repo>/<ref>
          (§2.8's evs-29) it serves with the head, from which a reader's AcceptReseed takes them
          (owner decision 402); evs
          applies every ERASE before it serves a slot, accepts a slot only if a re-seeded version names it, its slot
          call carrying that version's Signed EvsPush, which evs finds committed in its ref (5a), its record an
          EVS_BATCH_RESEED record whose payload names the slot, so a slot named only by versions evs still held is
          refused 409 SLOT_UNKNOWN and a partial loss, slots gone and heads kept, is not mended (owner decision
          402), and
          strips from it every key an ERASE it holds covers, as an ERASE's rewrite does, key indexes unchanged,
          storing no slot left with no key, an ERASE taken after a slot rewriting it as at commit (a 412 compares
          bytes after stripping), and takes re-seeds only for repos the projection lists live or restorable (a repo
          whose access log ends in RepoDelete past 7 d or with now is refused; one whose log ends in an unrestored
          RepoDelete without now, under 7 d old, is placed with repo/ deleted{deletion_id, its entry's time} first,
          then takes its history, group and slots (11.12's re-seed exception), so access stays refused and restore
          and the timer resume); a version that a verified DROP later in the ref lists, its window passed and no
          cancel after it, comes back as far as the mirror still holds it: the device sends its entry version as
          zeros of its length where its record holds zeros, goes without the segments and slots that are gone,
          and names each such DROP in drops {statement 1, body 2} on every call of the push. What the mirror still
          holds under a DROP goes back whole, since a mirror gives up its copies only once evs reported the DROP
          done, so of any other the device can't know that no cancel came, and the DROP takes it at the new store in
          its turn; only what a DROP done at that store itself took is held back. In a store with a history one whose
          job has begun counts as done, in whatever phase, for it deletes in rounds, what is young last. A device that
          was off may never have heard of such a DROP. So a device that brings what it holds there looks first
          at that history past its own: with a DROP there the whole repo waits until its mirror read it, as it does
          while the store doesn't answer what it deleted. A ref that went on with other changes there sends nothing,
          for no sync brings that DROP here, and its person is told. evs itself refuses a slot that only versions a
          DROP there took name, 409 DROPPED, for as long as it has the repo, by the lists of its drop jobs. A
          segment's upload names no version, and a later version may bring the same bytes, so that refusal is the
          device's alone. The end of a ref that evs has nothing of is answered 404 NOT_FOUND; and evs verifies the
          DROP's signature and its admin, that its base is at or past the version, and that
          it lists each change it lets pass, refusing zeros or a missing kind-1 segment no DROP covers; what stands
          for the version from then on says only its hash and that it is gone, and its record names what it came back
          without (EvsReseedAbsent, below);
          where every surviving copy ends below a reader's pin, a repo admin's
          EvsReseed{repo, ref, version, C_v, incident} (11.6) lets that reader accept the shorter history, shown as
          a loss, the reader dropping each of that ref's read records whose entry was committed above the re-seeded
          head, a record holding no commit version dropped if its pin is above it, and lowering every other
          record's pin and the ref's path-epoch floors to the head and its epochs, so exactly the incident's lost
          paths show as a loss (11.9's reader row; owner decision 403); a versionless path re-seeds content only for
          versions its devices hold, staged content as
          ordinary segment uploads, and its replaced versions as statements and entry versions reading `collected`,
          also where a mirror still holds their content; content that a later version took over (11.7's on row) or that
          a push carried to another path isn't replaced, whatever the path's newest version names;
          a re-seeded replacement purges as a commit does, and re-seeds take only versions past the current head, so
          no stale mirror returns purged content; DROP pushes replay with the rest of history, and listed content a
          stale mirror still holds returns only until the re-seeded repo's drops, run again from their signed state
          (not_before_ms, cancels), delete it
```

**Re-seeding a version whose content its owner dropped (owner decision 1612; 2026-12-27; in no release).** A re-seed sends a ref's versions in order, and a mirror that has applied a DROP no longer holds what the listed versions name. evs takes such a version, keeps with it what it came without, and says at the end what is lost. The code is `evs_reseed_dropped.go` and `evs_reseed_lost.go` on the device, `evsservice/reseed_absent.go`, `read_absent.go` and `repo_lost.go` at evs.

- **The mirror.** A full mirror applies a drop once evs reports it done: it deletes the segments and slots that evs no longer serves and that no other version it holds names, and writes its push records again without the small content of the listed versions. It keeps the DROP with its state, as what explains the content it lacks. A segment that a queued write of the device holds keeps the drop waiting.
- **The call.** Every re-seed call of the push names in `drops` the DROPs that explain the absent content, each as its signed statement and its body. The version is sent whole, with its entries, and inline content that a DROP took comes as zeros of its length.
- **Checked before the version commits.**
  1. The DROP meets the rules of every re-seeded DROP: its signature at its own auth pin, an admin's right, and the owner's consent in an owner-bound repo. Where that pin is older than the state evs keeps, only the signature is checked, as for the rest of such a history.
  2. The body hashes to the statement's `drop_sha256`, is a drop and not a cancel, is on the same repo and ref and comes after this version. Whether its window has passed is the device's to check, by its own clock. A cancel that follows is judged at the end (below).
  3. The DROP lists every entry of the push that names an absent segment as kept content (kind 1), and every entry that comes as zeros. For one that it doesn't list, evs answers 409 SEGMENT_GONE. Versionless content (kind 5 or staged) may be absent under no DROP: it is marked.
  4. A version may name a segment that an earlier version brought. Where that one came back without content, or evs can't tell, evs asks its store for the segment. An absent one that the version names as kept content needs a DROP in the call that lists the version, else evs answers 409 SEGMENT_GONE with the path. The device then sends the segment from its mirror, or the ref stops there and says why. An absent versionless one is marked. A new push of a person's own may name no segment that is absent so. evs refuses it alike, and its device writes the file whole.
- **The mark.** The version's batch record ends with one more item, its `EvsReseedAbsent`: each absent segment, with the push id of the DROP that came for it, none where no DROP took it; the push ids of the DROPs that took entries sent as zeros; or `unlisted`, past 2,048 segments or the record's room, where evs asks its store instead. The item is written with the record, so it commits with the version or not at all, and packs and parcels keep it. The version's window entry carries bit 6, and the ref's head the first such version (`absent_from`), so a ref that lacks nothing costs no look.
- **Provisional.** A signature doesn't show whether the owner cancelled the drop later. So the absent content reads `provisional` until its DROP commits at its place in the re-seeded history, where its `base_chain` shows that it was signed over exactly the history before it, and from then on `dropped`. Versionless content reads `provisional` until a later version of its path commits, and then `collected`. A reader waits for a provisional version and never takes it as gone.
- **Lost.** When a device has sent all it holds of a ref, it says so: with the Signed EvsReseed where a reader's pin lies above, else with an `EvsReseedEnd`, which signs nothing. evs then judges every marked version of the ref. One is explained by a committed DROP after it that lists it, not cancelled and not refused; for versionless content, by a later version that writes or removes the path; or by the segment, which another device may have sent since. Every other one is lost, never dropped, and the answer names its version, its token path, its path version and why (`EvsLossReason`), at most 1,000 of them beside their count. Once the re-seed is over, a read of it answers `lost`: when the ref's EvsReseed names it or a later version, when re-seeding is off, or when the move that brought it has ended.
- **A loss is never quiet.** The person hears of it on the device that sent the history: `ur evs reseed` names each file, its version and why, and doesn't call the ref whole, and `missing_segment` is raised for each file. `ur history` and every reader show such a version as lost. evs names the ref in `repo/` before the first version without content commits (`lost_ref_ids`, at most 64, then `lost_refs_more`) and clears it once a look finds nothing lost. So the close of the recovery (§19.10) finds it whatever becomes of the device, and writes it to the network's admin events as `restore.repo_content_lost`. A test holds this: a re-seeded version whose versionless content is absent, with no later version of its path and no DROP, is reported as lost to the person and in the audit record.
- **What it costs to lose.** A lost version keeps its statement, its hash and its place in the history. It stops nothing: later versions return, a storage move goes on past it, and the next write of the file is whole.
- **Counted as nothing.** The drop job, its dry run and the storage bill count an absent segment as nothing: a drop that deletes one that is gone frees no bytes, and the nightly count counts stored objects.
- **A cancel that comes later.** A DROP and its cancel are two versions of a ref, up to seven days of writes apart, and may come back from two devices. So the drop job starts no returned DROP that had a window while re-seeding is on (the start row above), and the cancel finds it pending whenever it comes. Until then its versions read `dropped` once its window has passed, and their content is kept; they read again when the cancel has come.
- **Known limits.** Once re-seeding is off, evs can't catch a mirror that ended after the DROP and left out a later cancel. A device whose pin lies past that point sees the history end too early, as with any shortened re-seed. And kept content (kind 1) lost under a DROP that never came or was cancelled still stops a second re-seed or a later move of its ref at check 3, since then no DROP lists it.

#### 11.13.1 Local stores (owner decision 816)

On Community and local Pro every current EVS repo of a network, its control repos (config, mailcfg, secret) included, and every object evs and gkm keep for it, deposits, drops, gkm's deliveries and the authorization log among them, lives only in local stores on the network's own devices, a cloud VM in the person's own account among them (owner decision 817), or on its indexer enclave's volume where an Owner makes the enclave its store indexer (enclave and cloud, below). Retained hosted copies follow §20.7. Compute plans and Team use hosted storage (owner decision 816, amended by CO-125 and CO-139). A **local store** is a network's store held by one device, its **holder**, whose **storage service**, evs's own code over a **local backend**, plays for that store every role a hosted component plays for the hosted store, keyless as evs is (I-1). With no store indexer each device's service holds that device's **island**, whose storage only it sees, though two islands may **pair** for reach (the pair row); once an Owner designates a **store indexer**, its store is the **network store**, which every device reaches. A device's **current store** is the hosted store for a hosted plan. In local mode it is the network store or, while there is none, the device's own island (D-EVS-72, D-EVS-73). In this document a **hosted network** is one on a compute plan or a Team, and every other network is **local**. What a sentence says of Community's storage, its policy and its log holds for Pro without a compute plan too, unless it names both; what it says of a plan's limits, prices and features is that plan's alone. The devices follow this (`storageLimitsStoreLocal`); the servers' gates don't yet for Pro (8.10). So ur.io's Bot page says that a session follows the person from device to device “with a compute plan, on a team, or once your devices are paired” (owner decision 1163).

**The storage service and the local backend** (D-EVS-72):

```text
backend   a ServiceHost.Blobs (§4) of files on one disk that meets 11.13's store needs there: an object is a file at
          its key, created through a synced temporary file linked to its name only while none exists (If-None-Match,
          else 412), replaced under the key's lock only while its stored ETag matches (If-Match), and deleted under
          that lock, unconditionally or only while its LastModified is the one named; its LastModified, object
          metadata (11.7's entry states, a slot's origin) and SHA-256 sit in a header the backend strips; a write
          syncs its file and directory before it answers, so it lands whole or not at all across a crash or power
          cut, and one whose sync fails, or that the disk refuses (ENOSPC), commits nothing, while a directory sync
          that fails after its rename poisons the store, every call failing until it is reopened (QD-1574); a
          browser can't sync a directory, so there a power cut may lose the names of the last moments (§18.8);
          a LIST is a directory walk, whole or failing; one process holds the store, by a lock file a second
          process meets and refuses to start on, and every key's lock, so §19.6's deadline and settle rules hold
          by construction; §22.8's barrier sites sit at each write, sync and rename
keyless   the service holds no key (I-1), not even the device's R_n: its files are the objects as evs stores them,
          content and names sealed by their writers, so a local store, its export and a hosted store hold the same
          bytes, and only the disk's own encryption, where the device has it, hides their metadata at rest; the
          device's sidecar role, which holds the device's keys, reaches the service only through its routes
layout    <state>/store/<network_id>/<key>, the device's current store where it holds it, for every key of 11.8's
          families (repo/ head/ log/ pb/ idx/ slot/ hp/ pmap/ pidx/ spidx/ drops/ reseed/ seg/ pack/ dropscan/) and of
          §10.6's gkm/ objects, with what the first cluster holds for the network: place/, naming the store's one
          cluster; §7.9's proj/<network_id>/ and projrows/<network_id>/, the log (roles, below); and the per-sidecar
          gkm/rk/ and gkm/dkey/; 11.8's keys row, no key a path prefix of another, makes every
          key a file path, spelled one way on every system: in each path part, a byte outside `a-z 0-9 . _ -`
          becomes `%` and two hex digits, as does a dot that starts or ends a part, and the first letter of a
          Windows device name; only a name spelled this way is an object, the walk skipping any other, and real
          keys keep their own spelling but for the colon, which becomes `%3a`, so a store opens on any system
          (QD-1728); beside them, at the top level, a format file (store format 1, which freezes with evs's
          format 1 at M2, D-PHASE-7), migrate/, a running migration's record (§5.9), `lock`, the lock file below,
          `.tmp/`, a write's temporary files, and `sequence`, the push sequence 11.10 keeps, none colliding with an
          object, since every object key holds a `/` and starts with a family (QD-1574); there is no rev/, since no
          token exists
          (access, below), and no hold/, since §21.9's holds reach no local store, URnetwork holding none of its
          bytes; a second store of the network that a device holds while a migration runs, its own island while
          the network store arrives or a source not yet freed, sits beside it at <state>/store/<network_id>-<g8>/,
          g8 the hex of the first 8 bytes of its Genesis's SHA-256, until that migration frees it
memory    in process wherever hosted evs and gkm use Redis: leases, the push sequence, hints, the verified head cache,
          drop hints, the {acl_}e window, gkm's acks, and the counts behind 11.10's caps, 11.12's read receipts and
          §7.9's {acl_}q, judged against the limits api's QuotaLimits gives the network and refused only while its
          enforced flag is set (§20.5); lost at a restart, as Redis's soft state may be, but for the push sequence,
          which 11.10 keeps above every value sent before
work      every taskworker job of 11.12 and 11.13 runs in the service: GC, hourly evacuation and packing, the purge
          and its sweep, orphan GC, drop jobs and dry runs, shreds, the reconciler and the nightly count, with gkm's
          reconciler duties (retention, hints, staged-wrap GC; §10.14); P0 work goes first and P2 runs behind the
          store's requests, with no write budget, fair share, cluster or erasure coding, which guard drives that
          networks share (owner decision 140), a holder's disk being its own, so evs_drops_per_day,
          evs_drop_previews_per_day and store_weight bind no local store; the holder reads its clock in two views
          (QD-1550): the request path's is always sure, one process writing every fence and arrival, so their
          order holds, while GC, the purge and evacuation delete nothing while the deletion view is unsure, as
          §19.6's clock row has it for taskworker, which reads the OS where it can be read: on Linux, STA_UNSYNC
          and TIME_ERROR are unsure, adjtimex's maxerror reported but not bounded, and otherwise, and on every
          other system, the step check, CLOCK_REALTIME against CLOCK_BOOTTIME, deleting nothing after a step
          (QD-1715) for one of two pauses, each a setting: 1 h after a jump of at most 10 minutes, longer than any
          attempt in flight, and 26 h after a larger one (QD-1726); the view is unsure as a store opens too, until it
          has two readings, a second apart, and a sweep's pass due meanwhile, as the turn-on's is at each open of a
          store that purges, waits for it, looking again every 10 s, no job having failed; an app's jobs run only
          while the app is in use. A store that closes doesn't wait out the 60 s that its readers have for what a
          save just replaced: its purge drains for 1 s, and the sweep of its next open deletes what was left
reading   wherever 11.6 to 11.14 say evs or the server, for a local store its holder's service is meant, the cluster
          being its store, taskworker its service and api's checks and appends of the log (§7.9) the holder's;
          usage events, §20's stored count, §19's metrics and §19.4's receipt-key rotation reach no local store, the
          holder drawing its own receipt key, rotated monthly with the previous one kept 48 h
runs      `ur daemon` runs the service for its island or as the store indexer, as does the network's indexer
          enclave where it holds the store (enclave, below); an app or browser device runs it in its sidecar role
          for its own island only, an app's in its app container and only while open (§3.6), a browser's in browser
          storage, which the browser may clear, as the storage screen says
status    GET /evs/v1/store/status, which any sidecar the store admits may ask, answers the store's bytes and cap,
          its disk's size and free bytes, the reserve, and each migration running, so a device whose store another
          holds shows the holder's state (§18's Storage().Status): EvsStoreStatus, its free bytes
          disk_free_byte_count and each migration's byte_count and moved_byte_count (QD-1714); an iPhone or iPad
          leaves its disk's size and free bytes out, as Apple allows neither to be sent to another device, and the
          other device's page shows nothing for them
```

**Islands, the network store and holders** (D-EVS-73):

```text
island    with no store indexer each device holds its island: its own first-use Genesis (§7.9's TOFU, the device as
          its owner's first device), config, log, groups, keys and repos, its log sequenced by its own service; it
          serves its own device and the sidecars its config admits (its agents, tagged servers it sponsors), which
          reach it through that service while it runs, and refuses every other member device its content, a paired one
          included (§7.9's island row; the pair row); a network's mailbox stays in one island, its one mail receiver's
          (11.12's Deposits), which a device paired with the receiver reads live through the receiver (§15.4's
          D-MAIL-19)
pair      two islands' devices pair directly over sockets (§9), the person opening pairing on both (ur pair add, or
          the apps' pairing screen): one device finds the other among the listeners list's entries marked island and
          dials its evs/store for the pairing route, POST /evs/v1/store/pair {offer, confirm, cancel, unpair or
          reach}, whose offer, confirm and cancel an island's holder answers another member device only while its
          person has pairing open, refusing a client api lists as tagged (§7.9's pair row; D-TEAM-42); both show one
          pairing number made from both identity keys (§5.6's pairing row), which the person compares and confirms on
          both, the only trust step, no server trusted for it; each island then admits the other device in its own
          config, under its own authority, for reach alone (owner decision 816's answer 19), by an ordinary
          SidecarAdmit carrying capability bit 5, SIDECAR_CAPABILITY_PAIRED (32): its listed services, bridge entries
          and a remote Harness's attach, under the receiving island's policy (§8, §17; DESIGN-COMPUTE.md §7.10, §26),
          at overlay addresses derived from each device's id so islands never collide, no approval crossing (§16.6);
          the only island material a paired device gets is the route's reach answer, the other device's derived
          address and its derivation index, the subnet routes it serves the asker and the token path of each blinded
          socket name the island's policy lets the asker dial, the listed services and their badges coming from the
          live LISTENERS ask, never K_sock, a key, or a read of the island's config or policy; its holder serves a
          paired device the route's unpair and reach forms alone and, on the mail receiver's island, §15.4's remote
          mail, never an evs, gkm or log route, so no device sees another's content; an island registers evs/store
          while it is paired or its pairing is open; unpairing is a SidecarRevoke{reason: unpaired} (5) in either
          island's config, which the route hands the other device so its island revokes in turn, the device staying a
          client at api, and designating a store indexer retires every pairing (designate, below); pairing rides
          sockets, so it lands with them at M5
backup    a phone's island rides its iCloud or Google backup, its sealed objects only, unless the person turns the
          switch in its storage settings off, on by default (owner decision 816's answer 16): the store's files as
          they are and never a key in the clear, which after a restore come back only through the platform's own
          keychain backup or §10.8's recovery binding, the restored objects staying unreadable without either, as
          the storage screen says; the backup holds encrypted copies with Apple or Google and nothing on
          URnetwork's servers, and the storage screen reads "Your data lives on your devices, and in your phone's
          encrypted backup with Apple or Google if backup is on". No app does this yet, and Android's own backup
          leaves the storage out, so until an app has put the island there and the system has confirmed it the
          screen reads "Your data lives on your devices." and shows no switch (owner decision 1122)
designate an Owner designates the store indexer from one of their devices, the designating device, by an IndexerSet
          with store (§7.9's Indexers paragraph) in that device's island's config; that island seeds the network
          store: it becomes it in place at once, under its own Genesis, the designating device holding it until the
          indexer takes it over by the network store's first migration (the whole move to another device, below), and
          every other island then shows the bar; the subject is an always-on `ur daemon` the person runs, a desktop, NAS or VPS, a
          cloud indexer among them (cloud, below), or the network's indexer enclave (enclave, below), never an app, a
          browser or an ephemeral or read_only sidecar; of several indexers only the one whose IndexerSet carries
          store holds it, the first designated unless an Owner chooses another; the designation retires the pairings
          (owner decision 816's answer 19): every device joins the network store through the migration's admission
          step (join, below), one paired with the designating device with no second comparison, its pairing's standing
          for the join's, the rest by the safety number (§7.9's retire row); each island's pairings end as it moves
          in, its merge re-admitting none of the member devices it was paired with, which join by themselves (11.12's
          config merge), and no device pairs while the network has a network store. A device designates itself, by
          `ur indexer add --store`, or an Owner names another of the network's devices (storage.designate). The question
          names each other device that has a storage of its own: those join the new store one by one with all they
          hold (A device with files of its own, below), a pair among them ending when its device joins, and until then
          a paired device doesn't reach the new store's services through the pairing. Any device may hold the store,
          a phone, a tablet and a browser too: it answers the others while its app is open, which the app says before
          the yes and for as long as it holds the storage (owner decision 1593)
enclave   the indexer enclave (DESIGN-COMPUTE.md §11.10) may hold the store only on a persistent volume that outlives
          incarnations and is reattached to each new one, its admission carrying capability bit 4, persistent_disk,
          which the admitting device sets once the evidence verifies and without which readers refuse its designation
          (§7.9): a cloud enclave's persistent data disk in the person's own cloud account (cloud, below), or a
          provider's volume once one qualifies, which none in DESIGN-COMPUTE.md §4.4 offers today, so a provider
          enclave is built but not offered for the store until then; the volume holds only
          <state>/store/<network_id>/, whose objects are already sealed and authenticated, so it needs no
          enclave-held key and lies outside the incarnation's in-memory dm-crypt key, the scratch disk staying
          scratch for everything else; an unattended restart reattaches the same volume, and a planned move, an image
          update among them, make before break, reattaches it to the new incarnation or copies the store to the new
          one's volume as a store move; a host that rolls the volume back is caught by devices' verified heads and
          pins, a lower head refused with an alarm (11.9, §6.4's HeadCheck), and their write queues deliver again
          what they still hold; a provider enclave is paid as its usual compute charge with its reserve and 72-hour
          grace (DESIGN-COMPUTE.md §9.9), and while it is stopped devices work from their caches and queues, and
          before its grace ends the bar's wizard offers to move the store to a device or another indexer, the storage
          screen counting down and saying plainly that the store is lost if it is neither moved nor paid for, since
          after the countdown's final warnings the adapter deletes the volume (DESIGN-COMPUTE.md §11.10), a cloud
          enclave's disk staying until the person deletes it; the host sees what hosted evs's servers would (11.5),
          never plaintext (I-2), and the storage screen names the provider
reopened  an enclave in the person's own cloud (owner decision 1620). The cloud may restart it at any time, and each
          start is another incarnation, which nothing has admitted, since the log that would admit it lies on the
          closed disk. So an Owner's device opens the disk again with its person's yes, by `ur storage unlock` or in
          the app (DESIGN-COMPUTE.md §11.7). Until then the storage is locked, as it is while the VM is stopped and
          after an image update. The yes opens no other machine or image and no older disk
into one  only as a move that a person agreed to (`ur storage move`), made by the Owner's device that has the storage,
          never out of another enclave and never a Team's. The log is held there while the enclave restarts once, which
          a person confirms, to show that its disk opens again. Then the folders go one after another, and every copy
          stays until all of them are open and proven there. A restart that nobody confirms within 30 minutes ends the
          hold, with everything where it was. Before the yes `ur` says that after a restart only one of the person's
          own devices can unlock the storage, that a recovery code doesn't help then, and to sign in on a second device
          or write an export first (owner decision 1632). Where nothing brings the enclave to a newer image, as on AWS,
          the storage has to be moved out by a last day or is lost for good: `ur` asks about that day by itself, and each
          of the person's devices says it from 30 days ahead (owner decision 1633)
out of it to a device of the person's, which fetches it as from any holder, and from there on to our servers by the same
          yes (owner decision 1620)
cloud     the apps' cloud setup wizard may create the store indexer in the person's own GCP or AWS account, billed by
          that cloud and never through URnetwork (owner decision 817): a cloud indexer, a VM running `ur daemon` with
          the store on its persistent disk, a VPS the person runs, or a cloud enclave, a confidential VM admitted
          only once devices verify its evidence (DESIGN-COMPUTE.md §11), the store on its persistent data disk, which
          meets the enclave row's rules; either disk holds only ciphertext, the service being keyless, though a
          plain VM's memory, like any VPS's, shows its cloud the indexer's own keys; a VM its cloud stops (unpaid,
          a quota) is an outage like any device's, caches and queues carrying on and the storage screen saying why;
          deleting the VM first moves its store through the wizard or, after an export is offered, deletes the store
          with it at the person's explicit word; the storage screen names the cloud and the account
join      a device learns that its network has a network store, and its holder, by §9.6's listeners list on evs/store
          (POST /socket/listeners), which answers a client of the network every live registration of that name in its
          own network with its mark, network, island or moved, and store_genesis, its store's Genesis hash, under the
          holder's signed claim, the network store's holder registering it marked network (owner decision 816's answer
          23); a device holding an island lists it at each start and foreground and every 10 minutes while it runs, and
          from 1 s on, doubling to 30 s, while a holder it names does not answer, as one whose listener comes up again,
          and while the store its person confirmed on it has yet to admit it; a listing is a hint, never trusted alone,
          an offline holder is not listed, and api keeps no row naming a holder: the device joins by an ordinary admission there (§7.9's join row), the person comparing the safety
          number over that store's Genesis on it and on a device of the store (§5.6's safety row), and acts on that
          store only once the admission and the store's signed designation verify; until then it keeps using its
          island, which shows the bar. It joins once it has read its own island's log since it started, so what the
          island holds is recorded as waiting to move before the store in use changes; as the join completes the move of what the island holds is recorded, but none
          for an island that holds no more than a vault nobody wrote to (11.12), decided once the device's clients of
          the island are retired and evs answered the writes they had sent, one request each and at most its 55 s,
          which the join's status shows as finishing the last upload, a write still waiting here for its push counting
          too, and an island that doesn't answer then being moved as known; a repo other than the vault that is made
          during the join, after a move recorded early for the repos that stood, is not in that move's list;
          while the device changes over it reaches neither store, so a read or a save that fails meanwhile answers
          storage_switching beside its error, in the daemon's answer and to an app (StorageFailure), and
          storage_switching_waits with the holder's sidecar_id once that has gone on for 60 s and the holder doesn't
          answer: it goes on when the holder is online;
          a read that fails while a device still starts, after an unlock, a set-up or a page's load, its log being read
          and checked and its mail bound, says that too (StartOf, start beside the daemon's error): the screen goes on
          loading and reads again as the device stands, and shows the failure where no connection holds the start up or
          it gets no further for 30 s
move      moving store to another indexer, or removing the store indexer, moves the whole store to the new indexer or
          to one chosen device, whose island it becomes, the wizard on an Owner's device signing the new designation
          or the retire. After removal to one device every other device has an unpaired island. Reach
          requires pairing again (§7.9's handoff, QD-1682). The island starts empty except for the write
          queue's git pushes and file changes, which become its first content: each general repo the queue writes is
          made there under its name and a new id, for the store left still holds the old id with its group, keys and
          history; a queued change keeps its repo's name, for a device that was off as the store left reads no head that
          names it, and a repo with no name is called "changes of" and the start of its old id; each branch with a push waiting comes first, whole, out of the mount that kept it, as an import
          brings a repository in, and the file changes are applied in the order made. Should the two stores come
          together again they meet as two repos of one name. A device that a second store leaves goes to one more
          island, which takes the changes that waited for either store, what stayed on the island before among them. A change of the list of what the device listens on ends,
          for it writes its own again on its island. What an island cannot take stays on the device: a
          deposit and a record entry, each bound to the store left, a change of a mailbox or another repo the network
          makes one of, a tag, and a branch an import refuses, as one whose files need a git-lfs object that
          neither the device, the checkout its mount names included, nor its island holds, one whose branch on the
          island went another way or keeps files, or one whose history the device no longer holds whole: an object
          that the branch itself reaches is gone or broken, whatever else git finds amiss. A branch goes as its last push
          left it by the queue's record, for a power failure can take git's own ref back. Any other
          failure of git, on a full disk, for want of memory or where a command was cut off, say, is no refusal: the branch is tried
           again until it comes, and only the file changes of its own repo wait behind it. A branch that the island
           went on from meanwhile has come. The fetch out of the mount goes on beside the store join, which waits for
           it GitLeftPassTimeout, then sees to the other repos and to all else it does, and takes the branches at the
           pass after their end. The fetch ends after GitCommandTimeout in which git said nothing new, and each that
           ends so gives the next twice as long, up to GitFetchSilentMaxTimeout; one that only trickles ends after
           GitMovingMaxTimeout. Until a repo's branches are
          there its file changes wait, and storage.status and `ur status` name it with why: its branches are on
          their way, git was silent for too long, the disk is full, or another failure. A repo that cannot be
          made or written yet keeps no other's back either, and one the person deletes on the island before all of it
          came is not made again: what had not come stays. What the person writes or deletes on the island while older
          changes still come is newer than each of them: a write is held to the version the queue wrote last there, none
          for a path it has not written, and one that finds another stays, while a removal has nothing left to do. What
          the queue wrote is told by its push, never by its content. One that the island takes at no try stays too, as a
          file below a path where the person keeps a file or one that the island's own evs refuses for good at 8 tries,
          and with each change that stays every later one of its path,
          of what is below it or of what holds it, a removal among them. What
          stays goes to the store left should that take the
          device back, held there to what the changes before it that the island took were held to. That store never had
          a removal that the island took, so it takes no file below a file, or over a directory, that the person made
          room for: each such removal goes there first, a push of its own under what it was held to, and where what it
          removes is newer by then the change ends as a conflict, its text kept. Until then storage.status counts it (left, apart from queued, which on an island counts what is
          still on its way there and on a network's store what waits for that store alone), on another network's store
          too, which takes none of it, `ur storage left` lists it by kind,
          repo, name and time, and `ur storage left <dir>` writes it into a new folder, the files and messages as
          they are, the branches that read whole as a git bundle, and of one that does not each push that does, the
          entries as the record's export writes them: the person's own
          act, for text leaves the sealed store. What no longer reads stops nothing else: the folder's index names it
          with why, and the command says how many there are. A bundle has the pointer alone of a git-lfs file, so the
          index names each such file too, with where its content is, and for each push the ref of the bundle it lies at,
          for a clone brings none that a later push took off its branch. A merge of
          other content into the store left that had not ended goes into the new island, and is asked about again
```

**The holder's roles** (D-EVS-74):

```text
evs       reads, pushes, parts, seals, commits and the head CAS, deposits, subscriptions, erasures and drops, every
          route 11.20 lists, with 11.8's checks; a removal binds from the holder's first commit after it appends the
          entry (11.8's timing row)
gkm       §10.6's routes and objects for the store's groups, KeyDelivery wraps and ReaderKeys among them (§10.5), with
          §10.6's checks, its acks in memory
log       the verifier and sequencer of the store's authorization log in api's place: POST /network/config/delta
          checked against S(tip) and appended, bases, ticks as §7.9 has the holder append them, the log's reads and
          its site-loss re-seed, every rule, body and code §7.9's (owner decision 816), the entries and rows written
          as proj/ and projrows/ files, §7.9's append limits and §20.4's config_admissions counted by the holder;
          devices still compare pins as witnesses (§6.4's HeadCheck), so a holder that shows two devices different
          logs is caught when they compare
hints     the store's hints, which hosted evs and gkm would write (§6.8's Local stores), go as PushHint bytes on each
          matching device's open `evs/store` hints stream (§9.9), and a sleeping phone, its lease live and its stream
          closed, is woken through api's push sender with the same content-free evs:<repo_id> hint, which the holder
          asks for by POST /sidecar/hint, as 11.10's closing paragraph says
```

**Caps** (D-EVS-75):

```text
cap       a held store is unbounded by default, its disk the limit, with an optional cap per device, set in the
          app's storage settings or by `ur storage cap <size>|none`; its bytes are its files' sizes, which the service
          sums as it writes and deletes and recounts nightly, with no closing job for the night's count, so a holder
          that slept for days raises no alarm for one; a cap set below the store's bytes refuses new payload
          and deletes nothing
refusal   at the cap, and while the disk's free space is under Storage.ReserveByteCount (1 GiB), the service
          refuses at once, by its own count, what 11.13's limit row refuses at the storage limit, segment uploads and
          pushes naming a new segment or inline record, with §20.7's QuotaRefusal {limit_key store_cap, or store_disk
          at the reserve, limit, used, upgrade false} as 403 QUOTA_LIMIT, as at the storage limit and never a 429,
          which refuses nothing (11.8), with no Retry-After, since no purchase or window lifts it (QD-1534); it
          accepts what that row accepts: maintenance pushes, a CUT, a DROP push, its kept checkpoints' uploads
          within 256 MiB a UTC day of the holder's own, whatever api set, and a cancel, config and mailcfg pushes within §7.9's limits, the log's entries,
          deletions, a migration's reads and frees, and an erasure's CLOSURE and its ?closure=1 uploads within
          11.12's rekey bounds alone, with no per-eraser rate, allowance or pacing, which divide a hosted network's
          room among its erasers and pace drives networks share, so 11.13's wait row reaches no local store and an
          erasure there runs at once (§15.7's Limits defers here); an iPhone or iPad at its reserve names store_cap
          with its store's own bytes, never its disk; the apps say "Storage full on <device>", and
          every rule that waits at the storage limit (11.12's erasure note, 11.14's merges and builds) waits at the
          cap and the reserve
```

**Format 2** (owner decisions 163, 169, 816, 1583, 1585):

```text
who       a held store is of format 2 from its first write, as the hosted one is, and nobody turns it on or off
deletes   its purge and its drops delete for real from its first start (`StorageGatesSettings.Format2Purge` and `Format2Drop`, on):
          replaced content of a path whose versioning is off goes as 11.13's purge says, and a removed history's content
          once its wait ends. sidecar.yml and the live switch `format2.deletes` (§19.11) reach no held store. A host
          that sets no gates starts no deleting job
history   a move, a merge and a recovery bring a repo's history and its kind-5 uploads whole, into a held store and into
          the hosted one alike; a DROP that was pending or half run when its store moved ends at the store it moved to
```

**Access over `evs/store`** (D-EVS-74):

```text
socket    devices reach a holder's service over the sidecar socket `evs/store` on the holder (§9.9), end to end
          encrypted, the sockets service and relays seeing only ciphertext and its timing (11.5); its http streams
          carry the evs routes 11.20 lists, 11.12's migration routes, gkm's (§10.14) and the log's (§7.9), each in its
          own bodies, and on the mail receiver's island §15.4's remote mail routes for its paired devices, which the
          holder's own Sidecar answers, never the keyless service; its hints stream carries the store's hints; the
          holder's own sidecar calls its service in process, so a mail receiver that holds its store commits its
          deposits with no socket
caller    the holder authenticates each caller by the identity binding of its stream's Hello (§6.4), pinned to its
          SidecarAdmit in the store's newest state: an admitted sidecar that is not revoked, parked or suspended, its
          rights the scopes §7.8's exchange would mint from that state (§8.12), computed by the same code, which evs's
          guard honors as a token's (11.8's Authorization) and rechecks at each write; so api mints nothing for a
          local store and no rev/ is read, a client api has removed or suspended reaching no holder, since sockets
          refuses it first (§9.8); an unadmitted caller, which §6.4's local-stores rule lets through as a client of
          the network, gets only what api gives an unadmitted client: the log's routes, its reads with the Genesis and
          the filing of its own admission or recovery statement (POST /network/config/delta), and its own member's
          recovery wraps (§7.8; §7.9's routes row); an island's holder refuses every other member device all but
          the pairing route, POST /evs/v1/store/pair, while its person has pairing open (§7.9's island and pair
          rows; §8's D-ACL-27, D-ACL-28), and a device it admits by pairing, its SidecarAdmit marked
          SIDECAR_CAPABILITY_PAIRED, all but that route's unpair and reach forms and, on the mail receiver's
          island, §15.4's remote mail: no evs, gkm or log route, no key and no config read (the pair row)
checks    every client check is unchanged: verified heads, signed statements, Blob streaming and search
debit     relayed traffic to a holder debits transfer as any relayed traffic does (§20.6); a direct path, the holder's
          own sidecar and every read of a local store debit nothing hosted
```

**The migration engine** (D-EVS-77) moves a store's repos into another store; migration through the wizard is the only way content changes stores (R-EVS-30):

```text
moves     an island into the network store; a local store into the hosted one after an upgrade; the hosted store down
          after a downgrade; a store to a new holder (a store move, a store indexer's removal, a lost holder's
          recovery); an export (import, below); the mail repos from one island to another when Community's mail
          receiver changes, the only way it changes: the old receiver unlistens smtp/25/mx at the cut-over and the new
          holder listens once sockets' list shows no other device there, the old receiver keeping its copy until a
          last pass after the switch (§15.4's D-MAIL-17); and none after a site loss, which keeps a grace running and
          re-seeds its hosted copies as any network's (§19.10; owner decision 816's answer 21); a whole move carries
          the store, its log included, into a destination with no log, which verifies the log from its Genesis and
          continues it (§7.9's handoff row): the designating device's island, a store move, the first local store into
          an upgraded network's hosted store, a downgrade and an import into a new holder; a merge carries repos into
          a destination with a log of its own (§7.9's merge row), asking each clash in turn (11.12's Migration).
          Home, to another device and to an enclave a move runs in one order: the destination fetches everything while
          the source is in use and nothing has changed for anybody, and Cancel takes it back; the log changes over;
          each repo closes, its last changes arrive and the copy is compared; the destination proves it to the source
          (proof, below); only then does the source free its copy. Clients switch at the end. Of enclaves only one in
          the person's own cloud account is offered as a place (into one, below; owner decisions 1620 and 1632). In a
          network of several people (owner decision 1619) the device that takes the storage gets no right to what
          another member keeps, whichever way the storage goes: their vault, mailbox and secrets, and a folder that
          only their devices administer. The person reads before the yes whose folders stay, and at the end again.
          Each member's own device then brings its member's part by itself, and with it a folder that its member
          administers beside the person who said yes and that this person left behind: one repo at a time closes, is
          copied, compared, proven, opens at the new place and is freed at the old one, also where another device of
          the member opened it there: the new store's word that it has the repo open is enough. Nobody is asked, no
          log moves, and our servers get no report. The old store stays open to exactly that until nothing in it is in
          use. Another device of the same member goes on with a part whose device said nothing for a day. Until then such a repo
          can't be read at the new place. A repo whose only administering devices were removed stays where it was,
          which the page says before the yes
driver    the wizard runs on an Owner's consented, not read_only device (§8.5) and drives the source holder's daemon,
          which does the moving, by a store route the mover's Sidecar answers to an admitted Owner's device, the
          engine exposing the driver's signed steps, which the driver performs against the destination itself
          (QD-1557): a local source's holder pushes, and for the hosted source the destination's holder pulls; the
          mover moves only repos it holds admin on, in both stores, as re-seeding asks (11.8's Authorization), and
          names the rest with a device that can (QD-1557), the driver being the mover at M2. As built a migration
          has one driver for its life: where that device is lost for good in the middle, no other finishes the move
          or opens the old store for writing again. What the source still holds stays readable there and is not
          deleted, while a repo it has freed is on the lost device alone and in other devices' mirrors and caches.
          Another Owner's device goes on by the rule of a lost mover (D-EVS-83, below), which is not built
inventory each repo, its size, its destination and the time it should take at the path's measured rate, a vault's
          history shown apart with DESIGN-COMPUTE.md §24.10's offer to expire old blobs before a move into a smaller
          store, against the destination's room: the hosted limit less the network's stored bytes, both read
          from QuotaLimits, which carries the hosted stored_byte_count (§20.7; QD-1581), with
          storage_overage_max on Team, or a held store's cap and disk, as its holder last reported them, read again
          while the review waits; a repo that does not fit is left out by the person, staying in its source with the
          bar, and one the destination refuses for want of room under its copy waits as a clash, retry or skip, the
          config of a whole move a retry alone, since the store that goes on is not read without its settings; an answer
          is taken only for a repo whose clash is open, and only one the clash offers; a migration's evs transfer debits as any evs transfer does (§20.6), its
          relayed traffic as relayed traffic does, and what it writes counts toward the hosted store's stored bytes
          or the held store's cap
copy      per repo, the source's committed history in version order through the destination's migration mode, which
          is 11.13's re-seed mode taken for a repo placed arriving under the migration's id (11.12's Migration), with
          the quota gate kept: its group's GroupForm, ladder and RecoveryWraps first, through gkm's re-seed routes,
          a whole move carrying the store's gkm objects byte for byte by POST /gkm/repos/<id>/migrate, one object
          a call, create-once while the repo is arriving, the per-sidecar rk objects re-published
          by each device's upkeep (QD-1547), and with them the reader key of the device's forwarding Delegation, so
          that its app's VPN component stays a reader of the config. Neither waits for the store at home to answer:
          one that is off for longer than a key lasts keeps no device from the repos that have moved, and a device
          that lacks a key of one of them asks for it late by the reader key it has at the hosted store. While both
          stores are in use a device that seals something of a repo to another device reads that one's key where the
          repo is, and then at the other store: a device let in during the move has published its key at one of them
          alone;
          then its ERASEs, then statements, payloads, parts, segments and pack contents as reseed records, slots
          last; a version the source serves as zeros, or whose segments and slots it freed, moves as it is with the
          DROPs that took it (the re-seed row), a round that finds content gone under no DROP it listed listing the
          ref again before it fails; every byte moves once, as stored, so a keep-both or unclashed move reads no
          plaintext; a whole move
          hands the log over first, the source's holder sequencing until the destination holds every entry, then
          stopping at its tip, and the destination, api by adoption for the hosted store, verifying it and
          sequencing on (§7.9's handoff and upgrade rows), the source judging the pushes it still takes against the
          log's new holder; then the config, then each repo, in §19.10's order; a merge files each repo's RepoCreate
          in the destination's log first (§7.9's merge row); the source keeps serving and taking
          pushes while rounds copy what is new, and a cut-over moves its repo/ to moving, refusing pushes, while the
          last versions copy, so a write the source took mid-run moves before the source frees the repo
order     a git-mode ref's version names what stood in other refs when it was written: a ref's first push the version
          of its base (11.8's overlays), any push entry versions of other refs (11.8's reuse list). The destination
          takes the first only while the base is in the path epoch that the push names, and finds the second only
          while the cited ref's index of its current epoch or its head's window still has the entry. So neither the
          refs' ids nor whole refs in turn make an order: two refs may each need the other. No object says when a
          version was committed beside another ref's, so the mover makes the order from what the versions name. It
          sends a version once every ref that it names holds what it names, begins a ref's next path epoch only once
          every version that names the ref as it stands is sent, and holds the ref back for such versions before
          anything else too. Where refs wait for each other in a ring, a hold gives way whose ref's next version
          changes no path that the versions behind the hold cite. In the order of the commits every ring has one,
          except where a push cited a file while another wrote it: there the last hold gives way, and the destination
          judges what comes. While the source still takes pushes, the list that a round copies is not of one moment: a
          push can be missing in it whose ref was read before it, while what was pushed after it is there, a cited
          file written over among it. So in a round before the last one the mover reads the heads once more just
          before that list, a page for each 128 refs, and sends a git-mode ref no further than those, one that they
          lack not at all: what was pushed before a version that they have is in the list. The rest waits for the next
          round, and with it each version that names some of it and each ref that is held back for a version of one
          that waits. Nothing is listed again for what comes meanwhile, so a round ends however fast the source is
          written to. What nothing brings is sent as it is, and the destination judges it. What the versions name is
          read from the mirror once and sealed beside each ref's cursor, with the newest entry version at each path of
          a cited ref; held in memory are a few words for each version that names another ref and for each git-mode
          ref, and once a ring was met, the paths that a ref is held back for, each until the version that cites it is
          sent or its ref stops, up to ReplayOrderMaxPathCount (1,048,576; under 64 MiB). A copy that an earlier program
          left half way goes on from its cursors. Where it is past what a version was written on, the destination refuses
          that version with PATH_EPOCH or SEGMENT_GONE: the way home, a second device's hidden copy and an upgrade begin
          again with a new copy, and any other move stays failed, with everything at its source. An ordinary re-seed
          (11.13) sends its git-mode refs in the same order in one walk. It keeps the entry versions in memory up to
          ReplayOrderMaxEntryCount (262,144; under 48 MiB), and past that in sealed scratch files that go with the walk
epochs    a version written after a path epoch (11.6), once the source's own copy had ended, names its paths in the new
          epoch alone, and says so signed: its source_paths_sha256 is empty. Where the head it is replayed on still
          lists a source, such a version can't be judged yet: a path it changes may stand under its old token only,
          and a directory it writes may still hold the old row of a child that it removes. So the destination's own
          copy of the epoch runs while the repo arrives, queued once the epoch's map stands, and until it has dropped
          the sources the destination answers such a version, and any later PATH_EPOCH, 429 WAIT with retry_after_ms,
          which refuses nothing. A re-seed's versions are answered so too (11.13). The source's copy moves its
          paths one after another, so a version written meanwhile may name one path in both epochs and another, already
          moved, in the new one alone: it waits too. A version that names each path it changes in the source that the
          head here lists, but for those that it creates, is taken at once, as the source took it. A version that
          reuses a path of another ref (11.8's reuse list) names it in that ref's epoch alone, so where the path isn't
          found there and that ref's head lists a source, the version waits for that ref's copy. The commit's request
          for a copy can be lost, and no later call sends the PATH_EPOCH again, so each such answer asks for the copy
          too, to run a minute later unless it is queued sooner. The mover sends the version again after each such
          wait, as after any
          429, a bounded number of times; then the move is paused and not failed, its other repos go on, and the next
          run goes on with that version. An arriving repo takes no subscription, so nothing tells the mover sooner.
          Each write of the copy first reads repo/ again, as each of a replay's folds does, and is refused unless it
          still shows the open arrival that the run began on: the same state, migration and source, and no close
          begun. A run that a close refused is queued again by it, and goes on once the repo is active, as in any
          active repo; one cut off half way is taken up by the next from what the store shows.
          The close and the activation check what they did before the copy could run, and it can change none of it:
          each ref's version and chain are the source's, and with them the number of its epoch and its map's hash,
          which only a signed version sets; the copy's one write to a head raises the fence and drops the sources. The
          paths it writes are those that this map and its version's tail name, out of entries that the replayed log
          folded to. A copy that is given up takes them with it: its removal begins 20 s after, later than any write
          of the copy can still land (15 s after its last read of the head), deletes the whole index, and does so again
          10 min later
verify    the destination checks every object as a re-seed does, statements by signature, chain and version (a merge's
          by chain and the rules no right excuses alone, unjudged, as the boundary row says), segments by content id
          and slots by the version naming them, and the engine compares each with the source repo's object list
          (11.12's list route) by SHA-256, passing over what is no part of the history: a segment, map part or slot
          that no version names, what a push the source refused left there (11.13's orphans row; a slot stays until
          the repo is freed), and a versionless path's segment or slot that no version names any more, the path written
          again or removed, or a directory above it removed with or without listing it (11.7's removal row), in its path
          epoch or a later one (11.13's contents row), since each
          store lets go of it by itself (11.13's purge row) and one of the two may hold it alone for a while; a segment
          that a versioned version of any ref names is never one of these, whichever ref the mover read first; a merge
          is compared in both directions, and there a small segment that the destination holds as an upload while the
          source still keeps it staged in its push's record (11.7's staged row) is no difference either; since no list
          of the source's shows what it keeps staged, a merge, an upgrade and the storage's way home each look for every
          such segment that a standing version names in the destination's list, and one that is missing there is a
          mismatch; only once every object of a repo verifies does the destination activate it and the source move it
          to moved and free it (11.12's Migration); a mismatch stops that repo, naming the object, and leaves the source
          untouched; nothing a person skipped is freed
proof     where the destination pulls, the source frees nothing on its word: POST /evs/v1/repos/<id>/move/proof
          {migration_id, after, through, object_count, sha256, unnamed} says, for a run of the repo's keys, about 256
          MiB of hashed objects, what the mover read back from the destination's own disk: a count and a digest over
          key, size, version and chain of each. The source folds the same run of what it holds, without hashing its
          own objects again, and keeps how far it is proven beside MOVING (move_proof 22). MOVED is refused until the
          proof is whole and of this cut; keys that no version names and the destination lacks are listed as unnamed,
          and so are those that none names any more, whether the destination holds them or not, and small segments
          that it holds and the source has staged, which the source may purge or evacuate before it folds the run: it
          leaves every key so listed out of its own fold, whether it still has it or not. A small segment that was
          replaced is listed as unnamed too where neither store's list shows it, by the pushes that introduced it and
          also where the source served nothing of it, since the source may still evacuate it to seg/ from its push's
          record (11.13's staged row). The mover keeps the rows sealed on its disk past a bound in memory, a setting,
          1 MiB, and reads them back a run at a time, so a phone proves a repo of any number of objects. A merge that
          has a source cut needs none
differs   a run whose digest differs changes nothing at the source. The copy is given up whole and made again under an
          id of its own, three times at most; then the move stops and says so, everything still at the source. The
          mover's mirror of the source goes once the repo is proven, and with a copy that is given up. A mark in it
          says first that it is going, so one that was removed in part, as by a kill, is removed whole before the move
          goes on, and is never taken for a mirror of what the source holds. Where the disk has no room for the mark,
          the removal goes on without it
resume    each migration's state, its id and each repo's phase and cursor, lives in the source store's migrate/
          record, a StorageMigrateRecord of the id, its state (§5.4's and §18's six) and each repo's phase,
          inventory, copy, cut, verify, free, done, skipped or failed, with its cursor, the last object key the
          phase finished, and the driver's sealed state, which keeps the destination and reason (QD-1714); every
          destination write is create-once with equal bytes counted as done, and a rerun lists what the destination
          holds, so a kill anywhere resumes, §22.8's barriers sitting at the inventory, each object's copy,
          verification and free, and each clash's resolution; a merge that goes on leaves alone what an earlier run
          of it had brought, by the destination's own history since the merge began and, for a git ref, by the
          migration's record: a file, a copy beside one, a mailbox's saved record, a branch or an agent that the
          destination's people changed or deleted since stays as they have it, and a file whose content evs keeps no
          more, so that nothing tells it, comes over again, as a needless copy is better than a missing file; the
          wizard shows progress, pauses and resumes
          (`ur storage migrate`; §18's Migrations()). A run an error ends is failed, says why and keeps its record: the
          wizard asks to try again, and the person's Move or Resume goes on from the record as after a kill, a clash
          that run left open answered first. So failed ends no migration, and a store whose log has left it is never
          left half moved; mail repos that had left a store by then have left it for the receiver too (§15.4). The
          record's bound is a setting, 8 MiB, about 20,000 repos
boundary  a merged repo's history keeps its statements, chains and signatures, their auth pins in the source's log,
          and the destination takes them with no pin judged, even where a sidecar it does not admit signed them, in
          migration mode, which still checks their hash chains and the rules no right excuses, the copy staying
          hidden, merge arriving and then merge sealed (repo/'s states 9 and 10), until activation, which requires
          each ref's EvsMoved, so readers see none of it before (QD-1555); at the cut-over the driver signs per ref
          an EvsMoved (11.6) naming the moved head, as a repo admin in the destination, which keeps it at
          reseed/<repo>/<ref> and
          serves it with the head as it serves an EvsReseed; readers take the history at or below it as the driver
          verified it in the source, checking its chain and the refs-table rules no right excuses but judging no pin,
          as for a statement pinned before their retained window (11.9's judged row), the group's forms and
          generations likewise (§10.9), so whatever a reader judges at a push's own pin (a version's repo lock, a
          DROP's signer, a commit's committer, an import's signer) is left unjudged there and nowhere above, and a
          push read alone counts as such history only once its chain is proven up to the EvsMoved, one whose version
          is not known never; and judge every later push in the destination's log; if the witness's
          destination pin is pruned before activation, the driver verifies the source's stopped head again and files
          a witness of that same head at a retained destination pin. Only the hidden arrival can replace it. The
          replacement's signed bytes are staged by SHA-256 and its prior ETag is reserved in repo/ until settled,
          so activation and retry cannot change an active repo's witness. Once the driver's device was removed, or a
          reader's log no longer keeps the EvsMoved's pin, the log's merge entry judges instead (7.9's
          HostedMergeRepo): it names per repo the root over the refs' moved heads, which the EvsMoved's refs_proof
          leads to, and the hash of the form that carries the keys, both filed before the entry was signed. So what a
          device brought in stays readable for the network's life, that device adds nothing to it, and one removed as
          compromised from the entry or earlier vouches for nothing; evs opens a copy only as the entry names it
          (decision 1439). An EvsMoved that is lost with the hosted store (§19.10) isn't filed again by anybody: the
          history below it is then unreadable for a reader that needs the EvsMoved to judge it. `ur evs log` marks the
          boundary as moved from that store; a merged record-class singleton, a member's vault, takes its source's
          entries in a stream of its own that the ingester fills from the merge's ref and that EvsMoved closes, each
          entry keeping the source's log_id, bytes, signature and writer's chain, judged with no pin (11.12's vault
          row; RECORD.md section 4.1). A whole move signs no new EvsMoved (D-EVS-82). It preserves a prior witness
          byte for byte and verifies its original signed pin and exact C_v on the continuing history. Once a
          base has passed that pin it takes the EvsMoved as a reader does, while its signer is a repo admin. An earlier
          merge's GroupForm it takes by its signature and exact ladder though its signer is gone, because the source
          took it while that device might sign one. A whole
          arrival carrying prior witnesses or a GKM floor reserves its own hidden state when the fresh destination
          is first placed. Earlier builds refuse that state. It opens intake only after binding the frozen source's
          floor, count and ordered digest of GroupForms. The copied signed forms and ladders must prove that floor.
          It accepts the named form slots create-once and verifies the exact inventory at activation.
          Activation seals one registration revision, then fences and rechecks the registered histories before
          publishing their original witnesses and opening the repo.
older     an import merges a store as old as its export, so a device that went on using that store after the export
          holds pins above the moved heads, or on refs the export never held, which no EvsMoved lowers. The import's
          driver, a repo admin in the destination, therefore signs one EvsReseed a repo as it files the refs'
          EvsMoved, naming no ref: incident_id is the migration's id, and import holds the source's Genesis hash, the
          export's time, and the count and SHA-256 of the refs the export held, each a row of ref id, version and C_v
          ascending by ref id. The migrate route takes it with those rows from that driver alone and only while the
          repo arrives under the migration, and evs keeps both at reseed-import/<repo>/_, for a reader that asks.
          A device asks once a migration, at its first read of the repo that shows the EvsMoved, or a head below its
          pin. An ask that is refused, cut, held open or answered with junk, or by an evs from before imports with
          no word of one, explains nothing: the head is judged as with no import, a fork and alarmed, the refusal
          saying what became of the ask; one ask ends within 30 s, and with half of what its caller has left, and
          the next is made 10 s later. A statement signed at a pin above
          the device's log, and an ask that ends because its caller goes, withhold the read with no alarm for one
          follow's bound, 60 s, and past it explain nothing: the statement from when it was first seen, such asks once
          they stood open for as long in all, however far apart they were. The device judges the signer as an
          EvsMoved's, at the statement's pin or, past its retained window, now; and lowers at once every pin of the
          repo above its row, one with no row to the ref's start, each kept as a loss that names the import. A pin
          above its row that the store in use goes on from stays and is no loss: it rose there, on a ref made since,
          or while no ask was answered. The device judges that on the store's listed heads and its log between them
          and the pin, and heads it is not given are an ask with no answer. A pin at a row's version with another
          chain is another history: nothing falls, and the head is refused as forked. The device keeps the migration
          as settled, also where it lowered nothing or held no pin, and never lowers a pin by it again, so a later
          head below a pin is a rollback as ever. Nobody files one for an active repo, and nothing but an import
          does. A whole move of the store takes the statement along, since the EvsMoved it carries still name the
          import to a device that was away since before it: its driver files it as it was signed once the repo's copy
          is verified and before the repo is activated, and evs keeps it whoever signed it, judged at its own pin of
          the log that comes along or now. One the destination refuses as invalid, as an evs from before imports
          does, stays behind, and the move goes on; one signed past what the destination holds of the log yet is no
          refusal and is sent again, and any other refusal stops the move there, to be tried again. What the device
          had read past the export it
          keeps aside before any pin falls, from its cache: each file's newest version, and each change that waited
          for the old store, listed and exported as a left device's changes are (`ur storage left`), merged nowhere
          and never dropped unsaid. A git mount keeps the tip each ref had, as a push of that list, and applies the ref
          again from its start, a branch the store in use does not have going from it as after its deletion; a
          clone's own commits stay in it, for the person to push or not. A mirror keeps what it held of a ref past
          the export, with no alarm, however far the store in use goes on, which it tells by the statement that store
          has at the version held; its other refs sync on, and each ERASE the store in use takes since is applied to
          its slot copies also where it keeps the erasure ref so. `ur storage status`
          says when the export was taken, how many changes are kept aside, and how many the device had read and no
          longer holds. A save or lookup that is under way as an import lowers a pin is made again on the store in
          use, at most `ReadStaleRetryCount` (4) times, and stays held to the push that made the version it first
          found: where the store in use has another push at that number, the save is a conflict and the lookup answers
          `other`, and nothing is written. Where the import settled before the save began, a caller that names the
          push it read beside the version is held to that push too, as the file editor, an enclave's settings, a cloud
          stack's record and an agent's `evs_write` or `evs_delete` that names `base_push_id` (§16.5), the Harness's
          or the MCP server's, are; one that names none is held by the number. A worktree whose last git fetch passed
          a version the import took is told to clone again into another folder; it keeps its files and its commits,
          also those never pushed.
          Each ERASE it holds that the export predates it sends to the destination again before that
          first read answers (11.12's residual row), and holds on to for another import, whatever it destroyed. Each
          store numbers its ERASEs past its own export's, so after a second import a held one's version says nothing
          past where the lower of the two exports' erasure refs ended, and each past there goes again. A repo of more
          refs than one statement covers, 1 MiB of rows, some 18,000, comes in without one
vouch     where the log has a merge entry of the source store, that entry judges an EvsMoved whose pin a device no
          longer retains, or whose signer is no repo admin any more (11.6's boundary row; decision 1439). Where it has
          none, such an EvsMoved counts only while its signer stands as a repo admin (11.9's judged row), so what a
          person moved in with a phone would be lost to them with the phone. Before its signer stops being one, another
          repo admin's device signs the same boundary again: the same ref, version, C_v, migration and source Genesis,
          at a pin it retains now. One signed again counts while its new signer stands as a repo admin, and once its pin
          is past what the reader retains, only over the very ref and head that the merge entry names, where the log has
          one. Whoever could not sign a move into the repo now signs none again
          what      POST .../migrate takes it on an active repo, with no ?migration=, from the repo admin who signed
                    it, one in evs's newest state too, where it moves no boundary (409 BASE_STALE); If-Match leaves one
                    of two signed at once, one at an older pin changes nothing while the held one's signer stands, and a
                    signer's own again is refused. The object's metadata keeps the first one's SHA-256, by which the
                    activation's receipt goes on answering
          proof     a device signs only over a history it can itself take: its reader's rule takes the EvsMoved now or
                    has taken it since it started; or its pin lies before what the device retains, and its signer was a
                    repo admin in the oldest state it does retain; or the device's own pin of the ref, raised over what
                    it verified, lies on the chain that goes on from C_v, which it walks in the log. The last needs no
                    earlier word of this build, so it repairs repos moved before it and devices long asleep
          who       a device that administers the repo now, by a RepoAdmin or the network's policy; where none does, a
                    device that §8.8 lets add itself, a consented device of an owner-bound repo's owner or else a
                    config writer that reads the repo, files its own RepoAdmin{add} first, with nobody asked
          removal   the device that signs a MemberRevoke first signs for what that member's devices moved in: it looks at
                    all those repos within MovedAgainWait, 10 s, four at once, and signs for as long as their stores
                    answer. The removal is held, nothing signed, where it can't, or where nobody who stays can: the
                    review in ur and the apps names each such repo and what is lost, as it does a shared inbox's keys
                    (§10.6), and the person may go on all the same. A device's sign-out names them too, and the proposal
                    that another admin is asked to cosign
          role      a change of roles goes the same way, for the repos that the member's devices administer by the old
                    role alone, by the policy or as a Team record's admins, and not by the new one: signed for first,
                    named and held as a removal is. A device that a RepoAdmin row names stays an admin whatever the
                    role, but in the admin inbox, and in the Team's record and directory by a row it filed for itself
                    (8.8), as the device that moved them in did
          lost      the revocation of a lost or stolen device waits for nothing: its plan names those repos, it is
                    signed at once, and the device that signed it signs for them as soon as it has read it, before the
                    base its bridge block takes, where the log or its last look tells that who signed is gone, and for
                    MovedAgainSaveHold, 1 min, at most. The plan asks the store within MovedAgainWait in all; where it
                    can't, it names the repos whose rows make the device an admin and those it saw the device sign for
          keep      every device looks once a start at each repo it may sign in, remembers who signed each EvsMoved
                    there, and looks again once one of them administers it no more, by any road, a RepoAdmin{remove}, a
                    change of role or of the policy among them, or any device ended. What is owed it signs: the devices
                    that may in id order, MovedAgainTurnWait, 1 min, apart, a failure going again after 10 s, doubled
                    to 10 min, until it stands, which delays no turn in another repo and no device that ends meanwhile.
                    A signer who goes in turn is signed for the same way. A repo that the store has yet to open, as
                    one a merge is still bringing, is looked at again after 10 s, doubled to 10 min, until it opens:
                    nothing in the log says when it does, and once its mover is gone a device that never looked can
                    prove nothing of it
          keys      the moved GroupForm's signer goes the same way: in the same turns a device that may form the group
                    turns the repo's key once on the ladder the form carried (§10.5's merge row). It asks who vouches
                    for them apart from the history, again once whoever does may form the group no more, and turns the
                    key whatever became of the history: also where it can prove none, or the store takes no signature
                    for it. Keys that wait hold no base and shorten none's hold: a pass signs for every history first,
                    and the signing that a lost device's bridge block waits for leaves the keys to the keeper's turns
          vaults    a vault that others were merged into holds their entries in merge streams (11.12's vault row), and a
                    reader takes such a stream while a repo admin stands, in its newest state, who signed for its
                    boundary: the ingester whose EvsMoved closes it, or another whose own EvsMoved of the same ref,
                    head, migration and source Genesis stands beside it, since the ingester alone may push the stream.
                    The rows above hold for it, with three differences. The proof is that a repo admin stands for the
                    stream still, or that the device's own reader took it to that head before. A device looks at a vault
                    each time any device ends, whether or not it held a merged stream before. And no base waits, since a
                    reader judges no pin there. A reader that took a stream to its closed head keeps it whoever goes
          base      a config writer signs, or sees it signed, before a base that passes the end of a repo admin: it
                    holds a base over an owed one, its own loop's for up to MovedAgainHold, 1 h, and one a person's
                    change or a removal waits for for MovedAgainSaveHold, 1 min, trying again meanwhile: the person's
                    change each 5 s, with the head it pushed kept as its own and none of it counted against its request's
                    bound (§5.8), the loop at each look, and what a removal needs saved each 10 s, since no entry says
                    that another device signed. A hold counts from the end
                    it is for: once a base passed that, a later end is held anew, one with no position, as a role's, where
                    this device had not seen it owed before. It asks again at each tip it plans at,
                    so a removal that lands while it plans is seen. The end of a row that counts only with a role has no
                    position in the rows, so for such a one it asks the store once a start, and holds the base where the
                    store is away, unless the newest base passed that end: the state there did not count the row either.
                    For a repo it does not read it holds its loop's
                    alone. Nothing is held where nobody may sign or the store is an older one, or where the store is
                    away and neither the log nor its last look tells that who signed is gone. A base that passed all the
                    same costs nothing while a device with the proof above remains
keys      repos keep their ids and keys: each moved repo's readers under the destination's config receive RK_g by
          §10.5's LATE deliveries, which the driver, or any device holding the repo's keys, makes, and after a merge
          its first writer there rotates the group at the destination's pin, cause REMOVE where a source holder is no
          destination holder, else REQUEST (§10.5's merge row), before writing, so no reader the destination does not
          admit reads anything new; wraps to recipients the destination does not admit stay behind. The first to
          rotate is often the driver's own device, by its ordinary clients and before the driver's deliveries end:
          gkm then takes deliveries of that newer generation alone, whose rotator wraps none to itself. So a delivery
          or a recovery wrap that waits is tried once more in the same run, after the driver has read the
          destination's log to its tip and, where the destination is the store its device uses, copied that device's
          own keys of that one repo into the migration's namespace; nothing leaves the device's sealed keychain, and
          one that still waits, as while that rotation is on its way to the store, is tried so again every 2 s for
          2 min (Migrate.KeysRetryInterval, KeysRetryTime) before the run stops paused and leaves it to the next one.
          A member who filed the same recovery binding twice, as a recovery with her own words does, may have an
          earlier filing's wraps at later generations, which a recovery read takes first: there the moved key's wrap
          waits until the group's newest generation is signed at or past the filing in force, whose own wrap is
          sealed to it and whose ladder opens the moved key.
          A device's own client of the store may file its member's re-wrap (10.8) of the arrived key before the move
          does, at the same path. It keeps the bytes that it sent, and the move, which takes that record over with
          the device's keys, counts them as its wrap. Another wrap there, which the move can't know, counts once the
          group turned past the form at that filing or later, as above.
          While the objects land and while the source frees them, both
          stores still resolve the group and serve less than a device pins, which is no rollback: such a device asks
          again with 10.14's pinned read, refused 503 by a store that does not hold the repo whole, and neither
          alarms nor stops sealing on an absence no whole store confirms
readmit   sidecars admitted only in the source (agents, tagged servers) are listed for re-admission under the
          destination's config, which a signer the destination's rules allow signs there; grants the source's
          access log held for subjects the destination admits, the driver files again there
bar       the engine reports a migration pending, with its bytes, whenever the device holds local content outside its
          network's current store: an island once a store indexer is designated, any local store after an upgrade,
          hosted content in a downgrade's grace (on Owners' devices), the old store after a store move or a store
          indexer's removal, and an export being restored; never for the write queue alone; every app shows the bar,
          whose action opens the wizard, a device whose store another holds driving that holder's migration, and a
          device that went over to the new store in the middle of a move still asking the old holder how it goes, until
          that one says that the move is done, and
          `ur storage status` prints the same state (§18 and DESIGN-UI.md own the bar and the screens)
```

**Who may move, and the island a device left** (D-EVS-77, D-TEAM-36; the narrowest readings of the rows above):

```text
source    once a device joins the network's store, no client uses the island it held, which closes. While a migration
          names that island as its source, this device's Sidecar opens it again, in process and for its own calls
          alone: no pairing, no remote mail, no driver's route and no evs/store registration. A finished migration
          still opens it, since its freeing goes on after the move. It closes at Lock, and before the same
          directory opens as the store in use
keys      the migration's clients of a source this device holds start from the generations and pins of the device's
          own keychain, one way, and only for the same group; nothing the person cannot already
          read becomes readable. Where the destination is the store this device uses, its clients start so from the
          config repo's keys, since after a recovery by the words no other device may live to deliver them
fence     a merge reads its source's ladder with the source's GKM writes stopped, and reads it again in each copy
          round and after the cut, from which on that GKM turns no key of the repo, so every generation the source
          turned to meanwhile goes over before the pushes sealed to it (§10.5's merge row). A store another device
          holds cannot be stopped so, and a merge from it is refused
create    before it places a repo, a merge files the repo's RepoCreate in the destination's log under the same id, by
          the mover's own device, an owner-bound repo only for that device's own member. A creation the log refuses,
          or a repo of that id with another kind or owner, is a clash of its own, answered by a retry or a skip, and
          the repo stays whole in its source; where the log by then names another of what a network or a member holds
          one of, as when a second device made the network's listeners repo since the detection, it is that clash (the
          next row), asked as detection would have
clash     the two logs each name their own of what a network or a member holds one of, so a source's mailcfg, mailbox,
          vault or agents repo that stands meets the destination's of its kind and owner by the logs' rows, whatever
          their ids, and is never placed beside it, where the first by log position alone is read. The addresses and
          the mail may merge: the merge writes them again as this device, committed at the holder and never queued,
          by its own keys of the destination's repo, and waits while it has none, as a device that the destination's
          log just admitted does until another device has handed it that key (§10.6): the run goes on with the other
          repos and tries that merge again as it does a key delivery that waits (the keys row), before it stops paused
          and leaves it to the next one. The source is cut first, and freed
          only once the destination's log still names that repo and every ref of it answers fresh from what this
          device wrote and pinned. A vault may merge too (11.12's vault row), each entry as its writer signed it, so
          the destination's log must name every writer the source's vault has: with one it does not, the merge writes
          nothing and the vault offers skip alone; a later move, that device admitted there, offers it again. The
          merging device closes the merge as a repo admin of the destination's vault. Where another of the member's devices made that vault,
          it files its own RepoAdmin{add} first, which that log takes from a consented device of the vault's owner
          alone (§8.8), as part of the merge the person chose, as an erasure does (RECORD.md section 8). An agents
          repo offers skip alone, since what it holds is bound to the log it was made under. What is skipped stays
          readable where it is, the bar counting it. A vault the source lists
          no object of, as the one an app makes for its member before anything is put in it, holds nothing to move or
          to ask about: a joining island's merge leaves it out, and an island that holds no more has no merge, nor
          has one that holds only the list of what each device listens on besides, since each device writes its own
          again in the store it joins (the listeners row's rule; §11.12's merge table). A repo created there that
          never got its first key, its device having joined the other store right then, holds nothing either: a
          merge goes on without it, and its device makes it again in the store it uses. A whole move takes over
          the log's row of such a repo, and of one whose creation the store never got, and goes on: the mover tries
          its activation first, for its keys may be there and only its device's last call not, asks for it once
          more before the stores switch, and its device finishes the creation in the store it then uses
names     a repo meets another of its kind by the display names the two logs' configs give them (11.12), where merge
          is offered for a general repo whose refs all hold files: a git ref's merge runs through a device's own
          mounts of the store it uses, so such a repo is kept beside the other or stays. Once every clash is
          answered and before anything moves, one base of the destination's config names each repo that moves, as its
          source did or as keep both does, after the source device's name in the destination's config, else in the
          source's own, or the first eight digits of an unnamed one's id. Only a device that may sign the destination's settings names one: any
          other is offered no keep both, and its repos arrive without their names, which stay with the source
settings  the two configs meet as a clash too, merge or skip, on the same device alone, and only where the source's
          config names a device, tags or rules what the destination's does not; any other device is asked nothing. A
          merge waits for its review (DESIGN-UI ST9) while the other repos go on: each item is listed, the person
          approves some or none, and this device's config writer signs those into the destination's config, the
          policy planned, compiled and tested as `ur acl`'s save is, then the device names. Each item shows whole
          what is signed: a rule as its canonical JSON, a tag with its owners. One longer than a label takes
          (`ConfigLabelMaxByteCount`), or with a character that does not show, refuses the review rather than being
          cut. The writer signs only over the policy the items were planned on: one another writer signed meanwhile,
          or a name another device took, is read and planned again, never written over. A policy the writer
          refuses, one that names people by email included, reopens the clash with that reason. The source's config
          is never cut or freed, since it still opens what stays there, and settings left behind keep no bar, nor
          does the list of what each device listens on, which each device writes again in the store it uses
grants    then the driver files again the RepoGrants, and the shares, of subjects the destination admits. Nothing
          else of the source's log is carried: no repo admin, versioning rule, or policy or tag the settings row did
          not have approved, each of which an Owner sets in the destination, and never a grant for a subject the
          destination does not admit
jobs      an app and the daemon run moves through one job layer: one move at a time a device, admitted while the
          Sidecar is open and joined by its close, so a kill or a lock leaves the record to resume
```

**A held store's whole move up** (D-EVS-80, D-TEAM-36; the narrowest readings of §7.9's upgrade and handoff rows):

```text
who       the device that holds the store and founded its log, since api adopts a log from the device its Genesis
          names alone (§7.9). It proposes the move at the limits answer that names the hosted store, while api holds
          no log of the network. A device that starts hears of its plan before its log stands: it proposes the move,
          up or down, once it has read the log, and asks api for a log once a list interval at most. A tier that
          falls again before anyone starts it takes the proposal back
repos     every repo the held log names is listed again at the start and once more where the log stopped, so none
          made meanwhile is left behind. The mover first joins, by its own RepoAdmin{add} in the held log, the admins
          of each repo bound to its own member (§15.7), such as the vault another device of theirs made: it reads and
          writes those already, and the wizard names each, with what the start does to it, before the start the
          person confirms, which is that act's yes. One made since they were named is asked about as any other. The
          join comes before the review, since only an admin may list what the review counts (§11.12's list row), so
          one of these left out at the review stays in its source with the mover among its admins. Any other one it
          may not read and administer is a clash before the log leaves. Its admin grants the right, the person
          answers that this device joins its admins and moves it, or leaves it behind by name. The second answer
          is offered only where the held log would take the statement (§8.8's RepoAdmin row: a config writer's),
          names what it does, and is recorded before it is filed. A log that refuses either statement leaves the
          clash open with its reason, and nothing moved. The mover stays an admin afterwards, as the log that goes
          on says. A repo the log names and the store never held, its device cut off between the RepoCreate and the
          place, has nothing to move and holds up no move: its device resumes the creation at the new store. The old
          store is asked for it once more before the switch, and one there by then moves. A move that is paused or cut
          off between that question and the switch asks again when it goes on. An old store that gives no answer holds
          up the switch until it does, but for a hosted one whose grace has ended. A repo the mover has read
          before and the store no longer holds is a loss, which stops the move
log       the held log stops first, durably, at its tip, and every later append answers 409 local_store_moved naming
          no holder. Its whole run then goes to api with the config repo's pushes from version 1. An answer that is
          lost leaves it stopped, and the same run goes again: two sequencers never append to one log
          A device whose statement the stopped log answers so learns where the log went, and sends the same bytes there
          at once, so nobody is told that what they did waits. Until the whole of the log is there api answers
          local_store, which refuses no statement: it waits with its signer. A base goes after the log in the same
          way, and where no store takes it yet its writer is told
back      an adoption api refuses while it holds none of the run gives the log back at the tip it stopped at, and the
          migration waits as it did before its start. Once api holds the run, the move only goes on. A tip handed over
          alone leaves no trace in what api holds, and api refuses it a second time once the plan has fallen again or
          its log admits the device no longer. Where api's log goes on past that tip it was handed over. Else the held
          log goes on only where api holds no log any more, or has answered its stop at the tip
          (POST /network/config/release), which it refuses while it sequences the log
order     a repo's history is read to the mover's mirror while the store still takes pushes. Then the repo is cut,
          its arrival reserved and bound to the frozen source's generation floor and group forms, its key objects
          copied, its last history copied, and it is verified by its objects' hashes, activated and freed. Its
          writes wait in each device's queue from the cut until that device uses the hosted store. An island's repos
          have their arrivals reserved ahead, each at once after the log is handed over, but for one the island holds
          nothing of, so the hosted store tells a device that joins which repos are still to come (joined, below). A
          repo left behind afterwards has its reservation given back before the mover's clients switch: the hosted
          store then answers for it 409 MOVED naming the island. A reservation that the hosted store does not take now
          holds nothing up, since the repo's arrival asks for it again
away      a move that finds the other device or the connection away waits and goes on by itself: it looks again after
          1 s, doubling to 30 s, and at once as the holder of the store in use answers again
switch    the mover's clients take the hosted store once every repo is freed or left behind. Another device takes it
          at the held store's moved answer, or once api serves the log of the Genesis that device already trusts,
          never on the holder's silence alone: api's log reaches what that device verified, and evs serves it the
          config repo. What it had waiting for the held store goes first, each change to where its repo is by then,
          and until then it keeps the held store in use. After a renewal api and evs still have the start of a log a
          device's store keeps, the config repo there a tombstone. It asks at a start, as a person opens the app,
          when the holder falls silent, then at the waits of a redial, when the holder is back, and every
          ListenersListInterval (10 min) while the holder answers: a holder that came back from a copy of its store
          older than the move answers as before and names no move, and what is written there reaches no device that
          went over. So a device uses such a copy until its next look at most, or for as long as it cannot ask api
between   a device takes the hosted store with the first repo that moved, and the rest can wait for days, for a paused
          move, an answer or room. Until the move is over that device keeps the old store named in its storage.state,
          and a call on a repo or a key group that the hosted store does not hold yet, 404 or arriving there, goes to
          the old holder over evs/store as before, with no token on it (I-7). The holder reads and writes it until
          its cut, and its moved answer sends the call back to the hosted store. A process of that store can keep for
          some seconds its answer that the repo is not there or is arriving, so for a repo the log names the call says
          then that it is still moving, as below for a device that joined, and so does one on a repo that the
          store serves by then, where the process it comes to still calls the repo arriving, right after the
          move's end too, but for a restore,
          which evs answers from its cluster and no process from what it kept. The hosted evs says
          where a repo or a key group's repo is, before each call until it serves the repo, and nothing goes to the holder on an
          earlier word: a holder that came back from an older copy of its store takes writes to a repo that left it,
          the hosted gkm refuses the group of a repo it does not hold with the 403 of any other refusal, and answers
          for an arriving one from the keys that came so far. A repo that evs keeps as moved from a stay before a
          move down counts as not there while the plan names the hosted store. A new repo is placed in the hosted
          store. While the old holder is away such a call says so, for a repo the log names, and never that the repo
          is not there. So does the restore of a deleted repo, which the old holder keeps while it can be restored
          (11.12). The device's subscriptions are leased at the hosted store as it goes over, and those of a
          repo still to come are asked for again at most SubscribeRetryMaxWait apart until it is there. Each ask that
          the hosted store answers so leases the repo at the old holder too, whose hint stream the device keeps open
          until the move is over, so it hears at once what others write there
joined    a device that joined the network in the middle of the move never used the old store. The log goes on naming its
          holder as the store indexer: at the first call on a repo of the log, or on its keys, that the hosted store does
          not hold, 404 or arriving there, the device keeps that store in its storage.state and goes on as one that went
          over, unless it knows that store's move to be over. The holder judges by its own log, which stopped as the move began, and so refuses
          a device admitted since: such a call says EVS_HOLDER_OFFLINE, as while the holder is away, and that the repo is
          still moving, never that it is not there. A repo that this device made itself, having used no network store
          before, can only be in the hosted store: that store's word on it stands, so a creation that was cut off goes on,
          until the store says that the repo moved down since. Nor was a repo that the log shows made after this
          device's admission ever in a store that refuses the device for that admission, so the hosted store's word on
          it stands too. An island's log names no store indexer, and nobody but the
          mover can be asked. There a repo that the hosted store says is arriving (order, above) is still moving: a call
          on it, on its leases or on its keys ends in the same words, with no holder named, and goes again as they do.
          The hosted gkm answers for such a repo as for one the device has no right to, so after its refusal the device
          asks evs whether the repo is arriving, and no more once evs serves or refuses the repo
bar       the same device goes on asking the old holder for its migrations and sends it the Owner's acts, so the bar,
          the questions and Done stay as the holder reports them (ST1, ST12). It asks on its own every
          HolderRetryInterval, and up to HolderRetryMaxInterval apart while no answer comes, sooner while a person
          looks (§9.9), and shows the last answer meanwhile, the one from before it went over included. Done ends the asking and every call to the old holder, and stays shown until the app closes
over      the holder says it for Migrate.MovedAnswerTime, 30 days, after its clients took the hosted store: it closes
          its store to the network's devices, stops listening as the network's store and listens on evs/store under
          the mark moved. There it answers an admitted Owner's device, judged by the log that went on, with the
          whole move of that store alone; every other route, act and hint stream is refused. A refusal under that mark
          says that the move is over as well. The 30 days run by the holder's clock, or by the log's newest entry where
          that is later; a clock found ahead since the move's end, or behind the log at it, has them run from the log's
          newest entry at that end.
          A device that the holder refuses under the mark network, as one of no Owner's, or that hears nothing from it
          for a HolderRetryInterval reads the end from the hosted store: it is over once each repo of the log that this
          device reads stands there, and shown Done as last listed, or once the log no longer has the old holder. A repo
          that the holder's last list left behind, or says no device ever placed, is not waited for. Where one never
          comes that no list named so, the device stops asking a holder it has not heard for MovedAnswerTime. Only a
          device that reads every repo of the log knows from the hosted store that the move is over: one that is let
          read another repo later looks for the old holder again, as the joined row's
```

**The hosted store's whole move down** (D-EVS-80; the narrowest readings of §7.9's downgrade row and the rows above):

```text
who       an Owner's device whose own store the tier now names, its island or the network's where the log designates
          it. Its own service pulls the store, so it moves only by that device's hand. Each such device proposes the
          move at its limits answer, as a lapse where api names a lapse's grace and else as a downgrade, hosted
          copies kept on credits included. A plan that names the hosted store again before anyone starts it takes
          the proposal back
claim     the mover stops the config repo first, under the move's id. evs takes one move's stop, so of two Owners'
          devices only one goes on and no log is ever continued twice
repos     api's log takes no entry since the plan ended, so the mover joins no admins there: it moves what it
          administers, which is all that came up with it and all its own device made since. Any other repo, a vault
          another device first made in the hosted store among them, is a clash that says so before the log leaves:
          the person takes a plan again to move it, or leaves it in the hosted store by name. A local Pro's log takes
          the join up to its stop
log       api takes no entry since the plan ended. Its log is read whole, verified from its Genesis with the config
          repo's pushes, held to the tip the mover had verified for itself, and written to the mover's store once
          api has stopped at that tip for good (POST /network/config/release, §7.9's downgrade row). Before it asks
          for the stop, the mover has its own store judge the run as it would to write it, writing nothing, so api
          never stops for a store that then refuses the log
back      another move's claim, a store that keeps another log or does not take this one, a run that does not verify,
          or repos that changed since the move listed them, as a local Pro's can, opens the config repo again and
          leaves the hosted store as it was. An answer that was lost keeps the claim, and the same move goes on. Once api has stopped nothing gives the store back: a failure to write the
          run waits, says so and is tried again
keys      no device can freeze the hosted key service, so it answers a stopped repo's key objects only once every
          write admitted before the stop has landed or never will: repo/'s 5 s cache bound and the store's 10 s for
          one write, 15 s. Members' recovery wraps are asked for the members the log admits: a removed member's stay
          and go with the hosted copy
place     the store arrives in the mover's own store directory. A device that still keeps a store of another log
          there refuses and says so, since it would have to hold two
paid      under its claim the mover asks for the plan again. One that came back leaves the hosted store as it is;
          else the mover records the store as arriving, and from there the move goes on to its end whatever the
          plan does, its store open and taken into use though the tier names the hosted one
again     a store that moved down and whose plan comes back moves up whole again. Its holder, any Owner's device and
          not the log's founder alone, stops the log and hands api what follows api's own tip, or that tip alone
          where nothing does (QD-1569); its repos arrive in the tombstones they left once their frees are done,
          at a store that comes back home alike, and until then the move waits, says so and goes on by itself, the
          device that moves it asking again every 30 s.
          A device's store that takes a log back holds its gate at the log's tip before any repo follows, as for an
          entry it appends, since the repos bring statements signed at the entries the other store took. A log that
          comes back from another holder than the one it was stopped for, having gone on through a third, is taken
          with a run that goes on past that stop, once the holder it comes from has stopped; a run that ends at the
          stop is not. The stop ends with the run's write even where the other store appended nothing
unclaimed where no device took the log, an Owner's device that still uses the hosted store hands api the tip it
          verified, so the log goes on. It stops the config repo first, under an id every Owner's device derives from
          that tip, and opens it after the answer, so a move down and a hand-back never pass each other. It keeps
          that tip in its storage.state until the repo is open again. At the next try it goes on under it while the
          log's tip is the same, and otherwise opens the repo first, since the log has gone on meanwhile. What a
          device that never came back left stopped, any other Owner's device opens under the id of an entry the log
          went past, the newest first and a bounded number a try: api sequences none past it before it has answered.
          One does so as it hands the log back too, as its move down finds the config repo stopped, and as a push of
          its own to the config repo is refused as moving, where it opens the tip's own id as well. It is due once the
          device saw the plan name another store, or api refuse an entry with local_store
local Pro a Pro network with no compute plan moves down the same way while its Pro is paid (QD-1933). api takes entries
          up to the stop, so a log that moved past the tip read is read and verified again; from the stop its log is
          its own store's as Community's is, whatever Pro does. The move ends the plan-change window (20.7). api keeps
          its stopped copy, positions and ids alone, until a compute plan or a Team takes the log back or the window
          of a later fall to Community ends. A network whose compute plan stands, suspended or unfunded, stays hosted
```

**A network store's whole move to another device** (D-EVS-77, D-TEAM-36; the narrowest readings of §7.9's Indexers and handoff rows; FS-132):

```text
named     an Owner's confirmed choice of another store indexer (`ur indexer add --store` there, or an app's
          SetStoreIndexer) signs two designations in one act, with one presence check: the new device's with store,
          then the old one's without, its services kept, or its retirement where it runs none. The new one is an
          Owner's own consented daemon: never a member's device, a paired one or an app's, and no enclave on either
          side. The statement itself moves nothing, and it is all the yes the move needs (§7.9's handoff row; owner
          decision 1593): the device named begins it by itself (who, below). Choosing the old holder again before that
          takes it back
first     the network's first store indexer signs one designation, and the store it takes over is the designating
          device's island, which becomes the network store in place and is held there until it is taken, over
          restarts and an upgrade too. The one named is an Owner's own daemon, which the designating device may have
          paired with: then it joins by the pairing's standing, or, where its admission is still for reach alone, once
          a device of the Owner's admits it, which the designating device asks about by itself, a phone included. A
          phone or a browser that names one holds the store until then as it held its island, only while its app is
          open, in the same backup, and never another device's store
joiner    the device named finds the holder in the listeners list and joins there, for the store's log names it and an
          Owner's consented device lists it. Any other device refuses that listing, as the log names another holder,
          and sees the store indexer offline until the store has moved
undone    the designating device takes a paired device's place by choosing itself, which a phone or a browser cannot.
          Removing the device named before it joined makes the store an island again, in place, unless another member
          device is on it. One suspended or parked keeps its naming
who       the device chosen pulls the store by its own hand, with what the store already lets it read and administer,
          and joins the admins of the rest as a move up's repos row says.
          It proposes the move once the log it follows names it, and takes the proposal back if the log stops doing so
holder    until its log stops, the old holder goes on holding, sequencing and serving, and its devices go on using it
          though the log names the next one. A device that joins meanwhile sees the store indexer offline
claim     the config repo is cut first under the move's id, as in a move down
log       the mover reads the log whole and verifies it from its Genesis. Its holder then stops it at exactly the tip
          read, durably, asked by the one device its own log names, over that device's own evs/store stream
          (POST /network/config/release {n, chain}). A log that took an entry meanwhile answers 409
          config_tip_moved, goes on and is read again. The mover's store judges the run before the stop is asked for,
          as in a move down. Only a stopped log is written to the mover's store, which continues it, so no two
          holders sequence it
back      before the stop, another move's claim, a run that does not verify or that the mover's store does not take, a
          log that names another device by then, or repos that changed since the move listed them open the config repo
          again and nothing moved, so the network's settings change while a new repo waits for its answer. After it
          the move only goes on
place     the store arrives at store/<network_id>-<g8>/, its directory for good, beside the mover's own island, which
          stays what it was. A device whose island founded the store has it back in its own store directory, where it
          stands stopped, continued with what its holder appended
repos     as in a move down: each repo is cut at the holder, its key objects and history copied and verified by their
          hashes, activated and freed
switch    the mover takes its store into use once every repo is freed or left behind. The old holder's own clients
          follow as soon as its log is released, and every other device at its first moved answer, only to the holder
          the log names (§7.9's handoff row). A git command that meets that answer is served from the new store. The old holder's store stays open, in use by no one, to give the rest
          and to say where it went
```

**The network store back into one device's island** (D-EVS-77, D-TEAM-36, QD-1682; `store_removed`):

```text
asked     on the device that will keep the store, by an Owner's confirmed act: `ur indexer rm --store`, or an app's
          SetStoreIndexer with neither id. It proposes the move and signs nothing. The keeper is an Owner's own
          consented daemon: never a phone, an app's host, a paired device or an enclave
refused   while a tagged server or agent stands in the store, for an island admits its person's devices alone; under a
          compute plan; and where the store's log asks for more than this one signature
terminal  `ur storage home` (from our servers to this computer), `ur storage move [<device>]` (to another device, or into
          an enclave in the person's own cloud account by 11.13.1's into one row; owner decision 1620) and
          `ur storage cancel` (while nothing has changed for anybody);
          `ur storage status` and `ur storage migrate` show such a move too (owner decision 1593)
review    `ur storage migrate` and the wizard say it in the same words (StoreRemovalNotice, the migration's notice):
          what moves and from where, that the old store stays until the keeper has checked every object, what each
          other device keeps and loses, the mail and record entries it could not send among them, which stay on it
          alone, and where everything stored so far stays readable
start     signs the keeper as the network's store indexer, unless it is that already, and moves the store to it as any
          whole move to another device does. At every moment before the last step the log names a well-formed network
          store, so a stop or a give-up leaves every device a store that it reads and writes
last      once the store is in use at the keeper and the old one has given its repos up, the keeper signs the leave of every other
          member device, a SidecarRevoke of reason unpaired, then the retire of its own designation, and then uses the
          store as its island. A stop between any two goes on from the log alone. A keeper that holds the store
          already moves nothing and does this step alone
give up   any device that may name a store indexer names one: the removal ends as an ordinary move of the store. While
          the store's log is on its way it takes no statement, so the keeper's own naming is signed and waits, and the
          keeper sends it ahead of the last step, which waits for it
          The removal goes on under its own naming alone, whose nonce it keeps before the post, so a stop right after it
          takes no later naming of a person's for its own. A person who names a device drops what the same device still
          has waiting of an older naming. A removal nobody has started goes with any naming made since it was asked for,
          and one that starts signs no naming of its own while the first statement of a person's since then stands
          without its second
          While the last step runs, the store's log refuses a naming, so its person is told at once instead of naming a
          device whose store ends in the same moment. One whose first statement landed since the removal was asked for
          gives the removal up, though the keeper is the store indexer until its second lands; a second designation
          from before that is no word since, and ends with the keeper's own. A naming the log refuses takes that second
          statement along, which alone would leave the network no store, and one left to be posted later is dropped
          once the device whose designation it ends has been named again
          Of several designations the earliest is the store indexer, and a naming is the newest, so its act ends every
          other one that stands, the store indexer's last, and where it names the store indexer again ahead of the
          naming. One left behind by an act that landed by half would take the store in place of the device named
left      each other device begins a new island, with a directory, a Genesis and an anchor of its own, never one it had
          before. What it had signed in the store left stands there. That store's holder answers it one read, the log
          up to its own leave (GET /network/config/projection), so a device that was away learns why it is refused:
          it finds the island that lists the store's Genesis and believes only a log that continues its own pin.
          It looks as the holder falls silent, again after as long as the silence lasted, 30 s to 10 min, and at
          once as the device itself is back on the network, or first hears the holder speak again, and the holder does
          not answer it.
          While it goes over, a second or two, a call of the person's waits for the new island's first state
          (Storage.Device.StoreClientsTimeout, 20 s) and is then refused in a person's words; a join does the same
frees     the device that held the store before opens it again beside its new island, for its own jobs alone, at every
          start: they free what the keeper took, which takes longer than the move (11.12's shred phases)
back      by the ordinary pairing alone. An admission by an Admin gives a left device no consent of its member's
          (§7.9's consent row): the member consents again
```

Not built, and refused as an incomplete migration: the first move of an island whole into the network's indexer enclave (§11.12), which pulls nothing and opens its volume only for a store that is the network's already.

```proto
// sidecar/protocol/evs.proto (11.13.1's proof row): what a mover proves before a source frees its copy
message EvsMoveProof {                  // in EvsRepoObject, while the repo moves: how far it is proven
  bytes migration_id = 1;
  string through = 2;                   // the last key proven, in EvsMoveProofRequest's order
  bool whole = 3;                       // every key of the repo is
}
message EvsMoveProofRequest {           // POST .../move/proof (admin, a source that is moving)
  bytes migration_id = 1;
  string after = 2;                     // the reply before's through; empty: from the first key
  string through = 3;                   // the run's last key; empty: to the repo's end
  uint64 object_count = 4;
  bytes sha256 = 5;                     // over the run's rows of key, size, version and chain
  repeated string unnamed = 6;          // keys of the run that no version names and the destination doesn't hold
}
message EvsMoveProofReply {
  string through = 1;                   // how far the repo is proven now
  bool whole = 2;
  bool differs = 3;                     // the source holds other keys in the run than the mover: nothing changed
}
```

**A device with files of its own** (owner decision 1593, which replaces owner decision 1473). A device that keeps a storage of its own can bring all of it into the network's:

```text
join      the device finds the network's store and compares the safety number, or needs no comparison where the two
          devices know each other. The question says what comes along: repositories, logins, secrets and sessions, mail,
          the record and programs, with counts and sizes. One yes joins the store and brings all of it
readers   a repository goes to the readers it had. Where the store would let somebody read it who couldn't before, it
          waits and the person is asked by name; the answer holds for the people that were shown, and anybody more is
          asked about again. A no leaves it on the device
names     nothing is overwritten. Two repositories of one name are both kept, the coming one as "name (device)", and
          the page lists each that changed. The vault's entries, the mailbox and the record merge by their own ids,
          both versions of a changed entry kept
marks     a session's and a file's marks come along: tainted, who asked, from outside. A file without one is marked as
          from outside
stays     what the store doesn't take stays on the device, listed with its reason, and can be tried again. "Everything
          is in your network's storage" is said only where nothing stayed, by one rule of the core that the page and
          the storage row both read (SomeStays)
end       the device's own store is kept until the store in use has each repository to the end that the device read,
          and is then deleted by the move's own rule
```

**A copy takes the holder's place** (owner decision 1593). A full copy (11.13) becomes the network's storage when the device that held it is lost:

```text
when      the holder hasn't answered for 5 min, or was removed, and doesn't answer a last question
question  it names the time the copy is from, each repository that isn't whole in it, or how many have no name on this
          device, and what the holder's disk didn't give when it was copied. What is missing stays with the lost device,
          and nothing says that it is gone (owner decision 1655). The yes carries a digest of exactly that; a copy that
          changed since asks again
who       an Owner's own device signs that the copy's device holds the network's storage and the lost one doesn't, with
          a presence key where the network asks for one. The copy's device believes nothing of it: it checks the asker,
          the holder's silence, the copy and the signatures by its own verified log
log       the copy's log goes on with every entry that either device read, each under the log's own rules, and then
          takes the signatures as from any holder. A log short of what the signer read, or another one, refuses, and
          the copy stays what it was
ready     nobody is signed out before the copy could go on (owner decision 1654). The copy's device makes every check
          first, and answers that it is ready. It writes nothing for that
servers   api has which device holds the storage of a network whose own device does. The Owner's device ends the lost
          one's sign-in there, and the same call names the device that goes on (POST /network/remove-client,
          `storage_to`). api writes both in one transaction, or neither: while another standing device has the storage
          than the one removed, nothing is removed, the refusal names that one, and the copy stays a copy. So two copies
          that reach neither each other nor a third can't both do it, and one Owner's device that alone can't reach a
          healthy holder has to be answered by the others first (where). Where the new holder is itself removed, the
          next goes on in its place
moves     api hears of every other change of the holder too (owner decision 1661), or a copy that was off during a move
          could go on in the place of the device from before. An Owner's device signs who has the storage, under a
          purpose of its own, so that it is no statement of the log (POST /sidecar/storage-holder). Nobody is signed
          out. Before the log names another device, api has the one with the storage. Before that one's log stops for
          the new one, api has the new one, and while api doesn't answer the move waits and the old holder goes on. An
          enclave's start is told before its disk can open, with its enclave's tag, so that a later start goes on from
          it. A move home from our servers is written as they let go of the storage. A move that is given back or
          called off names the holder that stays. The storage may come back to a device that had it before: the newest
          word counts. A caller that names another device before it than api has is refused with that one's name,
          and saying the same again changes nothing. Where the device that api was told of is removed before it had
          the storage, the device that signs the removal says once more which one has it
unknown   api may refuse by a device that the asking device's log doesn't name: the copy, or the export of a restore,
          is from before that device joined. The person is asked a second question then: which device that is, by its
          name or the beginning of its id, and since when, and whether they still have it. The one who has lost it, or
          doesn't know it, has it signed out for good: their word signs its removal by the id in the refusal, and what
          was refused is sent again. Only an Owner's own device, with the computer's unlock or the presence key as for
          the first yes, and never an agent, never by itself. What was saved only on that device stays there. A
          restore of an export doesn't ask where api says that all of that device's clients are gone, since its person
          was told to remove it and did. Nothing else takes such a device for removed: the clients of one that rests
          end after 30 days. An enclave's start that is refused so has the same question. A device that the log names
          is removed in the list of devices, as any other. A restore asks about a device that its export names too,
          since its storage is newer than the export then. The holder of an export is the device that its log names, or
          the one it named last where that was removed since. The restore first ends that one's sign-in at api, with
          the restored device as the one that goes on, and only once api took it those of the export's other devices:
          while api names another holder, nobody is signed out before the person's answer
authkey   a device that signed in with an auth key (`ur login`) may sign nobody out. Where it asks with `storage_to`, and
          another standing device of its own network has the storage and an active client, api's refusal names that
          device's id and nothing else, and writes nothing. The question is the same then. After a yes the asking
          device says where the person removes that one, at ur.io, and that the same step then goes again. Once its
          clients are gone api names it no more
where     before that, the asking device asks every standing device of the network's members where the storage is, 64 at
          a time. One that answers for the holder, or names another new one, ends it. A device that lists the log and
          doesn't answer may have taken it over: the page says "no answer yet", and nobody is signed out
alone     of two copies that two Owners press at the same moment one goes on. A device that lists the log, serves it
          and is named by it has taken it over: the asking device looks before its person signs, the copy's device
          before its log takes anything. Then the copy's device asks each other device that keeps one: the one that
          asked before goes first, else the smaller id; it asks once more after its own record says that it goes on,
          and there the smaller id goes first
refusal   takes away what the taking over wrote into the copy's log, newest entry first
after     the copy's directory becomes that device's store. Each other device that finds the holder silent and the same
          log there, holding all that it read, goes over by itself. For up to 30 days every device sends what it has
          past the copy. After all did, or after a day, an Owner's device signs what is still short as all there is,
          for the repositories it administers. Until every device did and that is signed, or the 30 days are over, no
          deletion of old versions that had its window runs there, also after a restart: its cancel may be in what is
          still to come
left      a device that couldn't bring all it holds hasn't brought its part. It keeps what is left by repository, names
          those to its person, and tries again, first after a minute and then every 6 h at the latest. No device signs a
          repository as all there is while another holds more of it that a try may bring. What no try brings, since the
          device's own copy lacks it or the storage went on with other changes in its place, is told, and nobody waits
          for it. What was deleted for good in the storage doesn't come back that way (re-seed, above)
lost      the lost device is removed from the network, so that it can't serve its old store. Where that needs a key the
          page keeps "Remove <device>" until it is done. Nothing here deletes any of the network's content
back      the lost device that comes back finds itself signed out. Its page of the storage says so, and that what was
          saved only there is still on it, and it can export it (owner decision 1655). The same holds for a device that the
          network's log removed while it held the storage. That page and its export are all such a device has of the
          network: every other page stays closed, and the page itself opens for the same person's sign-in alone, so with
          nobody signed in there is no way to it. A device that the log it reads removed comes back into the network by its
          sign-out, which deletes that storage after the person's yes, whoever else used it, and then as a new device. One
          whose own log can't say it, as once another device went on with its storage, has that sign-out too, once our
          servers refused its sign-in with `sidecar_revoked` (owner decision 1683). Their word opens the question and
          nothing else: it deletes nothing and stands for no yes, and an error or no answer doesn't count as it. The
          question names whoever the storage's log still does, whose files go too if they are only here, and offers the
          export. Where only our servers say that the device was removed it says that this is their word and that the
          device's own records don't have it, since they may be wrong. A page without these sentences says that others use
          the storage, and deletes nothing
further   a device that read more of the log than the one that goes on with it stays with what it has: it would have to
          forget what it knows to be so. Its page says that, and that signing out and in takes it over
gap       a copy or an export that lacks what the disk didn't give is never said to be whole: a copy like that is
          "partial", its row, the question, an export's end and an import's check say how much is missing and of which
          repositories (owner decision 1656)
```

**A move whose mover is lost** (D-EVS-83; the owner, 2026-12-25; not built). The device that moves a store can be lost in the middle. Another Owner's device then finishes the move, or takes the old store into use again, after a wait and on that Owner's own confirmation there:

```text
moves     the two rules above, whose mover is the device the store goes to: a move down, and a store's move to another
          device or back into one device's island. The old store outlives the mover there. In a move up or a merge the
          mover holds the old store, so its loss is a lost holder's (D-EVS-81). Once the destination has the log, an
          Owner's device ends the move there after the same wait and by the same confirmation (step end): the
          destination goes on with what has arrived, a repo still arriving comes from devices' mirrors and caches,
          and a merge's hidden copy is freed
claim     the mover signs a StoreMove with the cut of the config repo: step claim, the network, the store's Genesis
          hash, the move's id, the source, the destination. The store that is not the mover's, the old one in the two
          rules above, keeps it beside the config repo's repo/ with the time it came, and gives it with each moving or
          moved answer. Today a store keeps the move's id and the time of the cut, and no device's name
alive     while its daemon or app runs, in a paused or waiting move too, the mover signs the claim again each
          Migrate.MoverSignInterval, 1 h, under a count that only rises. The store keeps the newest, with its time
log       the store that goes on writes the statement it goes on under as an entry of the log before any of its own. So
          every later device reads there which device took the store on, that an Owner's standing device signed it,
          from which tip, when, and by its hash the statement it ended. The silence before it nobody signs: that is
          the old store's word
who       another device of an Owner, consented, not read_only and not suspended by the log at its stop (the driver
          row). On a person's own network, which has one Owner, that is any other device of theirs. Where several
          Owners stand, as in a network that was a Team, it is any Owner's, the mover's own person's included. Never
          an Admin's. It has to be able to hold what it takes: a network's store an Owner's own daemon, while a phone
          or an app's host can bring a move down home as its island, the lost device's designation ending with it and
          the others leaving as at a removal (its left row)
alone     a person whose only device was the mover signs in on a new one, with the 12 words. The old store judges the
          recovery's statement by the log at its stop and runs its 72 h and its veto (§7.9) beside the wait. The
          statement and the take are then the first entries of the log that goes on
wait      Migrate.TakeoverWait, 72 h, a setting of the store that keeps the claim, which tells devices the time it
          ends. It counts from the mover's last sign of life there, a claim signed again or any call under the move's
          id, and each sign starts it anew. Only time in which that store answered counts, kept over its restarts, so
          neither a NAS that was off nor a clock set forward shortens it. The device that asks also looks for the
          mover in the listeners list and dials it, and asks nobody to confirm while it finds it: that mover is
          resumed instead (ST12). Nothing shortens the wait, since no store can tell a person who knows from a thief
72 h      a computer shut on Friday evening is back by Monday, and a recovery takes as long (§7.9). Meanwhile what the
          old store holds is read as before and changes wait in their queues. Both graces, 30 and 90 days, hold it
confirm   on the device that will hold the store, by the person at it: `ur storage migrate --take-over` or `--return`
          on /dev/tty, or the app's screen, never over MCP, for an agent or by a driver elsewhere. The review names
          the lost device and when it was last heard, the store's new place, the repos another device has to move, and
          that changes which only the lost device holds stay with it. One presence check covers it, and a device with
          a presence key countersigns (§7.9's presence row then covers a take and a return)
take      the device signs a StoreMove, step take: a new move's id, itself as the destination, and the SHA-256 of the
          newest statement. The store checks the signer, the wait and that hash, and puts it in that one's place by
          one If-Match, which signs of life take too. So of two devices that confirm at once one goes on, the other
          answered with the statement that stands, and a sign that came first refuses both. From then on the old
          store refuses each call under the ended id, 409 MOVE_TAKEN with the take, and api answers a release or a
          hand-back of the log for that statement's signer alone. In the log a take also designates its signer the
          store indexer, where the store is a network's, in the lost device's place. A take is a claim in its turn,
          signed hourly, and its own mover's loss goes the same way
over      the new mover uses no record of the lost one's, for only that device vouches for it. It lists the repos from
          the log and holds them against its own room, asks the clashes again, copies every repo again from the old
          store, its key objects included, and checks each object as any move does. Keys nobody hands it: it reads
          what its own admission opens. For a repo the lost mover had cut the take stands for admin on the old
          store's migration routes, which give sealed bytes alone, as an export gives any Owner's device; one not cut
          asks admin as ever. Before it appends it takes the entries past the stop that devices retain, by site
          loss's local row (§7.9), asking those online for Migrate.TakeoverEntriesWait, 10 min, in which each has
          looked at the listeners list once. Then come the take and the statements that waited with their signers
kept      for this a move of the two rules above frees nothing at the old store before it is over: a repo stays moved,
          answers as it does now and keeps its objects until the mover's clients have switched, and a take turns it
          back to moving. One in which the new store takes an ERASE is freed at once, since no erasure waits for a
          move. What was freed comes by D-EVS-81, and what no device holds is lost
queue     a change that waited since the cut goes to the store that goes on (11.11). A device that had gone over to
          the lost mover's store puts back what it wrote there and the new store lacks, from its cache, by the same
          queue and its version checks. Its pins on entries the log does not have end at the take, once and with no
          alarm, where the old store gives it a take that ends the very statement it had followed; any other lower
          head stays a rollback (§6.4)
return    the destination is lost with its mover here, so the same confirmation may choose the old store instead: a
          StoreMove, step return, after the same wait and with the same check, for it ends the same device's part and
          leaves the same things behind. Any Owner's device signs it, a phone too, since the old holder has the
          store. The old holder's log goes on past its stop with the entries devices retain and the return, which
          designates that holder again, and its repos are active again. The hosted store opens so only while the plan
          names it, by a hand-back (the move down's again row) that carries the return; else the choice says that a
          plan brings it back. Where the old store is gone too there is nothing to wait for: D-EVS-81 alone
grace     hosted copies whose claim stands are deleted no sooner than TakeoverGraceTime, 7 days, after its wait's end,
          once a grace, so a mover lost on the last day costs no data
back      a mover that comes back before a take signs again, and the wait starts anew. After one it learns of it from
          the old store, or from the store the listeners list shows, and ends its part: its store takes no entry or
          write, stops listening and is never taken up again, and it uses the store that stands as any device does.
          What waited in its queue goes there. What only its store holds, pushes, entries and messages, is kept,
          listed and exported as a left device's (`ur storage left`), and goes only at its person's word
gain      an Admin gains nothing, as the old store and every reader refuse a StoreMove no Owner's device signed. A
          stolen device of an Owner can become the holder, which §2.10 bounds, and while the log runs it could name a
          store indexer with no wait at all: the wait is for a mover that sleeps. Its removal at api ends its calls
          to the old store at once (§7.10), and the signed one is among the first entries of an honest taker's log.
          An old store that lies about the silence can end a live mover's part, never take the store: that needs an
          Owner's signature
```

A StoreMove is a `Signed` like any statement, Ed25519 and ML-DSA-65 both verified (owner decision 821), so nothing here rests on a classical signature alone. Its number, its fields, the code's number and the kept object's row in §2.8 land with the code.

**Upgrade, downgrade and the hosted deletion** (D-EVS-80):

```text
upgrade   on moving to a hosted plan the hosted store becomes current. Until the first migration seeds it api takes
          no base 1 for the network, its Genesis coming with that migration, and devices keep using their local
          stores; the first migration, of the network store or, with none, of the first island the wizard moves, is a
          whole move: api verifies the migrated log from its Genesis, adopts it (POST /network/config/adopt, §7.9's
          upgrade row) and becomes its writer, and gates enforce its projection from then on (§8.9); every other
          local store shows the bar until it moves as a merge, its clashes with the hosted config asked one at a
          time; a local store's devices keep using it until its move completes, then switch to hosted. An island
          offers that whole move only while the listeners list names no network store. Once api holds another store's
          log, a device with an island joins the hosted store as §7.9's join row has it join a network store: it reads
          the log over GET /network/config/projection as a new device does, api's word counting as a listing's, the
          person compares the safety number over that Genesis unless the island admits its owner device paired, a
          device of the hosted log admits it, and the island's repos are then recorded as the merge and the hosted
          store is in use. A merge that waits, no repo of it part done, follows its destination where that store
          moves whole. Our servers take another log's repo under its device's merge entry alone (§20's second
          device), so the merge of a device whose Owner agreed to it becomes a later device's there, joined or not
          yet moved alike: it asks for the yes on that device, which names it in the log, waits for the devices
          named before it, and the island stays open beside the hosted store until then. Where the storage goes
          home before anything was entered, the merge waits for the store at home again, and the move home takes the
          device's name off the log, or the storage could go to no other place and that device couldn't be removed.
          So it does with the first device, which only cleans up by then, but not where our servers never held one of
          the network's folders: it may be on that device alone, whose name then stays. A device that still uses the
          store the storage had gone up from goes over to its new place once our servers say that a repo went on to a
          device. The first device does so when all it had has come there, and ends its cleaning up from its new place
credits   on a tier change, offer the move to a local store. Hosted copies on credits stay charged and reserved.
          Only compute suspension starts their deletion clock. Apply §20.7's warnings and checks and keep config,
          its keys, the signed hosted log and head, and the tier. Neither of the following graces applies.
local Pro only for uncharged copies, the first pass seeing local Pro, hosted bytes and a hosted log starts
          the 90-day plan-change grace (QD-1933). Preserve its start through renewal and late warnings. A later
          fall to Community starts its own market window (§20.7).
downgrade only in the uncharged market grace on a fall to Community, the store turns read-only, payload pushes
          and uploads refused through §20.7's over-limit list whatever enforce_sidecar_limits says, but for a lapse's
          mail (below), while reads, erasures and maintenance pass, and api stops writing the log; through the grace,
          30 days after a chosen downgrade and 90 after a lapse, the wizard on an Owner's device moves the store down
          whole, the mail repos first (§15.4), to the network store, at the store indexer the hosted log designates,
          which every device names as the store's holder from the plan's end on, or, with no store indexer, to one
          chosen device's island, first offering to designate one, since without it every other device holds an
          island of its own; the
          destination's holder first takes api's log through its tip, verifies it from its Genesis and continues it
          unbroken, before any other write (§7.9's downgrade row); until a destination is named, devices queue their
          writes (11.11); a lapse's grace still accepts mail deposits into the hosted mail repos until they move, mail
          only, up to the storage limit the network had while paying, past which mail waits on senders' retries as at
          any full mailbox (owner decision 816's answers 14 and 22; §20.7's D-QUOTA-19), segment uploads into mail
          repos passing within the lapse's room, since an upload names only a push id, a non-deposit push refused
          at step 5c and GC taking the orphaned segments (QD-1548), so a lapsed card loses no
          mail and paying restores everything with the mail already there, while a chosen downgrade's accepts none
          (§15.4's D-MAIL-20); warnings go to the owner's, or a lapsed Team's Owners' and Billing admins', sign-in
          addresses and to Owners' devices 7 days and 1 day before a chosen downgrade's end, and 30, 7 and 1 days
          before a lapse's (§20.7); a site loss keeps the grace running, its hosted copies re-seeded from the person's
          devices (moves, above; owner decision 816's answer 21)
restore   paying or upgrading at any point in either grace restores everything: the hosted store is current again and
          writable and its deletion is cancelled; where a holder has continued the log, it hands it back whole first,
          stopping at its tip, through the adopt route (POST /network/config/adopt), api verifying the entries past
          its own tip and appending from tip+1, and gates enforcing again (§7.9's upgrade and downgrade rows,
          D-TEAM-36; §20.7; owner decision 816's answer 20), and the repos already moved down show the bar as local
          content outside the current store, moving back up through the wizard by 11.12's same-id rule, the place
          route turning a hosted repo's moved tombstone back to arriving by If-Match and the whole history copying
          (QD-1559); §20 owns the
          grace's details (owner decision 816)
delete    at the end of an uncharged grace, after the warnings and rechecks in §20.7, taskworker deletes
          the remaining hosted objects covered by that grace, each repo by 11.12's
          shred phases with no restore window, at P0 as any shred, §19.4 starting one network at a time on each
          metadata cluster, then the network's gkm objects, proj/ and projrows/, as a network's deletion deletes its
          evs data (§19, §20); a preservation hold stops it at phase 4 as it stops any shred and keeps what it covers
          silently, as it keeps a held network's deletions (§21.9; owner decision 526); a repo already moved was
          freed when its destination verified it, so only unmoved content waits for the day
```

**Export and import** (D-EVS-79). `ur storage export <dir>`, or the storage screen's export, writes a store to a folder or disk: its objects as they are, content and names sealed by their writers, at their keys under `<dir>/ur-store-<network_id>-<export_id>/`, then a manifest, an `EvsStoreManifest` {format 1, network_id, the Genesis's SHA-256, export id, time, the log's tip (n, A_n), the repo list, per repo its id, kind and each ref's (version, C_v), and the SHA-256 and count of a separately written object list, one line per object, its key, size and SHA-256, sorted by key, which the importer streams and hashes (QD-1553)}: the folder holds `objects`, that list, one text line an object, `<key> <size> <sha256>\n`, the size in decimal and the hash in lowercase hex, sorted by the key's bytes, each key once, an index entry that has a state (evs-11: carried, fresh or removed while its head lists path-epoch sources) with that state after its hash, so an export taken while a removal's path epoch still moves restores whole and no removed path reads again from a source epoch, and `manifest` at its top beside the objects at their keys, the manifest's repos and each repo's refs going by id ascending (QD-1714); the manifest the exporting device signs (§6 Signed, purpose `store-export`) and whose format 1 freezes with evs's format 1 at M2 (D-PHASE-7). It reads every ref's head at its start and copies the history up to them, so the export is one consistent snapshot, and it resumes after a kill from the objects already written, a device its own unfinished export alone, since another's in the same folder may be running still; an export's own directory takes no other, whose files an import of the first would refuse as added to it; a device whose store another holds exports by reading the store through its holder, by the store routes (11.20). An object that the store's own disk doesn't give any more, its header or its bytes, is left out by name and the rest goes on (decision 1656); what pidx/ says of a container that is left out goes with it, the manifest names and counts all of them, and whoever exports is told how many of what and in which repository. Only the network's log ends an export that doesn't read it. It adds no seal of its own: whoever holds it sees what 11.5 says a hosted server sees, and opens nothing without a device holding the keys or the member's recovery code, whose RecoveryWraps travel in it, so with every device lost a new one recovers the keys by that code (§10.8) and then imports. URnetwork makes no automatic backups of its own, a phone's OS backup aside (the backup row); scheduled backups are [Later](DESIGN-DEFER.md#evs-scheduled-local-backups). `ur storage import <dir>`, dir the folder that holds the export, the newest where it holds several, or the export's own directory under whatever name, checks the manifest's signature, which may be that of a device its log removed, and every object's SHA-256, refusing before any write an export with a missing object, a mismatched hash or another network's id, then brings its store back: restored beside the store in use, as a new device's own (the paragraph on a new device below) or as what a merge into the network's store takes from (the paragraph after it). An export of the very log the device uses is checked and brought back nowhere, and the hosted store takes none. An import never changes the export it reads. An export keeps the keys an erasure after it destroyed, so at its import every device re-applies each ERASE it holds that the export predates (11.12's residual row), and the storage screen says that an export is a copy outside erasure's reach.

**Take everything out (owner decision 1497; in the core, `ur`, the apps and ur.io, and in no release, 2026-12-27).** A copy that ordinary programs open, beside the sealed export and something else than it: nothing brings it back. Every app, ur.io and `ur takeout <folder>` make it, on every plan, on storage of any kind, and while a network can only be read.
- *What is in it.* A folder for each part, with a README, and an index of every file. Files have their names and times. A git repository is one bundle, which `git clone` takes, with its large files beside it. Mail is one `.eml` a message, by address and folder, with a table of notes and categories. This device's drafts are there too, with their files and the addresses as they were typed. A session is there twice: to read, and whole as JSON lines, with what its tools were given and answered, which every other export of a session has as a hash alone (owner decision 1502). Programs are the files that Import takes. Notes and the settings that a person chose are text.
- *What isn't,* which the index says with the number, and by name where the person may know it: older versions of files, folders this device can't open, calendars, which are only linked, passkeys, branches that single devices keep, groups that the person isn't in, and keys and passwords that were taken out of a program. No copy has the keys of a device, an agent's own storage or the drafts of other devices: the README always says so.
- *Whole, or it says what is missing.* A copy ends as done only after a last look at everything. Whatever couldn't be read, a whole part, a folder or a single file, is named with its size, first in the README and on the page. A part that is only closed for the moment is waited for. What was copied of something that can't be read any more stays, and the README says how much of it couldn't be compared.
- *Whose.* What this person may read here, by the reads that show it to them. In a Team its shared folders and repositories go into an Owner's copy, where that Owner can open them; the copy names those that no Owner can. A member's copy has what they made for themselves, and what they made for the Team and no Owner can open. It names the Team's others. What others keep to themselves is only counted. What is the Team's is read from its directory (§16), which the device brings up to date first; while it can't, the copy says that it doesn't know the Team's folders. A group's inbox goes to whoever may read it (§15).
- *Saved logins* only where the person turns them on: names, passwords, one-time code keys and notes as CSV, plain, after the device's unlock. The page warns of it.
- *Who may start it.* The person, by this device's unlock or, at ur.io, by their key in the key origin's own sheet, each time a copy begins or goes on. A computer that can't ask takes a typed word and gives no logins (owner decision 1500). An agent, a program and a tool are refused, also what was counted and where the copy is.
- *Going on.* It stops at a full disk, a lock, a cancel or the process's end, and goes on in the same folder, later too, for the same member. It then compares first: what was removed, erased or taken from this person meanwhile leaves the copy. Something erased while it runs isn't in it, also where people go on working and the copy ends with files that have changed since: whatever lists many things, as the tables of logins and messages do, is written once more at the end. A program's file is made anew when a session of its history has lost text. ZIP files that a browser handed out can't be taken back: what changed goes into another one, and the README says so.
- *Phones and ur.io* get ZIP files, each whole in itself, since they can't write a folder of loose files.
- *It changes nothing* in the network, but for the note in the person's own record that a copy was made, which waits where it can't be filed (owner decision 1501).

**Bringing an export back (owner decision 1593; in the core, the apps and `ur`, and in no release, 2026-12-27).** An export comes back into empty storage, for somebody who lost their only device (`ur storage restore`, below), and into a storage in use (`ur storage import`, below). It stays a copy that the person makes and keeps: no screen, page or sentence calls it a backup that runs by itself.

**When a person's only device is lost (owner decisions 1158, 1162; built, in no released app, 2026-12-26).** On the free plan they go on with an export and their 12 recovery words, and the words are part of bringing the export back.
- *The words are checked* against the recovery binding in the export's own log. The restore then adds the statement they sign to that log.
- *This device alone at first.* An old export makes devices members again that were removed after it was written. So the restored store serves no other device and no peer until its log holds the entry that removes all other devices.
- *72 hours.* The device that came in by the words reads and writes only after §7.9's 72 hours: until it is admitted its keys stay closed (owner decision 367). So the words are asked for twice, before the wait and after it.
- *Before the person confirms,* the page shows the export's date, the devices in it and when the device will be able to read and write. The restore refuses an export of a network with other members, and one older than the words.
- *Mail in between may be lost.* Nothing receives it during the wait, and senders give up after 14 hours to 5 days.
- *Without an export the data is gone,* and the app says so before it can happen.
- *Where.* Every app and `ur` can bring an export back with the words, not ur.io alone (owner decision 1271; a condition of the first release; in the core and the sdk, their tests not run yet, 2026-12-25).
- *The person goes first* (written, not joined yet, its tests not run, 2026-12-25). In a desktop app that runs the services in its own process, a device that the app paired starts its own storage only when the person presses the button on the set-up page, as on a phone and a Mac. Otherwise it would start by itself, and no empty storage would be left to restore into. `ur`'s own daemon still starts by itself, and `ur storage restore <dir>` holds the new storage back when it signs in.
- *Leaving the page* (written, not joined yet, its tests not run, 2026-12-25). A restore that has begun goes on when the page closes, except on ur.io, where the picked files go with the page. Before it begins, Stop hides the page and keeps the checked export, and Close lets go of the export's files. "Give up" removes only what the unfinished restore wrote, which it knows by a mark written before the first byte, and it asks once more, with the size.
- *A device that comes after* (written, not joined yet, its tests not run, 2026-12-25). Somebody may lose the keychain of the device that restored, or sign it out and in again. The new device then finds the restored storage in its place, and joins it instead of taking an empty place. It takes that storage over with the same 12 words. Other words count as a try and change nothing. A restore that stopped halfway goes on under the new device, with the same words and the same export.
- *The clock.* The 72 hours end at a tick that the store's holder makes (D-TEAM-34). No code makes these ticks yet.

**When somebody deletes their account (owner decision 1167; built in the server, not joined yet, 2026-12-24).** Before that every app says what is lost. With hosted storage it is the mail, saved logins, sessions and files on URnetwork, deleted for good. With local storage it says what goes and what stays on the person's own devices. Every app says so in this release (owner decision 1307).
- *When.* The account's deletion queues its hosted storage's in the same transaction (§19.4's `network.deleted_storage`). That starts 20 minutes later, when the last token a device could still show has run out. There is no restore window and no way back.
- *In which order.* Each repo goes by 11.12's shred phases, so its keys go first. The authorization log and the devices' gkm objects follow. A log that doesn't read whole names no repo to trust: the job then deletes nothing by it and tries again.
- *Under a preservation hold* the keys go on the same day, and the person sees nothing different. The hold keeps only the ciphertext, and the log and the devices' objects, until it ends (owner decisions 133, 184).
- *Accounts deleted before this existed.* The operator first counts them, which changes nothing, and then deletes their storage by naming the exact number. Their devices' gkm objects stay, since the rows that named those devices are gone: public keys and sealed pointers, no content.
- *On the person's devices (owner decisions 1170, 1172; §5.6; built, in no released app, 2026-12-26).* The device where the account was deleted erases that network's data and keys too, only once the server has confirmed the deletion. Its other networks stay. The person's other devices erase nothing by themselves: they say that the account is gone, and offer “Erase from this device”. No export is offered at this point, since an exported copy is sealed and its keys go with the account. The page says so before: “Save what you want to keep first. An exported copy stays encrypted, and nothing can open it once the account is gone.”
- *When an Owner deletes a Team (owner decision 1181; built, in no released app, 2026-12-26)*, the device where they confirmed it erases that Team's data and keys, also only once the server has confirmed the deletion. Every other member's device erases nothing by itself. It shows “Your team was deleted” and offers “Erase from this device”.
- *Every erasure on a device* goes through the core's `Logout`, `forgetNetwork` or `EraseDeletedNetwork` (§5.6). Before they remove anything they write to `workspaces.json` that the person erased this network here. So a start after a kill finishes the work, and the agents' folders there go with what isn't saved in them (owner decision 1177; DESIGN-COMPUTE.md §7.5).

**A lost holder** (D-EVS-81). A holder lost with its disk is a site loss for its store, recovered from the newest whole copy of it: a full copy (11.13), an export, or, for a phone's island, the phone's OS backup, which restoring the phone brings back with it, readable once its keys return (the backup row). For a network store an Owner's device names a new holder in the wizard, another always-on indexer or one device, itself included, whose island the copy becomes as at a store indexer's removal (the move row), which takes that copy whole; an island's phone takes its own back. The holder then takes the log's later entries from devices' retained runs (§7.9's site-loss and restore rows) and each device's mirror and cache past the copy through 11.13's re-seed row, in §19.10's order, answering both as api and evs do there, and where the new holder is an indexer an Owner's device then files its IndexerSet with store. What no export, OS backup, mirror or cache holds is lost, as the storage screen says (R-EVS-33).

**An export restored beside an island** (D-EVS-79, D-EVS-81; since 2026-12-28 no way that a person can take). The core can restore another log's export beside the device's own island and take it into use with the 12 words. It doesn't ask our servers which device has the storage by now, so no app, no command, no daemon method and no method of the sdk does it. A device with no storage restores an export with `ur storage restore` or the page “Restore from an export” (above), which ask. One with storage in use brings the files back into it (below), by these rows without the switch. Only tests call the whole of it (`storageRestoreExport`):

```
who       a device whose clients use an island of its own and whose own log is another than the export's. An export of
          the log the device uses is a copy of the store in use and is refused, checked whole; so is any export on a
          device that uses the hosted store. One that uses the network's store, its own or another device's, brings the
          export into that store instead (below). Restoring a network's store in its own place while one of its
          devices lives is not built
import    the export checked whole, held to its own Genesis, then restored whole into store/<network_id>-<g8>/ of
          5.9's store directory, g8 the first 8 hex characters of its Genesis's SHA-256. storage.state names the
          restore before the first object, so a kill leaves the island in use and the next import of the same export
          goes on. One restore stands at a time; nothing is renamed later
waiting   the restored store opens beside the island, for this device alone, in process: no pairing, no evs/store, no
          driver's route. Nothing in it is read or used, and the storage status says what it waits for: words
words     RecoverWithCode (§10.8) goes to that store and to no other while it stands: its log must bind the code, and
          the code's statement admits this device there. The statement also ends the restore's wait for other devices'
          later entries (the re-seed row): a person who still has a device admitted there signs in with it instead
window    Recovery's window holds as at any other store: 72 h in a personal network (§7.9), counted from the
          statement's landing on this device's own clock and ended by the store's own ticks. A person who sets their
          own device's clock forward ends it early, which admits only the device that already holds the words and the
          export
switch    once that log admits the device, the restored store becomes the store in use by one write of storage.state,
          as a join's does, at the same directory. The device's own island stays, and its repos move into the restored
          store by the merge a join proposes, where keep both names the export's copy by the export's date (11.12)
anchor    the next RecoverWithCode checks the store's Genesis against the words' genesis_sig before the device seals
          anything. A failure, an export another made up, stops the Sidecar with the fork alarm, and signing out is
          what remains
give up   until the switch, `ur storage import --give-up` (storage.import) deletes the restored copy, its files
          first and storage.state's row last, with the words' unfinished statement. The export is never touched
```

**Bringing files back into the storage in use** (owner decision 1593; DESIGN-UI ST16). `ur storage import <folder>`, or the page "Bring files back", checks an export or a takeout whole, compares it with the storage in use and lists what is missing, what differs, what was deleted for good since, and what is there already. The person ticks what comes back; what was deleted for good is never ticked by itself. Nothing in the storage is overwritten.

- *An export of this storage:* missing and differing files come into a repository of their own, named by the export's date.
- *An export of another storage:* its 12 words, the wait of 72 hours and the device's own admission there, as the block below says, and then only the chosen repositories move in.
- *A takeout:* files, bundles, mail and logins, all marked as from outside. The sessions' record, secrets, addresses, settings and a takeout's group mail stay out and are listed.
- A repository that somebody new could read stays out, with that reason. The checked copy is deleted from the device once everything chosen came in, or when the person lets go of it. The person's own folder is never changed.

**An export of another storage** (D-EVS-79, D-EVS-81). A device whose clients use the network's store, its own or another device's, has a log and repos its other devices share, so an old store does not take that one's place: `ur storage import <dir>`, or the page “Bring files back”, restores it beside, the 12 words open it, and what the person chooses of it moves into the store in use:

```
import    as above, into a directory of its own. Refused while another move of this device's is not done, since one held
          store at a time is a move's source, and for a store this device already keeps or moves from. The hosted store
          takes no store of another log, whose repos' release api has no route to verify
words     typed while the imported store waits for them, they go to its log alone: the statement, the 72 h window and
          the ticks are those above, and the recovery's record is the imported store's own, beside its keys. The store
          in use, its log and this device's standing there never change, and no act there waits. A device the
          imported log admits already, as one that used that store before, files nothing: the words are held to the
          member's binding there and to its genesis_sig (the anchor row), under the config key the device's own
          keychain still has, and the store then opens with that keychain's keys. An export another made up can name
          the device and the words' hash, never sign its Genesis. Once they are held to both, the words end the
          restore's wait for other devices' later entries here too, since the device's own admin rows come next
open      once the imported log admits this device, the storage status says words again. Typed again, they take that
          log's config key from the member's recovery wrap, check its Genesis against the words' genesis_sig before any
          key is kept (the anchor row), and then take each repo's key by its wrap. A failure stops this import for good
          and raises no alarm of the network's, whose log is not the one that failed; giving it up is what remains
admin     the device names itself, in the imported log alone, an admin of each repo that log lets it (§7.9), as a move
          asks of its driver. A repo of another member's stays that member's, and the wizard says so
move      the import is recorded as a move from the restored store, its reason `import`, which the person starts and
          answers as any (11.12): keep both names the copy that comes in by the export's date. From then on the store
          is that move's source and waits for no words
give up   until the move is recorded, as above, with the keys and the recovery's record the words left. From the
          move's record on it is refused, storage.state's own row still to follow or not: the store is that move's
          source
```

**The storage wire** (owner decision 816; D-EVS-79). What a Community store's holder and the network's devices exchange, and what a store keeps beside its objects or an export beside its copies, is `sidecar/protocol/storage.proto`. Only devices and a holder's keyless storage service, on the person's own device or in the person's own cloud account, read it, so no server reads a field of it: a local store's status route is its own, an export is the person's files, the migrate/ record lives in a held store, and the stream header rides `evs/store` end to end (§9.9). Its numbers and names are the storage plan's (QD-1580), the manifest's shape QD-1553's and the rest the readings QD-1714 approved, and every one freezes with store format 1 at M2 (D-PHASE-7). It has no oneof and no map, so a value has one deterministic encoding; EVS-FORMAT.md's store chapter gives the fixed layouts beside it, §9.9's StoreOpen header and an export's object list. The migration routes' bodies, which the hosted services answer too, are evs.proto's, as 11.12's Migration rows write them.

```proto
// sidecar/protocol/storage.proto (owner decisions 816 and 817): read by devices and holders' storage services alone
message EvsStoreManifest {              // §6 Signed, purpose store-export, by the exporting device (SignedType 0x1406):
                                        // an export's manifest (above), written after its objects, whose signature,
                                        // network and list `ur storage import` checks before any write
  uint32 format = 1;                    // 1, which every later release still imports
  bytes network_id = 2;
  bytes genesis_sha256 = 3;             // SHA-256 of the store's Signed Genesis
  bytes export_id = 4;                  // 16 random bytes, which the export's folder names
  int64 time_ms = 5;                    // when the export read every ref's head, the one snapshot it copies up to
  AuthPin tip = 6;                      // the store's authorization log then: (n, A_n)
  repeated EvsStoreManifestRepo repos = 7; // every repo, by repo_id ascending
  bytes objects_sha256 = 8;             // SHA-256 of the folder's objects list, which the importer streams and hashes
  uint64 object_count = 9;              // the list's lines, one an object
  repeated string left_out_keys = 10;   // the keys of the objects that the store's disk didn't give, by key ascending: they
                                        // are in neither the folder nor the list. At most 2,000
  uint64 left_out_count = 11;           // how many they were; 0 for an export that has everything
}
message EvsStoreManifestRepo {          // one repo of an export
  bytes repo_id = 1;
  RepoKind kind = 2;
  repeated EvsStoreManifestRef refs = 3; // every ref's head the export copied up to, by ref_id ascending
}
message EvsStoreManifestRef {
  bytes ref_id = 1;
  uint64 version = 2;                   // v
  bytes chain = 3;                      // C_v
}

message EvsStoreStatus {                // GET /evs/v1/store/status (the status row, above), which any sidecar the store
                                        // admits may ask, so a device whose store another holds shows the holder's state
  uint64 store_byte_count = 1;          // its files' sizes, which the service sums as it writes and deletes and
                                        // recounts nightly
  uint64 cap_byte_count = 2;            // the holder's cap; 0: none, the store bounded by its disk alone
  uint64 disk_byte_count = 3;           // the size of the disk holding the store
  uint64 disk_free_byte_count = 4;      // its free bytes
  uint64 reserve_byte_count = 5;        // Storage.ReserveByteCount: below it free, the service refuses as at the cap
  repeated EvsStoreMigration migrations = 6; // each migration running with this store its source or destination
}
message EvsStoreMigration {             // one migration as a store's status shows it
  bytes migration_id = 1;               // 16 random bytes
  StorageMigrationState state = 2;
  uint64 byte_count = 3;                // what it moves, by its inventory
  uint64 moved_byte_count = 4;          // what has moved
}
enum StorageMigrationState {            // a migration's state, as §5.4's and §18's storage states name it
  STORAGE_MIGRATION_STATE_UNSPECIFIED = 0;
  STORAGE_MIGRATION_PENDING = 1;        // the bar: local content outside the current store, waiting to move
  STORAGE_MIGRATION_CLASH = 2;          // an answer to a clash awaited
  STORAGE_MIGRATION_RUNNING = 3;
  STORAGE_MIGRATION_PAUSED = 4;
  STORAGE_MIGRATION_DONE = 5;
  STORAGE_MIGRATION_FAILED = 6;
}

message StorageMigrateRecord {          // a running migration's record in its source store's migrate/ (the layout and
                                        // resume rows, above), which with the driver's sealed state, keeping the
                                        // destination and reason, resumes it after a kill
  bytes migration_id = 1;
  StorageMigrationState state = 2;
  repeated StorageMigrateRepo repos = 3; // every repo it moves or leaves, by repo_id ascending
}
message StorageMigrateRepo {            // one repo's place in its migration
  bytes repo_id = 1;
  StorageMigrateRepoPhase phase = 2;
  string cursor = 3;                    // the last object key the phase finished, in the list route's order; empty: none
}
enum StorageMigrateRepoPhase {          // one repo's step, each a barrier site (§22.8)
  STORAGE_MIGRATE_REPO_PHASE_UNSPECIFIED = 0;
  STORAGE_MIGRATE_REPO_INVENTORY = 1;   // listed and sized against the destination's room
  STORAGE_MIGRATE_REPO_COPY = 2;        // rounds copying its history while the source still takes pushes
  STORAGE_MIGRATE_REPO_CUT = 3;         // the source moving, its last versions copying
  STORAGE_MIGRATE_REPO_VERIFY = 4;      // the destination's objects compared with the source's list by SHA-256
  STORAGE_MIGRATE_REPO_FREE = 5;        // active at the destination, the source moved and freeing
  STORAGE_MIGRATE_REPO_DONE = 6;        // freed
  STORAGE_MIGRATE_REPO_SKIPPED = 7;     // left at its source and never freed: a clash skipped, or no room
  STORAGE_MIGRATE_REPO_FAILED = 8;      // a mismatch stopped it, naming the object, its source untouched
}

enum StoreOpenKind {                    // §9.9's StoreOpen header's kind: the header itself is a fixed layout, not
                                        // protobuf, version u8 (1) ‖ kind u8, and any other version or kind resets
                                        // the stream
  STORE_OPEN_KIND_UNSPECIFIED = 0;
  STORE_OPEN_HTTP = 1;                  // HTTP/1.1 requests and replies, kept alive, one at a time
  STORE_OPEN_HINTS = 2;                 // the holder's PushReset parts until complete, then its PushHints, each behind
                                        // a u32be length; the dialer writes nothing
}
```

### 11.14 The encrypted search index

**Mail index (QD-1701, QD-1702).** For both local and served search, a sign-in code or secret part of its link must not match, even when the snippet itself is withheld. Mask those values before indexing. The app’s `GetOneTimeCodes` and an authorized read remain separate. Neither permission to read a code nor a choice to withhold it changes what can match.

**Existing indexes (QD-2016).** Rebuild mailboxes and group inboxes through authorized indexing under `i2` with extractor 2 beside `i1`. Local and serving indexers require a trusted current root before choosing persisted candidates. Exclude earlier postings from hits, counts, coverage and snippets. With no such root report incomplete coverage. Scan only independently sanitized content already available to the reader where allowed. Preserve indexing consent, visibility, erasure, retention and unrelated repositories’ `i1` roots.

**Pattern candidates (CO-64 to CO-66, DESIGN-COMPUTE §32.4).** For `rg`, `grep` and regex search, test the pattern's tree of trigram AND and OR operations for each file over the union of all its chunks. Apply the same newest-version, masking and authorization rules as the index plan. Return candidate files only, with no ranking, confirmation or snippet. Where the pattern supplies no safe narrowing or the index lacks coverage, examine all eligible files. A host with the text confirms against the actual bytes.

Each indexed repo keeps an encrypted, versionless trigram index that devices download whole and search locally or, on an app host whose network designates a search indexer, ask it (remote search, below), so evs never sees a query (owner decisions 151-156, 175-178). Every committer updates it, and beside it a names partition that holds every path of the ref, binaries and folders included, each with its file id, which devices keep whole up to their cap, so a file is found by name without a walk (DESIGN-COMPUTE.md §39.5; CO-78). An indexer serving the repo for search is one whose `IndexerSet` names `search` at a scope covering the repo (network scope: repos other than members' owner-bound ones; member scope, or a personal network's network scope: that member's own; §7.9); it runs roll-ups, backfills and verification first (owner decisions 150, 157), but a network has none by default (owner decision 177), so each row's fallback below (the next capable writer, a desktop or the daemon, the first writer after expiry) is the default path, and a roll-up still needs a writer of the ref. This subsection owns its placement, format, upkeep, erasure and read path, remote search included; §5.9 holds the local cache (D-CORE-16), §18.4 each device's fetch policy, remote mode and targets, §16.10 and §18.5 the tools, and §15.7, §16.8 and §16.11 their documents' fields.

**Placement and settings.**

```text
in-ref    a file-mode ref whose documents change in place (a mailbox's or group inbox's ref, a general repo's or
          vault's file-mode refs) holds its own index under <root> = .ur-index/i1; a push that changes a document
          changes the index in the same statement, so one head CAS commits both (11.8)
companion git-mode refs hold no versionless file (11.7) and record-class streams take creates only (11.8), so each
          repo's are indexed on one shared file-mode ref, ur/index (<root> = i1), by companion pushes (commit path,
          below); a document's key names its ref, so one root serves every branch and stream of the repo
settings  <root>/settings, a versioned IndexSettings (files and format, below); a version counts only if one of
          the repo's admins (§8.8) signed it, else devices alarm and use the newest version an admin signed,
          however many versions or removals other writers wrote over it, only an admin's removal ending the
          settings; a read goes at most EvsSettings.HistoryVersionCount versions down (1,000), the next going on
          below them, and until one reaches an admin's version or the path's first the index is off and
          `ur evs index status` says settings_unread, a device never taking the defaults for it; an admin's
          version that doesn't read as settings is passed over, with index_malformed at each read; absent,
          the index is on, with 30-day windows; `ur evs index on|off|window <days>` writes every root's settings in
          a repo, and `ur evs index status|rebuild` reports coverage and sizes or rebuilds under the lock: a
          general repo's from the text at evs's head, a file-mode ref's own index or, for a git ref, ur/index
          whole with every branch; a mailbox's or group inbox's from its mail; a
          record log's and a directory's are their writers' own, and refuse, as do a repo with prefix rules
          (§8.8) and one with no ref the index covers
files     every other index file is versionless, versioning 2 (11.7), whatever the repo's versioning rules say
          (owner decision 159), and a repo lock does not refuse 2 (owner decision 168)
never     config, mailcfg and secret repos; .ur-index/ paths and index files; binaries' text, their names being
          in the names partition (DESIGN-COMPUTE.md §39.5); a mailbox's i/, r/, vault/, o/, forward, ra/, f/ and
          s/model (only m/ messages are mail documents); a vault's drafts/, an editor's unsaved text, encoded
          and rewritten every few seconds (DESIGN-COMPUTE.md §39.16); deposits before their ingest; an index covers only
          documents every reader of its ref can open, so a mailbox's never covers vault/
head      no single index head exists: the listing of <root> at a ref version is the index's state, each file's
          plaintext SHA-256 in its entry version (11.7's content_sha256), its buckets' and all's manifests naming
          their shards; one head file written by every committer would turn disjoint pushes into 409s
```

**Documents.**

```text
document  a text file; a mail message (§15.7's m/ files); a record entry, or a document §16.8 derives from entries
          (a run card); text past 1 MiB is one document per 1 MiB of the file, each with the next 256 B, so a
          query of up to 256 B across a boundary is found and an append to a large file re-indexes its last chunk;
          a term reaching further past a boundary, or terms ANDed across two chunks, are in no document, and
          SearchOracle evaluates each query per document, not per file
key       doc_key = HMAC-SHA256(K_ref, "UR evs 1.0 doc" || ref_id || u16be(len(name)) || name || u32be(chunk))[:16];
          name = the path's bytes, or a derived document's registered name (a run card run/ || run_id, a directory
          announcement a/ || announcement_id); K_ref from RK_1 (§10.5), so keys survive rotations and path epochs;
          a rename is a removal and a creation, the names partition carrying the file's id across it (names)
version   the path's entry version (11.7's versions: known before the commit, never restarting, overlays included);
          a run card's, the index_epoch its push names times 2^32 plus the stream version of its run's newest
          source entry (§16.10; owner decision 459), and a directory announcement's, the Announcement's; everywhere
          the newest version of a key wins, and a removal is a tombstone at its version, as is a version that drops
          a chunk, for that chunk's key; a ref DELETE is a ref tombstone at the ref version it commits at, above
          every version of the ref's documents before it and below every re-creation's (11.7's versions); no
          version of a path's key exceeds the effective ref version it commits at, which hosts with the text hold
          every entry to (the reads' coverage row; owner decision 669)
sniff     a file is text when its first 8,000 bytes hold no NUL and are valid UTF-8 but for a cut final sequence
          (git's rule), or it opens with a UTF-16 byte-order mark and is decoded; a chunk whose key set would encode
          past 512 KiB, which nearly every query would match, or that alone would not fit a shard by
          protocol/INDEX-FORMAT.md's D6, is skipped (caps, below); a version that turns binary or skipped is a
          tombstone at its version
fields    1 subject, 2 from, 3 to (to and cc), 4 title, 5 body; 6-15 registered per document class, each
          class's numbers and its uses of 4 and 5 where the class is written: §16.8's record entries and run
          cards and §16.11's directory documents; started, expires, private and tainted are the row's
          attributes, not fields; one posting set covers every field, and a field-scoped query is confirmed
          against the doc table row (at most 2 KiB, 256 B a field), which costs nothing for header fields
          (12.6-17.3% less index than per-field postings)
directory the team directory's derived documents (§16.11): one per announcement, from the card or repo file holding
          it, its version the Announcement's, and one per stream entry; a renewal keeps the version and writes no
          index entry, and an item dropped from its card after its end writes no tombstone, only a withdrawal
          or a revocation does (owner decision 181); the kind's window is 7 days by default (7-90; a window_days
          of 0, or no settings, means 7 there), and it refuses IndexSettings.off (owner decision 171, over owner
          decision 156's general rule, for this repo)
extract   extractor 1, every byte of which protocol/INDEX-FORMAT.md fixes and testdata/index/conformance/ pins; it
          calls no library parser, reads damaged input by rule and refuses none; mail: the message's own Subject,
          From, To and Cc values with RFC 2047 words decoded (fields 1, 2 and 3, To before Cc), and in field 5, in
          the message's order and joined by one space, each part's name and each text/plain and text/html part's
          text, MIME-decoded (RFC 2045, 2231), HTML with its tags, scripts and styles removed and its character
          references decoded; every alternative is read, an attachment gives its name alone, a message/rfc822 part
          is one, and multiparts are read 16 deep; never transport headers, attachment bytes or base64; files: the
          title is the first line holding a letter or a number, without its heading marks, at most 80 B; field 4 is
          the title, a space and the path, and field 5 the text; records: §16.8's mapping of an entry's sealed body;
          every chunk of a document carries its fields 1-4; the extractor's id is in every file header
          (DESIGN-DETAILS.md section 11)
own       extractor 1 defines its own base64, quoted-printable, HTML character-reference, header and whitespace
          rules, each a rule of the index format that protocol/INDEX-FORMAT.md writes out, with HTML's reference
          table in the repository (testdata/index/conformance/entities.json) and conformance vectors holding the
          index's extractor and SearchOracle to it, so no standard-library parser's behavior is part of the
          format and no Go release changes an index; a logical header line, and the joined values of one header
          name, are cut at HeaderMax (16,384 B), and a multipart delimiter line or a quoted-printable soft line
          break whose trailing blank run passes LineWindow (1,024 B) reads as text, so extraction runs in one
          pass in at most 150 KiB beyond the normalizer, whatever the message (11.15; owner decision 389)
charsets  extractor 1 decodes a MIME part, RFC 2047 word or RFC 2231 value through
          golang.org/x/text/encoding/htmlindex from the pinned module, a charset label read as bytes and the
          replacement encoding's labels passing as bytes (owner decision 389); no charset or an unknown label is
          read as UTF-8, and invalid bytes go to U+FFFD at normalization
html      extractor 1's own scanner on the decoded text, no parser library: <script> and <style> go with their
          content, up to the matching end tag, case-insensitive; comments, <!...> and <?...> go; a tag is <, then a
          letter or /, to the next > outside quotes; a tag in the block list (address, article, aside, blockquote,
          br, center, dd, details, dialog, dir, div, dl, dt, fieldset, figcaption, figure, footer, form, h1-h6,
          header, hgroup, hr, li, main, menu, nav, ol, p, pre, section, summary, table, tbody, td, tfoot, th,
          thead, tr, ul) becomes one space and any other tag nothing; then character references decode by the
          format's own rule and that table of names, so &lt; stays text (owner decision 389)
readings  (owner decision 389, each pinned by a vector in testdata/index/conformance/) a file's UTF-8 byte-order
          mark is dropped; names compare by ASCII case, and only ASCII whitespace is trimmed; an unterminated
          multipart's last part keeps its last line break; of two RFC 2231 pieces of one name, kind and section
          the first counts, and sections that join to nothing fall through to the extended piece, then the plain
          one; a section number is 1 to 9 digits; base64 decodes a last partial group, and inside an encoded word
          skips nothing; quoted-printable passes control bytes, has no line limit and keeps a line's trailing
          blanks, and a soft line break may hold blanks before its line end; a numeric character reference needs
          one digit, &#x; is text, a number past U+10FFFF is U+FFFD, and all 2,231 of HTML's names decode;
          SearchHit.correction is at most 256 B and SearchCoverage.chain at most 32 B; extractor 1 keeps its
          number; a part directly inside a multipart/digest with no Content-Type is message/rfc822 and not
          entered; the block list stays the 44 names above; format=flowed is not read
```

**Names** (DESIGN-COMPUTE.md §39.5 to §39.7; CO-78). Beside a ref's trigram index, its names partition holds one name document per path the ref holds, binaries, folders and links included, never `.ur-index/` or what the never row names: kind `name`; its key HMAC-SHA256(K_ref, "UR evs 1.0 name" || ref_id || u16be(len(path)) || path)[:16]; its version the path's entry version; its row the path as locator, its size and time, and registered fields for its file id, 16 random bytes drawn when the path is made and carried by a version the removing push creates citing the removed path's segment (11.7's cite row), or on a git-mode ref by the committer's rename detection, for its kind, file, folder or link, and for its hidden, ignored and binary flags; and its key set the trigrams of normalizer 1's form of the path. It is versionless and sealed as every index file is, at `<root>/n/m` and `<root>/n/<n>`, and holds every path at once, in no time bucket. Every committer writes it as it writes the documents above, in the same statement or the companion push, a removal a tombstone and a rename a tombstone and a document that keeps the id, and roll-ups merge it as they merge the rest. Desktops, the daemon and indexers keep it whole; a phone and ur.io keep up to 32 MiB a network, fetching the rest at "search more". On a file-mode ref it covers every push up to the one that wrote it, where that committed right after the base its statement names, and else every push up to that base alone: evs takes a file-mode push that shares no path with those that landed since its base (11.7), and one of those may have written no names. The next find and the next writer then read the pushes from that base on, and a backfill or an index build, which writes every name, commits right after the version it read or starts over. A find reads it and the paths changed since its coverage, never a ref's whole listing (DESIGN-COMPUTE.md §39.6).

**Normalization (normalizer 1).**

```text
text      invalid UTF-8 -> U+FFFD; NFKC; full case folding, cases.Fold() followed by a fixed map, U+AB70-U+ABBF to
          U+13A0-U+13EF and U+13F8-U+13FD to U+13F0-U+13F5, which x/text's fold swaps, published with the tables so
          SearchOracle applies it too and a no-op on a correct fold; accents: NFD, nonspacing marks after a Latin,
          Greek, Cyrillic, Arabic or Hebrew letter dropped, NFC (so が and กิน keep their marks and Hangul stays one
          syllable); each run of code points that are not letters, marks or numbers -> one space (so Indic vowel
          signs stay); subject, from, to and title cut at 1 KiB on a code point; each field padded with one space
          each side, fields joined in field order
tables    golang.org/x/text links Unicode 15.0.0 tables under Go < 1.27 and 17.0.0 under Go 1.27
          (.gomodcache/golang.org/x/text@v0.44.0/unicode/norm/tables15.0.0.go:3, tables17.0.0.go:3; cases/ alike),
          and connect and sdk declare go 1.27.5 (connect/go.mod:3, sdk/go.mod:3): normalizer 1 is Unicode 17.0.0
          from one x/text module version, v0.44.0, linked by every leg with one toolchain, since one norm.Version
          does not fix NFC: v0.40.0 and v0.41.0 compose U+05D2 U+0307 to U+105C9 and U+05DA U+0307 to U+105E4
          (U+FB32 and U+FB3A alike), where v0.42.0 to v0.44.0 keep them, all reporting 17.0.0, examples of a
          defect covering 19,960 two-rune strings, supplementary letters included (U+10044 U+0307 to U+1E0A;
          §4.7), which is why every module of connect, sdk, server and sn requires v0.44.0 (connect/go.mod:33);
          normalizer 1 was pinned at v0.43.0 and re-pinned at v0.44.0, whose unicode/norm, cases and tables are
          byte-identical, by the golang.org/x modules' coordinated move (owner decision 732);
          headers record norm.Version, cases.UnicodeVersion and the module version; another table or module
          version is another normalizer, and a rebuild; testdata/index/ pins the fold map: U+13A0 and U+AB70 both
          give U+13A0, U+13F0 and U+13F8 both give U+13F0
trigrams  every 3-byte window of the normalized UTF-8; a document's set of distinct 24-bit keys; an aligned CJK
          character is one trigram, so one- and two-character queries resolve
```

**Files and format.** protocol/INDEX-FORMAT.md writes these bytes out in full, pinned by testdata/index/ vectors, for M10's entry review.

```text
paths     <root>/settings, <root>/lock, <root>/a/m and <root>/a/<n> (the all partition); per bucket <root>/b/<S>/m,
          <root>/b/<S>/s/<n> (bucket shards) and <root>/b/<S>/w/<h>/<writer>/<k> (slots: <writer> the sidecar_id in
          hex, <h> hex of SHA-256(<writer>)[0], k 0-15) and .../<writer>/L<seq> (large entries); per ref, beside its
          roots, its erasure set x (.ur-index/x on a file-mode ref, x on ur/index), an IndexErasureSet only a CUT
          writes (11.12); names are sealed and tokenized like any path; ASCII throughout: <S> the bucket's start
          day as unpadded decimal, <n> an unpadded decimal shard number from 0, a new shard taking the manifest's
          highest n plus 1 and joined shards keeping the lower n, <k> in w/ unpadded decimal 0-15, L<seq> L and
          the unpadded decimal seq, <writer> the sidecar_id in lowercase hex and <h> its first two digits
slot      one writer's entries, at most 16,208 B, so its record (11.6's 160 B header and one 16 B frame tag) is 16
          KiB and is staged in its push's batch (11.7); a writer's head is its slot with the highest seq, and keeps
          one entry per doc_key, a newer one replacing the writer's older one there; a slot's entries sort ascending
          by their 16 B key (doc_key, or ref_id for a ref tombstone), then by kind, one entry a key, a replacing
          entry taking its predecessor's sorted place, so a head is a function of its entry set, and decoders
          refuse out-of-order or repeated keys
entry     kind (1 full, 3 tombstone, 4 ref tombstone; 2, a diff's, is reserved and a decoder refuses it, since every
          entry is full or a tombstone: owner decision 584) | doc_key (a ref tombstone: ref_id) | VByte version |
          VByte time (s) | full: row | key set; encoded from its own document only
row       doc kind (file, mail, record, derived) | VByte flags (bit 0 tainted, from the push's provenance; bit 1
          outside: mail from outside the network, or an EvsImport's content; bit 2 private, a directory document's;
          bits 3-17 a field cut at its cap) | VByte size | VByte chunk | VByte trigram count | VByte started and
          expires (s; a derived document's, else 0) | ref_id (in ur/index only) | locator (the path or derived name,
          at most 512 B), subject, from, to, title (each at most 160 B) and §16.8's and §16.11's registered display
          fields (each at most 256 B), each a VByte length and UTF-8 cut on a code point, file and mail rows
          stopping after title and record and derived rows then holding fields 6-15 in number order, each with its
          length, 0 when empty; at most 2 KiB: each field is first cut to its own cap, setting flag bit 2+n for
          field n, and a row still past 2,048 B walks locator, then fields 1-4, then 6-15, each keeping what the
          2,048 B leave after the fixed part and the fields before it, cut on a code point, its flag bit set; flag
          bit 18 says the locator is cut, or held a non-UTF-8 path mapped to U+FFFD, so it is not the exact path
key set   VByte count, then VByte gaps between ascending keys, the first gap key + 1
large     one full entry over 8 KiB, alone, at most 1 MiB, a segment upload; its writer removes it once it is
          absorbed (commit path's dependency row)
shard     at most 1,032,192 B before its pad and 1 MiB with it (the Padmé step there is 16 KiB), so every index
          file is one ?closure=1 upload (11.12): "URix" | header | doc table | tombstones | dictionary | postings |
          pad
doc table live documents ascending by doc_key, a document's docid its rank: doc_key, VByte version, VByte time,
          row; no row refers to another
tombstones the deletions a bucket keeps for older partitions until its roll-up (merges, roll-up): header field
          15's count of entries ascending by kind, then key: kind (3 tombstone, 4 ref tombstone) | doc_key or
          ref_id | VByte version | VByte time (s), with no postings; a key at most once in a shard and never in
          both its tables, a ref tombstone only on ur/index, and none in an all shard
dictionary VByte block count; per block of 64 keys (1 to 64 in a rewrite that keeps a replaced partition, shrink
          below; decoders refuse an empty or larger block and re-encode from the file's own partition), its first key
          (3 B) and the VByte offsets of its entries and of its first list, both absolute, the entries' from the
          first byte after the block index and the list's from the first byte of the postings; per key, ascending: a
          byte {bits 0-1 prefix shared with the previous key of its block, 0 for a block's first; bit 2 bitset}, the
          key's other bytes, VByte document count, VByte list bytes; a 1 MiB shard's block index is typically ~10-16
          KiB (more for CJK-heavy text), so a phone finds a key's list by frame
postings  per key, VByte gaps between ascending docids (the first, docid + 1) or a bitset of ⌈N/8⌉ bytes, whichever
          is shorter, VByte on a tie; document-level, with no positions; in a bitset docid d is bit d & 7 (least
          significant first) of byte d >> 3, unused high bits of the last byte zero, and N is the shard's live
          document count, IndexFileHeader.count
pad       slots and large entries: none of their own, since their sizes add per document; a shard: zero bytes,
          u32be(HMAC-SHA256(K_index_g, "pad" || SHA-256(the shard before its pad))[0:4]) mod the Padmé step at its
          length (§10.5's index key at the writer's newest generation g, which the header names: K_index_g =
          HKDF-SHA256(RK_g, salt repo_id, info "UR evs 1.0 index" || u64be(g)), with no further context, g the
          header's pad_generation, the HMAC's input the 3 ASCII bytes "pad" then the 32-byte SHA-256), so a shard's
          size does not show which trigrams a probe document shares with others, even at a padding boundary; a
          CLOSURE pads to the replaced version's exact length instead (erasure, below); every index file carries
          IndexFileHeader.body_length, and everything past those bytes is pad, all zero bytes, else index_malformed,
          so a decoder takes any such pad on any file type within the file's size bound and re-encoding keeps the
          file's pad length; a writer's next head rewrite writes no pad
codes     VByte, bitsets and front coding only; VByte is unsigned LEB128, as encoding/binary.AppendUvarint writes
          it: 7 bits a byte, least significant group first, the high bit set on every byte but the last, minimal, at
          most 10 bytes; an entry's kind, a row's doc kind and a tombstone's kind are one byte each (entry 1, 3 or
          4, 2 being reserved; doc kind 1 file, 2 mail, 3 record, 4 derived, SearchHit.doc_kind's values; tombstone
          3-4), any other value non-canonical; doc_key and ref_id are 16 raw bytes; nothing is compressed across
          documents, since inbound mail and collaborators' commits can inject probes (a compression oracle); a
          shard's dictionary and lists, the only structures shared across documents, sit under the keyed pad
determinism a file is a function of its inputs: pinned tables and ids, docids by doc_key, ascending keys, minimal
          VByte, the shorter-list rule, blocks of 64 (or the replaced partition, shrink below; merges and roll-ups
          always re-block by 64, and both outcomes are functions of the inputs, so reproduction holds), no clock,
          randomness or library-version input; headers and
          manifests are proto3 marshaled deterministically, repeated fields sorted; devices that build one file
          from the same inputs write the same plaintext, whose SHA-256 its entry version carries (11.7); a check
          by rebuild of the team directory's cards ref compares an announcement's row less its expires, which a
          renewal leaves at the content-changing version's (§16.11's versions row; owner decision 605)
shrink    any rewrite padded to a replaced length (a CLOSURE or a DROP's rewrite; a roll-up rewrites nothing in
          place, owner decision 385) first
          builds the shard canonically, in blocks of 64, and pads if that fits the replaced length; if not, it
          rebuilds keeping the replaced shard's block partition, each block keeping its surviving keys, prefix
          sharing resetting at each block's first key, and an emptied block going: a removed key saves at least 4 B
          and costs the next key at most 2, so this always fits; the rewrite keeps the replaced header's
          pad_generation
caps      a writer holds at most 16 slots in a bucket; a bucket's shards and a/ at most 3,500 files each (11.7's
          name table): shards below n = 3,499 at a/<n>, and from there at a/<k>/<n> with k = 3,499 + (n - 3,499) /
          1,000 rounded down, so shard 3,499 is a/3499/3499 and shard 4,499 a/3500/4499, no file moving at the split
          and a/ inside 11.7's 3,584 names until some 84,000 shards; a document whose key set would encode past
          KeySetMax, or which alone would not fit a shard, a test every device computes from its key set and row
          at extraction, is skipped (no entry, a tombstone where it was indexed before) and not searchable, so no
          merge, push past 256 KiB or roll-up meets a document it cannot place (owner decision 394)
```

```proto
// sidecar/protocol/evsindex.proto: plaintext inside index files, which evs seals as any file; index format 1
message IndexSettings {                 // <root>/settings, versioned; only a repo admin's version counts
  bool off = 1;                         // false (the default): the index is on
  uint32 window_days = 2;               // 0 means 30; else 7-365
}
message IndexLock {                     // <root>/lock, versionless; an empty holder is free
  bytes holder_sidecar_id = 1; uint32 bucket_start_day = 2; int64 until_ms = 3;
}
message IndexErasureSet {               // x beside a ref's roots (paths, above): versionless, staged, at most
                                        // 16,208 B; only a CUT writes it (11.12)
  uint64 listed_since = 1;              // every erasure whose CUT named an index_epoch at or above it is listed,
                                        // and every pending one
  repeated IndexErasure erasures = 2;   // sorted by erasure_id
}
message IndexErasure {
  bytes erasure_id = 1;                 // 16 random bytes an erasure draws; its CLOSUREs' and ERASEs' notes name it
  bytes eraser_sidecar_id = 2;
  uint64 epoch = 3;                     // the index_epoch the CUT that added it named
  int64 cut_ms = 4;                     // that CUT's signed time_ms
  repeated IndexErased docs = 5;        // sorted by doc_key
}
message IndexErased { bytes doc_key = 1; uint64 version = 2; }  // every indexed version up to it is erased
message IndexFileHeader {               // after "URix", VByte-length-prefixed, leading each slot, large entry and shard
  uint32 format = 1;                    // 1
  uint32 type = 2;                      // 1 slot, 2 large entry, 3 bucket shard, 4 all shard
  uint32 normalizer = 3; uint32 extractor = 4; string unicode_version = 5;  // norm.Version, as linked
  uint32 bucket_start_day = 6; uint32 bucket_days = 7;   // slots, large entries and bucket shards
  bytes writer_sidecar_id = 8; uint32 seq = 9;           // slots and large entries
  repeated IndexCoverage coverage = 10; // companion heads and backfillers': per content ref, sorted by ref_id
  uint64 pad_generation = 11;           // shards: the generation whose index key drew the pad
  uint32 body_length = 12; uint32 count = 13;            // bytes before the pad; entries or documents
  string text_module_version = 14;      // golang.org/x/text's module version, as linked (runtime/debug.ReadBuildInfo)
  uint32 tombstones = 15;               // shards: the tombstone table's entries; 0 in an all shard
}
message IndexCoverage {                 // horizon: every writer's, set by a backfiller (commit path's coverage)
  bytes ref_id = 1; uint64 version = 2; bool horizon = 3;
}
message IndexManifest {                 // <root>/b/<S>/m and <root>/a/m, versionless
  uint32 start_day = 1; uint32 days = 2;          // a bucket's window
  repeated IndexShard shards = 3;                 // in document order
  repeated IndexWatermark absorbed = 4;           // a bucket's: per writer, the highest slot seq its shards hold
  uint32 rolled_through_day = 5;                  // a/m: the first day of the newest bucket rolled up
}
message IndexShard { uint32 n = 1; uint32 docs = 2; uint32 first_day = 3; uint32 last_day = 4; }  // a/: bucket days held
message IndexWatermark { bytes writer_sidecar_id = 1; uint32 seq = 2; }
```

**Buckets.**

```text
window    bucket S holds UTC days [S, S+W), S counted from 1970-01-01, its W fixed when it is created and kept in
          its files; the first starts at ⌊day/W⌋·W, each next where the newest ends, whole empty windows skipped; a
          changed W applies from the next bucket
entry     an entry goes to the bucket of its push's signed time_ms (11.6), which evs keeps within 10 min of its
          clock, or to the newest bucket already holding an entry of its document where that is newer, so clock
          skew at a boundary never leaves a newer version in an older bucket; the first writer into a window
          creates its bucket
latest    the window holding today and the one before it: 30 to 60 days at the default (owner decision 152); a
          bucket older than both is expired, and stays searched until its roll-up lands
```

**Commit path.**

```text
in-ref    the sidecar building a push extracts each changed document and appends an entry to its head: a full set,
          or a tombstone for a removal (dependency, below); the head's new version, staged, joins the push's
          statement, so the index commits with the content (owner decision 153); from format 2 a push that changes
          no document carries index_none (coverage, below), so it counts as indexed with no entry
dependency every entry is full or a tombstone, encoded from its own document alone, so no entry rests on another and
          a reader, a merge or a roll-up takes each as it stands (owner decision 584, which ended the diffs owner
          decision 385 had rested on their writer's own files); every push that writes a writer's file in a bucket
          replaces that writer's head there at the version its base showed, a head sealed as it stood written again
          with its own bytes, so a writer's pushes commit one at a time, and a merge reads no head and writes or
          removes no writer's file (owner decision 385): a writer reuses its absorbed slots and removes its absorbed
          large entries at its next push in the bucket, the bucket's roll-up removing what a writer that never
          returns left; a DROP's rewrite of a writer's file replaces that writer's head too (drop, below), and an
          erasure removes a document's entries together (erase, below)
seal      when the head cannot take an entry within 16,208 B, the next slot becomes the head: the lowest k whose
          seq the bucket's manifest shows absorbed, else a new k up to 8; with none free the writer merges first
          (merges, below) or, unable to, takes up to 16 slots and alarms; an entry over 8 KiB is a large entry; a
          push's entries past 256 KiB go straight into the bucket's shards, a merge inside that push
companion for git-mode refs and streams, the committer journals the entries in its sealed store once the content
          push commits, and pushes its head on ur/index at most once a minute on 1 KiB XFS blocks, else once every 5
          minutes, while it holds any (owner decision 172), at once when its head fills, and before it sleeps or
          exits; the head's coverage names, per content ref, the newest version whose changes it holds; its own
          device searches the journal meanwhile, the documents of a push whose texts fit
          Search.CompanionBuildByteCount kept in memory from its commit until ur/index covers it, any other counted
          as not yet searchable, as after a restart; a git FORCE indexes the trees' difference, and a ref DELETE
          journals a ref tombstone; a companion push is built in one order: its signed time taken, the head of
          ur/index read, then each content ref's head read from evs, the pin; it carries, per document of the
          committer's journaled versions at or below the pin, the newest, and drops one whose path the content ref
          holds at the pin at a higher version or removed, or whose ref was deleted since, leaving the newer version
          to its own committer or a backfill, and one whose push a horizon row already reaches; its coverage names
          the pin; it is sent within 5 min of its signed time (25 min in parts) and otherwise built again, and never
          sent again as built after a 429 TIME_AHEAD, so no entry trailing its content lands below a tombstone a
          roll-up dropped; hosts with the text check each live entry against its path and backfill a missing
          tombstone (the reads' coverage row), the accepted residual being a device whose clock ran about a week
          fast and that stalls that long before sending its stored bytes, which such a host repairs, naming the
          signer, and an evs counter a roll-up moves the fallback the review phase may take (owner decision 386); at
          an ERASE or CUT hint the committer drops an erased or listed document's journaled entries, and every
          companion push and 409 re-apply first applies the ref's erasure set (epoch, below), so a lost hint
          publishes nothing; a record stream's one writer journals nothing: it reads what its own coverage row does
          not reach again from its replica of the log, at the run card's cadence (DESIGN-DETAILS 15.2.9)
conflict  only an eraser's CLOSURE, a DROP's rewrite or the writer's own other push rewrites a writer's file (owner
          decision 385); on 409 for it the writer rereads it and re-applies its pending entries, less the erasure
          set's documents: the one versionless path a client rebases (11.7), since it holds what it wrote; a 409 on
          content rebuilds the entries with the push
epoch     every push but a CLOSURE that creates or replaces an index file version (a head, slot, large entry,
          shard, manifest, lock or the erasure set), a CUT, merge, roll-up, build, backfill or DROP rewrite
          included, names the head's index_epoch (11.8's 5d) and writes no entry, posting or field of a document
          the ref's erasure set at that epoch lists, at or below its version; on 409 INDEX_EPOCH its builder
          rereads the head and the set, drops the listed documents from its pending entries, journal and inputs,
          and rebuilds (a merge, roll-up, build or backfill reruns on the new state, a multi-part push under a new
          push id); work begun at an epoch below the set's listed_since is rebuilt from content at the head, which
          an erased document's destroyed keys no longer open, or dropped and left to backfill (coverage, below); a
          replaying reader alarms on an index push that names another epoch than the version of the ref's newest
          CUT before it; hints only speed this, and no indexer takes part
coverage  a push is indexed when it changes its writer's head (in-ref), a coverage reaches its version, it touches
          only .ur-index/ or ur/index, or it carries format 2's index_none mark in its sealed metadata, which an
          index-aware writer sets when its push changes no document (every changed path under the never row, or
          binary or skipped with no prior indexed version; a version that turns binary is already a tombstone);
          hosts with the text check a marked push as an omitted document (D-EVS-56), raise index_mismatch naming the
          signer and re-enter it as a backfill, an old client's push having no mark and staying unindexed until
          backfilled, and a reader may classify a mailbox's non-m/ token prefixes with no fetch; readers derive
          indexed_through, the newest version up to which every push is indexed, and show later ones as not yet
          searchable; a find (DESIGN-COMPUTE.md §39.5), which reads no slot for its names, takes a git ref's from
          the headers of each writer's newest slot in the newest two buckets of ur/index
          (EvsSettings.NameCoverageBucketCount 2, a reading, so a month's first days still show the month before;
          none reads the ref's log from its start), and each companion push names again the horizon it read, so
          the newest slots hold it; a file-mode ref's names commit with its pushes and need no such read; an
          indexer serving the repo for search (above), else the next capable writer, backfills a push
          still unindexed 10 min after its commit into its own head and raises its horizon, from the content at a
          pin read as a companion push reads it, each path at its state there, a path changed again after the
          horizon left to that change's own entry, skipping the erasure set's documents and any whose content an
          ERASE left unopenable
devices   desktops, the daemon and indexers index every push they make; phones and wasm index what they write and
          merge only when out of slots or on Wi-Fi while charging
```

**Merges.**

```text
when      a bucket's sealed slots (all but each writer's head) and unabsorbed large entries reach 128 KiB, or a
          writer is out of slots; an indexer serving the repo for search first, else a desktop or the daemon; never
          on an expired bucket, judged at the push's signed time, as a roll-up names only an expired one (owner
          decision 386)
input     the bucket's manifest and shards, and its sealed slots and unabsorbed large entries, at the merge's base
          version, and no writer's head (owner decision 385); the new manifest's absorbed seqs and the files the
          push replaces name them, so a reproducer learns its inputs from the push
output    each document's newest version among the inputs, the erasure set's documents left out (commit path's epoch
          row); at one version a tombstone, then the shards' own entry, then the copy from the lowest writer id and
          seq; a live version as a doc-table row with its postings, a tombstone in the tombstone table, dropping the
          bucket's older rows of its key, and a ref tombstone those of its ref below its version, each kept for
          older partitions until the roll-up; appended in doc_key order to the youngest shard, which takes the
          longest run that fits by INDEX-FORMAT.md's search, a next one opening at the cap and taking at least one,
          since extraction skips a document that alone would not fit a shard (sniff row), its older version dropped
          from the shard holding it, a shard that this leaves past the cap giving its highest entries to the
          appended ones, so a bucket's shards hold one version per document, a row or a tombstone, and an eraser
          finds a document in one shard of each partition, the lazy alternative (superseded rows masked by version,
          a shard rewritten under half current) to be measured on FS-76's corpus before M10's exit freezes the bytes
          (owner decision 387); adjacent shards under 512 KiB together are joined only where the joined shard
          encodes within the shard bound, so a layout is a function of its inputs that always writes (owner decision
          394); a merge writes and removes no file of any writer's: absorbed slots stay for their writers to reuse
          and large entries for their writers to remove (dependency, above), their tombstones in the shards
commit    one push: the shards (uploads with receipts) and the manifest, which every merge replaces or creates; a
          409 means another merge or an erasure landed first, and the merge reruns on the new state; merges take no
          lock
```

**Roll-up.**

```text
trigger   an expired bucket, oldest first (owner decision 153), judged at the push's signed time, as is the lock
runner    an indexer serving the repo for search that writes it (owner decision 150); where one exists, any writer
          committing a day past the expiry with no roll-up landed; with none, the first desktop, daemon, or phone
          on Wi-Fi while charging, that commits to the ref after the expiry, in the background (owner decision
          157); the runner must hold every bucket and the all partition at the ref's head
lock      <root>/lock: the runner takes it by a push changing it from a free version, or one whose until_ms is 10
          min past (the time check's bound), to {itself, S, now + 30 min}, renewing by the same CAS while it works;
          a 409 shows another holder, left alone until its until_ms; one roller at a time per ref
steps     1 read the bucket, the newer buckets and all at the head; 2 compute the bucket's documents as a merge
          does, writers' heads included: each key's newest version or tombstone and each ref's newest ref tombstone;
          3 per key, the newer of that and all's row stays and the other goes, all's rows of a ref below its ref
          tombstone go, and so does every version the erasure set lists; 4 append the live ones that stay in doc_key
          order to all's youngest shard, a next opening at the cap, and join adjacent shards as a merge does; a
          version or tombstone it carries that a newer bucket holds only older entries of, which racing index pushes
          near a boundary can leave, goes instead into the shards of the newest bucket holding an entry of its
          document, in the roll-up's push, which replaces or creates that bucket's manifest, nothing being removed
          from the newer bucket: reads mask its older entries by version, its merges drop them and its own roll-up
          carries the promoted entry on, a promoted tombstone still taking all's row and a ref tombstone above a
          newer bucket's older entry of its ref promoted likewise, and no file is rewritten in place and no writer's
          file touched, a merge of that bucket conflicting on its manifest's CAS (owner decision 385); every other
          tombstone then goes, nothing older remaining; 5 upload the changed shards; 6 one push, in parts if large
          (11.8): the shards, each promotion's shards and manifest, the runner's own head in the newest bucket where
          it carries forward, as a horizon row at indexed_through, the coverage that the removed bucket's slots
          held, a/m with rolled_through_day = S, the removal of b/<S>/ listing each of its files (11.7), and the
          lock set free from the version the runner holds
fence     step 6's change to the lock is the fencing token: a runner whose lock lapsed and was taken gets 409 on
          it and stops, its uploads left to 11.13's orphan rule
crash     nothing shows before step 6's head CAS (11.8): a crash leaves the bucket and all as they were and the
          lock lapses within 30 min; an unknown outcome resolves by push id (11.8's outcomes)
idempotent outputs are functions of the inputs, so a rerun writes the same plaintext; a runner that finds b/<S>/
          gone and rolled_through_day >= S stops; any other 409 (an erasure, a late merge) reruns from step 1
one       all holds one version per document: a roll-up drops the older version it supersedes, so all needs no
          dead-document bitmap, and an eraser finds a document in one shard; with step 4, no all row is newer than
          the newest bucket entry of its key or a bucket's ref tombstone of its ref (owner decision 385), so all
          holds no tombstone
cost      once per bucket length: one merge of the bucket, the changed shards' uploads, ~25 removals and, rarely, a
          newer bucket's shards and manifest taking a promoted entry; the purge then deletes the bucket's and the
          replaced shards' content (owner decision 161)
readings  (owner decision 388) a slot other than the head, or a large entry, at or below its writer's absorbed seq
          holds nothing for search, merges and roll-ups; a manifest may exist with no shard, and absorbed holds a
          row only for a watermark above 0; IndexFileHeader.coverage sorts by ref_id, then horizon false before
          true, at most one row of each kind a ref; an entry's time is its content push's signed time, and its
          bucket follows the index push's; a merge's tie at one version takes a tombstone, then the shards' own
          entry, then the full entry of the lowest writer id and the lowest seq; the youngest shard fills by a fixed
          binary search over its rows; a merge with nothing to add still commits its manifest; a push past 256 KiB
          of entries also writes its writer's head; the lock renews at half its term; a companion push that only
          raises coverage is sent; a writer replacing a multi-chunk text file without its text writes no index
          entry, and the push is backfilled; a roll-up's runner writes horizon rows at indexed_through into its own
          head in the newest bucket for each content ref the removed slots named; and a journaled unit at or below
          its ref's horizon at the companion push's base is dropped
```

**Reads.** Devices sync index files by position and search only their cache:

```text
pin       per (repo, ref): the reader's 11.9 pin (v, C_v) and a search manifest of the index files it holds (path,
          version, content_sha256, padded size, partition, a state of held or bad, and the oldest and newest time of
          its rows), which records the version of the index ref its bucket files are whole at, all's own pin and the
          roll-ups between the two, with a round's plan beside it (its target, the files wanted and those staged;
          DESIGN-DETAILS.md section 7, 7.2.7)
trigger   a hint (11.10) or wake (§18.7), the app coming to the foreground, the hourly resync, "search more", or a
          background window (§18.4); a search reads only the cache and triggers no fetch, except "search more" for
          the all files the device lacks in repos no designated search indexer answers (remote search, below); one
          round runs at a time a ref, a trigger that arrives during it running another after it; the first hint or
          wake for a repo in a quiet Search.HintCoalesce (1 min) starts a round at once and later ones in that
          interval start one at its end (owner decision 450); a round that fails on a read keeps its plan and staged
          files and is tried again after Search.SyncRetryInterval (30 s, doubling to the hourly resync) or at the
          next trigger (DESIGN-DETAILS.md section 7, 7.2.7)
replay    POST .../read from the pin returns the statements after it; a change under the index's token prefix marks
          that file; past the 4 MiB catch-up budget the reader re-pins and lists the index directories instead (one
          read per partition directory)
fetch     whole files by sync position, never a range or file a query chose: each marked file the device keeps, up
          to 64 paths and 32 MiB of ranges a read (11.9), buckets first, then all's shards youngest first, the most
          recently searched repos first; settings, the erasure set and a/m belong to the latest set every device
          keeps, and a round fetches them before the buckets; every device keeps the buckets of the repos it syncs
          (phones too, the exception to 11.11's versionless fetch rule, but the team directory's only desktops keep,
          §16.11), and each index ref's erasure set wherever it keeps or writes that ref's index, and desktops, the
          daemon and indexers keep all in the background, others at "search more" where no designated search indexer
          answers, or on Wi-Fi while charging (owner decisions 154, 178; §18.4)
verify    11.9's checks (signed statement, entry hash), then content_sha256 after decryption; a file that breaks the
          format (past 1 MiB, a dictionary out of order, a docid out of range, a tombstone table out of order or
          naming a key its doc table holds, a tombstone in an all shard, an entry of the reserved kind 2, a
          non-canonical encoding) is dropped and raises SidecarEvent index_malformed {repo, ref, path, signer}
          (§5.4); nothing is compressed, so no decoder needs a memory bound; after a CLOSURE a manifest's
          IndexShard.docs is an upper bound and its first_day to last_day a covering range, which no step compares
          with the shard's header and the next merge or roll-up recomputes, an eraser still finding a document by
          a/m's days and the shard's doc table
swap      the manifest of a new pin replaces the old one, atomically, only when every bucket file that pin lists is
          held at the listed version and the version table (§5.9) covers it, so a snapshot is one version of the
          ref; all is swapped separately and only at the snapshot's pin, so it is never ahead; a file that fails its
          checks is listed bad, holds nothing for search and does not hold the swap, or one writer could keep every
          reader's index at an old version, and a host with the text serves that repo from the index, not from text,
          until its local layer covers what the file held; running searches keep their snapshot; files no manifest,
          plan or open snapshot names are deleted (DESIGN-DETAILS.md section 7, 7.2.7; details/IndexSync.tla, §22.8)
reproduce a device holding every input of a merge, roll-up or CLOSURE at its push's base version (the new manifest's
          absorbed seqs and the files the push replaces name them) builds the result and compares content_sha256
          with each new file's entry version: equal, it caches its own output and fetches nothing; unequal, it
          fetches the file and raises SidecarEvent index_mismatch {repo, ref, path, signer: the push's} (§5.4); a
          device lacking an input downloads, raising nothing; after a CLOSURE it deletes the replaced files (§5.9);
          a team directory reader (§16.11) holding a writer's previous head and that push's bucket at its base,
          which the head's encoding follows (dependency, above), derives the new head from the card version the push
          wrote, fetching the head only if content_sha256 differs and then alarming; any writer's head is rebuilt
          alike from that writer's files in the bucket at the push's base and the documents the push carries: an
          in-ref push's content changes, a companion push's or a backfill's paths at the pins its coverage rows
          name, and on a record stream the cards of the runs those versions touched (DESIGN-DETAILS.md sections 1
          and 15); merges run at 7.0-9.7 ns a posting natively, 2.5-5x that in wasm, so a bucket merge is
          sub-second; phones reproduce only in the foreground or a background window, else download
retained  readers search every bucket present, expired ones included, so search stays complete while a roll-up is
          pending; a device keeping all applies the roll-up by reproduction or download, then drops the bucket; one
          keeping only latest drops it, its instant coverage the last W to 2W days; a device searches its cached all
          only while it is usable, its pin the snapshot's, or every roll-up between the two pins bridged by the
          rolled bucket held as the roll-up read it, which it knows from the statements it replayed; with a bridge
          lost or not vouched for (an ERASE or an executed drop in the repo, two windows passed, a roll-up slept
          through, or a bucket copy older than the roll-up's input) it searches its buckets only, reports its
          coverage from the oldest bucket and fetches all's changed files (a/m and the youngest shards, usually a
          few MiB) at its next window or at "search more", which fetches before it answers, so no deleted document
          is found again (owner decision 393)
collected a fetch of a replaced index file that answers `collected` (11.9) restarts the round on the new head, which
          brings every file to it, so no snapshot mixes two versions of the ref (DESIGN-DETAILS.md section 7,
          7.2.7), and so does a push that lands while a round lists the index; only writers' heads change often, each one read, and all's shards change only at roll-ups and
          erasures
subscribe file-mode refs need no new lease, since index files change in the same push as content; a repo whose
          git-mode refs or record streams are indexed adds one whole-ref lease on its ur/index ref (11.10)
traffic   at 100 messages a day a phone's heads and sealed slots cost ~4-6 MB a month at about ten syncs a day, and
          merges nothing by reproduction (~10-25 MB a month downloaded without it); a first five-year all is
          ~110-165 MB (~27-41 at 25 a day, ~330-495 at 300); every download debits the transfer balance (owner
          decision 10), and a device that reproduces shows the server nothing
```

```text
query     normalized by normalizer 1 under the tables the index records; space-separated terms are ANDed; "a
          quoted phrase" is one term; -term drops a hit only where this host confirms the term; a term of 1-2 bytes
          matches as a whole word through its space-padded trigrams (" a "; " go" and "go "), since fields are padded
          and punctuation folds to spaces; a CJK run is one substring term; from:, subject: and date ranges filter
          doc-table fields before any posting is read (§16.10 adds agent, run, kind and path prefix), a date range
          inside the buckets never needing all; a query with no trigram matches nothing
plan      per (repo, ref), newest first: the current bucket, the previous one, any expired and retained buckets,
          then all's shards youngest first (scope latest stops before all); per shard the query's trigrams are
          looked up rarest first, one absent ending that shard, and absent from every shard of a partition, that
          partition; only the query's lists are decoded, in their 64 KiB frames, and intersected rarest first,
          galloping into VByte runs and ANDing bitsets; heads, sealed slots and unabsorbed large entries are scanned
          per document, whose key set must hold every query trigram; a median query touches 374-73,000 postings (p90
          under 120,000), about a millisecond in wasm, frame decryption dominating, within 11.15's 4 MiB working set
newest    per doc key, the entry with the highest version over every partition the device holds, tombstones
          included, is current; a hit from partition X counts only if X holds that entry, it is not a tombstone, no
          ref tombstone of its ref (its row's ref_id) is above its version, and no erasure mask (below) covers it;
          equal versions in two partitions (during a roll-up) are the same content; no all row being newer than the
          newest bucket entry of its key (roll-up's one row), a device keeping only the buckets masks exactly too;
          each candidate is answered from the device's version table (§5.9), built as it caches the files, never by
          collecting the partitions' keys at search time: lazily in rank order, as confirmation is, one probe
          reading a page of each run through a 256 KiB cache a process, so a search's mask state is its pending
          candidates (at most 20,000 a partition, too_broad past that) whatever the partitions hold; each document
          the ref's erasure set lists is masked at or below its listed version from the CUT on, whether or not an
          ERASE names it, and a key an ERASE names that no set version the device holds lists is masked whole in
          every partition until a set version lists it or the rewritten files are cached, the version table holding
          both as erased (owner decision 461); a branch's search adds its base ref's documents for paths it has not
          changed (11.7's overlays), probing the table for the branch's own key of each such path; hits stream as
          each partition finishes
confirm   hosts with the document's text (a desktop or indexer mirroring the ref, a mounted working tree, an indexer
          answering a remote search, whose verified hits the phone labels "verified by <device>") verify each
          candidate, decrypted, normalized and checked for every term and phrase, lazily in rank order until a
          page (50) is full, the count reading "about n" until all are checked, with a snippet around the first
          match; other hosts verify a hit whose body they already cache in the same way, naming no other device,
          confirm one whose display fields contain the query, or, for mail, whose i/ address or 200 B snippet does
          (§15.7), and show the rest as possible matches from subject, from and date, fetching no body to check them,
          opening one confirming or rejecting it (owner decision 155); a desktop without a document's text shows it as
          possible; on 20 Newsgroups, headers alone confirmed 11% of true rare-word matches, headers and the snippet
          26%
rank      1 matches (verified and confirmed), newest first, or by term density on hosts with the text; 2 possible
          matches by trigram overlap J = |T(q)| / n_d (n_d the row's trigram count), fewest distinct trigrams first,
          ties newest first, the app able to switch to newest first; 3 near hits (typos, below) by J against the
          corrected query; on 20 Newsgroups overlap raised P@5 for rare words from recency's 0.19 to 0.45 (0.54 with
          confirmations first), the true hit first from 21% to 68%, and for common words and two-word phrases from
          0.48 and 0.17 to 0.93 and 0.60 with confirmations first; a long document assembles a query's trigrams by
          chance far more often than a short one
typos     when a term has fewer than 3 exact hits, or on request, never for CJK: desktops expand it against a local
          vocabulary (the text's words with document counts) by trigram similarity (words padded with two spaces
          before and one after, shared over union trigrams, threshold 0.3, ties by count), the intended word first
          76% of the time and in the top five 92%; phones test each one-edit variant over the term's script whose
          padded trigrams all exist and share a document, display-vocabulary words first (the subjects, senders and
          i/ snippets they hold), 66% and 83%, at a median ~0.2M posting probes a term (0.4-2 ms natively); a hit
          says "showing results for <word>", one correction a term; documents missing up to 3 of a typo's trigrams
          gave 324-3,564 candidates for 8-13 true ones, so that rule is not used
cjk       UTF-8 lead and continuation bytes are disjoint (RFC 3629), so a trigram starting with a 3-byte
          character's lead byte is that character: a one-character CJK, kana or Hangul query is one exact list, a
          two-character one four lists, a 4-byte character two trigrams; two or more characters give candidates,
          verified on desktops and possible on phones; §22 measures a Japanese and a Chinese corpus; NFKC and case
          folding are stable for assigned characters, so a reader on other tables misses only characters assigned
          between them, says so, and the next writer on the newer tables rebuilds
coverage  a content version newer than the index's coverage is not yet searchable: hosts with the text index it into
          a local overlay at once, an indexer answering a remote search covering it from that overlay and reporting
          the rest as uncovered, and phones show "n recent changes not yet searchable" until the backfill lands;
          hosts with the text re-extract each document version a delta adds, check each tombstone against its path's
          history and each live entry against its path, one whose content ref holds the path removed or at a higher
          version, with nothing above it in the index, being a mismatch they backfill, and reproduce merges and
          roll-ups, on a mismatch using their own result and raising SidecarEvent index_mismatch {repo, ref, path,
          signer} (§5.4), indexers for every repo they read (owner decision 150); for an in-ref push that changed
          its signer's head they also re-extract every document the content push at that version changed, as the
          writer extracts it (a binary version, a path under the never row and a chunk D6 skips yield no doc_key),
          skipping what the erasure set at the push's epoch lists, and hold that the index at that version holds
          each resulting doc_key at that version or above, in any of the signer's files or the bucket's shards; a
          missing one is a mismatch, the host's own entry standing for it, the path queued for a backfill and
          index_mismatch naming the signer and the head file the push wrote, so a writer cannot hide a document
          it commits behind a changed head (owner decision 621); both checks are bounded by the effective ref
          version at the pin, the ref's version plus the base versions along its overlay bases, which no path
          version exceeds (11.7's versions), so an entry of a path's chunk above it is never honest: a live one is
          planted, as a never-held entry is, and a tombstone is a mismatch whatever the path holds at the pin,
          since readers take it over every version the path reaches below it: where the text keeps the chunk
          live at the pin it hides a document, the host's own entry standing for it, and where the path is
          removed or binary there, or the chunk past its text, index_mismatch names its signer and file with
          nothing to repair; the omitted-document check counts an entry only at or below the bound, and an entry
          at or below it that the device cannot place passes as before (owner decision 669); phones compare an
          opened document with its row; every writer of a ref writes its index, so an agent could otherwise hide a
          document or plant hits
off       a ref with no index: hosts with the text scan it (exact, linear), phones and browsers match names and,
          for mail, i/'s fields, and the result says "index off"; mail is searched so on every host, by i/'s
          entries of the messages the person's inbox lists, newest first and up to a bound, and the result says
          what it left out: the text past a message's start, mail older than it got, mail it couldn't read; an
          index in a newer format turns search off for that ref, status "update"; no search reaches a secret,
          config or mailcfg repo; an owner-bound repo's
          reader that is not one of its owner's consented devices (an EvsShare subject, the audit reader) deposits
          §16.8's read receipt naming the index files before it decrypts them
```

**Remote search (owner decisions 175-178).** With no designated search indexer, which is the default (owner decision 177), every repo follows owner decision 155's download. Where one is designated, an app host's "search more", never a keystroke, sends its query end to end over §6.6's RPC on the pair's Network contract (`SEARCH` 0x1404, `SEARCH_RESULT` 0x1405; D-PROTO-21) to an indexer that may answer, which searches what it holds and returns verified hits. §18.4 owns the requester's mode (`on`, `own`, `off`), the notice it shows before another member's device is first asked, and the UI states; the engine is root `search_remote_*.go`.

```text
who       per repo, first an own search indexer (a device of the requester's member) that reads it; an owner-bound
          repo only on a consented device of its owner (owner decision 126), so the requester's own vault and
          mailbox never reach another member, and a repo another member shared by EvsShare only on that owner's
          search indexer; a team repo (general, record, team_record, the directory) otherwise on one network-scope
          search indexer that reads it, a tagged one answering only team repos, its sponsor named; in a personal
          network every indexer is own; never secret, config, mailcfg or deposit-only repos
eligible  eligible(d, R, p), which each side evaluates in its own newest verified state at every send and every
          page, never from a list made earlier, so a stale or forged view reaches nothing the other refuses: d's
          newest IndexerSet at some scope names search, unretired, and d is not revoked, parked or suspended; d is
          a ur daemon host advertising Hello feature bit 0; p is an admitted member device, untagged and not
          ephemeral, revoked, parked or suspended (in v1 an app host); d and p are in RepoReaders(R) (§8.12); for R
          owner-bound to M, consented(d, M) (§8.5), d's designation at member scope, or at network scope where the
          config state holds one member, or d the network's indexer enclave's running incarnation that M's own
          device seated as R's reader (owner decision 752; DESIGN-COMPUTE.md §11.10), the phone taking that seat
          in RepoReaders(R) as d's consent evidence, so only the incarnation M's device verified answers, and
          only M asks; and p reads R as M's consented device or by an EvsShare; for a team R, d
          is a device of p's member or its designation is network scope; d holds a whole snapshot of R's index
          under its background policy (§18.4), its all usable (retained, above) where the request's scope is all,
          with R's index on in a format and normalizer d reads; the indexer's verdict for a repo is the first that
          holds of REFUSED_NOT_READER, REFUSED_NOT_CONSENTED, REFUSED_SCOPE, REFUSED_INDEX_OFF, REFUSED_FORMAT,
          REFUSED_ALL_ABSENT, SERVED_INDEX (no text of the ref, or a bad file its local layer does not cover) and
          SERVED_TEXT (DESIGN-DETAILS.md section 7, 7.2.2)
auth      the phone checks d's IndexerSet, admission and consent evidence in its own config (owner decision 6) and,
          before the first request, §6.4's identity binding with HelloResult's bit 0, run afresh where the Hello that
          stands lacks the bit, since a Hello keeps its bits for 10 min and may be older than d's designation, start
          or update; a failed binding alarms and drops d until its admission changes, and a fresh Hello without bit 0
          alarms once and skips d for 2 min, after which it is asked again; each reply's coverage carries the (v, C_v) its cursor pinned,
          matched at the phone's own version (else §6.4's FORK alarm) or at its next sync, never prompting a read
order     the first two own search indexers asked at once, for the repos each may answer (first the one that
          answered last within 10 min, then by rendezvous hash of the two sidecar_ids, the first 8 bytes of
          SHA-256 over a label and the two ids, ascending), the first page 0 to serve a repo wins it and the
          other reply is dropped, with no hedge delay, at two exchanges and two indexers' CPU a search (owner
          decision 391), no pair kept warm (owner decision 609); a further own indexer is asked alone, and only
          when neither of those two can be; then, where `who` allows, other members', the one that served this
          member's repos within 24 h first, else by rendezvous hash of (member_id, indexer sidecar_id), one at a
          time and sticky until it fails, so a member's queries reach at most one other device for a set of
          repos; repos sharing a first choice go in one request of at most 64, and the phone remembers for 24 h
          which repos each indexer served (DESIGN-DETAILS.md section 7, 7.2.3; details/RemoteAsk.tla, §22.8)
failover  no first page within Search.RemoteTimeout (3 s, 5 s metered), RESOURCE_EXHAUSTED, UNIMPLEMENTED or a
          repo refused in coverage sends those repos to the next eligible indexer, read from the config state
          then; a later page with no reply by its deadline is asked once more, the same search_id and page,
          before its leg fails, and page 0 is never sent twice under one search_id, so no late copy of it opens a
          cursor again; CURSOR_EXPIRED reopens the search once, under a new search_id; an open leg is judged
          again whenever the config state moves, and one whose indexer may no longer be asked ends with no skip,
          its reply in flight dropped (DESIGN-DETAILS.md section 7, 7.2.4); liveness comes from the Hello a
          search sends where it finds no session (online 10 min after a HelloResult within 3 s, a failed indexer
          skipped for 2 min; D-SDK-27), with no keepalive (owner decision 609); a repo no indexer answers, in off
          mode or behind an unanswered notice follows owner decision 155's download; an indexer seen again while
          the search screen is open is asked once more for the repos that fell back
```

```proto
// sidecar/protocol/search.proto (11.14): remote search over §6.6's RPC, MessageType SEARCH 0x1404 and
// SEARCH_RESULT 0x1405 (§6.11). No oneof (§6.11's rule); nothing compressed; every body padded (sizes, below).
message SearchRequest {
  uint32 search_version = 1;          // 1
  fixed64 search_id = 2;              // random per search, chosen by the requester; names the cursor
  uint32 page = 3;                    // 0 opens the search; n asks page n once page n-1 arrived; a repeat
                                      //   of n returns page n again
  fixed64 supersedes = 4;             // an earlier search_id of this requester, whose work and cursor end; 0 none
  uint32 steps = 5;                   // the reply's size in 16 KiB steps, 1-4; v1 requesters send 1
  uint32 scope = 6;                   // page 0 only: 1 latest (buckets), 2 all (buckets, then all)
  string query = 7;                   // page 0 only: §16.10's grammar, <= 512 B and 16 terms, NFC as typed;
                                      //   the indexer normalizes it with each index's normalizer
  repeated SearchRepo repos = 8;      // page 0 only: <= 64 repos the requester reads and asks of this indexer
  int64 since_ms = 9;                 // page 0 only; 0 unbounded
  int64 until_ms = 10;                // inclusive, as since_ms; a reopened search narrows it to resume
  SearchFilters filters = 11;         // page 0 only: §16.10's filters
  bool fuzzy = 12;                    // page 0 only: near hits even with 3 or more exact hits
  reserved 13, 14;                    // group_by and withhold_untrusted, for later requesters
  bytes pad = 15;                     // zeros, sizing the body to exactly 4,016 B
}
message SearchRepo { bytes repo_id = 1; bytes ref_id = 2; }   // ref_id empty: the repo's default ref
message SearchFilters {               // <= 768 B as encoded in a SearchRequest
  repeated string agents = 1;         // agent labels, or agent ids in hex
  repeated bytes sidecar_ids = 2;
  repeated bytes member_ids = 3;
  repeated bytes run_ids = 4;
  repeated string session_ids = 5;
  repeated uint32 kinds = 6;          // RECORD.md's kinds
  string path_prefix = 7;
  repeated SearchField fields = 8;    // field:text terms
}
message SearchField { uint32 field = 1; string text = 2; }    // 11.14's field numbers (1 subject, 2 from, ...)
message SearchReply {
  uint32 search_version = 1;          // the version answered
  uint32 min_version = 2;             // this indexer's supported range
  uint32 max_version = 3;
  fixed64 search_id = 4;
  uint32 page = 5;
  uint32 status = 6;                  // SearchStatus
  uint32 phase = 7;                   // 1 latest, 2 all, 3 done
  bool complete = 8;                  // no later page holds a hit
  int64 checked_through_ms = 9;       // SERVED_TEXT repos: the time of the newest candidate not yet accounted
                                      //   for, so every newer one was checked and returned on this or an
                                      //   earlier page if it matched; 0: none is left
  repeated SearchCoverage coverage = 10;   // page 0: one per repo named; later pages: none
  repeated SearchHit hits = 11;       // as many as fit the steps, at most 20
  SearchCounts counts = 12;
  bytes pad = 15;                     // zeros, sizing the body to exactly steps x 16,384 B
}
enum SearchStatus {
  SEARCH_STATUS_UNSPECIFIED = 0; SEARCH_OK = 1; SEARCH_PARTIAL = 2; SEARCH_TOO_BROAD = 3;
  SEARCH_CURSOR_EXPIRED = 4; SEARCH_INVALID = 5; SEARCH_UNSUPPORTED_VERSION = 6;
}
message SearchCoverage {
  bytes repo_id = 1;
  bytes ref_id = 2;
  uint32 served = 3;                  // SearchServed
  uint64 ref_version = 4;             // the (v, C_v) the cursor pinned (11.9): the text pin when SERVED_TEXT;
                                      //   the index pin when SERVED_INDEX and the index is in the ref; else 0
  bytes chain = 5;                    // <= 32 B
  int64 ref_time_ms = 6;              // that version's signed time
  int64 latest_from_ms = 7;           // the oldest bucket day searched
  uint32 uncovered = 8;               // pushes past indexed_through that this indexer's text does not cover
}
enum SearchServed {
  SEARCH_SERVED_UNSPECIFIED = 0; SERVED_TEXT = 1; SERVED_INDEX = 2; REFUSED_NOT_READER = 3;
  REFUSED_NOT_CONSENTED = 4; REFUSED_SCOPE = 5; REFUSED_INDEX_OFF = 6; REFUSED_ALL_ABSENT = 7;
  REFUSED_FORMAT = 8;
}
message SearchHit {
  bytes repo_id = 1;
  bytes ref_id = 2;
  bytes doc_key = 3;                  // 11.14's doc_key, the same on every reader, so merges match
  uint64 version = 4;
  int64 time_ms = 5;
  uint32 doc_kind = 6;                // 1 file, 2 mail, 3 record, 4 derived (a run card)
  string locator = 7;                 // the path or derived name, <= 512 B, which the requester opens
  uint32 state = 8;                   // 1 verified, 2 confirmed, 3 possible, 4 near
  string correction = 9;              // near: the corrected term, <= 256 B
  uint32 partition = 10;              // 1 current, 2 previous, 3 older or retained, 4 all
  uint32 trust = 11;                  // 1 own, 2 member, 3 untrusted, relative to the requester (§16.10)
  bytes signer = 12;                  // the version's writer sidecar_id
  repeated SearchField fields = 13;   // display fields from the row, at most 8, each <= 256 B
  string snippet = 14;                // verified hits: <= 200 B around the first match
  uint32 line = 15;                   // files: the first matching line
}
message SearchCounts { uint32 checked = 1; uint32 verified = 2; uint32 possible = 3; uint32 near = 4; uint32 masked = 5; }
```

```text
exchange  page 0 carries the query, scope (v1 phones send 2), repos, since, until, filters and fuzzy; the indexer
          authorizes, pins a snapshot per repo and answers with coverage for every repo named and the first hits;
          later pages carry only search_version, search_id, page, supersedes, steps and pad; one page in flight a
          search, page n only after n-1 arrived, a repeat of n returning the cursor's last reply unchanged
ranking   across SERVED_TEXT repos candidates go in one order, newest first by (time, the repo's place in the
          request, doc_key), over every partition; a page reads all's shards only when the order reaches the newest
          row all holds, by the oldest and newest times the manifest keeps for each file; each is verified against
          the text before it is returned, and one whose text the indexer does not hold at that version is returned
          as a phone would judge it; checked_through_ms is the time of the newest candidate not yet accounted for, a
          hit held back for size included, so every candidate above it was examined and returned if it matched, ties
          at that time not claimed; phase 1 while that candidate is newer than every all row, 2 after, 3 with none
          left; SERVED_INDEX repos' confirmed and possible hits follow, ranked as a phone ranks them, and near hits
          come last, when a term has fewer than 3 exact hits or fuzzy is set, and these claim nothing; TOO_BROAD
          moves no span (DESIGN-DETAILS.md section 7, 7.2.5; details/RemoteCursor.tla, §22.8)
sizes     every request body exactly 4,016 B, one envelope, timeout_ms always 10,000; every reply body exactly steps
          x 16,384 B (steps 1-4, 1 in v1), failures after parsing included; nothing compressed, no Cancel, no early
          or short reply; errors decided before parsing are small envelope Errors that depend on the requester's
          identity, rate or build, never on a query; a builder rule fills the size with no wire change: a body is
          the one deterministic encoding of its message, pad last; every other field stops at the body's size less
          131 B, so pad is at least 131 B and its length takes two bytes or three, removing the 1, 2 and 130 B
          holes, and a reply whose other fields would leave exactly 16,387 B returns the most hits, at most 20, that
          leave another gap, holding the rest for the next page (DESIGN-DETAILS.md section 11); SearchFilters is at
          most 768 B encoded in a SearchRequest, so page 0 holds at most 2,987 + 3 + 768 = 3,758 B against its 3,885
          B budget and every request fits, a search whose filters pass 768 B staying on the device with
          FallbackReason none, local search keeping no such cap; a body that cannot be sized is never sent short:
          UNAUTHENTICATED (§6.4's identity check), PERMISSION_DENIED (not an admitted, untagged, non-ephemeral
          member device, or no search designation or Search.RemoteServe off), RESOURCE_EXHAUSTED (retry_after_ms),
          UNIMPLEMENTED
status    OK; PARTIAL (2 s of CPU or 1,000 verifications ended the page, more to come); TOO_BROAD (a partition over
          20,000 candidates: header-confirmed hits and counts, complete); CURSOR_EXPIRED (search_id unknown, idle 10
          min, superseded, a third search of the requester, or an ERASE, CUT or lost read in its scope; the phone
          reopens once); INVALID (a wrong size, a non-zero pad, a query over 512 B or 16 terms, over 64 repos, an id
          of the wrong length, steps outside 1 to 4, a malformed filter or SearchFilters past 768 B, a field the
          receiver does not know at any depth, or a body that is not the one deterministic marshaling of the message
          it parses to, checked before its pad's zeros, while a reply failing those is no reply);
          UNSUPPORTED_VERSION, judged first, so a later version's request is never INVALID, a requester raising
          search_version to send a new field, SearchRequest's reserved 13 and 14 included, and falling back to
          version 1's fields for an indexer answering a lower range (owner decision 390); a request for a page other
          than the cursor's or the next is INVALID and leaves the cursor, and a lost read, the requester's or the
          indexer's, ends it (DESIGN-DETAILS.md section 7, 7.2.5); per repo in coverage, SERVED_TEXT, SERVED_INDEX
          or a refusal, which sends that repo on (failover, above)
limits    requester: at most 2 open searches an indexer, a third's page 0 superseding the oldest, 30 requests a
          minute (burst 10), 64 repos a request, a larger scope split by indexer, then by 64; indexer: per requester
          the same, else RESOURCE_EXHAUSTED before parsing; Search.RemoteSearchCount (4) computing beside §16.10's 4
          local searches, RemoteQueueCount (16) waiting at most 1 s, RemoteCpuPerMinute (30 s of CPU a minute; this
          and the page's 2 s charge a compute slot's busy wall time on the injected clock, summed across slots for
          RemoteCpuPerMinute, which over-counts under contention, so a page ends PARTIAL early and never late),
          RemoteCursorCount (64) cursors idle at most 10 min, each at most 16 KiB of resume state plus its last
          reply; a lost reply is retried by page and answered from the cursor, not §6.6's idempotency cache, which
          holds only mutating methods' responses, and SEARCH mutates nothing (§6.6)
serve     the indexer authorizes in its own state, naming a refused repo in coverage, never as an error; its checks
          run in one order, none before the third reading the body, so nothing a relay sees before then depends on a
          query: the contract's class (bit 0), the errors before parsing, the body, the cursor table, authorization
          in its newest verified state (each repo named at page 0; the requester and each repo the cursor serves at
          a later page, a failure ending the cursor), the snapshot and text view pinned at page 0 and held to the
          cursor's end, then the page, stored as the cursor's last reply before it is sent; since_ms and until_ms
          are inclusive bounds on a row's time (DESIGN-DETAILS.md section 7, 7.2.5); it runs this subsection's plan
          over the buckets, retained buckets and all it holds, plus its local overlay for pushes past
          indexed_through that its text covers, verifying against its mirror, mounted tree or bare repository
          (11.11, 11.13), with masks, newest wins and searchable_days; it reads nothing from evs, api or gkm for a
          remote search, reporting in coverage what it lacks, so evs sees nothing of one on either device; a daemon
          designated for search keeps all of every repo it reads within Search.CacheByteCount (16 GiB), answers no
          index-off repo (REFUSED_INDEX_OFF), holds at most 8 MiB of working set a search, its masks probing the
          version table (newest, above), and persists no query (§5.9, D-CORE-17)
phones    never serve: readers ignore search on a read_only or ephemeral subject, ur indexer add refuses it on an
          app host, and app-host builds set Search.RemoteServe false and never advertise bit 0; a laptop daemon may
          serve, within the CPU window
merge     per (repo, ref, doc_key) over the remote pages and the phone's own hits, the strongest claim by class
          first, a verified or confirmed claim before a possible one before a near one, then the higher version,
          then verified before confirmed, then an indexer's claim before the phone's, then the leg whose first page
          arrived first, a leg's claim taken only for a repo that leg serves, so no indexer demotes what another
          source claimed as a match by claiming a higher version in a weaker state, and a claim verified at an older
          version may show above a newer possible claim of its document, opening it reading the newest version and
          judging that, with no alarm; in a SERVED_TEXT repo whose coverage reported uncovered 0, a local possible
          or near hit with time_ms above checked_through_ms, and at or below the request's until_ms, that no indexer
          claims in any state moves to a collapsed "n not matched by <device>" row only when the index rides the
          content ref and the phone's own pin of it is at or below the leg's pinned version, or its time is more
          than SkewGuard (40 min, evs's 10 min clock bound and 30 min for a push in parts) below ref_time_ms, the
          only test for a companion index, whose entries trail their content, so a phone ahead of the indexer keeps
          its possible matches of the 40 min before the indexer's pin possible (owner decision 392); the phone's own
          confirmed hits always stay, hits newer than the pinned version keep the phone's state, and SERVED_INDEX
          hits merge as possible, dropping nothing; a hit from a repo the request did not name or the phone does not
          read is dropped with an alarm; the phone's ERASE and erasure-set masks and read checks (§5.9) apply; an
          opened hit is extracted and checked against the query, its doc_key and version, and a mismatch, or a local
          confirmed hit inside the checked span that no page returned where the index rides the content ref, the
          leg's pinned (version, chain) equals the phone's own pin, the confirming field is not cut at its cap and
          the repo's uncovered is 0 (owner decision 392), raises SidecarEvent search_alarm {mismatch or omission,
          indexer, repo} (§5.4), three mismatches in a day skipping that indexer for 24 h and voiding its legs'
          claims and spans in open searches (DESIGN-DETAILS.md section 7, 7.2.6; details/RemoteMerge.tla, §22.8)
readings  (owner decision 391, every time and count a Search setting) a personal network, for eligibility, is a
          config state with one member; candidates run newest first over every partition, all's shards read only
          when the order reaches all's newest row; a read lost mid-cursor ends the cursor, CURSOR_EXPIRED on the
          next page and a refusal in the reopened search's coverage; a reopened search resumes by narrowing until_ms
          to the last checked_through_ms, with no new field; an indexer remembers an ended search_id for
          CursorTimeout and answers every page of it CURSOR_EXPIRED; a losing reply is dropped, not merged; another
          member's indexer is sticky over the search's whole scope for 24 h; a refused repo is not asked of that
          indexer for 10 min and a failed indexer is skipped 2 min, both in RAM only; and a/m, the erasure set and
          the settings file are in the latest set every searching device keeps
```

**Erasure, holds, limits, on and off.**

```text
keys      in slot-keyed repos (record-class repos, group inboxes) each versionless index file keeps one key (settings
          is versioned), in a slot that only
          that path's versions name, reused by each next version until checkpoint rule (4), a CLOSURE or a rekey
          draws a fresh one in a new slot (11.7's versionless keys), so an overwrite writes no slot; in general
          repos it sits in the segment header (11.6) and goes with the segment; a device's search cache keeps
          each kept record's wrapped key beside it, never a key: the segment header's in general repos, and in
          slot-keyed ones the slot's 72 B block (under fek of the slot key's generation, AAD "UR evs 1.0
          object key") with that generation and the segment's, so a search reopens a kept file after the
          round that fetched it without reading evs (§5.9's holds row; owner decision 289)
cut       an erasure's first push on the index's ref (the entry's own, or ur/index) is its CUT (11.12): it adds its
          documents to the ref's erasure set (x, Files and format) and moves the ref's index_epoch, so every index
          push but a CLOSURE built before it is refused and rebuilt without them (commit path's epoch row); readers
          mask each listed document, at or below its version, from the CUT on, a run card being listed through the
          epoch its CUT names, so at every version of that epoch or an older one (owner decision 459); a set
          version from a signer who may not erase its documents is ignored and alarms (the directory, §16.11), the
          signer of a CUT judged at its push's own auth pin, one pinned before the device's window taken unjudged as
          every such statement is (11.9's judged row), so a set goes on counting once the admin who signed it has
          gone, and another admin's erasures and the ref's index go on over it; a
          CUT that lists documents again for an erasure already complete, a late copy's or the directory's
          30-day sweep's later-signed card's, has its call's rewrite list again (erase, below; owner decision 673),
          a rewrite that finds the erasure dropped from the set since, by another erasure's CUT, saying so, and
          the directory then CUTs those documents once more (11.12's reconcile row; owner decision 675)
erase     at a head at or after its CUT the eraser, which reads the erasure's progress by its newest ERASE and,
          where a CUT of its call listed documents again, lists before it trusts a complete it reads (owner
          decision 673), lists every index file holding the document: each writer's slots
          and large entries in each bucket, the bucket shard holding it, and the one all shard holding it, found by
          a/m's days and that shard's doc table (I-EVS-11), a list no later push lengthens; CLOSURE pushes on the
          index's ref rewrite each in place without the document (at the storage limit or while spent, in pairs
          sized to the eraser's allowance, 11.13's wait), padded to the replaced version's exact length, so 11.12's
          rekey bound holds and the size shows nothing, each under a fresh key in a new slot; each pair's ERASE
          destroys the old slots' keys (the entry's own going with the erasure's first ERASE, owner decision 61),
          and every stored version of those files, staged bytes still in a batch included, shares one of them; the
          purge deletes the old ciphertext and slots a minute later; the ERASEs also name the key of every index
          path whose retained version still holds the document (a version a hold kept, a writer slot reused after a
          merge, a shard the document left, a bucket a roll-up removed, found from the ref's history, whose walk
          reads each retained version under the content hash its sealed fields carry and takes one whose slot key
          an earlier ERASE destroyed as unreadable, with nothing left to hold, so a resume after a later erasure
          goes on; owner decision 642), a live one rewritten under a fresh key by a CLOSURE first, so no stored
          version keeps an openable key (owner decisions 61, 133; FI-19); a CLOSURE refused 409 for a path
          another push changed after the list rereads
          that path's history and rebuilds; no watch follows an ERASE, and no indexer takes part; after its CUT the
          eraser folds each run card the CUT lists again from its stream's head and enters it full in its own head,
          in a re-entry push built in a companion push's order that carries no other document, since every entry is
          full and no surviving version rests on an erased one (§16.8, §16.10; owner decisions 459, 584), an eraser
          that does not mirror the log fetching at most IndexEraseSettings.CardFetchByteCount (16 MiB) of a run's
          source entries a card and past it entering nothing; a listed card's files are rewritten whether or not it
          was folded again, and each device that held the stream's entries when it applied the ERASE folds the card
          again 10 min after the CUT, a backfill's wait, unless the index already holds it above the list (owner
          decision 461)
unchecked an ERASE or CUT of a removed device that no reader can vouch for (§16.8) must not become real through an
          index: until a person has answered for that device, the buckets holding a document it names are neither
          merged nor rolled up while every other goes on; that document's text is found by no search and handed to
          no agent; and a run card with such a source waits by itself, the stream's pin going on past it. In
          a mailbox such an ERASE hides nothing (§15), so its index goes on as if there were none. The record's
          index isn't connected yet, and whoever connects it builds this first
bound     an erasure's cost is the index file versions erase lists, not its document count: one message or entry with
          one version is one document per 1 MiB chunk of its text, each chunk in a writer's slot or a large entry,
          then a bucket shard, then all, and a backfill, a late companion push, an absorbed slot or a hold adds
          copies; 11.13's wait row bounds it from those bytes, the eraser's allowance and its turns (owner decision
          146; §20.7), and the eraser's device shows what is left (§5.4's erasure event); staged slots count as the
          CLOSURE's inline records
writers   a writer whose head an erasure rewrote, or whose push a CUT outdated, gets 409 at its next push and
          re-applies its entries without the erasure set's documents (commit path)
holds     a hold keeps the index content that existed at its placement, staged copies written to seg/ at
          evacuation, and later churn is purged as usual, since a hold collects nothing new (11.13's hold rule;
          owner decisions 133, 161); it never pauses an ERASE, so slot-keyed index content stays unreadable
limit     at the storage limit or while spent, heads ride content pushes and stop with them; merges, roll-ups and
          builds add payload and wait, search answering from the partitions as they stand; an erasure's CUT is
          maintenance, and its CLOSURE is taken within 11.12's bounds and its eraser's allowance, each index file
          one ?closure=1 upload; an eraser's re-entry push adds payload and waits as builds do, holding back no file
          of its erasure, every object of which is rewritten and destroyed on schedule, and a listed run card stays
          out of search until a fold of it lands (erase, above; owner decision 584, which reversed owner decision
          395's hold-back of a resting diff's files); a DROP whose index rewrites need an upload is sent again
          once without them, the rewrites left to the backfill, which adds payload and waits as builds do, the
          listed versions' postings staying in the index files, masked by the kept version's newer entry (newest
          wins), until it runs under the limit, the gap the drop row accepts for a signer that does not hold the
          index; the same holds on a metadata cluster at §19.9's cohort limit (drop, below; owner decision 620),
          and the whole row holds there: the index's upkeep takes evs's 507 CLUSTER_FULL as it takes the storage
          limit's QuotaRefusal, its Retry-After the wait, so an admin's off command goes in steps on a full
          cluster, the files first, then a deletion the cluster accepts, then the off version once there is room,
          and the off version, an eraser's re-entry push and its CLOSUREs wait as at the storage limit, showing
          §5.4's waiting state, a deletion never blocked for an index reason (owner decision 649)
drop      a DROP push also rewrites in place, without the listed versions, each index file holding a listed version
          of a dropped path, padded to the replaced length as erase's rewrite is, with no ERASE or CLOSURE flag,
          replacing in the same push the head of each writer whose file it rewrites and the manifest of each bucket
          whose shards, sealed slots or large entries it rewrites (dependency, above), the kept version's full entry
          staying where it is; the purge deletes the replaced ciphertext a minute later, and a writer whose head it
          rewrote re-applies (writers, above); a signer not holding the index leaves the rewrite to an indexer
          serving the repo for search, else the next capable writer, within 10 min as a backfill, searches masking
          the older version meanwhile (newest wins); the rewrite lands at commit, so a cancel loses nothing; hosts
          with the text reproduce it and raise index_mismatch on one that left a listed version's postings; a DROP
          refused 409 INDEX_EPOCH is rebuilt and signed again by its device under the person's same confirmation, or
          sent without its index rewrites, left to that backfill; evs's boundary rule admits the rewrites (11.7's
          boundary row; owner decision 619), and a client sends the DROP again without them on 409 DROP_BOUNDARY,
          for an evs older than that rule; a DROP that carried rewrites and is refused for their upload, a bucket
          or all shard, with a QuotaRefusal at the storage limit or while spent, or 507 CLUSTER_FULL on a metadata
          cluster at §19.9's cohort limit, is sent again once without them, so a DROP, which frees storage, is
          never blocked by its index; that send marks its uploads ?drop=1, its kept heads' own, which §20.7's
          drops row takes at the limit within the network's day, while a refusal of them, past it or on a full cluster,
          goes to the person (limit, above; owner decision 620)
off       an admin's settings version turns the index off (never the team directory's); that device, or an
          indexer, removes <root> but settings in one push listing each file, whose content the purge deletes,
          the ref's erasure set staying for a later build to apply, and never DELETEing ur/index, which would
          drop the settings file whose absence means on; at the storage
          limit or while spent the settings version, a new inline record, is refused, so the device removes the
          files first (a deletion, accepted), writes the off version once under the limit and not spent, then
          removes heads writers re-created meanwhile
on        a device holding the repo's text builds the index under the lock: documents changed in the latest windows
          into their buckets' shards, older ones into all, in pushes of parts, the erasure set's documents left out
          (commit path's epoch row); migration to storage format 2 builds it the same way (§23)
rebuild   a new normalizer or index format builds .ur-index/i2 beside .ur-index/i1, then removes i1; the ref's
          erasure set and index_epoch serve both roots
site loss the index re-seeds as versionless files do, its erasure set first, or a device holding the text rebuilds
          it, applying that set: an indexer serving the repo for search, else its next capable writer (§19.10; owner
          decision 177)
```

**What the server sees** (§2.8's evs-26):

```text
shape     one versionless directory per indexed ref, or the ur/index ref: a small staged overwrite in each indexed
          push (the writer's head, whose size step shows roughly how much text the push indexed, as its content
          sizes already do); a shard rewrite per ~128 KiB of entries; once per window a bulk removal and shard
          rewrites, rarely with a newer bucket's shards taking a promoted entry (roll-up's step 4); CUTs and CLOSUREs at
          erasure (a CUT a staged rewrite of its ref's erasure set, whose size step shows roughly how many
          documents pending erasures hold, and a 409 INDEX_EPOCH for each index push it outdates), and a drop's
          rewrites, shaped as an erasure's; on ur/index, pushes that trail content pushes by up to a minute on
          1 KiB blocks, else five minutes (owner decision 172)
reads     which index files each device reads, and when (evs-4, evs-7): a first sync of a repo's index, a fetch to
          verify and each opened hit show that the device read those files, and a phone's or browser's on-demand
          "search more" that no indexer answered, that its person searched past the buckets; background sync and
          reproduction hide most of it
remote    an app host's remote search: relays see each request's and page's time and fixed size, and api's contract
          rows each contract's creation and close reports as for any peer's, so when a phone searched through an
          indexer and how many exchanges it took (owner decision 609); evs sees nothing (§2.8's connect-5)
never     a query, which documents match it, or which trigrams documents share: fetches follow sync position, sizes
          are Padmé-padded (shards by the keyed pad as well), and nothing is compressed across documents
```

### 11.15 Performance and concurrency (verified in §22)

| Path | Target |
|---|---|
| Commit → hint at an online subscriber | p50 ≤ 300 ms, p99 ≤ 2 s |
| Local push (≤ 64 KiB) → remote commit, desktop | p50 ≤ 1 s |
| Agent commit on device A → visible on device B | p50 ≤ 2 s, p99 ≤ 5 s |
| Head read, file ≤ 1 MiB | p50 ≤ 250 ms on desktop, ≤ 600 ms on mobile |
| Head read 100 versions behind its pin | statements ≤ 100 KiB, verify ≤ 20 ms on mobile |
| Head read of a path a later 100,000-change push left alone | adjacent-leaf proofs of ~1.4 KiB a path level, never its change list |
| Throughput per repo | ≥ 50 MB/s on desktop, ≥ 5 MB/s on mobile |
| evs working set | ≤ 4 MiB in the iOS app process (§18.4); never a whole file, segment, part, list or delta base over 1 MiB in RAM: bodies seal and open by 64 KiB frame, the writer and the reader each holding one, sealing streaming each body from its content's Blob and reading only an inline chain (at most 16 KiB padded) whole; a segment PUT streams from its Blob or the mirror, every attempt reading it again; delta bases, a history diff's at export included, apply from a Blob; every other part, list, reply and file goes through Blobs too (Blobs, below; owner decisions 814, 815). Tests on every path stream files many times the bound under §22.5's heap probe, which samples the live heap after each collection of a stopped-world child process, its growth held under 4 MiB: sealing and segment uploads at UploadConcurrency, reconstruction through ReadHead, the history export, format 1's segment builder and reader, Blobs, and each path owner decision 815 streams, beside the record and kind-5 codecs' 2 GiB runs and the git delta's within its settings |
| Drive writes per push on the metadata set | ≤ 43 KiB per drive at 2× year one's mix; ≤ 0.8 DWPD and 50% of rated write IOPS at any load but P0 work past the refill, which owner decision 186 exempts (11.13) |
| Versionless content after its replacement | readable ≥ 60 s; deleted within ~2 min, ≤ ~26 h when its committing process failed (the sweep) |
| Staged versionless content | ≤ 4 KiB per drive a version; no HDD write when replaced before its batch's evacuation |
| Index entries per push | each changed document's whole key set, full (owner decision 584): about 1.9 to 3.5 KiB for a 29 KB to 137 KB source file, a 1 MiB document per changed chunk of a large file (11.14) |
| Index extraction | one pass in fixed memory on app hosts: at most 150 KiB beyond normalizer 1's buffers and one key bitmap, whatever the message (owner decision 389) |
| Drive writes per indexed push | in-ref ~7 KiB on 4 KiB blocks, ~4.3 on 1 KiB; a companion push a whole push, at most one a minute per writer on 1 KiB blocks, else one every 5 minutes (11.13; owner decision 172) |
| Latest buckets, 100 messages a day | both ≤ ~5.4 MB; each file ≤ 1 MiB, decrypted by frame within the working set above |
| Search masks | one probe per candidate, lazily in rank order, into §5.9's version table through 256 KiB of cached pages a process; no set of the partitions' keys in memory; the table updated at a swap within 1 MiB (11.14) |
| Cold "search more" | first progress ≤ 500 ms; each shard's hits ≤ 100 ms after it lands, ≤ 300 ms on phones and page Workers; complete within the missing bytes over the throughput, plus 1 s (§16.10's cold contract) |
| A drop | nothing deleted before `not_before_ms` + 25 min, nor before evacuation's horizon passes by 12 min the time evs saw the drop committed, 25 h 12 min to 26 h 12 min after a `now` drop (owner decisions 204, 397); a job's two passes read ≤ 32 MB/s; 10,000 segments deleted in about 17 min; ≤ ~0.3 MB written a metadata drive for a drop whose job runs 10 min |

**Blobs (owner decision 815).** Every path that would hold a file, a segment, a part, a list, a reply's objects or a delta base, evs's own and mail's and the record's through evs alike (§15.7, §16.8), holds it in a `Blob`: immutable bytes of a known size, kept in memory while the budget of the operation that made it lasts and past it in the sealed store's scratch chunks of 64 KiB, encrypted at rest (§5.9). Every Blob one operation creates, a read, a plan or a push, shares one `BlobBudget`, 1 MiB by default, so an operation holds at most that budget in memory whatever it touches; a write's content, the previous version it reads and its diff share one, so a write holds about 1 MiB of Blob memory beside the diff encoder, about 1.9 MiB on a phone. Scratch chunks live in §5.9's scratch files, whose path binds them to scratch use, never durable and swept at startup. A `BlobWriter` writes forward, with an optional limit; a `BlobReader` reads, seeks and reads at an offset, holding one reused 64 KiB chunk, zeroed before each reuse; consumers take a `BlobSource`, a reader at offsets with its size; and `BlobSection` and `BlobConcat` are views that copy nothing. Blobs replace every ad hoc spill, owner decision 814's included, and hold their bound whether written or read. A file whose sealed size passes its kind's existing limit, a directory card's 16 KiB (§16.11), a record deposit batch's 1 MiB where it holds more than one entry (§16.8) or a settings or index file's cap (11.14), is refused before any of it is read, with no new limit; a stream file, which has none, is read through a Blob, as is a deposit batch of one entry past that bound, which RECORD.md section 5.4 allows and the record seam parses from its framing alone, its entry and sealed body views of the batch's bytes and its body checked frame by frame. The record's other large bodies take Blobs too: ingest journals a lone entry past the bound as a store file of its own and pushes it from a Blob, the record writer's session bodies and the held bodies under `bodies/` are Blobs under their operation's budget, deposits stream their entries as Blobs, and an agent-signed entry, `RecordEntry.version` 3, has its subkey sign the body's SHA-256 under `record-agent-hash`, so a signed body streams through its hash, never held whole to sign or verify (§16.8's storage row; RECORD.md section 5.3; owner decision 815's follow-ups 13, 14, 16 and 17).

**Concurrency.** Pushes to one ref meet only at its head's If-Match: a file-mode loser with disjoint paths retries inside evs, so one ref sustains roughly 20-50 pushes/s; a git-mode loser gets a stock non-fast-forward and merges. Distinct refs never contend. In the twenty-agent test (§22), agents write their own refs in real time, and a merge into main every 60 s meets another in its ~60 ms window about 2% of the time, then merges again.

**Fan-out** (owner decision 780). A part carries up to 1,024 entry writes and a client posts up to four parts at once, so step 4's reads, one per changed entry, window place and reuse, and a read's first round, one per named path, could put thousands of GETs in flight at one block, each dialing its own connection, and a store that resets them under load turns each part into a 503 whose retry repeats the burst. evs therefore bounds the store reads one push attempt, one read request or one GET .../refs has in flight at `EvsSettings.EntryReadConcurrency` (64): step 4's round, its entries' source copies and prefix states included, a seal's parts, a read's two rounds in either form, the streams form's heads and each ref's reads after them included, and a page of heads. Each attempt reads through its cluster with slots of its own, so attempts never wait on one another's reads there: a read takes a slot just before it is sent and gives it back when it returns, a GET when its body ends, fails or is closed, a read streaming an object to its client once the object is sent, and a read past the bound waits for a slot under the attempt's ctx, failing with that ctx's error, unsent, when the ctx ends first; writes take none, the write budget holding them. And the file clusters cap the connections each `FileClusters` instance opens to one host on its transport at `FileClusterSettings.MaxConnsPerHost` (64), `MaxIdleConnsPerHost` raised to match, one base transport a host shared by every cluster of the instance that names it, as each block's backstop against any engine's burst; a request past the cap waits for a slot under its ctx until its deadline, failing unsent past it, and marks no host failed for that wait, nor for a 503 or a cancel at its own deadline once it reached its connection with less than `FileClusterSettings.DeadlineHostMinimum` (1 s) left, the queue rather than the host having spent the rest, nor for a streamed body its client failed (server 59c454d96; owner decision 790). A host is still marked by such a refusal of a request given a second or more, and by resets, failed dials, other 5xx answers and `ResponseHeaderTimeout`, while marker and drop DELETEs, whose deadlines are under a second by design, mark none for a 503 or their cancel. The floor, which covers both clocks' 100 ms, took `FileClusterSettings.DeadlineClockMargin`'s place, read where the margin was (`fileClusterSend.tooLate`), as file-cluster-probes-and-floor built it (server ef7a76d86). On a quiet store a part's step 4 then takes about 16 round trips instead of 1, as does a read naming 1,024 paths, and one push's burst can queue other requests' reads behind the transport cap. A store connection held at a client's own pace counts against no cap (owner decision 787): the segment upload route's PutStream, the client's body streaming through the lb, and a read's GETs of the slots, map parts and segment ranges it streams to its client, in either form, go on a ctx `sidecar.WithBlobClientPaced` marks, and each host's capped client keeps a second, paced one, whose base transport is the capped one's without `MaxConnsPerHost`, shared like it by every cluster of the instance that names the host, so a slow uploader or reader holds none of the connections a burst's requests wait for, bounded, as before the cap, by the lb's per-address limits; pages, records and staged segments read whole and every request of a push stay capped, as do the engine's own streams, containers and evacuation's moves. The stores' own checks go through that uncapped transport too (owner decision 790): each cluster's admin info GET and its sentinel HEAD, every 30 s (§19.4's evs row), and evs's and gkm's probes, a LIST of `place/` for one key on the first cluster every 5 s or 10 s, mark their ctx with `sidecar.WithBlobProbe`, beside `sidecar.WithBlobClientPaced`, and `FileCluster` sends a marked LIST or HEAD, and the admin route, through the host's paced client, so a check measures the store, not this process's queue, a periodic check being no burst; deadlines and the deadline header stay as they are, and a store that truly fails still fails closed, an unanswered check going stale at `CheckStaleAfter`, its cluster's writes and settle refused as before. Built with the floor (file-cluster-probes-and-floor, server ef7a76d86, 3520dbc18; sidecar f8d87bad): the clusters choose a request's client by what it is, so a write stays capped whatever its ctx says.

**Local stores (owner decision 816).** A local store answers the same routes over `evs/store` streams, so each request costs the path's round trip, a relay's by default and none on the holder itself, where hosted evs costs the lb's, and the holder's disk where it costs the clusters': a head read's 2-3 GETs are 2-3 round trips of the path, and a push's 3-5 store round trips become disk operations behind one; the targets above hold on a direct path or a LAN, a relayed path adding its round trip to each request; the holder's own sidecar reads in process, and the cache answers a repeat read, or any read while the holder is away, with no round trip. Throughput is the smaller of the path's and the disk's, which bounds a phone's sync and a migration alike, a migration moving each byte once at that rate and the wizard estimating its time from it. A holder carries only its own network's load, so no write budget applies: the twenty-agent test's 4.3 pushes a second ask ~50 GETs and ~15 PUTs a second of one disk (11.13's load rows). §22 runs these targets on both backends (D-TEST-19).

### 11.16 Alternatives considered

| Option | Pros | Cons | Verdict |
|---|---|---|---|
| Plaintext paths (PLAN.md:59), or a sealed client index ordered in Postgres (the drafted Q-EVS-1 (c)) | Server-side paths; or only repos and refs visible | Names, shape and sizes in the clear; or 3-RTT cold reads, client-side GC, Postgres on the storage path | Ruled out (owner directive; owner decision 2) |
| A per-ref lock with a fencing token | No retries | One more round trip; a stalled holder still writes, since no store condition spans two objects | Rejected; the git-mode seal lease lives in the head |
| Disjoint git landing, then a merge push by any writer | No client retry | No defined tip until the merge; two pushes per landing; automatic merges | Rejected (owner decision 141) |
| A server-made deterministic merge commit | No client work | Merges shared branches automatically (sidecar/design/market2.md:519) | Used only for file-mode export |
| Folds every ~10 s or 32 versions | Fresher entries | Agents pushing every ~10 s fold each push alone: ~3 index writes, ~54 KiB a drive | Rejected |
| One head PUT for several pushes, or batches per repo | Fewer writes | Gains only past ~50 pushes/s a ref; most repos see under one a second | Rejected |
| A head per version, created If-None-Match | ~5 KiB less a push | Owner decision 2 fixes the head If-Match as the commit point | Rejected |
| MinIO pools for the metadata tier | One namespace | A multi-pool PUT checks its precondition only in the pool it picks (11.3) | Rejected (owner decision 145) |
| go-git as the local server | No git binary | v6 is a beta (https://github.com/go-git/go-git) | Rejected |
| Versioning per ref, or a separate per-path attribute object | Simplest purge | The index must change in the content's push; or a mutable object outside the commit point | Rejected |
| Purge at evacuation, 25-26 h after replacement | No queue in evs; a day to restore | Replaced content lingers a day | Rejected (owner decision 161); kept as the sweep |
| Small versionless content as its own NVMe object, HDD segment or inline record | Simple | ~12.5 KiB a drive a version; an HDD PUT and DELETE a version; or kept in packs | Rejected: staged in batches |
| A purge watermark in batch headers | No redundant HEADs at the sweep | A field, look-ahead reads and a rule for ~1% of year two's HDD operations | Only if §22.8's hdd row shows the redundant HEADs matter |
| A fresh key and slot per versionless version in slot-keyed repos | Uniform | A slot create (~9 KiB a drive) and delete per overwrite | Rejected: one key per path |
| A server-registered index prefix confining versioning 2 | evs enforces it | A prefix per ref, re-registered every path epoch | Rejected: readers check |
| A hold pausing every purge | Simple | Keeps content created after placement | Rejected (owner decision 133) |
| Content-defined chunking for versionless dedup | Dedups insertions | Chunk sizes fingerprint content; keyed CDC's keys are recoverable (ePrint 2025/558) | Rejected |
| Versionless git blobs | No LFS | Breaks exact oids, export and old checkouts | Rejected |
| Trust git-lfs's pre-push uploads to cover a new tip | No daemon work | git-lfs uploads only objects of commits the remote's old tip does not reach, so a force push to an ancestor, a new ref at old history or `--no-verify` uploads nothing | Rejected: the tip check (11.11) |
| Touch every object a new tip requires on each push | No timing margin | A new branch over k objects writes k versions | Rejected: touch only versions 5 days old or more |
| A two-phase prune: condemn, wait, then remove | Pushes write only for condemned objects | A format field, and a fence every push must time | Rejected |
| Keep the newest n versions, or d days | Undo | n× storage, or due lists | Rejected (owner decision 165) |
| A new index delta file per commit | No overwrite | An entry, a marker and its collection: ~15-37 KiB a push | Rejected |
| Sealing an index head into a new path per seal | Simple | ~27-40 KiB of path churn per seal | Rejected: a reused slot ring |
| Merging each full head into shards at once | No sealed slots | A <= 1 MiB HDD PUT and DELETE per seal (~125 a second in year two) | Rejected |
| One index head file per ref | One read gives the state | Every committer rewrites one path, so disjoint pushes collide | Rejected |
| zstd over shards, blocks or doc tables | ~25-40% smaller | A size oracle for injected mail and commits (DBREACH, https://crypto.unc.edu/papers/dbreach.pdf) | Rejected |
| Padmé alone on shards | Simpler | A probe at a padding boundary reads a trigram's presence per rebuild | Rejected: a keyed pad |
| 16 MiB all objects | ~10-25% smaller | Past 11.12's 1,088 KiB closure upload, so an erasure at the floor takes days | Rejected |
| All shards by doc-key hash range | A document's shard is computable | Every roll-up rewrites every shard | Rejected for roll-up order |
| Dead-document bitmaps in all | Cheaper roll-ups | Old postings linger; erasure still rewrites | Rejected: one version per document |
| Diff entries, on any earlier entry in the bucket or on a full entry their writer keeps in its own files (owner decision 385) | Entries in proportion to the edit: a 1% edit's diff is 92-279 B against a 1,057 B median full entry | A base a merge or another device's push can take away, or kept slots; chains; erasure re-entering an edit resting on an erased version, and the order of its CLOSUREs | Rejected (owner decision 584) |
| Every index entry full, no diffs | Self-contained entries: nothing resolves through another file | About 3.7 times the entry bytes and merges on edited file-mode and git-mode refs, which phones following them fetch | Chosen (owner decision 584) |
| Deletions as empty doc-table rows or flag bits | No new table | An empty posting set is also a live document with no trigrams, and names no ref | Rejected: a tombstone table |
| Tombstones kept in all | Roll-ups never touch a newer bucket | All keeps every deletion for good | Rejected: a roll-up promotes the carried entry into the newer bucket's shards instead (owner decision 385) |
| A mask set of every bucket key, built per search | Simple | ~7.6 MiB of keys alone at 500,000 changed files, past a phone's 4 MiB working set | Rejected: §5.9's version table, probed per candidate |
| A watch after the ERASE, by the eraser's device or an indexer, re-closing racing copies (the 41ba6670 rule) | No format change | Not a barrier: a crash, or a push delayed past the watch, publishes a copy under a key the ERASE never named; no indexer exists by default (owner decision 177) | Rejected: the CUT and index epoch (11.12) |
| A per-document erasure check at evs | Exact | evs cannot see documents (owner directive) | Rejected: an opaque epoch and a sealed erasure set |
| The epoch fencing CLOSUREs too | One rule | Another eraser's CUT would void a CLOSURE whose uploads its eraser paid for at the floor (owner decision 146) | Rejected: CLOSUREs only replace versions, and path CAS orders them |
| A fixed per-message erasure wait, indexing at most one 1 MiB document a message | A next-day promise | Backfill copies, absorbed slots and holds still multiply copies, and long messages lose search | Rejected: the wait from closure bytes, with progress (11.13) |
| A companion ref per git ref | Per-branch isolation | A head and roll-ups per agent branch, no shared companion push | Rejected: one `ur/index` per repo |
| Drop by a path spec alone, with no signed list | A smaller payload | Epoch and token mistakes delete another path's history; no cross-check | Rejected: an explicit list that the client and resolve cross-check |
| Keep the old head unlisted, with no re-write | No extra version | Its diff chain keeps listed content reconstructable | Rejected: the head is written again |
| A reverse citation index (segment to citing versions) kept in `pidx/` at evacuation | Scans read `pidx/` only | A permanent NVMe cost on every push for a rare action | Later, if §22.8's `drop` row shows scans binding |
| Same-mode or no-stream reuse rules, so scans skip refs | Smaller scans | New format-1 rules, each a hole a skipped ref could fall through | Rejected: every ref is scanned (owner decision 173) |
| One scan, no independent verify | Half the reads | One scanner bug deletes live content | Rejected |
| Rewrite shared slots and packs without the listed parts | Frees more at once | evs cannot see key indexes or record ownership, so a wrong list destroys live keys | Rejected; compaction owns containers |
| A hold refuses the DROP | A visible refusal | Reveals sealed holds | Rejected (owner decision 184) |
| k-of-n signatures for a drop | Collusion needed | Blocks routine hygiene, where a window does the same | Rejected (owner decision 183) |
| A boundary below the head | Keeps recent history | Keep-last-n by another name | Rejected (owner decision 165) |
| The ref's owner may drop on owned refs | Self-service | Bypasses repo admins | Rejected: repo admins (owner decision 173) |
| Store the drop in the access log | Ordered with grants | Not ordered with the path's versions, so the head re-write cannot be atomic with it | Rejected: a push on the ref |
| Ask an indexer for verified hits | No download; verified hits, better typo correction, exact CJK checks | Relays see timing; the indexer sees the query | Chosen where an indexer is designated, none by default (owner decisions 175, 177, 178) |
| Replies sized to the next 16 KiB step their content needs | Fewer bytes for short results | Sizes show a result-size class | Rejected: one fixed step (steps = 1), a round trip per ~20 hits |
| Requests sized to the query and scope, or padded to 16 KiB | Fewer bytes; or one step for both | Lengths show query and scope size; or 4× the bytes and five frames, hiding nothing more | Rejected: one 4,016 B body |
| An envelope Error for every failure, or a Cancel message | Simple; frees indexer work sooner | Sizes after parsing show failure kinds; a Cancel's small frame shows an abandoned search | Rejected: padded statuses after parsing; supersede and expiry |
| A contract class of its own | Policy could cut it | The gate marks which contracts carry search; a new class for C13 to seal | Rejected: the pair's Network contract, data or control (D-PROTO-21); admins retire `search` instead |
| Any member device answers, with no designation | More coverage | No anchor for disclosure; any member could collect queries | Rejected: owner decision 175 says indexers |
| Other members' indexers only by opt-in | Strongest privacy | Turns off what owner decision 175 turns on | Rejected |
| Blind the query: trigram ids, or PIR | The indexer learns less | Trigrams reveal the query; verification needs the words; PIR costs orders of magnitude more | Rejected |
| Phones as indexers | More indexers | Battery, 16-32 MiB budgets, no all, no text, iOS suspends | Rejected |
| The indexer brings partitions current before answering | Fresher results | evs sees a fetch at every search | Rejected: it answers from what it holds |
| The owner's indexer deposits a receipt for an `EvsShare` reader | Parity with D-MCP-18 | An evs write at search time | Rejected: the local served record (§5.9) |
| Remote search on every keystroke | Verified bucket hits while typing | Relays and team indexers see every keystroke's query | Rejected: "search more" only |
| Group by agent on the indexer | One call for agent views | Paging and merging groups across two sources | Rejected for v1: phones group the hits they hold |
| Community: content local, control repos hosted | One policy, one log and server gates for a multi-device network | URnetwork holds a free network's policy and log, which the owner wants on its devices | Not taken (owner decision 816's answer 1: everything local) |
| Community: file sync to the indexer | A plain file copier | A second storage path beside evs's, with its own conflicts, checks and search | Not taken (answer 2: the indexer runs evs, one code path) |
| Community: online only, or a read-only cache | No queue and no conflicts | Nothing works, or nothing is written, while the indexer is away | Not taken (answer 3: work locally, sync later) |
| Community: stores capped by default, or caches unbounded everywhere | Bounded disks; or one rule | Refusals on disks with room; or phones filled by their cache | Not taken (answer 4: unbounded stores, a 2 GiB phone cache) |
| The bar for every unsynced write | One signal | It nags at every offline edit | Not taken (answer 5: migrations only, a quiet sync status) |
| Clashes resolved without asking: keep both with the network's control, or merge same-named repos | No questions | A silent choice the person may not want | Not taken (answer 6: ask per clash) |
| A downgrade blocked until moved, or hosted copies read-only with no deadline; a lapse given a chosen downgrade's 30 days, or never deleted | No deadline; or nothing deleted | A downgrade held hostage; or URnetwork keeps a free network's bytes forever; or a lapsed card treated as a choice | Not taken (answers 7 and 13: 30 days after a chosen downgrade, 90 after a lapse, then deleted) |
| A small hosted drop box for Community's deliveries | Mail lands while every device sleeps | Content held on URnetwork's servers | Not taken (answer 8: senders retry) |
| Scheduled encrypted backups of local stores, or nothing beyond plain words | Durability without a person's act; or less to build | A schedule, a target and a restore path now; or a loss unexplained | An export now, backups [Later](DESIGN-DEFER.md#evs-scheduled-local-backups) (answer 9) |
| Gates enforcing one store's log through api | Server defense in depth | Api holds and judges the network's policy | Not taken (answer 10: devices enforce alone) |
| No enclave as store indexer, or an enclave's scratch disk copied at moves | The store stays on the person's own devices; or today's providers suffice | A person with no computer of their own has no network store; or an unplanned restart loses the store | Not taken (answers 11 and 12: an enclave on a persistent volume only) |
| A merged repo's history re-signed as new pushes by the migrating device | No cross-log rule for readers | Its signers, times and provenance lost, readers syncing it afresh | Rejected: the EvsMoved boundary (D-EVS-82) |
| A merged repo carrying its source's log beside it | Pins judged exactly | A second log kept for the repo's life, and its signers' rows with it | Rejected: the boundary |
| A cache separate from the sealed mirror | Its own eviction | Two copies of an object and two seal paths | Rejected: the mirror extended (D-EVS-76) |
| A store sealed again under the device's R_n | Metadata hidden at rest | The service holds a key, and every move, export and import must unseal | Rejected: disk encryption covers it (D-EVS-72) |
| A whole store frozen for each move | One cut-over | The store refuses writes for the whole copy | Rejected: a cut-over per repo (D-EVS-77) |
| §20.7's closure allowance and pacing at a local cap | One rule on every plan | They divide a hosted network's room among erasers and pace shared drives, which a holder's disk is not, so an erasure would wait days for nothing | Rejected (D-EVS-75) |
| Devices learning of the network store only from a code the person types | No server state | Islands could not show the bar after a designation | Rejected: §9.6's live listeners list of `evs/store`, a hint checked by admission (D-EVS-73) |
| Api's store row, a hint the designating device writes and every client reads | Found with the holder offline | A server row naming a Community network's holder | Not taken (answer 23: sockets lists listeners; D-EVS-73) |
| Islands reaching one another only through a store indexer | Nothing to pair | A person's devices with no always-on computer reach nothing of each other's | Not taken (answer 19: pair islands) |
| A pairing that opens each island's store to the other device | A paired device reads the receiver's mailbox itself and works offline from its cache | Each device would see another's storage, and keys would cross islands | Rejected: reach alone, mail read live through the receiver (11.13.1's pair row; §15.4) |

### 11.17 Decisions proposed

**D-EVS-1 (proposed).** Plaintext git lives only on reading sidecars; evs holds segments, index entries and signed pushes and never parses git. *Why:* server plaintext is a design error (CONVENTIONS §0).

**D-EVS-2 (withdrawn).** Superseded by owner decision 2: the token tree replaced the sealed client index (D-EVS-12).

**D-EVS-3 (proposed).** Blobs are git-delta chains under 11.7's checkpoint rules. *Why:* PLAN.md:50 and :63; a reconstruction reads at most 17 records and 1.5× the file size.

**D-EVS-4 (withdrawn).** Superseded by owner decision 2: ref CAS lives in `head/` objects (D-EVS-13).

**D-EVS-5 (proposed).** Only the §5 identity key signs pushes, which name `sidecar_id` and `client_id` and are pinned as (ref, version, C_v); agent attribution is sealed. *Why:* I-4, I-16 and PLAN.md:59.

**D-EVS-6 (withdrawn).** Superseded by owner decision 2: the server keeps a path index of objects (D-EVS-12).

**D-EVS-7 (withdrawn).** Superseded by owner decision 24: the local git tier ships with `git-remote-ur` (D-EVS-15).

**D-EVS-8 (proposed).** Owned refs sync in real time; shared git-mode refs serialize by tip CAS, with explicit client merges, and file-mode refs land disjoint pushes by path-level CAS; no conflict is resolved automatically. *Why:* sidecar/design/market2.md:513-531; owner decisions 2, 24, 141.

**D-EVS-9 (withdrawn).** Superseded by owner decision 2: usage flows as events (D-EVS-16).

**D-EVS-10 (proposed).** Record-class owned refs are append-only streams, and deposits end in a reader's CONSUME. *Why:* §16's chains need streams a stolen writer cannot rewrite (Q-ARCH-9 (a)).

**D-EVS-11 (proposed).** Kinds are fixed at creation; `vault`, `mailbox` and `secret` (any number a member, such as §13.8's ACME account keys) bind `owner_member_id` and are read only by the owner's consented devices (§8.5), their `EvsShare`s' subjects and owner decision 63's audit reader. *Why:* owner decision 126; sessions and mail stay with their owner unless shared (R-ACL-11, R-KEYS-9, R-TRUST-7).

**D-EVS-12 (proposed).** Paths are 11.6-11.7's token tree, re-keyed by a signed map bound to its source head, any version at or below the head, and keyed by its hash, plus a tail for paths created since: due within 24 h of every drop of a key holder or expiry, or, while two source epochs stand, once one drops, every due batched and none holding a creation or a new name (owner decision 585, which reversed owner decisions 229, 414 and 569), a new ref starting in the newest epoch its creator holds while deposit and erasure refs, named by random ids, stay at epoch 1 (owner decisions 228, 232); re-keyed when a mapper commits, which a creation block of at most 2 min, 10 min past due, assures; at most two source epochs overlap, each cluster's copies sharing 250 operations a second that §19.9 plans by live entries per rotating ref, the copy translating directory rows a fold carried and removals during it leaving removed entries, so no read falls back to a stale source, and a client names a path's token only in epochs at or above the lowest it holds evidence the server saw it in, so no name created after cut-over gets a source-epoch token but one sent within 5 s of it. *Why:* owner decisions 2 and 64, with no index rewrite per CI reap, no epoch starved by steady creation, and no removal stopping a team's new names, at the cost of a removed holder testing new names for up to 24 h (owner decision 585).

**D-EVS-13 (proposed).** evs is stateless over 11.8's objects, each repo's on the cluster its `place/` names: only the head If-Match decides; all else a push writes is immutable or an index cache that committed records rebuild; readers use only versions the head history names. *Why:* owner decisions 2, 20, 145; no lost response or cleanup removes committed data.

**D-EVS-14 (proposed).** Subscriptions are token-prefix leases per path epoch, Redis soft state that holders re-create after a loss, answered once the lease exists; hints carry only server-held fields, versioned by the push sequence, a Redis counter seeded from the master's clock, so it restarts above every earlier value. *Why:* owner decisions 2, 17, 136.

**D-EVS-15 (proposed).** The local tier is the system git behind the daemon's authenticating fronts plus `git-remote-ur`, with plaintext only on loopback, TLS or ssh beyond it, and owner decision 81's committer hook. *Why:* owner decisions 24, 81, 84 and 130, without a go-git server.

**D-EVS-16 (proposed).** Stored bytes are each repo's `seg/`, `pack/` and `hp/` object sizes plus its batch-resident record lengths, less held-only objects and superseded containers, counted nightly and moved by usage batches; at the limit only payload-adding uploads and pushes stop, with D-QUOTA-3's exceptions. *Why:* stateless evs has no counter to lock, and shared batches cannot be listed per repo.

**D-EVS-17 (proposed).** Owner devices, first the indexers designated for `mirror` (owner decision 150), mirror record-class repos and the config in full, slots included, and re-seed evs after a site loss, erasures first and slots last; a repo admin's EvsReseed lets readers accept a shorter history as a loss. *Why:* owner decisions 90 and 94 keep no operator copy; a slotless mirror cannot open unread entries; an indexer's mirror stays current while other devices sleep.

**D-EVS-18 (proposed).** The write gate is the head CAS: a commit's authorization and generation pins pass §10.6's predicate against evs's newest authorization state, read within 5 s, and never fall below the head's; a push that creates or re-creates a shared ref carries an auth pin at or above the log position of the repo's newest rule set (owner decision 416). *Why:* owner decision 5 leaves no server transaction, and a separate gate object cannot fence the commit.

**D-EVS-19 (proposed).** Deletion is a `repo/` state machine that follows the access log: RepoDelete or RepoRestore is filed first and the route, or taskworker's reconciler, applies it; restore and shred contend for one CAS, the timer waiting out api's 7-day RepoRestore window; terminal `shredding` precedes any key destruction, and deletion ids fence jobs. *Why:* owner decisions 82, 133; no restore returns a keyless repo, and no re-seed trusts a log that shows a deleted repo live.

**D-EVS-20 (proposed).** A push over 1 MiB or 1,024 entry writes travels in up to 1,024 hashed parts that its signed statement binds and one head PUT commits; a git-mode one holds a seal lease of at most 2 min. *Why:* imports and large merges stay one atomic, verifiable git push.

**D-EVS-21 (proposed).** 11.13 budgets every metadata write in drive bytes, which bound its IOs too, with leases, the push sequence and gkm acks in Redis and a per-network fair share that sheds the heaviest network first. *Why:* every drive takes every write (owner decisions 21, 116, 140).

**D-EVS-22 (decided; owner decision 141).** Refs have a mode fixed at creation: git-mode refs commit only on their tip and keep the original commits, which export rewrites only from the first commit holding a blob a committed ERASE destroyed, each rewritten commit noting its original (owner decision 671); file-mode refs use path-level CAS and export one deterministic commit per version. A file-mode writer may also sign EXACT_HEAD to require the version and chain it read. Head mode writes file-mode refs only. *Why:* git commits bind tree and parents (owner decisions 2, 24, 81).

**D-EVS-23 (proposed).** A push id names one statement, whose retry returns its original version; an unknown outcome resolves from the head and at most two log pages, or stays unknown; a refusal the head does not settle for good is answered only once a head CAS records the push id, its code and its statement's time bound in the head, at most 8 records a ref and one a second, else 429, and every attempt of that push id that reads the record gets that refusal; no answer deletes anything, and evacuation deletes only a dead push's slots. *Why:* a store can apply a write and lose its response, and another attempt of the same push id, a client's retry or the lb's re-send, can reach evs at any time, even after another attempt's answer reached the client, so only state the commit point covers keeps a refusal true; a fence timed by attempts' arrival cannot.

**D-EVS-24 (proposed).** Log pages hold the signed statements (at most 1 KiB each), and the head window names each recent one's place and hash; head readers verify every statement after their pin and the one behind each entry they read. *Why:* owner decision 7 for every reader (Q-EVS-6), at one block per head write.

**D-EVS-25 (proposed).** Orphans are found without the log: hourly evacuation resolves every batch record, which names every slot its push listed, fencing a pending record's ref, one with no head by a placeholder head; and an unadopted segment or path map, found by the nightly LIST, is deleted only once evacuation's horizon has passed every batch that could adopt it (owner decision 203). A dead record's slots are deleted only as that record's own, by the origin each slot object carries (owner decision 399; DESIGN-DETAILS.md section 14). *Why:* an upload that never reached the log is otherwise invisible; a grace period cannot fence a late commit, and a fence cannot reach a ref that does not exist yet, but every commit leaves its record first.

**D-EVS-26 (proposed).** Erasure is a committed ERASE push that destroys every key of every representation: each retained version, each derived-field chain, the search index's files included (re-keyed first, by a CLOSURE push that only replaces committed file versions, each new chain within Padmé of the one it replaces, taken at the storage limit with size-bounded uploads within its eraser's own rate and daily allowance, which has a floor §21 cannot lower) and the deposit, which is slot-keyed; with the index, a CUT on each index ref first fences its publication (D-EVS-66), and its first ERASE takes the entry's own keys, which re-key nothing. *Why:* owner decisions 61, 133, 146; a shared index or live deposit would otherwise outlive the erasure, and no admin's closures spend another's.

**D-EVS-27 (proposed).** Segments are addressed only by content id, locators carry a kind with two reserved values, and `spidx/` is reserved, so packing needs no format change. *Why:* locators are signed and cannot be rewritten; Q-OPS-2.

**D-EVS-28 (proposed).** The local tier publishes through git's proc-receive hook with per-ref statuses, no atomic pushes and a durable journal of intent, whose outcomes are read from the ref's history by push id. *Why:* a pre-receive hook cannot report per-ref outcomes or survive a crash between the remote and local updates, and a statement sealed under random nonces cannot be sent again after a restart.

**D-EVS-29 (proposed).** The head holds the commit point and a window of 64-byte entries (push id, statement hash prefix, place, path digest, flags), at most ~9 KiB: one block on each drive per commit. *Why:* every push rewrites the head on all 8 drives, plus a backup (owner decision 140).

**D-EVS-30 (proposed).** evs group-commits push, part and seal records into immutable minute-bucketed batches of at most 256 KiB, written at once when load is light, within 20 ms under load, and evacuated whole after 25-26 h. *Why:* bursts, and a process's stream to a cluster past ~50 pushes/s, share one create and one delete per batch (owner decision 140); at ~8 evs processes a set near capacity sees ~1-1.6 records a batch.

**D-EVS-31 (proposed).** `idx/` holds only committed versions, folded lazily (the oldest 64 at 96 unfolded, the rest after 10 min idle, always before a page-out and in a path epoch's own commit), a file's newest version per fold and every directory delta in order; a removal writes, If-Match and only over an older version, a marker that keeps the path's version, and markers go in head-announced collection windows once the horizon passes them by a base range, their DELETEs cancelled before the window ends, and folds over covered markers held past it, by margins that cover the clock bounds and the cancel's lag; a creation's version is max(its push's effective base version, on an overlay its base_version plus its chain's base versions, a standing removal's) + 1, so a path's versions never restart once its marker goes, nor fall below those it held on a base ref; reads and the CAS read an entry only after a head and merge the window versions after that head's folded_through; a directory's versions may repeat and fall under merged deltas, its newest being the delta committed last (owner decision 685). *Why:* a busy path is written once per fold, nothing pending evicts a committed version (owner decision 140), and a DELETE, which MinIO applies unconditionally, could remove an entry a later fold wrote; a file's versions must only rise, for 5g and the search index's newest-wins rule, whose documents are files and never directories (owner decision 148), while a directory's deltas merge with no path-level CAS, so its reader holds it by its newest delta's commit version, which only rises (11.9).

**D-EVS-32 (proposed).** Hourly evacuation moves each repo's records and log pages older than 24 h into one HDD pack once they reach 256 KiB; below that it moves the records into NVMe parcels while the log pages wait at log/, both packing within 7 d. *Why:* owner decision 136's residency, with whole-batch deletes and no tiny HDD objects.

**D-EVS-33 (proposed).** evs, gkm, api and taskworker share each metadata cluster's write budget (0.8 DWPD and 50% of rated write IOPS on its busiest drive not under heal), a bucket that every measured drive byte drains, P0's included. P0 safety work (`rev/`, `proj/` and `projrows/` writes, `hold/`, `repo/` lifecycle, shred steps, ERASE, CUT and CLOSURE pushes within their rate and every slot rewrite, Removes and REMOVE rotations) issues at once, never queued or refused, its bytes reported by kind and drawn from the bucket down to zero, past which they are P0's excess, forgiven; every other class issues only while the bucket holds it, restarting when a P0 storm ends and ramping up as the bucket refills, so their writes stay within the budget less the P0 writes the bucket held, and their IOs within it too (at least 512 B each, ≤ 39% of rated). P1 pays at admission for itself and the P2 work it causes, the deferred part moving into a prepaid wallet that funded P2 spends and the allowance never pays again, so a steady load is admitted at the full physical rate; unfunded P2 takes at most 40% of the allowance; P2 runs in deadline order; per-network fair queues refuse the heaviest network first, never P0 work; segment PUTs likewise queue per network on each segment cluster, refused heaviest first (503) past 50% of §19.6's measured drive-operation capacity. *Why:* owner decision 140, which owner decision 186 amends for P0 writes only: P0 work always runs at once and the wear bound exempts it, since per-tenant rates bound no cluster's aggregate safety work (100 large Teams each shrinking every 5 minutes ask ~2.9 TiB a day a drive, about twice the refill), so a P0 storm can wear the drives past 0.8 DWPD and their 1 DWPD rating, disclosed with §19.8's P0 alarms (11.21; Q-EVS-24); owner decision 190 forgives P0's excess, so a cluster's pushes and evacuation restart when a storm ends, at the cost of the storm's extra wear, ~0.23 drive-writes a 6-hour storm at that stress, which §19.8 counts against the rating; charging P2 at admission and again from the allowance would admit ~27% fewer pushes; a capped P2 would let evacuation outgrow 26 h.

**D-EVS-34 (proposed).** Segment uploads write nothing to the metadata cluster: evs returns a MAC'd receipt that the push presents, and GC deletes an unadopted segment only once every batch record that could adopt it has been evacuated, 49 h or more after its upload, by a DELETE that names the object (owner decision 203). *Why:* markers cost three writes per segment.

**D-EVS-35 (proposed).** Versioning is a per-version setting of a file, signed in its entry version: 0 keeps every version, 1 only the newest's content, 2 the same for the search index's files; config and mailcfg repos, git-mode refs and creates-only refs refuse 1 and 2, and a repo lock refuses 1 (owner decision 168). *Why:* owner decisions 158-160; authority histories and exact git need every version.

**D-EVS-36 (proposed).** Versionless content lives in one-record kind-5 segments whose headers name the introducing push, cited only by that path's next version or a rename target of the push removing it; content padding to at most 16 KiB is staged in its batch, except an ur/lfs object's, always uploaded; slot-keyed repos keep one key per versionless path, which a rename target of the push removing it may take over, each removed path's segment or slot named by at most one new version. *Why:* path-level CAS fences every citation; short-lived small content costs no HDD write or NVMe object, and an overwrite no slot.

**D-EVS-37 (proposed).** The committing evs process deletes replaced versionless content 60 s after the commit is certain; evacuation drops replaced staged content and HEADs every candidate, deleting any still present, so a lost queue leaves content at most ~26 h; a hold keeps only content that existed at its placement. *Why:* owner decisions 161 and 133, with no new object family or metadata write.

**D-EVS-38 (proposed).** Turning versioning off keeps every version written while it was on; turning it on starts history there, possibly adopting the replaced version's uploads; a replaced versionless version reads `collected`. *Why:* owner decision 158's per-revision rule.

**D-EVS-39 (proposed).** Format 1 reserves and refuses every format-2 construct as FORMAT_UNSUPPORTED; a repo migrates when its first push carrying one raises `repo/`'s format. *Why:* owner decision 163, with nothing rewritten.

**D-EVS-40 (proposed).** Directory removals and ref DELETEs list each versionless file below them, and the removal fold carries an omitted file's content ids into its marker, whose collection deletes them. *Why:* evs computes candidates at the commit; an omission costs at most a marker's life of storage.

**D-EVS-41 (proposed).** From v1, git-lfs pointers are backed by the repo's versionless `ur/lfs` store through a standalone transfer agent that touches each object it uploads; before a git-mode tip commits, the local tier's tip check touches each object the tip requires that the old tip did not and whose newest version is 5 days old or more, and refuses the update, naming the objects and `git lfs push --object-id`, when one is gone; an indexer or a device holding every ref prunes daily, from one read of every ref's head, what no tip of that read and no tip, commit, upload or touch of the last N days references, N being 30 or a repo setting of at least 7 days (11.11). That it also keeps what a ref's tip needed when the N days began, which is more than owner decision 162 says, was confirmed by the owner, 2026-12-26. *Why:* owner decisions 141 and 162; reachability is a client computation; git-lfs uploads only what the remote's old tip does not reach, so a force push to an ancestor, a new ref at old history or a skipped hook uploads nothing; touches settle a prune's race at path-level CAS, and a version under 5 days old outlasts every prune start that could miss the tip.

**D-EVS-42 (proposed).** Writers set a new path's versioning from the rules in force at its creation: the repo's, else its network's, else versionless above 64 MiB, a present rule set replacing the next entirely; it persists until a writer changes it. *Why:* owner decision 164; no rule edit flips existing paths (owner decision 167).

**D-EVS-43 (proposed).** A file-mode ref whose documents change in place holds its index under `.ur-index/i1`, changed in the push that changes a document; git-mode refs and streams share `ur/index`, written by companion pushes; every index file but its admin-signed settings is versionless; config, mailcfg and secret repos get none, and an index covers only documents every reader of its ref opens. *Why:* owner decisions 151 and 159; vault entries have narrower readers than their mailbox; it narrows owner decision 156 for secret repos: each holds one credential (11.12), which an index would only copy into postings, and MCP never reads them (§16.6).

**D-EVS-44 (proposed).** Index format 1 is document-level byte trigrams of normalized text on Unicode 17.0.0, one posting set over every field in VByte gaps or bitsets, a front-coded dictionary, doc tables and tombstone tables, with no compression across documents, a keyed pad on shards and byte-exact determinism, extraction included: extractor 1 is specified to the byte and calls no library parser (owner decision 389). *Why:* substring and CJK search at about a word index's size; no compression oracle for injected mail; devices rebuild and verify instead of downloading; a merged deletion must still mask older partitions, and an empty posting set cannot say so.

**D-EVS-45 (proposed).** Buckets are UTC windows of the repo's W days (30, or 7-365) holding entries by signed push time, an entry going instead to the newest bucket already holding its document where that is newer; latest is the current and previous window, and expired buckets roll up oldest first. *Why:* owner decisions 152 and 153; every device computes the same boundaries.

**D-EVS-46 (proposed).** Each writer appends to a head of at most 16,208 B, staged in its push's batch, sealing into a ring of up to 8 reused slots that merges absorb by watermark into bucket shards. Every entry is full or a tombstone, encoded from its own document alone, and every push that writes a writer's file replaces that writer's head (owner decisions 385, 584). *Why:* no index path per commit or seal: a new path costs ~27-40 KiB a drive, an overwrite one entry rewrite per fold; a diff's base in a file another device rewrites cannot be fenced by a push that writes only a head, and one its writer keeps still needs kept slots, chains and an erasure's ordering, which the owner traded for about 3.7 times the entry bytes on edited refs (DESIGN-DETAILS.md section 1; owner decision 584).

**D-EVS-47 (proposed).** Merges and roll-ups are functions of their base version's files, a merge reading no head; a roll-up is one push moving its bucket into all under a versionless lock whose path-level CAS fences a stale runner, applying the bucket's tombstones, which its shards keep until then, and moving a version or tombstone above an older entry that racing pushes left in a newer bucket into that bucket's shards, so all holds no tombstone; readers search every bucket present. *Why:* crash safety and idempotence with no server state (owner decision 157); a deletion must outlive the slot that wrote it until all's row is gone; a roll-up that rewrote a newer bucket's files in place raced that bucket's merges and its writers (owner decision 385).

**D-EVS-48 (proposed).** Index files are at most 1 MiB; an erasure's CLOSURE rewrites those holding the document, listed at or after its CUT, in place, padded to their replaced lengths, under fresh keys in new slots, the ERASE destroying the old slots' keys, which every stored version shares. *Why:* one closure upload per file within owner decision 146's floor; one destroyed key covers staged copies (owner decision 61).

**D-EVS-49 (proposed).** Companion pushes carry a committer's journaled entries at most once a minute per writer on 1 KiB blocks, else every 5 minutes (owner decision 172), with coverage, built from the content ref as read after the index and sent within 5 min (owner decision 386); an indexer, else the next capable writer, backfills pushes unindexed after 10 min. *Why:* a companion per content push would cost a whole push each; an entry trailing its content must not land below a tombstone a roll-up dropped.

**D-EVS-50 (proposed).** Devices fetch whole index files only by sync position, and at "search more" every all shard they lack, youngest first; a search reads only the cache; a device holding a merge's, roll-up's or rewrite's inputs reproduces it against `content_sha256`, downloading only on a mismatch, which alarms. *Why:* the server learns when a device syncs, never what it searches (owner decisions 154, 155); reproduction spares most bucket and roll-up traffic.

**D-EVS-51 (proposed).** A device with a stale cached all keeps the buckets rolled up since, masked, until its all shows them rolled up, an ERASE occurs in the repo or 2W days pass. *Why:* complete coverage with no refresh at search time.

**D-EVS-52 (proposed).** Newest wins: a hit counts only if its partition holds the document's highest version, tombstones and ref tombstones included, masked per candidate through the device's version table (§5.9) over the partitions it holds, the ERASE lists and the erasure sets. *Why:* owner decision 152; erased documents never show while caches catch up; a mask built from every bucket key at each search outgrows a phone's working set.

**D-EVS-53 (proposed).** Hosts with the text verify every candidate they show; others confirm from display fields, mail's `i/` and cached bodies, label the rest possible, fetch nothing to check them, and exclude only confirmed containment. *Why:* owner decision 155; no query-dependent fetch.

**D-EVS-54 (proposed).** Possible matches rank by trigram overlap, after matches and before near hits; under 3 exact hits, desktops expand a term against a local vocabulary and phones by one-edit variants checked in the index. *Why:* on 20 Newsgroups P@5 rose from 0.19 to 0.45 (0.54 with confirmations first), the true hit first from 21% to 68%; the intended word came first 76% (desktops) and 66% (phones) of the time, with no word index (owner decision 155).

**D-EVS-55 (proposed).** Terms under 3 bytes match as whole words through boundary trigrams, and CJK runs are substring terms. *Why:* short words would match nothing, and a CJK character is one trigram (owner decision 151).

**D-EVS-56 (proposed).** Hosts with the text re-extract each new document, check each tombstone against its path's history and reproduce merges and roll-ups, raising `index_mismatch` naming the signer and using their own result; indexers do so for every repo they read. For a push that changed its signer's head they hold that the index holds every document the push changed, an omitted one being a mismatch that names the head file the push wrote (owner decision 621). *Why:* every writer of a ref writes its index (owner decisions 150, 151).

**D-EVS-57 (proposed).** An app host's "search more" asks one of its network's designated search indexers (none by default) over §6.6's RPC on the pair's Network contract; the indexer authorizes the requester and each repo in its own state, pins its cached snapshot, verifies candidates newest first against its text and answers pages with each repo's coverage and pinned (v, C_v), fetching nothing from evs, api or gkm; with none answering, owner decision 155 applies. *Why:* owner decisions 175 and 177; evs stays blind on both devices, and a forged or stale requester view reaches nothing the indexer refuses.

**D-EVS-58 (proposed).** A repo is asked first of the requester's own search indexers that read it, an owner-bound repo only of its owner's consented ones, a team repo otherwise of one network-scope search indexer and an `EvsShare`'d repo of its owner's, each other member only after the app has named them once (§18.4); no app host, browser Worker, or ephemeral or read_only sidecar answers. *Why:* owner decisions 126, 150, 175, 177 and 178; queries stay on the member's devices where they can, reach another's only knowingly and where entitled, and never fan out.

**D-EVS-59 (proposed).** Every request body is exactly 4,016 B and every reply the requester's steps × 16,384 B (1 in v1), failures after parsing included, each body the one encoding of its message (owner decision 390); only failures before parsing are small Errors, and nothing is compressed, cancelled or answered early. *Why:* owner decision 175's padding; with every size set by the requester, relays learn when searches and pages run and the indexer's answer time, never what was asked or found.

**D-EVS-60 (proposed).** The phone merges per doc key, the newest version winning and, at one version, a remote verified state; in a repo the indexer verifies by text, a local possible or near hit no page returned collapses into a "not matched" row when it is newer than `checked_through_ms` and at least 10 min older than the pinned version; the phone's confirmed hits, ERASE masks and read checks always apply, and an opened hit is checked. *Why:* pages stream newest first, so only the checked span proves a candidate false; this bounds what a faulty indexer can hide.

**D-EVS-61 (proposed).** The `directory` kind has one repo per team network, record-class: a shared file-mode `cards` ref, whose `d/`, `r/` and `q/` paths are versionless from its format 2 and checked by readers against their writers; per-writer streams; `ur/index`; and `erasure`, whose ERASE, CUT and CLOSURE take `admin`, as every repo's, held only by its consented, not-read-only admins, a repo owner's revocation erasing through §16.11's erasure runner. Its index is on by kind, with a 7-day window, and refuses `off`; its daemons read moved streams 64 to a request (11.9). *Why:* owner decision 171 gives this repo's index every announcement, specific beside owner decision 156; evs sees no path, so readers enforce writers, as Q-EVS-3's prefix rules, now Later, would, but a reader's check after a key is destroyed restores nothing, so erasure needs an authority evs checks first; owner decisions 177, 181, 182.

**D-EVS-62 (proposed).** A drop is a DROP push (flag 256) on the path's file-mode ref, signed by one repo admin (owner-bound: only a consented, not-read-only device of the owner; never MCP), listing per lineage every dropped version by entry hash and the version that stays; it waits 7 days, in which any repo admin may cancel, `now` skipping the window as RepoDelete's does, and a lock voids it; config and mailcfg repos, git-mode and creates-only refs, directory paths and versionless heads refuse it at evs, and the derived refs and paths it cannot see (ur/index, ur/lfs, .ur-index/) at clients and readers. The signed body says what is dropped; the lists are its signer's enumeration, proved against history by the job and by replaying readers and sent to no reader (owner decision 396). *Why:* owner decisions 126, 173 and 183; a push orders the drop with the path's versions and the head fences it.

**D-EVS-63 (proposed).** A drop deletes only kind-1 segments and slots that only listed versions name; statements, hashes and entry versions without inline records stay, so history verifies, and listed inline content waits for compaction, unserved; the kept head is written as a fresh checkpoint or re-cited chunk set; readers show pending, then dropped, never missing or tampered. *Why:* no diff chain keeps dropped content, and no drop reads as tampering.

**D-EVS-64 (proposed).** From its commit no push may cite a listed version; the job starts 25 min after the window, marks every ref's live versions at one snapshot once evacuation's horizon has passed by 12 min the time evs saw each covered drop committed (owner decisions 204, 397), verifies with a separate implementation at a later one, deletes only objects whose LastModified + 24 h + 2 min the horizon has passed, by a DELETE naming the object, and resumes from `drops/`; its candidates are the ids its listed versions' chains name and nothing else, never a sweep of a repo's segments for ones no live version names, so a git-mode push's history segments, which no entry version names, stay while the push is retained (owner decision 237). *Why:* a mutator cannot move a reference past a scan of immutable history, and two implementations must agree before any DELETE.

**D-EVS-65 (proposed).** A hold defers a drop's deletions silently, the drop reading, listing and billing as finished; stored bytes fall as the job deletes; the DROP rewrites listed versions out of the index; mirrors apply it; compaction may later remove listed inline content, keeping every statement and every byte a live version needs. *Why:* owner decisions 93, 133, 159, 165 and 184.

**D-EVS-66 (proposed).** An erasure's first push on each index ref of its documents is a CUT that rewrites the ref's erasure set, a versionless list of the documents pending erasure there, and moves the head's `index_epoch` to its own version; every other push creating or replacing an index file but a CLOSURE names that epoch at its head CAS, else 409 INDEX_EPOCH, and its builder has applied the set, so delayed, resealed and retried index work (fresh writer-head and large-entry paths, merges, roll-ups, builds, backfills, DROP rewrites and companion journals) cannot publish a listed document after the cut; the eraser lists index files only after it, so no watch follows the ERASE; an erasure resumes from the sets and its ERASE notes on its eraser's device, else after 25 h on another device of its member that may erase, else, once its eraser is revoked, on any such device. *Why:* the meta review's F09: path CAS fences only paths a CLOSURE rewrites, a hint is not a barrier and a network has no indexer by default (owner decision 177), so FI-19 needs a durable cut at the index's one commit point; evs enforces an opaque counter and the set stays sealed (owner directive); CLOSUREs stay outside the epoch so that no eraser's CUT voids another's paid uploads (owner decision 146). What is erased for good also leaves the read cache of the member's other devices, but never a write that still waits there (owner decision 1359; being built, 2026-12-25).

**D-EVS-67 (proposed).** An erasure's wait is stated from its rekey objects, not per message: at the storage limit or while spent, with B closure bytes left when its allowance first refuses it and allowance A, its last pair commits after at most the ⌈B / (A - 1,088 KiB)⌉-th 00:00 UTC that follows plus one pacing turn per upload of that day; its CUT and its first ERASE, of the documents' own keys, land at once; the eraser's device reports each erasure's state, remaining objects and bytes, next try and finish (§5.4, §18.5). *Why:* the meta review's F19: one message is one document per 1 MiB chunk of its text, and backfills, absorbed slots and holds add copies, so the fixed next-day bound did not hold; owner decision 146 asks §11.13 and §15.7 to state the wait, and an estimate from the eraser's own allowance and turns is that statement.

**D-EVS-68 (proposed).** A git-mode push carries what its ref's readers do not hold: commits and raw objects as bytes, blobs as entries or history records, and names the other refs' versions it relies on (owner decisions 236, 237, 238). *Why:* exact oids on every device and in export; a pull or merge costs its own commit; owner decision 81 checkable by readers.

**D-EVS-69 (proposed).** A device's git refs move only by applying evs's versions in order under one rule; a local ref that holds what evs's does not goes to a conflict branch, published and never resolved automatically (owner decision 240). *Why:* D-EVS-8; no crash, lost answer or race can lose or duplicate an update.

**D-EVS-70 (proposed).** Sealing, segment uploads and the history export stream: sealing streams each body from its content's Blob into its frames, only an inline chain read whole; a segment PUT streams from its Blob or, on a re-seed, the mirror, with its exact length as Content-Length, every attempt reading it again, so none holds it in memory, and a local read failure ending it; the history export applies a diff to its base from a Blob; and working-set tests hold each path's heap growth under 4 MiB (11.6, 11.8, 11.13, 11.15; owner decisions 814, 815). *Why:* the owner's answer; R-EVS-14's 4 MiB holds only if every path around the 64 KiB frames streams as they do.

**D-EVS-71 (proposed).** Every path that would hold a file, segment, part, list, reply or delta base holds it in a Blob, in memory while its operation's one budget (1 MiB by default) lasts and past it in the sealed store's unsynced scratch chunks; parts are read and checked one at a time, decoded changes walked from disk, and a file past its kind's limit refused by its sealed size unread (11.6-11.9, 11.15; owner decision 815). *Why:* the owner's answers; one abstraction and one budget an operation bound memory on every path, where each ad hoc buffer and spill set its own.

**D-EVS-72 (proposed).** A local store is held by one device's storage service: evs's own code, with gkm's routes and the log's, over a local backend of files under `<state>/store/<network_id>/`, one per key of 11.8's families and of the first cluster's network objects, each written by a synced temporary file linked or renamed under one process's key locks, its soft state in memory where hosted evs uses Redis and every taskworker job in the service; it holds no key, not even R_n, storing objects as evs stores them, runs no write budget, fair share or erasure coding, and reports its bytes, cap and disk on a status route (11.13.1). *Why:* owner decision 816's "Indexer runs evs" asks one code path for hosted and local storage; I-1 holds unchanged; a holder's disk is its own, so the guards of shared drives have nothing to guard.

**D-EVS-73 (proposed; its discovery decided by owner decision 816, answer 23).** With no store indexer each device holds its island, with its own Genesis, log, keys and repos, serving its own device and the sidecars it admits; two islands may pair, each admitting the other device for reach alone once the person confirms on both the pairing number made from their identity keys (§5.6's pairing row), neither serving the other its content (owner decision 816's answer 19); an Owner's `IndexerSet` with `store` makes an always-on `ur daemon`, a cloud indexer in the person's own account among them, or the indexer enclave on a volume that outlives its incarnations, a cloud enclave's persistent disk (owner decision 817) or a provider's once one qualifies, the network store's holder, the designating device's island moving to it whole, and retires the pairings, each island's ending as it moves in; devices find its holder by §9.6's listeners list (`POST /socket/listeners`) on `evs/store` for the `network` mark, a live hint they act on only once their admission there, after its safety number, and the store's signed designation verify, api keeping no row for it; moving or removing the store indexer is a whole move (11.13.1). *Why:* the owner's words and answers 1, 2, 11, 12, 19 and 23, and owner decision 817's cloud wizard; islands share nothing but the listeners ask and their pairings (§6.4; §8's D-ACL-27, D-ACL-28), so a live listing lets every island learn of the network store and show the bar with no server row naming its holder, and admission keeps the listing's word from deciding anything.

**D-EVS-74 (proposed).** A holder plays every hosted role for its store, evs's routes, gkm's, the log's verifier and sequencer under §7.9's rules, and the store's hints on `evs/store` streams, with `POST /sidecar/hint` for a sleeping phone; it authenticates each caller by its stream's Hello identity against the store's newest state and computes the scopes the exchange would mint by the same code, so no token exists for a local store, and an unadmitted client of the network reaches only the log's routes and its own member's recovery wraps, an island's holder refusing every other member device, a paired one, its `SidecarAdmit` marked `SIDECAR_CAPABILITY_PAIRED`, taking there only the pairing route's `unpair` and `reach` forms and, on the mail receiver's island, its remote mail, never an evs, gkm or log route, a key or a config read (11.13.1's pair row; §15.4). *Why:* owner decision 816's answers 2, 10, 19 and 25; api holds no policy to mint from, the stream already proves its peer end to end, and a pairing opens reach, never another device's storage.

**D-EVS-75 (proposed).** A held store is unbounded unless its device caps it; at the cap, or within the disk's 1 GiB reserve, the service refuses payload as 11.13's limit row does, with a QuotaRefusal of `store_cap` or `store_disk`, upgrade false, as 403 QUOTA_LIMIT, as evs answers the storage limit (QD-1534), and accepts maintenance, config pushes, deletions, migrations and erasures with their CLOSUREs and closure uploads within 11.12's rekey bounds alone, no per-eraser allowance or pacing applying (11.13.1). An agent whose write is so refused is told EVS_QUOTA_LIMIT, in constant text (§16.5). *Why:* answer 4; the reserve keeps room for the work that frees room; the allowance and pacing divide a hosted network's room among its erasers and pace drives networks share, and at a person's own cap they would only delay an erasure.

**D-EVS-76 (proposed).** A device whose store another holds caches what it reads and writes in its sealed mirror, 2 GiB by default on phones and browsers and unbounded on desktops, evicting least-recently-used clean content that nothing pins and never a queued write; away from the holder it reads from the cache, answers EVS_HOLDER_OFFLINE to a caller that will not wait, queues every push, a shared ref's as an owned ref's, resolves conflicts by today's version checks and shows a quiet sync status, never the bar; on hosted storage the mirror keeps its rules (11.11). *Why:* answers 3, 4 and 5; one mirror keeps one seal path and one eviction rule.

**D-EVS-77 (proposed).** Repos change stores only through the wizard's migration engine: a whole move carries a store and its log into a destination with no log, a merge carries repos into one with its own; each repo is copied in version order by re-seed mode with the quota gate kept, placed `arriving`, cut over by `moving`, verified object by object by SHA-256 before its source goes `moved` and is freed, and resumed from create-once writes and the store's migrate/ record; ids and keys are kept, keys re-delivered and, after a merge, rotated before the first write; sidecars admitted only in the source are listed for re-admission (11.12, 11.13.1). *Why:* the owner's words and answer 6; re-seed mode already checks a history it did not see written, and a free only after verification means no move loses an object.

**D-EVS-78 (proposed).** A clash is asked one at a time: a singleton (config, mailcfg, listeners, the mail repos, a member's vault and agents repos) offers merge or skip, another record repo or a secret keep both or skip, and a repo the destination holds by id moves only its newer versions where its history extends the destination's, else offers merge, delivering its later pushes as a write queue, or skip; merge by kind keeps both versions of a file both changed, suffixes a git branch of another history, unites mail once, keeps the destination's mailcfg record, joins vault and agents entries in time order, unites listeners and passes config through a writer's review (11.12). *Why:* answer 6 and DESIGN-UI.md's clash screen (ST8), which settles the merges the answer left open; each merge writes through the kind's own path, so readers judge merged entries as any other, and keep both needs a second id.

**D-EVS-79 (proposed).** `ur storage export` writes a store's objects as they are with a manifest its device signs, one consistent snapshot, resumable and with no seal of its own; a device whose store another holds reads it through the holder; `ur storage import` checks every object before any write and restores it through the wizard as a migration source, never changing the export, every device re-applying the erasures it predates; the manifest's format 1 freezes with evs's format 1 at M2 (11.13.1). *Why:* answer 9; objects their writers sealed need no second seal, and checking the whole export first keeps a damaged one from landing.

**D-EVS-80 (proposed; its restore, a site loss in its grace and its lapse mail's cap decided by owner decision 816, answers 20, 21 and 22).** At an upgrade the first migration is a whole move that api adopts, api taking no base 1 for the network until then, and every later store merges; in an uncharged market grace the hosted store turns read-only, its log goes first to the destination's holder, which continues it, and the store moves down whole, mail first, within its grace, 30 days after a chosen downgrade and 90 after a lapse, whose hosted mail repos still accept mail deposits until they move, up to the storage limit the network had while paying; paying at any point restores everything, a holder that continued the log handing it back to api through the adopt route; a site loss keeps the grace running and re-seeds the hosted copies from the person's devices; after the grace taskworker shreds what is left as ordinary shreds, a hold stopping them (11.13.1). QD-1933 governs the separate local Pro transition. On credits the tier change starts no grace or deletion. Only suspension starts the clock (§20.7). *Why:* the owner's words and answers 7, 13, 14 and 20-22; one log stays unbroken through both directions, a base 1 at api before the adoption would fork the network's authority, and a lapsed address must not fill unbilled storage for 90 days.

**D-EVS-81 (proposed).** A holder lost with its disk is a site loss for its store: a new holder, or for a phone's island the restored phone, takes the newest whole copy, a device's full copy, an export or the phone's OS backup, then devices' retained log entries and their mirrors and caches through re-seed mode, and what none holds is lost, as the storage screen says (11.13.1). *Why:* answer 9 chose an export and plain words over URnetwork's own backups, and answer 16 lets a phone's island ride its OS backup, keys excluded; the re-seed path already restores a site from devices.

**D-EVS-82 (proposed).** A merged repo's history keeps its statements, chains and signatures; the driver's EvsMoved per ref marks the boundary, at or below which readers check the chain and the rules no right excuses but judge no pin, a signer this store does not admit vouched for by the EvsMoved's repo admin, and above which every push is judged in the destination's log (11.6, 11.9, 11.13.1). Before its signer stops being a repo admin another one's device signs the same boundary again at a pin of its own (11.13.1's vouch row). *Why:* islands keep logs of their own (answer 1), so a merged history's pins name another log; re-signing would lose its signers, and carrying the source's log would keep a second log for the repo's life; and a history must outlive the device that moved it, without a reader taking the word of one that is gone.

**D-EVS-83 (proposed; that another Owner's device may finish after a wait and that Owner's own confirmation decided by the owner, 2026-12-25; not built).** The mover of a store signs who it is at the store that outlives it, and again each hour. After 72 h without a sign another Owner's standing device may take the move over or take the old store into use again, by its person's confirmation on it, in one statement that names the one it ends; the old store puts one in the other's place, the log that goes on holds it as an entry, the new mover copies and checks everything again, the old store frees nothing before the move is over, and a mover that comes back ends its part and keeps what it alone holds (11.13.1). *Why:* a move that one device alone can end leaves a store that takes no change for good. One statement in the other's place lets no two devices continue one log. 72 h passes a weekend's sleep and stays far inside the graces. *Rejected:* no wait for a person who says the device is lost, whom no store can tell from a thief; a veto of the other devices, since an Owner's device names a store indexer with none; going on from the lost device's record, which nothing else vouches for; an Admin's confirmation.

### 11.18 Open questions

**Q-EVS-1.** [X2] Which header values may evs see, and how do head reads and subpath subscriptions work without plaintext paths? **Decided by owner 2026-11-03 (owner decision 2):** keyed path tokens in an object index, token-prefix subscriptions, path-key rotation on member removal and all storage state as objects (11.5-11.8). *Residual:* Q-EVS-6, closed by peer review 2026-11-04.

**Q-EVS-2.** [X19] How does evs stay git-compatible? **Decided by owner 2026-11-03 (owner decision 24):** a local git tier over authenticated http and ssh plus `git-remote-ur`; only the sidecar talks to evs; owner decisions 84 and 130 set the bind, with only TLS or ssh beyond loopback (11.11). *Residual:* none.

**Q-EVS-3 (closed 2026-11-03).** Separate repos for path prefixes in v0; in v1, prefix rules in the encrypted repo config, enforced by sidecars with an alarm; applied in §8 (D-ACL-11) and 11.22. **Amended by owner 2026-12-27 (owner decision 1593):** in place of owner decision 586, the rules are in the launch; a repo per prefix stays the server's boundary. *Residual:* none.

**Q-EVS-4.** How does PLAN.md:59's forced git identity apply to plaintext commits? **Decided by owner 2026-11-03 (owner decision 81):** signed pushes authenticate commits, and the local git server refuses new commits whose committer is not the pushing sidecar, except signed imports (11.11). *Residual:* none.

**Q-EVS-5.** Should repo deletion start as a soft delete? **Decided by owner 2026-11-03 (owner decision 82):** yes: access ends at once, and keys are shredded after 7 days unless restored, or at once with `--now` (11.12). *Residual:* none.

**Q-EVS-6.** Must a head reader that does not replay verify per-file freshness? **Closed by peer review 2026-11-04:** (c), made cheap: head readers replay signed statements, not payloads, from their pin, carried by the read response, and check the statement behind every entry they read (11.9), in D-EVS-24's format (statements of at most 1 KiB; for larger change lists, `changes_root` over sorted changes, so inclusion and adjacent-leaf proofs settle a path); phones keep durable pins and catch up by at most 4 MiB of statements and proofs, else re-pin and mark the gap. The sensitive classes (config, mailcfg, the mailbox's `vault/` and `i/`, approvals) are mirrored and replayed in full (11.13), and a head below a pin needs a verified EvsReseed. Disclosed limit (§2.8): for a path a head reader has never read or no longer remembers (owner decision 209), which writer-signed version is current as of its first pin, and, after a re-pin past that budget, for every path, rests on evs; HeadCheck confirms the pin, not those versions. (b), a Merkle root over the token tree, is rejected: a PUT per path level, root contention, d+1 GETs per read. *Residual:* that limit.

**Q-EVS-7.** Cross-cutting (§11, §21). Does a preservation hold pause user-initiated shredding (`--now`, the 7-day timer, slot erasure)? **Decided by owner 2026-11-04 (owner decision 133):** (a) no: holds pause only the server's TTL sweeps and GC for in-scope records and, from M10, drops' deletions, silently (owner decision 184; §21.9), and user-initiated shredding always proceeds (11.12). Whether deleting wrapped keys to ciphertext URnetwork cannot read is permitted is for counsel, who reads it alongside (§21; owner decision 1196). A hold keeps only the ciphertext a shred leaves. *Residual:* none.

**Q-EVS-8.** Cross-cutting (owner decisions 2, 24). On a shared git ref, disjoint landing (owner decision 2) leaves a tree no git commit has, so git compatibility and R-EVS-10's CAS cannot both hold. **Decided by owner 2026-11-04 (owner decision 141):** (a): git-mode refs commit only on their tip (D-EVS-22), and file-mode refs (vaults, mailboxes, records, the config) keep disjoint landing, so exact git oids and stock non-fast-forward errors hold; a loser pulls or merges, about 2% of merges in the twenty-agent test. **Amended by owner 2026-11-20 (owner decision 141):** a file-mode writer may sign an additional exact-head precondition. The stock ACL writer uses it for a confirmed policy preview (§7.9). *Residual:* none.

**Q-EVS-9.** Cross-cutting (owner decisions 2, 140, 145; §19, §22). Must the design meet the ~10-15 KiB of drive writes a push in owner decision 140's record, when owner decision 2's commit point, the head's If-Match overwrite, alone writes ~14 KiB a drive (~10.5 on 1 KiB blocks), since MinIO also rewrites the old xl.meta (11.3)? **Decided by owner 2026-11-04 (owner decision 140, record corrected):** (a): the binding budget, gated at 43 KiB a push per drive (D-TEST-11). The ~10-15 KiB figure was the design team's first estimate, not the owner's requirement, which is the PM9A3 profile itself ("We have to make that iop profile work"): at most 0.8 DWPD and 50% of rated write IOPS at the design load. Not taken: (b) a head per version created If-None-Match, which departs from owner decision 2's If-Match commit point; (c) patching MinIO to skip the old xl.meta's copy on overwrite, which gives up its torn-write backup. *Residual:* none.

**Q-EVS-10.** What happens to a path's history when versioning is turned off? **Decided by owner 2026-11-05 (owner decision 158):** per version, as Perforce does: versions written with it on stay for the repo's life unless a repo admin drops them (owner decision 173; 11.7), and turning it back on restarts history (11.7). *Residual:* none.

**Q-EVS-11.** Are the search index's files always versionless? **Decided by owner 2026-11-05 (owner decision 159):** yes, so erasing postings is real (11.14). *Residual:* none.

**Q-EVS-12.** Which repo kinds may hold versionless files? **Decided by owner 2026-11-05 (owner decision 160):** all but config and mailcfg, with a repo admin's lock in v1 (§8.8). *Residual:* none.

**Q-EVS-13.** How long does replaced versionless content stay? **Decided by owner 2026-11-05 (owner decision 161, revising about a day):** as briefly as is safe: a minute, a sweep catching failures, with no recovery window (11.13). *Residual:* none.

**Q-EVS-14.** How do git-mode refs handle large files? **Decided by owner 2026-11-05 (owner decision 162):** they stay versioned, with v1's git-lfs on a versionless store pruned outside a per-repo 30-day window (11.11). *Residual:* none.

**Q-EVS-15.** When does versionless ship? **Decided by owner 2026-11-05 (owner decision 163):** in v1 as storage format 2, its numbers reserved at M2, older repos migrating (11.6). *Residual:* none.

**Q-EVS-16.** Is there a default versioning rule? **Decided by owner 2026-11-05 (owner decision 164):** per network, versionless above 64 MiB by default, edited by admins in the config repo (§7.9). *Residual:* none.

**Q-EVS-17.** Does replaced content count toward storage? **Decided by owner 2026-11-05 (owner decision 165):** until it is purged (§20.7). *Residual:* none.

**Q-EVS-18.** Should evs keep the newest n versions or d days? **Decided by owner 2026-11-05 (owner decision 165):** never; no field is reserved. *Residual:* none.

**Q-EVS-19.** Should v1 ship an admin "drop history" action for a path, which owner decision 158 allows? **Decided by owner 2026-11-05 (owner decision 173):** (b), as 11.7 and 11.13 write: a repo admin's signed DROP push on a file-mode ref, refused in config and mailcfg repos, deletes after a 7-day window the kind-1 segments and slots that only the dropped versions name, found by scanning every ref's versions; inline records in packs wait for compaction; statements and hashes stay; under a preservation hold its deletions wait silently (owner decision 184). Not taken: (a), deferring it to compaction. *Residual:* none (Q-EVS-23 decided).

**Q-EVS-20.** When does a network's versioning rule take effect? **Decided by owner 2026-11-05 (owner decision 167):** (a), at a path's creation, from the rules then in force, as 11.7's `choose` row writes, so an edit reaches every repo without its own rules, for new paths, and no path changes without a writer's act; no field 15 is reserved. Not taken: (b) at a repo's creation, (c) at every unpinned write. *Residual:* none.

**Q-EVS-21.** Cross-cutting (§19, §22). How often do git-mode refs and record streams update the index on `ur/index`? **Decided by owner 2026-11-05 (owner decision 172):** at most once a minute per writer on 1 KiB XFS blocks (~34-37 KiB a push at 2× year one), else once every 5 minutes (~42-45 KiB on 4 KiB blocks), the block size being §22.8's M2 choice; either way each committer indexes its own commits and its own device searches its journal at once (11.13, 11.14). Not taken: an indexer pushing for every writer. *Residual:* none.

**Q-EVS-22.** Cross-cutting (§8). Does a repo locked fully versioned (owner decision 160) keep its always-versionless index (owner decision 159)? **Decided by owner 2026-11-05 (owner decision 168):** (b), through the distinct value `versioning` 2, which the lock does not refuse, readers accept only under an index root and format 1 reserves at M2 (11.7, 11.14); the lock keeps content history, and the index is derived and rebuildable. Not taken: (a), the lock turning the index off. *Residual:* none.

**Q-EVS-23.** Does a drop wait out a cancellable window before it deletes? **Decided by owner 2026-11-05 (owner decision 183):** (a), a 7-day window in which any repo admin can cancel; `now` skips it, as RepoDelete's does; a repo lock voids a pending drop; deletion starts after the window and the 25-minute fence (11.7, 11.13). Not taken: (b) no window, (c) a network setting. *Residual:* none.

**Q-EVS-24.** Cross-cutting (§10.6, §19.6, §22.8; owner decision 140). Must the PM9A3 write bound hold against aggregate safety work? Per-tenant rates bound each uploader, group and network, never a cluster: 100 large Teams on one metadata cluster, each shrinking every 5 minutes, ask ~57,600 config and directory rotations a day of ~50 MiB a drive, ~2.9 TiB a day against the 0.768 DWPD refill's ~1.5 TB, every rate respected (the meta review's F12). **Decided by owner 2026-11-05 (owner decision 186):** (b), P0 unlimited: P0 work runs at once, never queued or refused, its bytes measured, reported by kind and taken from the other classes' later allowances (11.13); FI-14 bounds the other classes' writes less P0's and leaves P0's unbounded, so a P0 storm wears the drives past 0.8 DWPD and their 1 DWPD rating while it lasts, disclosed with §19.8's P0 page; owner decision 140's hard budget is amended for P0 writes only. Not taken: (a) a bounded P0 with its fan-out paced ahead of pushes, which kept the bound unconditional at a write-availability cost in that stress; (c) a finite admitted liability, a count cap owner decision 66 rules out. **Amended by owner 2026-11-06 (owner decision 190), refining owner decision 186 after the (b) orders had the other classes repay P0's excess:** P0's excess is forgiven, not repaid: the write budget's bucket floors at zero, P0's bytes past what it holds are counted and reported by kind (§19.8), and a cluster's pushes and evacuation restart when a storm ends and ramp up as the bucket refills (11.13); FI-14 subtracts from the other classes' bound only the P0 writes the bucket held; each storm's forgiven excess stays as wear, ~0.23 drive-writes a 6-hour storm at that stress, which §19.8 shows against the ~420 drive-writes that five years at the refill leave under the 1 DWPD rating, ~1,800 such storms. Not taken: repaying the excess from the other classes' later allowances, which kept long-run writes at the refill but stopped the cluster's pushes for about 2.2 times a storm's length. *Residual:* 11.21's P0 row: the storm's wear, its forgiven excess kept; its cluster's pushes and evacuation stopped while it lasts, batches passing 26 h; and an M2 sizing that bounds wear only at the admitted mix.

### 11.19 Departures from PLAN.md

- **PLAN.md:59**, second sentence (plaintext paths, the git-crypt model): superseded by owner directive 2026-11-03; paths are keyed tokens and names are sealed (owner decision 2). Its first sentence stands (Q-EVS-4).
- **PLAN.md:57** is met at the sidecar's local git server; evs speaks an object API (owner decision 24).
- **Not in PLAN.md:** cli/UI.md:94 requires an active remote to start the git server, but only the first sync needs one; cli/UI.md:11's 0.0.0.0 default stands (owner decision 84), with TLS or ssh off loopback (owner decision 130; D-TRUST-8); cli/UI.md:87-89's quotas give way to PLAN's (owner decision 27); git directories over 4,096 entries or 448 KiB of name table (3,584 entries whose names are under 64 B; 11.7) are refused in v0.
- **PLAN.md:50 and :63** (diff chains with periodic checkpoints) hold for versioned files; versionless files keep only a checkpoint or chunk set of their newest version (owner decisions 158, 161; 11.7).
- **PLAN.md:355** ("Encrypted Storage 1GB, 20GB, 200GB"): Community and Pro use local stores with caps set by their holders. Compute plans and Team pay for logical hosted bytes on credits (§20.4). §20.7 governs retained hosted copies.
- **PLAN.md:61** (blobs in MinIO's file cluster): applies to hosted storage. A local network's objects live as files on its holder's disk, and evs's code, run there as the storage service, also plays gkm's and api's parts for that store (owner decision 816; 11.13.1).

### 11.20 Interfaces

- **Provides:** `EvsClient` and `EvsRepo` (`evs_*.go`: `CreateRepo`, `ReadHead`, `List`, `History`, `Write`, `Deposit`, `Consume`, `Subscribe`, `Shred`, `PreviewFileErase`, `EraseFile`, `Erasures`, `Delete`, `Restore`, `Import`, `Export`, `Mount`, `PathEpochStatus` (a ref's epoch, sources, due and mapper state, which `ur status` prints), and v1's `IndexSettings`, `IndexStatus` and `IndexRebuild`; the mapper and its `EvsNameIndex` seam, every name of a ref at one replayed head, which a mirror or a listing gives it (11.6's map row); `EVS_PATH_EPOCH_DUE`, a retryable error for a creation that outwaits a mapper's block (11.6's block row); `Write` takes a versioning setting and, per path, the path version its caller read, `IfVersion` (none as before, 0 absent or removed), answering PATH_CONFLICT where they differ, so a write is a path CAS from the caller's read to the commit, §15.7's created-only-if-absent writes taking 0 (owner decision 407), and `List` and `History` report it and `collected`, 11.7), whose per-path version, signer and git oid answer §16.6's `Lookup(effect_key)` for an evs effect (D-MCP-11), and `WriteAtTip` takes each file as a reader and its size, never its bytes (owner decision 815); the index writer the push builder calls, its format (`evs_index_*.go`, `sidecar/protocol/evsindex.proto`) and the partitions §16.10's engine reads (11.14); remote search, asking and serving, in the root engine (`search_remote_*.go`, `sidecar/protocol/search.proto`; 11.14); ref modes (11.7); the drop-history engine behind `ur history` and `SidecarEvs`'s four drop calls (`DropHistoryPreview`, `DropHistory`, `CancelDrop`, `Drops`; 11.7, 11.13, §18.5); the `directory` kind (11.12); the sync engine, local git server, `git-remote-ur` and v1's git-lfs transfer agent and tip check (11.11), with `EvsLocalPublish`, the one builder of a git-mode push that the receive path, an owned ref's queue and an import share, `EvsRepo.Import(EvsImportArgs{Dir, Ref, Target, Cuts, Force, Abandon})`, `ur evs retry`, which releases an owned ref's held queue, and the receive path's `ng <ref>` reasons: `non-fast-forward`, `busy`, `remote outcome pending`, `committed remotely, local update pending`, `too slow`, `too large for one push: ur evs import`, `lfs objects missing`, `tag exists`, `tag of a non-commit`, `ref refused at version <u>`, `import helper` and an evs refusal's code; the `sidecar/evsservice` engine (owner decision 104); the push sequence that versions §6.8's `evs:<repo_id>`; `place/` and storage for `proj/`, `projrows/`, `rev/`, `hold/` and `gkm/`; 11.13's write budget, its classes, accounts and wallet, and fair share, shared with gkm, api and taskworker; §2.8's evs-1 to evs-26 and evs-28, and connect-5 (evs-10 is §19.6's, evs-27 §16.11's; evs-20 withdrawn). For Community (owner decision 816): the storage service and its local backend (the root's `storage_` files, as §4 names the prefix; 11.13.1), islands, the network store, the store's status and object routes, the cache's cap and eviction, the write queue's offline rules and `EVS_HOLDER_OFFLINE` (11.11), caps with their QuotaRefusal keys `store_cap` and `store_disk`, the migration engine with its routes, its states `arriving`, `moving` and `moved` and their 409 MOVING and MOVED, its clash rules and merges (11.12), `EvsMoved` (11.6), the store export and import with `EvsStoreManifest`, and `ur storage status | cap <size>|none | cache <size>|none | export <dir> | import <dir> | migrate [--resolve <clash> keep-both|merge|skip]`, which §18's `Sidecar.Storage()` and the `storage` SidecarEvent report and drive.
- **Consumes:** §3.6's indexers; §5 `ServiceToken`, binding log, `git` hello, §5.9's index cache and served record; §6 hints, `Signed`, `HeadCheck` and `RefHead`, `PushReset`, §6.6's RPC and §6.4's control contracts; §7 token exchange and its re-seed mode, `rev/`, the authorization log and its `{acl_}e` cache, `AuthPin`, bootstrap, §7.9's `VersioningRules` and `IndexerSet`; §8 `RepoReaders`, writer sets, kind defaults, §8.5's consent (`consented`), `audit`, access logs (`RepoDelete`, `RepoRestore`, `RepoVersioning`), `EvsShare`, `OwnerConfirm`; §10 `GkmClient`, `DeriveKey`, `GenRotate`, the gate predicate, the `index` purpose; §12 `ResolveNetworkLabel`; §13 certificates; §16.11's path rules and fields; §18 wakes and §18.4's fetch policies and remote mode; §19 clusters, drive counters, `{nvb_<set>}` and §19.6's `{nvb_<cluster>}`, §19.11's `format2` line, its `purge` and `drop` modes; §20 `ReportUsage`; §21.9 holds. For Community: §9.9's `evs/store` streams and §9's Community gate rule; §6.4's local-stores Hello rule; §6.8's Local stores and `POST /sidecar/hint`; §7.9's Local stores rows (island, network, routes, join, handoff, merge, upgrade with `POST /network/config/adopt`, downgrade, restore, pairing), `IndexerSet.store` and §9.6's listeners list; §10.5's LATE deliveries and REMOVE rotation and §10.8's recovery; §15.4's mail receiver and its remote mail; §20.5's `QuotaLimits` and §20.7's grace and warnings; DESIGN-COMPUTE.md §11.10's indexer enclave with §9.9's reserve and grace.
- **Subprotocol messages:** `EvsHeadChanged` (0x1401; server→client in §6 `PushHint`; a ref moved); `RefHead` inside §6's `HeadCheck` (compare ref pins); 0x1402-0x1403 stay reserved, never reused; `SearchRequest` in `SEARCH` (0x1404) and `SearchReply` in `SEARCH_RESULT` (0x1405) (app host to indexer and back over §6.6's RPC; remote search, 11.14; §6.11); DESIGN-COMPUTE.md's `EVIDENCE` (0x1406) and `EVIDENCE_RESULT` (0x1407), a member's device asking the indexer enclave for its evidence (owner decision 752; §6.11).
- **API routes:** Client class, authorized by a service token with aud `evs`, specified in sidecar/api/sidecar.yml; on a local store the same routes over §9.9's `evs/store`, authorized by the stream's verified peer (11.13.1).

  ```text
  PUT|GET|DELETE /evs/v1/repos/<id>[?now=1];  POST /evs/v1/repos/<id>/restore (409 SHREDDING past deleted), /reseed
       (admin) EvsReseedRequest, one push, part, seal, slot or EvsReseed a call (11.13's re-seed row; owner
       decision 402);
       DELETE and restore answer 409 STATEMENT_MISSING without their projected RepoDelete or RepoRestore
  PUT  /evs/v1/repos/<id>/segments/<sid>?push=<push_id>[&closure=1|&drop=1] (rw, deposit; closure and drop:
       admin, the team directory's included; both at once INVALID): 200 {EvsUploadReceipt}, or 409 SEGMENT_STALE, or 409 VERSIONING for a kind-5 header naming
       another push, or 503 with Retry-After past the segment cluster's HDD share for the heaviest network
       (11.13's hdd row), or 507 CLUSTER_FULL while the repo's metadata cluster stands at §19.9's cohort limit;
       at the storage limit or while spent, §20.7's QuotaRefusal (402 with upgrade: true and no terms when a
       purchase lifts the limit, since only api-hosted routes quote x402 terms, else RESOURCE_EXHAUSTED; a
       closure upload past its eraser's 60 a minute or daily closure allowance 429 with retry_after_ms, 11.12,
       §20.7)
  POST /evs/v1/repos/<id>/push {statement, payload, receipts}, /push/<push_id>/<k> {part, receipts}: 200 {place}
       (rw; deposit only to the caller's deposit ref); the seal POSTs .../push {statement, the parts' places,
       slot_bodies} (owner decision 400)
  POST /evs/v1/repos/<id>/push/<push_id>/lease (rw);  POST /evs/v1/repos/<id>/path-epoch EvsPathMapRequest
       {path_map_sha256, part: a Signed EvsPathMap} and /evs/v1/repos/<id>/path-epoch/block EvsPathEpochBlockRequest
       {ref_id, ms} (rw), which name a ref and upload before any push; every evs body a proto3 message in evs.proto,
       application/x-protobuf, but a segment PUT's raw bytes (owner decision 408)
  POST /evs/v1/repos/<id>/activate (admin; rw from an agent repo's creating enclave, as at its PUT), no body
       (11.12's activate row)
  POST /evs/v1/repos/<id>/read {..., fresh} (`base` {ref, version} for an overlay's path it holds no version of),
       or {refs} for up to 64 owned streams (11.9's streams row);
       GET /evs/v1/repos/<id>/refs[?moved_after=<push sequence>], /log?ref=&since=
  POST /evs/v1/repos/<id>/slots/delete (admin, the team directory's included);  POST|DELETE /evs/v1/subscriptions
       EvsSubscriptionRequest, GET ?repo_id= EvsSubscriptionsReply (11.10's lease row)
  POST /evs/v1/repos/<id>/drops/preview (admin) {ref_id, paths: each EvsDropPath, its map_parts empty, since the
       answer gives them, its through_version the one a drop now would keep} -> 202 {preview_id}; 429 past
       evs_drop_previews_per_day; one at a time a repo, P2
  GET  /evs/v1/repos/<id>/drops/preview/<preview_id> (admin) -> state, progress, list_match per path, versions,
       frees, shared, inline, packed, young, snapshot;  GET /evs/v1/repos/<id>/drops (r) -> each drop's state,
       progress and freed bytes, a held drop reading done and leaving the list when its done twin would (owner
       decision 643); DROP pushes and cancels go through POST .../push
  migration (11.12): PUT /evs/v1/repos/<id>?migration=<migration_id> (admin), POST .../migrate (admin)
       EvsMigrateRequest, GET .../objects?after=<key> (admin) and POST .../move (admin) {migration_id, to}; pushes
       to a moving repo 409 MOVING and every route of a moved one 409 MOVED, naming the destination's mode; a
       local store's own: GET /evs/v1/store/objects?after=<key> and /evs/v1/store/object/<key> (an Owner's
       consented device), GET /evs/v1/store/status (any sidecar the store admits); at a local store's cap or disk
       reserve, QuotaRefusal store_cap or store_disk as 403 QUOTA_LIMIT (QD-1534); a read the cache cannot answer while
       the holder is away, to a caller that will not wait, EVS_HOLDER_OFFLINE {holder} (11.11, 11.13.1)
  push refusals, each with the push id: 403 SCOPE; 402 QUOTA_PAYMENT and 403 QUOTA_LIMIT; 409 TIME_STALE,
       REPO_KEYING, REPO_DELETED, MAP_PARTS, MAP_SOURCE, SLOT_UNKNOWN, FORMAT_UNSUPPORTED {needs_format: 2}, REF_MODE,
       PUSH_ID_REUSED, SEGMENT_GONE, SEGMENT_STALE, SLOT_STALE, PARTS_MISSING, VERSIONING, DIRECTORY_FULL,
       NOTHING_TO_ERASE, INDEX_EPOCH, SHREDDING, DROPPED, DROP_KIND, DROP_PATH, DROP_CONSENT, DROP_BOUNDARY,
       DROP_LIST, DROP_STATE, non-fast-forward, and file mode's 5f BASE_STALE, unrecorded, carrying EvsDepositHead
       on the caller's own deposit ref; 412 GATE_CLOSED,
       PATH_EPOCH, PATH_EPOCH_DUE, EPOCH_SOURCES_FULL; QuotaRefusal at the storage limit or while spent, as for
       uploads, and 507 CLUSTER_FULL with Retry-After for what the storage limit refuses while the repo's
       cluster stands at §19.9's cohort limit, each once the head records it; a recorded refusal again, with
       recorded: true, to every later attempt of its push id; 429 BUSY, FOLD_BEHIND, the budget's
       RESOURCE_EXHAUSTED, a CLOSURE past its eraser's daily closure allowance (§20.7), a drop (never a cancel)
       past evs_drops_per_day, TIME_AHEAD, a refusal meeting 8 live refusal records or a refusal fence under
       1 s old, and lease and fence waits, with retry_after_ms, which refuse nothing; 401 UNAUTHENTICATED on
       every route for a token that does not authenticate or whose client, sidecar or member a rev/ object voids,
       which refuses nothing, the daemon minting a new token and retrying, where 403 SCOPE means the state no
       longer grants the right, and 409 REPO_PLACED at placement (owner decision 411); 503 outcome: unknown, or
       before step 4 while evs's clock is unsure; reads of a dropped version's content: EVS_DROPPED
  ```
- **Tables:** none; evs keeps only 11.8's objects (owner decision 2), plus Redis soft state: §6's hint keys, {evsl_} leases, the {evsq_} push sequence, the {evsh_} head cache and {evsd_} drop hints (owner decision 136); a local store keeps its objects as files and its soft state in its service's memory (11.13.1).
- **Services and config:** `server/cli/evs` (staged, stateless) with 11.13's `streamable_paths`; the segment bucket and one bucket per metadata cluster (owner decisions 94, 145); limits in config/all/pro.yml (`<tier>.sidecar:` with `store_weight` and `evs_drops_per_day`, `sidecar_abuse:` with `evs_drop_previews_per_day`); the receipt keys; the `{nvb_<set>}` allowance, which taskworker publishes from §19.6's drive counters; GC, evacuation, path-epoch copies, drop jobs and dry runs, shredding and reconciliation in taskworker; §19.11's `format2` line with its `purge` and `drop` modes; the system git where the local tier runs; for Community, the storage service in `ur daemon`, in an app's or a browser's sidecar role for its own island (§5.4's storage component) and in the indexer enclave where it holds the store, which runs all of taskworker's jobs for its store itself, with `Storage.ReserveByteCount` (1 GiB; §5.4's `SidecarStorageSettings`) and each device's cache cap (2 GiB by default on phones and browsers; 11.11, 11.13.1).
- **Assumptions about other sections:**
  - §2.8's evs rows follow 11.8's families (evs-8 and evs-24 in Redis; evs-21 to evs-23 `spidx/`, `pb/`, `hp/`; evs-25 `place/`; evs-28 `drops/`, `dropscan/` and `{evsd_}`; evs-20 withdrawn), evs-1 listing the `secret` kind, evs-3 a mapper's creation-block end (block_until_ms), an index ref's index_epoch, the time of the newest evacuation fence (fence_ms; GC raises none, owner decision 203), the refusal records (each a refused push id's first 8 bytes, its statement prefix, code and until) with the newest's time (refused_ms), for a refused push that would have created its ref a placeholder head holding only them (and for a ref evacuation fences before its first commit, one holding only its fence), and a marker collection's done, through and window end, evs-4 whether an upload was a closure upload, evs-11 a carried row's epoch, each removal's marker (the removing push id and version, the path's version) until collected and, while sources stand, each entry's state (carried, fresh or removed), evs-12 the CLOSURE and CUT flags and an index push's index_epoch, an ERASE's or CLOSURE's erased-list hash (a CLOSURE's equals its ERASE's, linking the re-keyed paths to that erasure), a PATH_EPOCH's tail hash with its tail moves (old and new token paths, linking created paths across epochs as evs-15's maps do) and the source-paths hash with each change's source token paths, evs-24 each cached head's time and the push sequence value each ref's last commit raised (GET .../refs?moved_after=), and the head-reader disclosure every path after a re-pin past 11.9's budget; §3.7's F2 follows 11.8's commit and 11.9's statement reads; §22.7's guard lists the families, `place/` included, and lets evs, gkm, api and taskworker write their `{nvb_<set>}` reports.
  - §8.5's kind defaults take the `secret` kind (§13.8's account keys) as `vault`, deposits aside; §8.8's RepoDelete and RepoRestore precede 11.12's routes; §7.9's append limits bound 11.13's P0 log writes; §20.7 states 11.12's rekey bounds, its {sq_} counting each eraser's closure uploads against its own 60 a minute, not the network's, and its closure bytes against its own `evs_closure_bytes_per_day`, never below `evs_closure_bytes_floor`, with 11.13's wait (owner decision 146).
  - §15 and §16 size directories by 11.7's 448 KiB of name table (EvsName rows of token, kind and sealed name with nonce and tag: 3,584 names under 64 B), not by the 4,096 count; evs sees each record entry's token, time and padded size; ingest ends in CONSUME, §16.8's taking only `read` entries from a receipt-only depositor (11.12); §15.7 re-keys an erased message's `i/` chains by CLOSURE pushes, and it and §8 make every device that erases a mailbox's or group repo's messages, the trash shred included, a repo admin, since ERASE, CLOSURE and closure uploads take `admin`; §16.8 holds a record entry's `erasure` entry while the network is at the storage limit or spent (11.12); §15.7 and §16.8 delete an erased entry's decrypted copies; §16.2's `evs_write` on a git-mode ref commits through the local tier at the tip.
  - §19.6 quotes 11.13's mix and drive writes (~670 and ~5,000 PUT/s; ~8.5 and ~69 MiB/s a drive, the latter 3.3 DWPD on one set at ~5 records a batch and 3.7-4.0 DWPD at a near-capacity set's ~1-1.6 records a batch), sets the store's 10 s request deadline, which a request's own earlier deadline shortens, sent with every request but a streamed segment or pack PUT as x-ur-deadline-ms, and D-OPS-20's settle rule (a request refused past its deadline, a PUT or DELETE taking effect before any later request on its key or never, a key held while a write that lacks a write quorum could still be read), which 11.7's stale and collect margins need instead of a measured lag, runs chrony on the evs, gkm, taskworker, Redis master and MinIO hosts within 50 ms of UTC, alarmed past 25 ms, a taskworker whose offset is unknown or over 50 ms raising no fence and GC deleting nothing (§19.10's clock row), exports drive counters, publishes B, T and 11.13's accounts (A_U, A1 and A2), keeps B and the wallet W across lease changes (19.6's budget row), exports 11.13's liabilities and P0 figures with their page (§19.8), tracks each cluster's cohort and its limit (§19.9's cohorts row) and provides the clusters and a conformance suite that refuses multi-pool metadata, and §19.9's triggers start each next cluster (owner decision 145), §19.9 sizing year two at five to six sets by 11.13's per-cluster batches; §19.10 re-seeds slots last and places a repo re-seeded as deleted in that state first; §10.6 keeps gkm's objects on the repo's cluster, acks in Redis; §21.9's api writes `hold/`, and §21 tracks counsel's confirmation for owner decision 133.
  - §22 holds this section's tests: a helper clone with no prior mount in §22.9's git row, a shred under a hold and 11.15's working-set tests of every path (owner decision 814) in §22.5's §11 row, placement in FS-63, and the rest in FS-1, FS-3 to FS-6, FS-9, FS-10, FS-30, FS-47, FS-58 to FS-62, FS-113, FS-114, FS-116 to FS-118 and §22.8's expiry and nvme rows (owner decision 551).
  - §7.9 holds VersioningRules and §8.8 RepoVersioning, their types reserved at M2; the index writes its files with versioning 2 under its reserved paths and rewrites them in place at erasure, each within the closure upload bound; §15 and §16 add no versionless rule of their own beyond the index's and §15.7's `s/model`; §19's evs credentials include DELETE on the segment bucket, every repo starts at format 2, Q-OPS-2's packing never takes kind-5 segments, and §19.8 exports the purge's metrics; §20.7 counts replaced versionless content until purged; §21.9's holds keep only content existing at placement.
  - v1's search index (11.14): §15.7 and §16.8 give their documents' and run cards' fields and names; §18.4 sets each device class's all-partition policy; §5.9 holds the sealed `search` cache and its version table (D-CORE-16); §7.9's IndexerSet names the indexers serving a repo; §2.8's evs-26 shows the index's shape and reads; §19.10 rebuilds an index no mirror holds; §20.7 counts it (owner decision 10); §22's index schedules run head slots against an eraser's CLOSURE, roll-ups killed at each step and raced by two runners, a differential run against a brute-force scan, byte-identical vectors on darwin/arm64, linux/amd64, android/arm64 and js/wasm, an erasure's CUT fencing every kind of delayed index push with no indexer (FS-111), an erasure at the floor committing within 11.13's wait for its closure bytes (FS-112), coverage and backfill, on, off, migration and holds, fresh-cache diff and deletion recovery after slot reuse and purges, large mutable-corpus masks and cold last-shard and no-hit downloads (FS-107 to FS-110); §23 ships it at M10 (owner decision 169), and M2 reserves `.ur-index/`, `ur/index` and `ur/lfs`.
  - Erasure (11.12, 11.14): §5.4's `erasure` SidecarEvent and §18.5's `Erasures` report each erasure's state, what is left and its estimate (11.13's wait); §15.7 and §16.8 order an erasure as its CUT and first ERASE, then CLOSURE and ERASE pairs; §16.11's readers apply a directory CUT's erasure set only from a signer that may erase its documents; §10.8 puts the CUT before the CLOSURE; §20.7 takes the CUT as maintenance and counts it with ERASE and CLOSURE pushes.
  - Remote search and the directory (11.12, 11.14): §7.9's `search` scopes are 11.14's; §6.4 carries Hello bits 0 (serves) and 1 (asks), §6.11 the SEARCH pair, whose contracts connect accounts like any peer's (owner decision 609); §18.4 owns the requester's mode, notice and states, §5.9 the served record; §16.11 owns the directory's paths, fields, announcements and requests, §7.5 its creation, §10.4 its group, and §7.8 mints its `rw` to every admitted sidecar not read_only and its `admin` only to its consented, not-read-only admins; §16.11's daemons read moved streams 64 to a request (11.9).
  - Drops (11.7, 11.13): §8.5 lists DROP pushes and cancels among an owner's consented acts; §8.8's lock refuses and voids drops; §16.6 refuses them from MCP; §19.11 gives `format2.drop: observe | on`, §19.8 its metrics; §20.7 counts as 11.13's `freed` row; §21.9 defers deletions under a hold, silently (owner decision 184); §5.9 deletes dropped content locally (D-CORE-19); §18.5 surfaces the drop calls and `history_drop`, with state `invalid` for a DROP failing a reader's checks.
  - Community's local stores (11.11 to 11.13.1; owner decision 816): §9.9 carries `evs/store`'s http and hints streams, with 11.12's migration and store routes, and its dialer checks that the listener is its store's holder; §6.4 lets a holder take an unadmitted client of its network for the log's routes and its own member's recovery wraps, an island's holder refusing other member devices (§8's D-ACL-27, D-ACL-28), and compares pins only within one store; §6.8 gives the store's hints and `POST /sidecar/hint`; §7.9 gives the holder's log rules and the island, pairing, join, handoff, merge, upgrade (`POST /network/config/adopt`), downgrade and restore rows and `IndexerSet.store`, a pairing admitting a device for reach alone and a designation retiring the pairings, api taking no base 1 for an upgraded network before its adoption; §9.6's listeners list answers a client of the network each live registration of `evs/store` with its mark and `store_genesis`, and carries pairing (owner decision 816's answers 19 and 23); §10 carries a merged repo's group (GroupForm, ladder, RecoveryWraps) by its re-seed routes, judges its forms below an `EvsMoved` as 11.9 judges statements, and rotates it before the first write in its destination; §2.8 lists the `evs/store` registration with its mark and Genesis hash, which the listeners list answers, a holder's hint requests, `EvsMoved` at `reseed/` and a downgrade's grace; §6.11 registers the Signed purposes `evs-moved` and `store-export`; §15.4 names Community's one mail receiver, the device listening on `smtp/25/mx`, which changes only by a migration of the mail repos, and serves its paired devices' remote mail on `evs/store`'s http streams; §16.7 merges its harness config; §18 reports `Storage()`'s state and drives the wizard and the bar; §20.7 runs the downgrade's grace, its over-limit list and warnings; §21.9's holds stop a grace's shreds at phase 4; §22 runs the hosted suites on the local backend and tests the migrations (D-TEST-19, D-TEST-20); DESIGN-COMPUTE.md §11.9 and §11.10 hold the enclave store's volume, rollback and move rules and the cloud enclave's disk (owner decision 817), and DESIGN-COMPUTE.md §24.10 the inventory's offer to expire old blobs.

### 11.21 Risks

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| A flaw in the format, token tree or commit protocol, unaudited and so disclosed (owner decisions 99, 119) | Medium | High | Peer review, alongside (owner decision 1196); vectors, fuzzing, a model check of 11.8 (§22) |
| The final MinIO build loses conditional-write or listing consistency | Low | High | One-object commit point; §22's suite gates every build |
| A 1M-file ref's path epoch copies for ~17 h, while readers read both epochs; a cluster's copies share 250 operations a second, so refs whose live entries times epochs a day pass ~7.2M keep sources standing, and an epoch due on a ref holding two waits (EPOCH_SOURCES_FULL), a removed holder testing new names there meanwhile | Medium | Medium | Every due batched, at most one epoch a ref a day (owner decision 585); two sources read in one round; the copy speeds to 150 operations a second with two sources, and a cluster's to 1,000 while pushes leave room; refs holding the most sources copy first; an epoch waits while two sources stand, covering every removal and expiry due when it lands; §19.8's copy liability and drain time; §19.9 plans live entries per rotating ref; FS-118 |
| P0 work runs at once whatever its volume (owner decision 186): safety work past the refill, legal within every rate, as from 100 large Teams on one cluster each shrinking every 5 minutes (~2.9 TiB a day a drive of rotations, about twice it), wears the cluster's drives past 0.8 DWPD and the PM9A3's 1 DWPD rating while it lasts, its excess forgiven and kept as wear (owner decision 190), ~0.23 drive-writes a 6-hour storm at that stress; every push there is shed, and folds and evacuation wait once P0 empties the bucket, so batches stay on NVMe past 26 h until the storm ends; the M2 sizing bounds wear only at the admitted mix | Low | High | Each uploader's, group's and network's rates (11.13's classes); pushes and evacuation restarting within one interval of the storm's end and ramping up as the bucket refills (11.13); the drives' lifetime writes passing the refill's only by the bucket's depth and each storm's forgiven excess, ~1,800 such storms fitting in the ~420 drive-writes that five years at the refill leave under the rating; §19.8's P0 bytes by kind, forgiven excess and wear projection, and its page within an hour of P0 passing the refill, with §19.10's runbook (capacity, place_new, the networks); FS-117; Q-EVS-24 |
| No writer able to map is online when an epoch is due, so dropped holders keep testing names past due, new names among them, since no due holds creation (owner decision 585) | Low | Medium | Writers alarm 1 h past due_by_ms; `ur status` names the ref; any capable writer maps, a tail and a 2-min creation block landing it under steady creation |
| A writer floods a ref with refusals, so others' refusals there answer 429 until a record lapses, at most about an hour for a seal's | Low | Low | 8 refusal records a ref, one added a second, each kept only until its statement's time bound plus 1 s; a refusal ends no other push's attempt, lease, part or seal; evs counts full lists; FS-1, FS-113 |
| Counsel does not confirm owner decision 133's condition (shredding under a hold) | Low | High | §21's counsel item, which runs alongside (owner decision 1196) |
| Site loss destroys repos no device mirrors | Low | Critical | Mirrors; coverage in `ur status`; re-seeding |
| Read and subscription patterns leak more than 11.5 states | Medium | Medium | Whole small reads; 64 KiB alignment; publish the leak |
| A client bug corrupts history, which the server cannot check | Low | High | Oid checks; replay; mirrors; export |
| An import, hostile tenant or reconnect storm saturates the NVMe set | Medium | High | 11.13's write budget and fair share, part bounds, leases in Redis; §22.8; §19.9's triggers (owner decision 145) |
| Measured per-operation costs hold a set below §19.9's pushes, or year two arrives early (§19.17's row) | Medium | High | §22.8's M2 gate; the write budget sheds the heaviest network; §19.17's mitigations, §19.9's triggers ordering the next cluster ahead of its lead time, for new repos (owner decision 145); a per-cluster batcher (Later) |
| Per-push drive writes cannot fall far below ~27 KiB: the head's If-Match overwrite alone is ~14 KiB (owner decision 2) | Certain | Low | The binding DWPD and IOPS limits hold at ~27-43 KiB a push (owner decision 140); D-TEST-11's §22.8 gate measures it |
| A shredded repo's statements and ciphertext stay up to 26 h in shared batches | Certain | Low | Keys go first (11.12); §2.8 states the bound |
| Owner decision 148's markers add ~12.5-14 KiB of drive writes a removed entry, and a collection window holds a fold re-creating a covered path for up to 30 s | Medium | Low | §22.8's fold row counts removals and markers a push before the 43 KiB gate; a window per ref at most nightly, and only re-creations over covered markers wait |
| A build's deadline or settle check fails, so a write lands after a later request on its key and a marker's DELETE removes a live entry | Low | Critical | §22.9's suite and FS-114 per build, upgrade and cluster, and StoreSettle.tla (§19.6, D-OPS-20); until a build passes, taskworker opens no collection window and markers stay |
| At owner decision 172's cadence the index adds ~2 KiB a push on 4 KiB blocks (~42-45 KiB at 2× year one, at D-TEST-11's 43 KiB) and ~4 KiB on 1 KiB blocks (~34-37 KiB) | Medium on 4 KiB blocks | Medium | 1 KiB blocks, chosen at M2 (D-TEST-11); D-TEST-13's computed gate, confirmed on production after the freeze (owner decision 174); the write budget sheds the heaviest network |
| A writer corrupts index files others rely on | Low | Medium | Hosts with text verify; indexers re-derive and alarm (owner decision 150); a rebuild from text |
| A deletion's mask leaves the index before the entries relying on it, so a fresh device resurrects a document | Low | Medium | 11.14's dependency row (full entries only, the head rule; owner decision 584), merges that read no head, the roll-up's promotion and the companion push's pin; FS-107, FS-108, IndexRollup.tla and details/IndexMerge.tla |
| A heavily edited corpus's bucket keys outgrow a phone's working set | Medium | Medium | §5.9's version table on disk, probed per candidate in rank order (11.14's newest row); FS-109 |
| Trigram precision falls as partitions grow, so phones show many possible matches | Certain | Low | Small buckets; overlap ranking; labels; confirmation on open (owner decision 155) |
| The index is about twice the research's zstd sizes (~110-165 MB for five years at 100 messages a day) | Certain | Low | Phones fetch all only at "search more" or on Wi-Fi while charging; buckets ≤ ~5.4 MB |
| A hold keeps the index files that existed at its placement, staged copies written to seg/ | Low | Low | Later churn is purged as usual (11.13's hold rule); holds are scoped |
| Old or index-unaware clients leave commits unindexed | Medium | Low | Coverage, "not yet searchable", backfill within 10 min |
| A purge bug deletes content a retained version needs | Low | Critical | Kind 5 adopted only through CAS bases and its header's push; I-EVS-9 and I-EVS-10 model-checked; the purge's reread; §19.11's observe mode first |
| Users lose content they expected to keep | Medium | Medium | Versioning stays on below 64 MiB; history written while on stays; listings and `ur status` show the setting; a repo lock |
| A versionless file replaced mid-download makes a slow reader restart | Medium | Low | The 60 s allowance; all files change only at roll-ups and erasures |
| Pre-v1 devices in a migrated repo cannot read versionless files or the index | Medium | Low | FORMAT_UNSUPPORTED, never misread; none was released (owner decision 1583) |
| A git-mode tip needs a git-lfs object ur/lfs lost or a prune is removing (a force push to a pruned ancestor, a new ref or tag at old history, an import, a skipped pre-push hook) | Medium | Medium | The tip check touches what a prune could take and refuses what is gone, naming the objects and `git lfs push --object-id` (11.11); a prune keeps every tip of its start read; FS-73 with stock clients |
| Purges and sweeps add HDD DELETEs and HEADs | Low | Medium | ~1-4% of year two's drive operations; a rate per process; §22.8's hdd and trash rows |
| An evs crash leaves queued purges for up to ~26 h | Medium | Low | A 70 s drain on stop; the sweep; §19.8's sweep metric |
| A drop bug deletes content a live version needs | Low | Critical | The fence, two independent scans after evacuation's horizon, the horizon's age rule (owner decision 397), whole-object deletes only, I-EVS-15 model-checked, a second look right before each DELETE, the page and the live switch of D-TEST-18 |
| A rogue or compromised admin destroys history | Low | High | The 7-day window, notices, any repo admin's cancel, a lock voiding it, owner-bound consent (owner decision 183); `now` as RepoDelete's (§2.18) |
| Inline content outlives the drop in packs | Certain; no compaction is scheduled (owner decision 247) | Low | Never served again; slot-keyed repos shred it at once; disclosed |
| Large repos' scans load the HDDs | Medium | Low | Rate caps, one job a cluster, the 50% pause, coalescing, dry-run marks reused |
| A stale mirror returns dropped content at a site-loss re-seed | Low | Low | Its drop runs again and deletes it: at once where it had no window, else once re-seeding is off; §19.10's close report says so |
| A faulty or compromised indexer hides or invents a phone's hits | Low | Medium | Open and omission checks, the collapsed row, alarms naming the indexer (11.14's merge) |
| A merge bug drops true local matches | Low | Medium | It only collapses, inside the checked span, never the phone's confirmed hits; FS-83 against the oracle |
| Reader transfer binds the directory at 5,000 members | Medium | Medium | §16.11's polling policy, phones off the follow, heads reproduced from cards; a sharded cards ref if §22.8 binds |
| One cards ref's head limits the directory | Low | Medium | One ref sustains ~20-50 pushes/s against ~5.8 at 5,000 members' peak (2.3 at the Team limit of 2,000); FS-86's commit ceilings and §22.8's directory row; a sharded cards ref |
| A repo owner's revocation waits for a directory admin's device to erase its copies (§16.17's row) | Medium | Low | §16.17's row; evs refuses every directory erasure below `admin` (11.12) |
| Per-stream reads bind the directory's readers in M6's form | Medium | Medium | 11.9's streams read, 64 refs a request, and the moved listing; FS-86's M6 case at the Team limit (§16.11's cost table) |
| An erasure's CUT refuses every index push in flight on its ref but CLOSUREs, a mailbox's ingest included, each rebuilt and retried | Certain at each erasure | Low | One CUT a ref per erasure batch; a rebuild re-applies only pending entries; §22.8's index row counts the retries |
| An erasure whose eraser's device is lost stays pending until another device that may erase it runs: masked and fenced, its derived fields openable to key holders | Low | Medium | Its CUTs' sets and ERASE notes keep it on evs; the member's other devices after 25 h, any eligible device once the eraser is revoked; status and the erasure event show it (11.12's reconcile row) |
| A ref's pending erasures fill its 16,208 B erasure set (about 600 documents), so a bulk erasure at the floor cuts in batches | Low | Low | Complete erasures leave at the next CUT; below the limit erasures complete in minutes; bodies go at the first ERASE whatever the set holds |
| A Community holder's disk fails, or an island's device is lost, taking what no export, OS backup, mirror or cache holds (owner decision 816) | Medium | High | The storage screen's plain words and its export, once one can be brought back (11.13.1); a phone island's OS backup, on by default; a new holder re-seeded from the newest copy and devices' mirrors, caches and retained log (11.13.1's lost holder); a store indexer whose devices mirror its record-class repos; [scheduled backups](DESIGN-DEFER.md#evs-scheduled-local-backups) Later |
| Islands diverge: with no store indexer each device sees only its own storage, so a person's devices share no content, paired ones reaching only each other's services and the receiver's mail, and a later designation meets clashes | Certain without a store indexer | Medium | Pairing for reach and mail (11.13.1's pair row; §15.4); the apps offer a store indexer; the bar after a designation; the wizard's per-clash choices and merges by kind; the EvsMoved boundary keeps each history |
| A pairing's number comparison is skipped, so an island admits a device the person did not mean to pair, which reaches its services under its policy | Low | Medium | Pairing admits for reach alone, never content or its keys; the person confirms the number on both devices; one unpairing revocation ends both directions; a store indexer retires every pairing |
| A holder's disk fills, at its cap or past its free space | Medium | Medium | The cap and the 1 GiB reserve refuse payload first, keeping room for maintenance, config and erasure; `Storage full on <device>`; queued writes wait in their devices' queues, never evicted |
| A browser clears the storage that holds its island, or somebody clears the site's data, and the keys go with it | Medium | High | The storage screen says so before it happens; an export, once one can be brought back (11.13.1); a store indexer, which no browser can be |
| A provider or the person's cloud rolls back a store's volume or disk, or loses it after a stop | Low | High | Devices' verified heads and pins refuse a lower head with an alarm, HeadCheck comparing them; write queues deliver again; a provider enclave's grace, countdown and the wizard's move; a cloud VM's stop an outage the storage screen explains; no provider enclave holds a store until its volume qualifies (11.13.1's enclave and cloud rows; owner decision 817) |
| A holder serves different logs or heads to different devices | Low | High | Devices compare pins as witnesses (§6.4's HeadCheck), a fork shown once two compare; readers' pins refuse any rollback |
| A merged repo's EvsMoved lets a repo admin vouch for history no destination rule judged | Low | Medium | Only a repo admin in the destination signs it; every later push is judged; `ur evs log` marks the boundary; that admin could write the same content anew anyway |
| The device that moves a store is lost in the middle, and the old store takes no more changes | Low | High | Another Owner's device goes on, or uses the old store again, after 72 h and its person's confirmation, the old store freeing nothing until then (11.13.1's lost mover, not built); as built nobody can, and what was freed is in mirrors and caches alone |
| The device that moved a repo in is lost, and nobody else can vouch for what it moved | Medium | High for that repo | Another repo admin's device signs each EvsMoved again before the removal, or at once after it, and bases wait for it (11.13.1's vouch row); a removal nobody can sign after says what is lost first |
| An export kept on a disk outlives an erasure made after it | Medium | Medium | An import re-applies every ERASE a device holds; the storage screen says an export is a copy outside erasure's reach |
| A holder's clock jumps, so GC or the purge deletes early | Low | High | Both delete nothing while the OS reports the clock unsynchronized (§19.6's clock row); evacuation's horizons and receipts read one clock |
| A migration frees a source that its destination does not fully hold | Low | Critical | A repo goes `moved` and is freed only once every object verifies by SHA-256 against the source's list; skipped repos are never freed; D-TEST-19's suites and their barriers |

### 11.22 Phasing

- **v0a** (§23 M2): format 1 with 11.8's objects and protocols (parts, ref modes, the seal lease, batches, receipts, lazy folds with removal markers and their collection, placement); streams, deposits, slots and ERASE, and the owner-bound read-receipt budget, which an `EvsShare` reader needs before it reads (§16.8, D-MCP-18); subscriptions, Redis soft state, the verified head cache and reads of §7.9's `{acl_}e`; head mode; path epochs; the gate and HeadCheck's ref pins (§6.4); usage events, fair share and the write budget, with its classes, accounts and wallet (11.13); GC and hourly evacuation; mirrors and re-seeding; soft deletion; export; format 1's reservations for format 2 (11.6), refused as FORMAT_UNSUPPORTED (EvsPush flags 256 and 512, fields 33 and 34 and the read states `drop_pending` and `dropped` among them; window bits 4 and 5 and a head's index_epoch ignored, owner decision 235), and its reserved names, the `.ur-index/` directory on file-mode refs and the `ur/index` and `ur/lfs` refs, which format-1 clients refuse to write (11.14); the `directory` kind, known from M2 (11.12); the slot rule (11.8's 5h and step 6), which format 2 requires, checked by format 1 from M2 too, since it costs one NVMe HEAD on a rare slot 412 and hardens erasure, though M10 suffices for drops; `ur evs rekey`, re-checkpointing every file of a repo under the current generation (§10.16). Format 1's specification freezes at M2's entry, the peer review of 11.5-11.8 and RECORD.md running alongside (owner decision 1196), and its bytes at M2's exit (D-PHASE-7), after §22.8's drive-write gate (owner decisions 25, 99, 140).
- **v0b** (§23 M2, with v0a; no format change): the local git server, `git-remote-ur`, the identity hook, the proc-receive journal and imports, the desktop sync engine, overlays and conflict branches, which M2's twenty-agent test uses (§3.15).
- **v1:** retention as expiry, ERASE and BASE (owner decision 246); agent-subkey provenance; the `directory` kind at M6 on format 1's streams (11.12), with 11.9's streams read and moved listing; format 2 at §23's M10 (owner decision 169): versionless files with staging, the purge and its sweep, rules and the repo lock, migration and the git-lfs store with its tip check (11.7, 11.11, 11.13), the search index (11.14) with its erasure cut and erasure sets, each repo's index built at its migration, the directory's versionless cards and its index, the drop-history action, deleting from the first day (D-TEST-18), and remote search, its app-host cases at the later of M10's and M8's exits and its team-indexer cases at the later of M10's and M6's. Cross-network shares are §17.9's IP path at M6 (owner decision 86), for which evs builds nothing.
- **Community's local stores** (owner decision 816's answer 17, D-PHASE-13): at §23's **M2** (Storage), the local backend and storage service, islands, caps, export and import with `EvsStoreManifest`, whose format 1 and the store layout's freeze with format 1 (D-PHASE-7), `ur storage`, and the migration engine between an island and the hosted store, each way, with its routes, states, clash rules, merges and CLI, beside gates' Community rule and the hosted store as planned, which was Pro's and Team's then and is the compute plans' and Team's since CO-125, `IndexerSet.store` reserved with §7.9's records; at **M5**, when §9's sockets land, the network store with its designation and §9.6's listeners list, pairing and its retirement at a designation (owner decision 816's answers 19 and 23), the `evs/store` routes, the cache and write queue (11.11), and migrations into or out of a network store; at **M8** (app hosts), the apps' migration bar, wizard, storage settings and sync status; at **M7 and M9**, the deliveries rule with the mail milestones; the store on a cloud indexer or a cloud enclave in the person's own account comes with the cloud setup wizard and the enclave platform at M8 (owner decision 817), and on a provider enclave only once a provider's persistent volume qualifies (11.13.1).
- **Later:** [compaction](DESIGN-DEFER.md#evs-compaction) and [the reclaim of expired ciphertext](DESIGN-DEFER.md#evs-expired-ciphertext-reclaim) (owner decisions 246, 247); [working-tree sync](DESIGN-DEFER.md#evs-working-tree-sync), a git user updating a working tree with stock git meanwhile, and [derived shares](DESIGN-DEFER.md#evs-derived-shares) (owner decision 250); [full sync on mobile](DESIGN-DEFER.md#evs-mobile-full-sync); [a state commitment](DESIGN-DEFER.md#evs-state-commitment) if measurements show head readers need pre-pin freshness; [directory-resident children](DESIGN-DEFER.md#evs-directory-resident-children) for append-only record directories (the reserved `layout`), if §22.8 shows stream entries' index objects binding; [a tool moving placed repos between clusters](DESIGN-DEFER.md#evs-repo-move-tool) with one commit point (owner decision 145), built to land before the earliest cohort exhaustion §19.9's cohorts row projects; [a per-cluster batcher](DESIGN-DEFER.md#evs-per-cluster-batcher), two evs processes batching each cluster's records near ~5 a batch, if §22.8 shows it saves a set; [a segment placement](DESIGN-DEFER.md#ops-segment-placement) that keeps the receipt check and moves upload load, not only new repos, before any added HDD set, ordered by §19.9's hdd trigger, a tracked item (§23.7) whose design is Q-OPS-11's residual (owner decision 550); [a reverse citation index in `pidx/`](DESIGN-DEFER.md#evs-reverse-citation-index), if §22.8's `drop` row shows scans binding; for the index, [a word complement or semantic layer](DESIGN-DEFER.md#evs-index-semantic-layer) in the same buckets, [Elias-Fano key sets](DESIGN-DEFER.md#evs-index-elias-fano-key-sets), and [per-field postings](DESIGN-DEFER.md#evs-index-per-field-postings) if §22.8 shows field-scoped queries common.
- **Deferred:** DESIGN-DEFER.md holds an entry for each Later item, linked above, and for [this section's v1 set](DESIGN-DEFER.md#evs-v1), for [git's sha256 object format](DESIGN-DEFER.md#evs-sha256-object-format) (11.11) and for [the later pass over `slot/`](DESIGN-DEFER.md#evs-slot-orphan-pass) that 11.8's step 6 names (owner decision 587).
- **Blocking:** §7's token exchange, `rev/`, authorization log and bootstrap, §8's projection, consent rule and access logs, and §10's objects block v0a; X13's clusters passing §22's suite and 11.13's benchmark block production storage. Counsel's reading of owner decision 133's condition runs beside holds and blocks nothing (M5, §21; owner decision 1196).

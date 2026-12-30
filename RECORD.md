# RECORD.md: sidecar's record semantics

*Draft for review by M2's entry. 2026-11-06. Nothing here is implemented, and nothing here is frozen.*

DESIGN.md §16.8 provides the record's primitives (X20): signed, chained, sealed entries; per-entry keys; approval and reach receipts; run coverage; retention; erasure. This document is owner decision 25's RECORD.md. It holds what sits above them (Q-MCP-1): record semantics, the v1 kind registry with each kind's search text, exports, the verifiable log, disclosure, model receipts (D-CTX-5) and cost. It is reviewed by M2's entry, before format 1 freezes (G0; §23.8). `record.proto` is specified from it at M3's entry, and its bytes freeze at M3's exit (D-MCP-6; §23.8).

**What this document may not change.** §16.8's `semantics` row binds it: the logs' reader and writer matrix (§8.5's kind defaults), per-entry key slots, the source and tainted labels, and approvals bound by `request_sha256` and `payload_sha256`. It cites those and restates none. Where it and DESIGN.md disagree, DESIGN.md wins. Section 16 lists each place this draft found DESIGN.md silent or inconsistent, as a question raised to the owner or a reading taken.

**Reading it.** `§n` cites DESIGN.md, and "section n" this document. Ids take DESIGN.md's forms: `R-RECORD-n`, `D-RECORD-n`, `Q-RECORD-n`. P5, PM, MK2 and REC are DESIGN.md's source keys: design/pitch5.html, design/product.md, design/market2.md and design/reports/Agent work record gaps and features.md. A figure marked "by inference" is an estimate until §22.8 measures it. A passage marked *Pending Q-RECORD-n* states the recommended answer to an open question, and a feature that hangs on one stays off until the owner answers. None remains: section 16.1's eight questions are answered, seven by the owner and one by the design, and its table says what each answer turned on. A `plan-` name is a question another track's plan raised, filed as section 16.1's are.

## Contents

1. [Purpose and scope](#1-purpose-and-scope)
2. [Requirements](#2-requirements)
3. [What exists today](#3-what-exists-today)
4. [The record model](#4-the-record-model)
5. [Entries](#5-entries)
6. [The v1 kind registry](#6-the-v1-kind-registry)
7. [Search text](#7-search-text)
8. [Retention and erasure](#8-retention-and-erasure)
9. [Exports](#9-exports)
10. [The verifiable log](#10-the-verifiable-log)
11. [Disclosure](#11-disclosure)
12. [Model receipts](#12-model-receipts)
13. [Cost](#13-cost)
14. [Alternatives considered](#14-alternatives-considered)
15. [Decisions proposed](#15-decisions-proposed)
16. [Open questions and readings](#16-open-questions-and-readings)
17. [Departures from the product sources](#17-departures-from-the-product-sources)
18. [Interfaces](#18-interfaces)
19. [Risks](#19-risks)
20. [Phasing and tests](#20-phasing-and-tests)
21. [DESIGN-COMPUTE.md's additions](#21-design-computemds-additions)

## 1. Purpose and scope

This document owns the meaning of an entry: which kinds exist, when each is written and by whom, what its body holds, how it reads in search, how long it lasts, and what leaves a log through an export or a packet. It owns no storage, key, tool or policy mechanism.

| Owner | Owns | This document adds |
|---|---|---|
| §16.8 | the envelope, the logs' matrix, chains, erasure, retention, read receipts | kind numbers, bodies, named hashed bytes, class numbers |
| §16.5, §16.6 | the tool catalog, approvals, taint, the use ledger | filters for `record_query`, `run_coverage` and `approval_status`; no new tool |
| §16.7 | capture, redaction, restore | which entries a capture yields |
| §16.10, §11.14 | the search surface, header fields, run cards, the index format | each kind's title, text and claim state |
| §16.11 | the team directory, `directory.proto`, its retention and erasure | numbers for its entry kinds, and their search text |
| §11 | streams, deposits, slots, ERASE, BASE, `ur evs export` | what a deposit carries, and how a record repo exports |
| §20 | quotas and metering | run cost, and the record's own cost in those terms |

Not here: an eval or trace product (PM:47); compliance mappings and a team's own legal holds (RS3; §23.4); the instruction-file writer (§1.7); the feedback service (D-CTX-4).

## 2. Requirements

| Id | Requirement | Source |
|---|---|---|
| R-RECORD-1 | Each action is captured once: the raw session goes to the author's vault, a signed entry to the team's ledger | P5:486; MK2:686-695 |
| R-RECORD-2 | Session contents stay with their author unless shared; admins see actions and approvals, not transcripts; in teams, run titles reach teammates by default; every admin read is visible to the author | P5:579, :640; R-CTX-17; I-20 |
| R-RECORD-3 | Every changed file, by any tool path, is in the run's change set; restore is recorded | P5:622; R-MCP-4 |
| R-RECORD-4 | Each run states what the record could not see | P5:481, :941 |
| R-RECORD-5 | One action id from proposal to execution; high-risk approvals carry an SSH signature | P5:727; R-MCP-6, R-MCP-7 |
| R-RECORD-6 | Admins can answer which agents, harnesses and models touched which repos, for which sponsor | P5:726, :893 |
| R-RECORD-7 | Handoffs, claims and commit-to-run links; handoff notes record decisions, not transcripts | P5:626, :635, :893 |
| R-RECORD-8 | Proof for a client of a person's signed statement that they reviewed, tested or approved named commits, without the code | P5:728 |
| R-RECORD-9 | SIEM export, retention, the verifiable log and client packets | P5:898 |
| R-RECORD-10 | A record of the weight digest, quantization and engine, each labeled by evidence level; a hosted model's record stops at harness and model name | P5:766, :779, :781; D-CTX-5 |
| R-RECORD-11 | Per-client cost; agents are never metered, storage, on compute plans and Team, and traffic are | P5:845, :849; owner decision 816; CO-125 |
| R-RECORD-12 | The entry format is open, and a person can leave with a clone | P5:576, :662 |
| R-RECORD-13 | An open kind registry that gives each kind's search text and claim state, and a run's context entry the agent label and session ids | §16.8; §16.10; §16.16 |

## 3. What exists today

None of the record's behavior is built. At this draft `protocol/record.proto` holds §16.8's messages and none of this document's kinds, class numbers or bodies, and nothing in the root implements them. DESIGN.md leaves these hooks here:

| Hook | Where DESIGN.md leaves it | Section |
|---|---|---|
| `RecordHeader.kind` numbers and the open registry | §16.8; `SearchFilters.kinds` (§11.14) | 6 |
| The bytes each hash covers, named at M3's entry | §23.8's `record.proto` row | 5.1 |
| Each kind's text and claim state; the context entry's label and session ids | §16.10; §16.16's assumptions | 7 |
| The bodies of the kinds with no message of their own | §16.8's `kind` comment; §16.11's M6 carrier | 6.4 |
| `RetentionPolicy.class` | §16.8 | 8 |
| The verifiable log, over §16.8's leaf hashes and order | §16.8; §16.18 | 10 |
| The client disclosure packet | §16.8; §16.18 | 11 |
| Exports; `ur evs export` of a record repo | Q-MCP-1; §11.12 | 9 |
| Model receipts and run cost | Q-MCP-1; §1.7; D-CTX-5 | 12, 13 |

## 4. The record model

### 4.1 Logs

A log is a repo holding `RecordEntry` files, and `log_id` is its `repo_id`. §16.8's table gives the four logs and their readers, writers and mirrors. This document names them V (the author's vault), D (the team directory), T (the team record) and R (a `record` repo). A log holds per-writer streams, deposit refs, its `erasure` ref and `ur/index` (§11.8, §11.14). A log admin is a repo admin of the log (§8.8): in V, a consented device of its owner. A `mailbox` or `secret` repo is a log only for the `read` entries its readers deposit (§11.12).

**Where a log lives** (owner decision 816). A log is in its network's current store: the hosted store on compute plans and Team; on Community and on Pro without a compute plan (CO-125), whose personal networks keep every repo off URnetwork's servers, on their own devices, a VM in their own cloud among them, or on the network's indexer enclave's persistent volume, a cloud enclave's disk among them, the network store its store indexer holds or, while there is none, each device's island, whose vault holds only that device's entries and its admitted sidecars' deposits, which no other device reads until a migration gathers them (§11.12, §11.13.1). The holder runs evs's own code, so nothing in this document reads otherwise there: streams, deposits, chains, pins, erasure, retention and exports are the same, and a writer away from the holder seals and journals each entry as always, its push waiting in its write queue until the holder returns (§11.11; section 5.3). D and T, which only a Team holds, are never local.

**A log in a migration** (owner decision 816; D-RECORD-16). A whole move carries a log as it carries any repo, the store's authorization log with it, its entries keeping their ids, paths, chains, key slots and erasures (§11.13.1). In a merge, a member's vault, one of its kind for its owner, is a singleton (§11.12): where it meets the destination's it is merged or skipped, never kept beside, since two vaults would leave section 4.2's routing two logs for one author; an R log is another record repo, kept beside or skipped, never merged. The merge is §11.12's for a vault: every entry from both, in time order, each of the source's, a deposit not yet ingested among them, written again into the destination's vault through a deposit by a device that may write there and its ingest (section 5.4), so it keeps its bytes, its signature and its writer's chain and takes a new key slot; each writer's chain then verifies across the destination's streams (section 5.5's step 4), an entry the source erased stays erased, since nothing opens it to deposit, and the source's runs continue on any device that reads the destination. Such an entry's signed `log_id` still names the source vault, and its right was judged in the source's log, so the destination's ingest and readers take it as §11.13.1's boundary row takes a merged repo's history below its `EvsMoved`: its signature and chain checked, the source's `log_id` accepted for it alone, and no pin judged. A source that holds an entry whose right its reader did not judge (section 5.5's old pin row; owner decision 1125) is refused, naming the writers, since a merged entry reads as judged there. That holds while a repo admin of the destination stands who signed for the stream's boundary: before the device that merged is removed, or as soon as it is gone, another of the member's devices files its own `EvsMoved` of that boundary beside the stream (§11.13.1's vouch row), and a reader takes the stream on the word of either; one that took the stream before keeps it.

### 4.2 Modes and routing

```text
team mode   a network is in team mode for a kind once the config head this sidecar holds names a live repo of
            the kind's log: team_record for T's kinds, directory for D's (§8.8's access log: a RepoCreate whose
            newest RepoDelete, if any, a RepoRestore of that deletion_id follows); readers cannot see the tier
            (§20.5), so routing reads the config, not the plan
personal    otherwise; every kind goes to the author's vault (§16.8)
author      the member a sidecar's admission names, or a tagged or ephemeral sidecar's sponsor (§7.10); a tagged
            sidecar whose sponsor is gone has no author until a SponsorSet
vault path  a consented device writes its own stream, the deposit its write implies (§8.4; owner decision 688)
            being none of the record's, so a gap in its chain alarms at once; the author's other sidecars deposit
            (§8.5, §16.8)
no author   raw capture stays in the spool (§16.7), each cut a coverage gap, and approvals take §16.8's route
twice       a kind that section 6.3 sends to V and T is two entries, each with its own chain position, key and
            commitment: the vault entry holds everything, and T's projection holds only section 6.4's unmarked
            fields, with one ContentRef to the vault entry (ContentRef, section 5.1); the vault entry is sealed first
copies      every entry a sidecar deposits to T also lands in its author's vault, in a copy entry (§16.8's "authors
            keep copies"; section 6.4); a team-record erasure does not reach it (section 8)
mirrors     a membership or key entry in member M's vault comes only from M's own devices, which §8.5's kind defaults
            let write or deposit there: on reading the statement in the config, M's consented device writes one, or
            M's other sidecar deposits one, unless V already holds one naming that statement_sha256, and readers show
            one per (event, statement_sha256); an admin's device never writes to M's vault (owner decision 126), and a
            removed member has no device left to write, so T alone records that removal
```

The projection rule keeps R-RECORD-2 and I-20: a projection holds no title, prompt, path, branch, tool name or argument. The approval family is not a projection. §16.8 copies it to T whole, so T's `approval` entries name what an O action acts on (its recipients, host or path), and an agent's `summary` and `preview`, as an approver must see them. A body in D holds only §16.11's fields. The team record's `RepoCreate` follows the directory's rule (Q-RECORD-3; owner decision 303; §7.5, D-TEAM-28): `team-create`'s first Owner device files it right after the directory's, an admin device that finds a team whose access logs hold none files it, and api and readers refuse a second live one in a network, api one outside the team tier too; a `RepoDelete` of it stands, and only a person's /dev/tty-confirmed admin command, `ur admin record new`, files a new one, so a Team may decline the ledger and route as personal. Entries reach an R log by section 6.5's `ledger_scope` (Q-RECORD-4; owner decision 454).

### 4.3 Runs

```text
run         one session's work, or a person's declared task (harness none, §16.11)
run_id      16 random bytes, drawn when the daemon first binds a (harness, session_id) (§16.7)
sessions    a harness's resume of a session this daemon holds joins its run; the run file keeps every session id
            (§16.6), and ContextBody.session_ids and field 11 carry the newest 4 (§16.10)
start       the first bound event: the run file (§16.6), then the context entry
restate     a change of model or permission mode writes another context entry with stage 2
attached    the start of an attached task adds one stage-2 context in the session, with its vault-only run
            object under section 6.4 (QD-1604, QD-1989). The session keeps its existing run_id.
end         SessionEnd, or 10 min idle without one (§16.8): a coverage entry, then a cost entry (section 13)
re-open     a later event on the same (harness, session_id) binds the same run, and its next end writes a newer
            coverage entry, which supersedes the last; a run is ended only while its newest coverage entry is newer
            than its last event; idling never clears taint (D-MCP-16)
binding     the record component keeps a row of ids per (harness, session_id) naming its run_id, for as long as its
            state lives (section 18), since §16.6 deletes a run's file 30 days after its Coverage and a harness can
            resume a session later than that; an event on a session whose run has lost its file binds that run_id, and
            the file written anew starts tainted whatever the old bit was, coverage naming run_file_missing, because
            §16.6's rejoin row reads a missing file as tainted; while these rows cannot be read, no session binds as
            new, and each reads tainted
resumed     a session with no row that carries earlier context by the harness's own report (Claude Code's SessionStart
            source resume, fork or compact) takes a new run_id that starts tainted the same way: this daemon holds none
            of its history, and the harness still holds whatever it read; only a session with no row and no such
            report, under a harness process none of whose runs is tainted, starts untainted (§16.6's monotone row),
            the residuals being a harness that reports no resume on a daemon that lost its state, and a process that
            leaves the harness's tree (below)
process     the run file keeps the harness process's identity (pid and start time; local, never shown); every session
            or event under a harness process binds to the union of that process's runs, ended ones included, so a new
            run there starts with their taint, fsynced, until the process exits; only a SessionStart reporting a fresh
            start opens a new run, a session with no live harness ancestor binds nothing and reads tainted, and
            SessionEnd clears nothing (§16.6's rejoin row; owner decision 448); a process that leaves the harness's
            tree (setsid, a launchd or systemd job, a second harness started detached) inherits nothing and can use
            what §5.5 leaves to any local process, so I-9 binds runs, not all of a user's processes (§16.17)
gateway     a call under a gateway handle binds the session in its headers, like the first hook of its
            token's harness process. Before routing, check the marks and taint of all runs of the process
            and its harness ancestors. With no handle bind no process, record harness, agent and time as
            an inference, and check the union across the grant's live harness processes (section 21).
continue    the first handoff entry a run reads, if it names this run's member or agent label, sets
            continues_run_id and continues_entry_id in a stage 2 context entry; a continuing run starts untainted
            unless a run of its harness process is tainted (§16.6's monotone row), and reading the handoff follows
            §16.10's trust rule
fork        a Harness continuation or fork and a gateway session reported resumed name the run and node
            they continue in both fields. Start tainted if any node taken into context is flagged or
            untrusted, including a node written on a tagged sidecar outside the member's own enclave or
            recorded under an inferred binding (section 21).
```

DESIGN-COMPUTE.md amends this section; section 21 holds its additions.

### 4.4 Actions

`action_id` is 32 bytes, one value from proposal to result (R-RECORD-5):

```text
O action    §16.6's formula, which approval, approval_decision, approval_use, tool_call, route and publish all carry
tool call   SHA-256("urnetwork-sidecar-v1/action-tool" || run_id || u16be(len(tool_use_id)) || tool_use_id), the
            id the harness gives the call; a harness or event with none takes 32 random bytes, linking nothing, and
            the run's coverage names the gap (Claude Code's PermissionRequest omits the id, REC:179)
empty       entries about no action: context, coverage, membership and the like
```

| Stage | Tool call | O action |
|---|---|---|
| Proposal | `hook_event` (PreToolUse) | `approval` |
| Decision | `permission` | `approval_decision`, `approval_cancel` |
| Execution | `tool_call` | `approval_use` |
| Result | `tool_call` | `approval_use`, then `route`, `publish` or `reach` |

### 4.5 One run, worked through

```text
a team-mode run, with one O tool (M6); V vault, T team record, D team directory
SessionStart       V context   T context, content -> V context   D announce (a card from format 2)
each tool call     V hook_event, tool_call; transcript chunks every 30 s
PermissionRequest  V permission, hook_event                      T permission, content -> V permission
hook-boundary scan V change, blob per changed file               T change, content -> V change
O tool             V approval (the member's vault, §16.8)        T approval, the same ApprovalRequest bytes
decision           V approval_decision, by the approver's device T approval_decision, the same Signed bytes
effect             V approval_use                                T approval_use; T route
forward in use     the provider's T reach, per (grant, peer) per 5 min
SessionEnd         V coverage, cost                              T coverage   D ended
throughout         V copy, holding each entry the daemon deposited to T
```

### 4.6 What the record claims

A record can claim four things (REC:187): integrity (entries are signed and unaltered), custody (the team holds the keys), time (checkpoints countersigned by witnesses, from M6) and observed effects (what changed on disk). It cannot claim completeness, the truth of what a harness reported, or independence from the team that runs it. `source` says how far each entry goes: `observed` is what the daemon did or saw, and `hook` is what any same-user process could have said (§16.8). Coverage states the rest. Copy that claims more than this section is wrong (D-CTX-3).

## 5. Entries

### 5.1 Hashed bytes

§23.8 requires these named at M3's entry. Every value covers stored bytes, never a re-encoding (§16.8).

```text
leaf(E)            SHA-256(0x00 || E.header.body), E.header being the entry's Signed (§16.8; RFC 9162 §2.1.1)
prev_sha256        leaf of the writer's previous entry in this log; 32 zero bytes at seq 1
body               the kind's body message, marshaled once at sealing with Deterministic: true, then only stored
body_commitment    SHA-256("urnetwork-sidecar-v1/record-body" || salt || body) (§16.8), salt 32 bytes
ContentRef         repo_id the named entry's log; object_id its entry_id; commitment its body_commitment, whose salt
                   is in that entry's slot row (§16.8's "salt in the object's slot")
header_sha256,     SHA-256 of the bytes of RecordEntry.header, the whole Signed (§16.11's DecisionRef and
request_entry_     DirectoryDecision)
  sha256
payload_sha256,    §16.6 and §16.8, unchanged
request_sha256,
action_id,
effect_key
evidence_sha256    channel harness: leaf of the matched hook_event entry, so an erased event still answers and no
                   unsalted hash of its body exists; §16.6's other branch, a typed command confirmed on /dev/tty, has no
                   hook event, so the daemon first seals a hook_event entry of event ur-tty-confirm, source observed,
                   holding the command's arguments_sha256, and cites that leaf; channel presence: empty, the assertion
                   riding in Signed.webauthn (Q-RECORD-2; QD-261); channel device: empty
sshsig             PROTOCOL.sshsig over the bytes below, namespace urnetwork-sidecar-approval, by the member's key of
                   KeyRegister purpose sshsig (§7.9); the field cannot cover itself, so it covers these, never the
                   decision's own encoding:
                   "urnetwork-sidecar-v1/approval-sshsig" || 0x00 || u16be(len) || approval_id || request_sha256 ||
                   payload_sha256 || u32be(decision) || u32be(uses) || i64be(not_after_millis) ||
                   u16be(len) || requester_sidecar_id || u16be(len) || approver_member_id
attestation sshsig AttestationBody.sshsig: PROTOCOL.sshsig by the same key, under namespace
                   urnetwork-sidecar-attestation, so neither signature can stand for the other, over:
                   "urnetwork-sidecar-v1/attestation-sshsig" || 0x00 || u32be(statement) || u16be(count) || each
                   commit's oid in hex, in order, u16be(len) || oid || u16be(len) || member_id
weights_digest     lowercase hex of SHA-256("urnetwork-sidecar-v1/model-weights" || 0x00 || u32be(file count) || per
                   file, by path bytes: u16be(len) || path || the file's SHA-256), path relative to the --weights
                   argument, UTF-8 with / between components
file hashes        before_sha256, after_sha256 and BlobBody.sha256: SHA-256 of a file's bytes as sealed, after
                   redaction, so no reader can test a guess at a redacted value against them, a later redaction
                   taking them again in the entries it rewrites (DESIGN-COMPUTE.md 37.6, 37.9); §16.7's ledger
                   keeps the bytes' own hashes in the device's restore point; InstructionFile.sha256 the same of
                   that file; FileLink.sha256 the SHA-256 of the linked file's content when the link was made,
                   where the device held it (DESIGN-COMPUTE.md 39.8)
statement_sha256   SHA-256 of the statement's Signed as stored
packet_sha256      SHA-256 of the packet file
config_sha256,     §16.6's harness config hash and its hash of a call's arguments, unchanged
arguments_sha256
detail nonce       what stands for a header's nonce in the aad of CanonicalAction.sealed_detail, §7.9's sealed body,
                   since an action has no header (QD-771): the first 16 bytes of SHA-256 over the action as stored
                   with its field-38 record cut out, every other tag and value kept in its stored order and encoding;
                   a builder's action, written once in field-number order, gives the deterministic encoding of its
                   clear fields alone. The aad's SignedType is SIGNED_GRANT_ACTIVATE and its network_id the action's
                   network, so a detail opens beside the clear fields it was sealed with, in that network, and beside
                   no other: a daemon seals once those fields are final, and an approver and every reader derive the
                   nonce from the bytes they open
elsewhere          the tool action_id (section 4.4); sealed_body's aad (section 5.2); the agent key's signature (section
                   5.3); the log key's id (section 10.2)
```

**Private input authorization (QD-2000, §6.9, §6.11, DESIGN-COMPUTE.md 37.15).** Local `SIGNED_HUMAN_INPUT = 0x180C`, purpose `human-input`, has a 65-byte `Signed.body` of `0x01 || network_id[16] || member_id[16] || SHA-256(HumanInputRequest.Approval(uses))`. Leave 0x1807 unused and 0x180B withdrawn. Use a fresh unpredictable request ID for the exact stand-in call the person sees. The digest covers compact Go `encoding/json.Marshal` of the ordered struct `human_input, uses`, with dashed ID strings from `Id.MarshalJSON`.

- Write the request in order as `request_id, device_id, run_id, agent_id, tool, task, call, destination, tainted, fields, not_after_ms`.
- Write the destination in order as `origin, connection_id, enclave_id, incarnation_id, provider, label, egress, warning`, omitting each empty string among the last four.
- Write fields in display order with `kind, label, saved`, omitting false `saved`. Write one reuse string per field in the same order, `""`, `"run"` or `"save"`. Codes and saved references take only `""`.

Never include an entered value or its hash. The device's identity double signature and single-statement presence countersignature authorize one use in the original live session only. Keep the proof ephemeral and local, out of records, snapshots, daemon replies, prompts, logs, jobs and model inputs and outputs. Keep only the ordinary redacted audit of stand-ins (DESIGN-COMPUTE.md 37.17).

### 5.2 Sealing

```text
key, salt     32 random bytes each, per entry, never reused (owner decision 61); testHookSecret at each creation and
              unwrap
sealed_body   24 random nonce bytes || XChaCha20-Poly1305(key, nonce, body, aad), §11.6's AEAD, one shot; the largest
              body is a blob's, 8 MiB (§16.7's limit)
aad           "urnetwork-sidecar-v1/record-seal" || log_id || entry_id
slot row      key || salt, 64 bytes, wrapped under fek_g in a slot object of up to 64 rows (§11.6, §16.8): 104 bytes a
              row with its nonce and tag, so a full slot object stays inside 8 KiB; key_slot_id and key_index name
              the row and lie outside the signed header
entry file    the RecordEntry bytes, sealed as any record-class file (§11.6), under a key an ERASE of the row does
              not touch, so headers and chains still verify after erasure (§16.8)
stream path   e/<n div 4,194,304>/<(n div 2,048) mod 2,048>/<n>, n a stream's own counter from 1, each part in decimal,
              sealed and tokenized like any path (§11.6, §16.8): 2,048 entries to a leaf directory and 2,048 such
              directories to the level above, each name under 64 B and so each row about 128 B, which keeps each
              table within §16.8's 256 KiB, and at most 3,584 of those under e/ (§11.7's bound), about 15 billion
              entries, so no stream reaches 409 DIRECTORY_FULL; in a stream that holds no ingested entry, every
              directory stream among them, n equals the header's seq, which is how §16.11's DecisionRef names a path;
              the ref is `ur/<sidecar_id>/record`, `<sidecar_id>` as Id.String() as in every ur/ name, and ids in
              paths are 32 lowercase hex, as plan-RECORD-stream-names' answers gave them (QD-450, QD-484, QD-485;
              owner decision 406; §11.8's refs table)
body apart    a session entry, kind 54 or 55 (DESIGN-COMPUTE.md 24.5), is two files of its writer's stream: at e/<n>
              its RecordEntry, sealed_body empty and body_apart (field 6) set, signed and chained as every entry is;
              at s/<n div 4,194,304>/<(n div 2,048) mod 2,048>/<n>, the same n in e/'s layout, its sealed_body alone,
              sealed as any record-class file and opened with the key row its e/ file names; the leaf covers the
              header alone, so it is the same wherever the body is; a deposit carries the entry whole, and its ingester
              files it apart (section 5.4); no other kind files a body apart
```

### 5.3 Writing

Each entry is built in one order: redact (§16.7), marshal the body, draw key and salt, commit, take the next (seq, prev_sha256), sign, journal, push.

```text
ids         entry_id is 16 random bytes; log_id the repo_id; writer_sidecar_id the signer, the sidecar that sealed the
            entry, which an ingester never changes
chain       per (log_id, writer_sidecar_id): seq from 1, no gaps; the head {seq, leaf} sits in the component
            state <state>/net/<network_id>/record/<log_id> (§5.9)
journal     one fsynced append holds the signed entry and its head {seq, leaf}, before the entry leaves the daemon, so
            the two move together and the head file is only a compaction of the journal; a crash before the append
            leaves nothing any reader saw, and the draft takes that seq again; a crash after it leaves an entry that
            goes out with those bytes; so a writer's crash burns no seq, reuses none and raises no alarm
signed      the identity key double-signs Signed.body, purpose record-entry, type SIGNED_RECORD_HEADER (§6.9, §16.8;
            owner decision 821), so a header's Signed is about 3.4 KB more than its body;
            agent ids stay sealed; from M6 an agent subkey, Ed25519, signs inside the body, at RecordEntry.version 3
            (below), which the header's double signature covers
labels      source by section 6.3; agent_source by §5.5; policy_version is the writer's AuthPin version; grant_id the
            grant the action ran under, else empty
tainted     by what filed the entry, failing closed (§16.6's rejoin row; D-MCP-16), and ApprovalRequest.tainted,
            DirectoryRequest.tainted and Announcement.tainted follow it:
  run       an entry in a bound run takes the run's bit at sealing, so a run's entries turn tainted at the fsync §16.6
            requires and never back; a missing or unreadable run file reads true
  unbound   an entry an MCP session, or a ur command with a harness process as its ancestor, files while no run binds
            it takes true, its run_id empty, since §16.6 holds such a session tainted
  none      false only for an entry no session touched: the daemon's or a person's own act with no harness ancestor,
            such as membership, key, retention or a confirmed erasure
time        time_millis is the capture time on the writer's clock: for spooled capture, when it was captured, not
            when it was signed; order never rests on it; a reader shows as skewed only a time over 10 min after the
            time_ms of the push carrying it, which no honest writer or ingester makes, since capture comes before
            any push and a time before that push is normal for a spool or a deposit awaiting ingest
batch       up to 64 entries or 1 s of them a push, in one part, 64 keys to a slot object (§16.8); a tree's change
            and blob entries go in one push, multi-part when large (§16.7, §11.8), each 64 keys to a slot object
sessions    kinds 54 and 55 start no push of their own: they leave in the push of their call's model_call entry, at a
            turn's end, or 60 s after the oldest of them was journaled (the harness config's record.session_push_secs,
            30 to 300), whichever comes first; any earlier push of their writer carries their headers, its stream
            landing in seq order, so a header never waits behind a later entry; a body rides with its header or in a
            later push, a history cap holding back bodies alone (DESIGN-COMPUTE.md 24.5, 24.10)
position    a push's entries are ordered by (writer_sidecar_id bytes, seq) (§16.8), whatever the order of the
            statement's changes, which sort by token path (§11.6)
deposits    to T: coalesced for DepositInterval (5 min, the slower pace owner decision 172 sets companion pushes),
            flushed at once for the approval family and at run end, sleep and exit
spool       a locked daemon spools (§16.7) and signs at unlock, in capture order
retry       a signed entry whose push outcome is unknown goes again with its header and sealed_body unchanged, never
            re-signed (D-MCP-10); only a rebuilt push's slot ids may differ (§16.8). Each failure doubles the wait, 1 s
            to 5 min; a person's request, decision or cancel starts it over and holds it to 15 s until it is in evs.
            Until then no device shows the request, and one that took its answer still lists it, as answered and not
            sent yet, and takes no second decision. A log whose key waits for a rotation goes again as soon as this
            device takes the new key, which one that reads the log is told of; one that only deposits there asks at the
            doubling wait. An act that waits until its entry is in evs does not wait for the next try where evs refused the
            push for its paths alone, as where the device's own push of a new path epoch moved the stream first: the entry
            goes again at once in a new plan, twice at most, then the act fails and the entry goes later
held        what has kept this device's entries from evs for 15 s, a push, a read of its own stream, the spool's
            sealing or its author's vault that keeps failing, or the push loop standing at one step, is said in the
            ordinary log with its reason and since when, again each hour while it keeps failing and once more as it
            ends, and `ur status` shows it meanwhile; a reason is the error's words, no address's query among them. So
            are other devices' deposits that it cannot take in, the notices of requests that it cannot write and the
            answers to its own requests that it cannot read
restart     every writer first replays its journal, re-sending each entry whose push outcome it does not know; a direct
            writer then takes the higher of that head and its stream's newest entry of this chain; a depositor reads no
            log, so a device restored from an old backup forks its chain, which readers alarm on
agent key   RecordEntry.versions 2 and 3 (M6, agent subkeys, §5.5): the sealed plaintext is AgentSignedBody {body,
            agent_id, key_id, signature, agent_cert}, and body_commitment covers that message. Writers emit version 3,
            whose signature by the agent's subkey is over "urnetwork-sidecar-v1/record-agent-hash" || 0x00 || log_id
            || entry_id || SHA-256(body), so the body streams through its hash and is held whole neither to sign nor
            to check (owner decision 815's follow-up 17; D-RECORD-17); readers accept version 3 and version 2, whose
            signature is over "urnetwork-sidecar-v1/record-agent" || 0x00 || log_id || entry_id || body; the two
            tags differ, so no version-3 signature verifies as a version-2 one over a 32-byte body; a reader that
            knows neither version keeps the entry, verifies its header and shows the body generically
agent cert  agent_cert is the AgentCert{sidecar_id, agent_id, public_key, not_after_ms}, with no signature of its own,
            since the header's double signature covers it (owner decision 821), not_after_ms at most 30 days after
            it was made (§5.5), carried only inside the sealed body it vouches for; a reader checks that it names
            the sidecar that signed the entry, that the entry's time is before not_after_ms, then the subkey's
            signature: a bad signature alarms, and an absent certificate reads agent_asserted (QD-159)
```

### 5.4 Deposits and ingest

A deposit file holds one `RecordDepositBatch`, sealed under its one object key (§11.12). A batch closes at 64 entries or 1 MiB, and an entry that would pass 1 MiB goes alone in a batch of its own, up to its kind's cap with its envelope, since §11.12's deposits may span segments, so a blob or a full tool body reaches the vault by deposit as by a stream. A read receipt holds one entry and stays within 4 KiB (§16.8).

```proto
message RecordDepositBatch { repeated RecordDeposit entries = 1; }   // <= 64 entries; <= 1 MiB unless one entry alone
message RecordDeposit {
  bytes entry = 1;                          // RecordEntry bytes; key_slot_id empty, key_index 0
  bytes key = 2; bytes salt = 3;            // the body key and salt, which the ingester re-slots
}
```

```text
ingester    a device with rw on the log: for T a log admin's device, for V a consented device of its author (§11.12);
            several may run. An Owner's or Admin's device that administers T by its role alone (§8.8) deposits there
            as a member's does, and ingests, writes its own stream and expires only while no device that a row has
            administer T stands, so T is kept after the device that made it is gone. One that is closed or offline still
            stands: until it is back, no reader sees what the others deposited since, and nothing expires; nothing is
            lost before the full row's bound, and an Owner's or Admin's device takes over at once when that device is
            revoked, or when it files its own `RepoAdmin{add}`, as its first erasure does. A pass runs as the loop
            starts, at a commit and at a hint of the log; one that fails runs again after section 5.3's doubling wait,
            since a quiet log hints of nothing
stream      an ingested entry sits in the ingester's own stream, since an owned stream takes only its sidecar's
            pushes (§11.8); its bytes and its writer's chain stay as written (§16.8), and only key_slot_id and
            key_index change; a session entry, which its deposit carries whole, is filed there as its writer files
            one, its sealed_body at s/<n> beside its e/<n> (section 5.2's body apart row), past a cap its body held
            back (DESIGN-COMPUTE.md 24.5)
order       per deposit ref, in version order (§11.12); per entry, no outcome holding the ref back, and one CONSUME
            covering a deposit once each of its entries is written or refused:
  1 parse   a batch or entry that does not parse: consume unrecorded, alarm
  2 signer  VerifySigned as section 5.5; writer_sidecar_id equals the deposit ref's sidecar; log_id is this repo, but
            for a merged vault's entries, whose writer and log_id are the source's (D-RECORD-16); any failure:
            consume unrecorded, alarm
  3 right   the writer could deposit or write here at the auth pin of the deposit's own push, never this ingester's,
            since a member removed between deposit and ingest filed while admitted and §11.8's gate refused anything
            later; one that writes there is a device consented while its deposit was on the way, which goes at the
            device's newest pin;
            policy_version does not pass that pin; §16.11's repo file checks apply: no compromise revocation from a
            since_n at or before it (§7.10), and no log entry after it ending the right more than 10 min before that
            push's time_ms; a merged vault's entry, whose right its source's log judged, at no pin (D-RECORD-16); any
            failure: consume unrecorded, alarm. Only a judgement consumes, a pin off this chain being one: a deposit
            whose pin this state has not reached waits. At a pin the ingester no longer retains its state's rows
            answer (record_auth_past.go): a depositor that could deposit there and still may today has its deposit
            taken in, a receipt-only one its receipts. A deposit the rows leave open, one at a position no longer
            retained, or one whose state did not read stands with record_alarm deposit_unjudged, once a depositor, and
            counted in ur record log status, since its CONSUME would lose it for good. It is judged before it opens,
            so a standing deposit is not fetched.
            A vault's merge, which closes its source, ends on a state that did not read, to run again; it refuses
            while the source holds a deposit at a pin or position no longer retained, naming its device, and once that
            device holds no right there goes on, each device's standing deposits counted and alarmed
  4 body    open with the deposit's key, recompute body_commitment; a body that does not open or a mismatch: consume
            unrecorded, alarm
  5 class   a receipt-only depositor: only kind read with source observed, else consume unrecorded, alarm (§11.12)
  6 erased  an entry_id an erasure entry or the note of an ERASE that counts names (section 5.5's hidden row): consume
            unrecorded, so a spool re-uploaded after a site loss (§16.8) or a late deposit brings no erased body back
  7 chain   as section 5.5's step 4: a gap or fork is kept and alarmed, never dropped
  8 write   a new slot row, then the entry in the ingester's next push, unless it reads this leaf in a stream already;
            once it commits or is found there, CONSUME, declaring consumed_through (§11.12)
refused     what steps 2 to 5 refuse the ingester keeps on its own device before the CONSUME that covers it, sealed, as
            deposited: 1,024 entries of 64 MiB together a log, for 30 days, the depositor that holds the most losing its
            oldest first; an entry past 16 MiB, or whose header does not parse, is not kept, and one that could not be
            written leaves its deposit standing. Most are honest, such as those of an agent that worked offline and was
            removed meanwhile, and the CONSUME deletes them everywhere, the depositor's copy too. A person may read them
            there. They are in no log, no search and no agent's reading, and nothing starts, stops or is allowed by them;
            an erasure that names one removes it at the next pass. ur record log status counts them by device, and
            ur record log refused and ur record log forget read and drop them, for the person's own command alone
twice       two ingesters may each hold a copy of one entry, in its own stream under its own slot row, the same key and
            salt in both; readers show one by leaf and keep every copy's (ref, path, key_slot_id, key_index), which is
            what an erasure names (section 8); a crash between step 8's commit and CONSUME leaves the deposit, and a
            re-run finds the leaf and only consumes
spool       a depositor keeps each deposit until consumed (D-MCP-10), which a deposit token cannot read, so the
            ingester's CONSUME declares consumed_through, the highest version of the deposit ref at or below which
            no unconsumed deposit remains by its read, and evs copies it to the head, never falling, and returns it
            on the depositor's own push replies (§11.12's deposits); the depositor stores each spooled deposit's push
            version and prunes at or below the mark, keeping the rest within §16.7's 1 GiB, oldest dropped first and
            coverage naming spool_drop, with no age bound, since no outcome holds the ref back (the order row), so
            the mark does not stick (QD-176), but below a deposit step 3 leaves standing, whose depositor so keeps its
            own copy of it and of those after it
full        a deposit ref's entries sit flat under random ids (§11.6), so it holds at most §11.7's 3,584 unconsumed
            deposits: about 44 working days of 80 a day with no ingester online, a receipt-only reader's 256 a day
            filling it in 14; past that a 409 DIRECTORY_FULL keeps entries in the spool, and a receipt that cannot
            land refuses its read (§16.8); each CONSUME frees its row, so this bound never lasts past an ingest
index       the ingester writes the run cards of its own stream, one a run (§16.10; owner decision 459), and journals
            its index entries
```

### 5.5 Reading

```text
verify      per entry, in stream order, on every reader:
  1 push    the statement carrying it verifies (§11.8's replay); a failure: ignore and alarm
  2 header  VerifySigned(header, "record-entry", SIGNED_RECORD_HEADER, SignedKeyAlgDouble, the writer's identity key);
            signer_id equals writer_sidecar_id; log_id is this repo, or for a merged vault's history the source
            vault's (D-RECORD-16); any failure: ignore and alarm
  3 right   the writer could write or deposit here by §16.8's matrix, §16.11's path rules in D, judged where the entry
            came in: in the writer's own stream, at that push's auth pin; in an ingester's stream, where no byte ties
            the entry to its deposit's push, at the position policy_version names, which may not pass the ingester's
            pin, so a member removed before ingest keeps what it filed while admitted; the ingester judged the
            deposit's own pin (section 5.4) and is trusted for that one judgment; no compromise revocation of the
            writer from a since_n at or before that position (§7.10); a merged vault's history at no pin (D-RECORD-16);
            a position before the ones this reader's state keeps: the old pin row; any failure: ignore and alarm. A position from before the reader's own log, which restarts at its newest
            base on a phone and starts there on a new device (§7.9), is judged at the state it holds, as §16.11's repo
            file row does: a writer with that right today reads as ever, and one without it is not judged, hidden and
            alarmed about no one, as evs and mail take such a pin (QD-1178, QD-1196)
  4 chain   per writer, across every stream of the log once this sync has read them all, since two ingesters can
            split one writer's entries: seq is the pinned head's + 1 and prev_sha256 its leaf, then pin (I-16), as
            far as the old pin row leaves it judged; a leaf already held is a copy, shown once with every copy's
            location kept (section 5.4); a seq at or below the head with another leaf is a fork, and so is an entry
            its successor, read before it, does not name: keep both, alarm (§16.8), showing a fork's later branch as
            forked; which branch that is depends on the order read, where the chain forks does not: the lowest seq its
            writer signed two entries for, read or named by a prev_sha256, and no program, schedule or share is
            written on a chain that forks at or below the head it extends;
            a higher seq is a gap, kept and alarmed at once from a writer with no deposit ref on this log, whose
            stream lands in seq order, and from a writer that deposits held open and alarmed only past
            ChainGapTimeout (1 h), since one ingester's push can land before another's; an entry whose own
            entry-file key an ERASE destroyed, its header gone with its body, the record's evs binding leaves
            out, and its version once nothing else in it stands, so it reads here as a gap, alarmed so and read
            past, every later entry shown: no record client sends such an ERASE, so a header destroyed is an
            admin acting outside the record (owner decision 672)
  ahead     a push pinned above this reader's config state is judged once its log is there (§11.13). Until then the
            stream reads up to the push below it, the session is shown as not whole, and an entry missing past that
            point is no gap and raises no alarm. An ERASE that waits so is taken by the sync that can judge it
  old pin   a position before the ones this reader's config state keeps, which a device that starts keeps from the
            newest base alone (§7.9): no state answers step 3 there, so the state's rows do, each sidecar's admission,
            confirmations, revocation, parks and cascades standing with their positions for the network's life (owner
            decision 1125). Every other check holds as at any pin, a compromise revocation's position included. The
            rows say no: ignore and alarm. Yes, and the writer has the right still: judged, as any entry. Yes, but it
            ended since, or the rows do not say: unchecked, unless one of three grounds judges it. The entry lies in
            the stream of an ingester that wrote there at its push's pin, writes there still and is under no
            compromise revocation reaching that pin, whose own signed push so took it in as a deposit it judged. Or
            this reader judged it before, by its pinned head, which rises over judged entries alone, or by its sealed
            judged/<log_id>, which names the log, the reader and its member and holds, of each writer with an entry it
            did not judge, the head read {seq, leaf}, the seqs up to it not judged and how far up others vouched; a
            chain without that leaf gets nothing from it but the alarm. Or a device that stands judged it before and
            says so (the word row). An unchecked entry with a judged one above it on its writer's unforked chain,
            which signed over it, is vouched for: shown as any other, and still not judged, since its writer may have
            had less right at its pin than at the later one. Nothing starts or allows anything on an entry that is not
            judged. Those are kept apart from the log's entries and counted by writer, beside what each stream held
            that was refused, and an unchecked one is shown only named so; an erasure entry among them erases nothing,
            and a vault that holds one is not merged. A redaction at such a pin is ignored and alarmed. Three things
            leave no row, and a position inside one reads as the rows around it do: a Suspend since lifted, a deletion
            of the vault that a later one replaced, and a sponsor set away and back. Nothing vouches in a chain cut
            from below, whose head does not reach from seq 1. A reader judges what a sync brings by the state it has
            once that is here, not by the one it had when it asked evs, and an ingester so judges each deposit as it
            opens it: a removal heard while evs did not answer counts for all that comes after it
  word      once a device of member M is removed, each other consented device of M's writes one membership entry of
            that removal, event 2, with judged_heads: for each writer with no right in the vault any more and an entry
            the removed device wrote or took in, the {seq, leaf} up to which this device judged the writer's whole
            chain itself, never on another's word nor over an entry not judged. Once a writer; of a device removed
            before this device was admitted, once this device is JudgedWordAge (14 days) old. The device that signs
            the removal reads the vault to its end first, for at most 5 s, so that it judges what the removed device
            wrote while that one stands. Before it signs it seals on itself that its word is owed, with the notes and
            settings the person keeps (identity_revoke_answer.go), so a restart in between leads to both. That is
            bound to the id of the statement or proposal it signs: where another removal lands first, nothing kept is
            written and the person is told. The entry names the revocation's auth_position and no statement, and
            readers show one a removal. A reader takes such a head while the entry's own writer is a device of the
            vault's owner that writes there, as judging every entry of that chain at or below it, and neither pins nor
            keeps that as its own judgement. A leaf that is not on the chain, or two devices' heads that name other
            leaves at one seq, make every head named on that chain count for nothing, alarmed chain_fork, naming the
            writer and the device; a seq the whole log does not hold makes that head alone count for nothing, alarmed
            chain_gap. A compromise revocation refuses what it reaches before any head is asked. A build from before
            the field reads the entry as any removal's
  stops     an entry that is not judged may stop a thing and never starts one, and it stops that thing alone. A
            schedule, a share and a program hold while the newest version of their line is unchecked, whatever that
            version says: they stay in their lists as off_unchecked, with the device that wrote it, until the person's
            own version follows, and no older text of the program runs meanwhile. An unchecked cancel or deny closes
            its approval request, an unchecked approve counts for nothing. A class whose newest policy is unchecked
            waits, so nothing of it expires. An unchecked word that a run's enclave was lost or stopped ends the work
            there, though the machine may cost money still. An unchecked problem report of a run refuses that run's
            next one, whose count nothing gives. A session continues or forks from a judged node alone, every node
            above it judged or vouched for, and is refused otherwise with the last judged node named. Listings, pages,
            sizes, caps and search take these entries with the rest, each with its right, and an export and a record
            check say how many they left out
  hidden    an ERASE counts where the state at its pin made its signer the repo's admin, or this device judged it so
            before, or its signer is an admin today, or it lies within a merged repo's history, which the merge's admin
            signed for (owner decision 1125). One of a device removed as compromised, whatever its pin, counts only
            where this device judged it before that removal reached it, at a pin before the revocation's since. Any
            other is unchecked: whoever holds a removed device's key can sign one at an old pin. It hides the text of
            the entries it names, by key or in its note, whose keys stand: they read hidden, are given to no search
            and no agent, and are counted by eraser. An entry something acts on (an approval, a schedule, a policy) is
            not hidden, since that could start what it stopped. No device goes on from an unchecked ERASE: no late
            pass, no take-over, no BASE, no refused deposit, no merge, no index mask, no ERASE sent again on a
            restored store. What a person then erases here is this device's own ERASE. An erasure entry of a
            compromised writer hides in the same way. An entry whose key is gone reads erased whoever took it.
            A person brings a hidden text back with a shown_again entry (section 8), which names the eraser and the
            entries. Every reader then passes over that eraser's unchecked erasures of them, whether it read the answer
            before or after them, and the entries read as they would without. An erasure that counts takes them all
            the same, and another eraser's unchecked one hides them until it is answered too
            A BASE counts by the same rule, though never by an earlier judgement: one that doesn't destroyed no key,
            so a reader goes on reading the entry files it removed while their keys stand
  expired   a gap, or a chain whose first readable entry is past seq 1, raises nothing once committed BASEs account for
            it (§11.8): where n equals seq, they removed those seqs' own paths; in an ingested stream, where paths do
            not map to seqs, they removed at least as many of the log's paths as the gap holds; any other gap stands;
            kind and class go with the entry file, so only a reader that held the entry can test its class's keep_days,
            and it alarms on any class 7 entry removed (section 8) and on one removed early, unless it does not know
            the entry's kind and an erasure of reason 2 names the entry, a policy for a class it does not know, as
            class bulk is to a reader released before it, having expired it (DESIGN-COMPUTE.md 24.10); a reader that
            never held it raises nothing
  5 body    with its key: open, recompute body_commitment; a body that does not open or a mismatch alarms and shows
            the body as invalid; without its key: the states below; a session entry's body: the bodies row
  6 kind    known: parse as the kind's one message, keeping the stored bytes; unknown: keep, verify steps 1-5, show
            generically (§16.8); a known kind from a writer section 6.3 does not admit: ignore and alarm
states      live; erased (an ERASE named a key of any copy; header kept, but for an ERASE of the entry file's
            own key, which reads as a gap at step 4; owner decision 672); hidden (the hidden row); expired (past
            keep_days and erased; after
            BASE and GC only its push statement and any checkpoint leaf remain); archived (section 8); forked; lost
            (a checkpoint leaf with no entry, after a site loss); and for a session entry's body deferred, withheld
            and dropped (the bodies row)
bodies      a session entry (section 5.2's body apart row) is read at steps 1 to 4 by its header alone, so its writer's
            chain verifies seq by seq whatever its bodies, a missing header still a gap and a second at one seq a
            fork; at step 5 its body reads deferred while its s/<n> file is in the stream and this reader has not
            fetched it, withheld while no such file stands, its writer holding it, and dropped once its writer's
            coverage names its seq in bodies_dropped or its writer is revoked or removed, none of the three alarming;
            a reader fetches a body when its run is opened, continued, forked or exported, a log's mirror every body,
            and holds it to body_commitment as step 5 holds any, a match making the entry live; a file at s/<n> with
            no header at e/<n> in its push or an earlier one is ignored and alarmed (DESIGN-COMPUTE.md 24.5)
flagged     an entry is flagged, for §16.6 and I-9, when its header's tainted is true; §16.10's trust rule reads
            this, so reading a flagged entry's text taints the reader's run first
cut         a log whose store came back shorter, by a site loss's re-seed (§11.13) or the import of an older export
            (§11.13.1): the reader goes on only by a loss a repo admin signed, as evs's own pins took it, each ref and
            incident once. The pins of the streams it cut fall to where they end now, every writer's pinned head is
            dropped, what was read is forgotten and the log is read again from its start; what an ERASE or an erasure
            entry destroyed stays destroyed. A writer goes on at its next seq, so its chain keeps a gap there, which
            raises no alarm where the entry above it landed past the cut and the one below did not; a history that has
            to be whole is refused at it as at any gap. A device that had read nothing past the cut has no loss of its
            own: before such a gap alarms it asks evs once for the statements of those refs, and one that verifies and
            whose chain value is the one read here is kept the same way. A stream below its pin with no loss is one
            wound back, and alarms (I-16). D's copy, which is small, is deleted and read again whole
push time   an entry's push time is the time_ms of the earliest push holding a copy of it: signed, and bounded by evs
            (§11.8's step 5b), where time_millis is only the writer's assertion
newest      among entries restating one thing across writers (a class's retention, a ledger_scope, a log_settings with
            one from_batch): each writer's newest by seq stands for that writer, no forked entry counting, and of those
            the latest push time wins, then the higher writer_sidecar_id bytes; seq alone orders nothing across
            writers, since each writer counts its own
```

### 5.6 Projections

§16.5 lists three R tools with `(filters) -> rows` and leaves the filters here. None adds a tool, and each row carries §16.6's `trust` and `source`. `ur://record/{log}` streams the same rows.

```text
record_query(log?, run?, agent?, kind?, action?, entry?, since?, until?, untrusted?, archived?, cursor?) -> rows
  log       vault (the default), directory, team, or an R log's id; only logs this sidecar reads by §8's local
            evaluation, narrowed per agent (§5.5, §8.4)
  archived  true adds archived entries (section 8), which every other read leaves out unless entry names one
  rows      entry_id, log, kind, time, writer, agent_id, agent_label, run_id, action_id, source, tainted, trust,
            state, and the body by field name, or stub true
  stubs     an untrusted row, and D's announcements, requests and decisions, return as stubs unless
            untrusted: include, which taints the run first (§16.10, §16.11); raw kinds (48-55) return bodies only
            when entry names one, over 256 KiB as §16.4's resource_link; copy entries return stubs
run_coverage(run?, since?, gaps_only?, cursor?) -> rows
  rows      run_id, harness, version, sources, gaps, first_seq, last_seq, ended: the newest coverage entry of each
            run in the logs this sidecar reads, with its log; a run with none shows open
approval_status(approval?, run?, state?, cursor?) -> rows
  rows      approval_id, action_id, run_id, state (pending, approved, denied, cancelled, expired, spent), uses
            reserved of uses, channel, approver_member_id, not_after, from this daemon's ledger (§16.6) and the
            approval family in the logs it reads; it returns no hash or signature
```

### 5.7 What format 1 must carry

M2's review of this document exists to catch what format 1 cannot hold. This draft's finding is narrower than "no change", and the review cannot confirm it until the open rows below settle: what this document puts in a stream, a slot or a deposit needs no format 1 change, but one thing it rests on is unspecified, and the one field it needed reserved, `consumed_through`, format 1 now carries (below).

These checks hold, and `record_md_test.go` recomputes each figure:

- A slot row of 64 bytes fits §11.6's slot object at 64 rows: 64 × 104 B is 6,656 B of its 8 KiB (section 5.2).
- A read receipt of 64 object ids, each 16 or 32 bytes, stays under the 8 KiB evs holds a receipt to (`evs_read_receipt_bytes`, 4 KiB in §11.12 before owner decision 821's double signatures) with its header, nonce, keys and file overhead: 6,400 B at worst, Padmé included.
- Streams take creates only, so nothing here needs a rewrite: re-slotting touches no signed byte (§16.8).
- A stream's three-level path stays inside §11.7's directory bound for about 15 billion entries, where 400 days at section 13.2's Team limit keeps about 114 million (section 5.2).
- `BASE` keeps every push statement (§11.8's Refs table), so a checkpoint batch's stream versions stay checkable after expiry (section 10).
- A depositor learns of a `CONSUME` by its mark: the ingester's CONSUME declares `consumed_through` (`EvsPush` field 35), which evs copies to `EvsHead` field 27 and returns on the depositor's push replies, so D-MCP-10's spool prunes at it (section 5.4's `spool` row); §11.6's and §11.8's fences carry both fields (plan-RECORD-depositor-spool, beside plan-EVS1-deposit-head; QD-176).
- A session entry's two files are format 1's (section 5.2's `body apart` row): `RecordEntry.body_apart` (field 6) and the `s/` prefix are reserved before `record.proto` freezes at M3 (D-MCP-6), so every reader lists `s/`, never refusing a stream for a file there, and reads `body_apart` at section 5.5's step 5; a reader released before M11 verifies a vault's chains whole and shows session entries generically, their bodies deferred, and M11 needs no activation point for the layout (DESIGN-COMPUTE.md 24.5).
- Agent-signed entries' version 3 is format 1's: every reader from format 1 accepts versions 2 and 3, and writers emit 3 from M6's agent subkeys, so the change lands before `record.proto` freezes at M3 and no deployed entry migrates (section 5.3's `agent key` row; owner decision 815's follow-up 17; D-RECORD-17).

These were open; the finding waits on the first, and the second has settled:

| Open | What rests on it | Where it is raised | If it goes the other way |
|---|---|---|---|
| What a `BASE` carries, what evs checks and what GC then keeps: §11.22 lists it and no section specifies it | Sections 5.5, 8 and 10 read which paths a BASE removed and rely on its kept statements | plan-EVS1-v1-unspecified, whose reading this document follows: an `admin` push adding no payload, whose changes remove expired paths | a BASE that does not show what it removed leaves readers no way to hold class 7 or tell expiry from loss, and format 1 must carry that |
| The bytes of a stream's ref name and of ids in paths | Section 5.2; `DecisionRef`'s head read | plan-RECORD-stream-names, beside plan-EVS1-ref-name-bytes | settled: `ur/<sidecar_id>/record` spells its sidecar id as Id.String(), and ids in paths stay 32 lowercase hex (QD-450, QD-484, QD-485; owner decision 406; §11.8's refs table), so section 5.2's vectors stand |

The last check above is DESIGN-COMPUTE.md's amendment of this section (section 21).

## 6. The v1 kind registry

### 6.1 Rules

```text
numbers     a kind's number and name are permanent once released, and never reused; 0 is never written; 1-1,023 are
            this registry's, in the blocks below; 1,024 and up are for private use, which v1 readers show generically
blocks      1-15 coordination and directory entries; 16-47 actions, accounting and log upkeep; 48-63 raw capture,
            of class capture or bulk; 64-79 derived names, which appear only in search (field 6, SearchFilters.kinds),
            never in a header
exception   DESIGN-COMPUTE.md's kinds from 56 take the numbers after 55 whatever their class: 56 auto_verdict and
            57 enclave, 58 program, 59 program_schedule, 60 program_share, 61 thread, 62 redaction and
            63 redacted, all of class action, sit among the raw capture block's numbers (owner decision 802)
one body    each kind has one body message and is parsed only as it; versions add fields (§16.8); a hash or signature
            over a body covers its stored bytes, so readers keep unknown fields by keeping the bytes
unknown     an unknown kind is kept, verified and shown generically, never refused (§16.8): its number, time, writer,
            source, tainted and state, and no body
adding      a new kind is a row here and, where it has one, a new message; nothing in the envelope changes
```

### 6.2 Enumerations

**Personal actions (QD-1511, QD-1516).** DESIGN §5.4 binds sharing to action kind 28 and a new or wider schedule to 29. Personal acts use the approver source. For a standing decision apply DESIGN §16.6.

```text
RecordHeader.source         1 observed, 2 hook, 3 agent, 4 approver (meanings: §16.8)
RecordHeader.agent_source   0 no agent, 1 agent_asserted, 2 isolated (§5.5)
CanonicalAction.kind        1 publish, 2 listen, 3 forward, 4 expose, 5 egress_change, 6 invite, 7 share,
                            8 alias_create, 9 alias_delete, 10 agent_config_write, 11 agent_config_delete, 12 dns_set,
                            13 dns_delete, 14 mail_send, 15 access_request, 16 payment, 17 restore,
                            18 mail_tls_unauthenticated, 19 enclave_create, 20 enclave_egress_direct,
                            21 compute_budget_raise, 22 enclave_delete, 23 fetch_unlisted_url, 24 tainted_send,
                            25 calendar_write, 26 service_write, 27 support_send, 28 program_share,
                            29 program_schedule, 30 mail_unsubscribe, 31 delivery_review, 32 threads_finish
                            (SidecarActionKind in §5.4's order, QD-1923. New kinds append.)
ApprovalRequest.risk        1 normal, 2 high (SidecarRisk; numeric order is the max §5.4 takes)
ApprovalDecision.decision   1 approve, 2 deny (ApprovalVerdict)
ApprovalDecision.channel    1 device, 2 presence, 3 harness, 4 auto, 5 standing, 6 unlock (ApprovalChannel, which
                            AclRequestRule.evidence takes too; §16.6)
ReachReceipt.kind           1 listen, 2 publish, 3 forward, 4 route, 5 send, 6 receive, 7 ssh (§16.8's four
                            endpoints, and DESIGN-COMPUTE.md 12.7's SSH sessions, one receipt a session; section 21)
ReachReceipt.relays         on 5 send and 6 receive alone, whose endpoint proved the mail host it names (§16.8's
                            Relays in receipts); empty, or on any other kind, no relay is known
RetentionPolicy.class       section 8
zero                        as §6.11's edge codes: no writer sets 0 where this table lists no 0, and a reader takes it
                            as unknown
```

`CanonicalAction.kind`, `ApprovalRequest.risk` and `ApprovalDecision.decision` and `channel` stay uint32 on the wire, as §16.8 writes them, and `record.proto` declares the four enums whose values they carry, `SidecarActionKind`, `SidecarRisk`, `ApprovalVerdict` and `ApprovalChannel`, each 0 UNSPECIFIED, which no one writes (QD-429). `publish` and `listen` cover tls/ and smtp/ alike, `alias_create` covers burners too (§15.8), and kind 18 is §14.4's TL4 allowance (owner decision 436). Kinds 19 to 29, 31 and 32, and channel 4 `auto` are DESIGN-COMPUTE.md's (section 21), 27, `support_send`, being the support skill's outward kind (owner decision 783), the kinds at `CanonicalAction` version 5 alone and `auto` at `ApprovalDecision` version 3 alone (§16.8's Compute's record primitives). Channel 6 `unlock`, the requesting computer's own unlock, is §16.6's (owner decision 1151), at `ApprovalDecision` version 5 alone. §16.8's `values` row gives the rest: how `audience` and `app_mode` hold acl.proto's values, what an approver, spender or gate refuses, and which kinds `NewCanonicalAction` refuses until their owners name their fields.

### 6.3 The registry

Personal and Team give the log an entry lands in, by mode (section 4.2). "Route" is §16.8's approval route: the log the approver reads, copied to any team record. Class is section 8's.

| No. | Kind | Class | Personal | Team | Writer | Source | Since |
|---|---|---|---|---|---|---|---|
| 1 | `claim` | coordination | V | none: state of the run's announcement (§16.11) | the daemon, for `record_append` | agent | M3 |
| 2 | `handoff` | coordination | V | none: as `claim` | the daemon, for `record_append` | agent | M3 |
| 3 | `ask` | coordination | V | D | the daemon, for `record_append` | agent | M3; D at M6 |
| 4 | `answer` | coordination | V | D | as `ask` | agent | M3; D at M6 |
| 5 | `check` | coordination | V | D | as `ask` | agent | M3; D at M6 |
| 6 | `note` | coordination | V | D | as `ask` | agent | M3; D at M6 |
| 7 | `announce` | announce | none | D | §16.11's filers | hook for a run item; agent for a version `record_append` raised; approver for a repo item a person's confirmed command signed; else observed | M6 |
| 8 | `request` | request | none | D | the requester's daemon | agent for `filed_by` 2 and 3; approver for `filed_by` 1 | M6 |
| 9 | `decision` | request | none | D | the decider's device | approver | M6 |
| 10 | `erasure_request` | request | none | D | the revoking device | approver | M6 |
| 16 | `context` | action | V | V, T | the daemon | hook or start of an attached task (§4.3) | M3 |
| 17 | `change` | action | V | V, T | the daemon, at a scan | observed | M3 |
| 18 | `permission` | action | V | V, T | the daemon | hook | M3 |
| 19 | `approval` | action | V | route | the daemon, in `Authorize` | observed | M3 |
| 20 | `approval_decision` | action | V | route | the approver's device; the daemon for channel harness; the requester, V alone, for its copy of one delivered to it (§16.8) | approver; hook for channel harness (FS-28); observed for a delivered copy | M3 |
| 21 | `approval_cancel` | action | V | route | the approver's device; the requester, V alone, for its copy of one delivered to it (§16.8) | approver; observed for a delivered copy | M3 |
| 22 | `approval_use` | action | V | route | the spending daemon | observed | M3 |
| 23 | `route` | action | V | T | the sidecar that files the grant or rule | observed | M4 |
| 24 | `publish` | action | V | T | the publishing sidecar | observed | M5 |
| 25 | `reach` | action | V | T | the enforcing endpoint (§16.8) | observed | M6 |
| 26 | `restore` | action | V | V, T | the daemon | observed | M3 |
| 27 | `model` | action | V | T | the model host's daemon | observed | M6 |
| 28 | `cost` | action | V | V, T while the Team's `ServiceSettings.record_cost` is on, its default (owner decision 302) | the daemon | hook | M6 |
| 29 | `attestation` | action | V | V, T (owner decision 453) | a person's device | approver | M6 |
| 30 | `support_message` | action | V | V, T (T's projection holds no text; section 21) | the daemon or sdk that sent or received it; a tagged sender deposits its own into its sponsor's vault (section 4.2) | approver for the person's own message, typed in an app's UI or confirmed on `/dev/tty`; observed otherwise | M13b |
| 32 | `membership` | accounting | V | T, and each affected vault | T: the statement's signer, or each alarming device for an alarm; a vault: only its own member's devices (section 4.2's `mirrors`) | observed | M3 |
| 33 | `key` | accounting | V | T, and each affected vault | T: the rotator or registrar; a vault: only its own member's devices (section 4.2's `mirrors`) | observed | M3 |
| 34 | `coverage` | accounting | V | V, T | the daemon | observed | M3 |
| 35 | `read` | accounting | V, by deposit (§16.8) | V by deposit; T for the audit reader | the reader | observed | M3; T at M6 |
| 36 | `erasure` | accounting | the erased log | the erased log | the eraser (§16.8) | approver for reasons 1 and 3; observed for reasons 2 and 4 and for an automatic 5, approver for a personal 5 | M3 |
| 37 | `inventory` | accounting | V | T | the daemon | observed | M3; T at M6 |
| 38 | `disclosure` | accounting | V | the log disclosed or exported | the discloser's device | approver for a confirmed command; observed for an unconfirmed plain export | M6 |
| 39 | `copy` | accounting | none | V | the depositing daemon; a directory request's requester, for the decisions its notice names, a tagged one depositing to its sponsor's vault and writing none while it has no sponsor (§16.11) | observed | M6 |
| 40 | `retention` | log | the log it governs | the log it governs | a log admin's device | approver | M6 |
| 41 | `log_settings` | log | none | T, R | a log admin's device | approver | M6 |
| 42 | `checkpoint` | log | none | T, R | the log's checkpointer | observed | M6 |
| 43 | `ledger_scope` | log | none | R (owner decision 454) | a log admin's device | approver | M6 |
| 44 | `redaction_confirm` | log | V | V | the owner's daemon or sdk, or their agents' enclave | observed | second pass, entry 6 |
| 45 | `shown_again` | log | V | the log of the hidden texts | an approval-capable device: in V one of its owner's, elsewhere a log admin's, each in its own stream | approver | third pass, owner decision 1689 |
| 48 | `transcript` | capture | V | V | the daemon | hook | M3 |
| 49 | `tool_call` | capture | V | V | the daemon | hook; observed for its own MCP calls | M3 |
| 50 | `hook_event` | capture | V | V | the daemon | hook; observed for `ur-tty-confirm` (section 5.1) and `human_input` (DESIGN-COMPUTE.md 37.17) | M3 |
| 51 | `file_event` | capture | V | V | the daemon | observed | M6 |
| 52 | `blob` | capture | V | V | the daemon | observed | M3 |
| 53 | `model_call` | capture | V | V | the daemon | hook | M6 |
| 54 | `session_entry` | capture | V | V | the daemon or sdk running the Harness or the gateway | observed; hook for items the gateway records from a harness's request, which are that harness's word | M11 |
| 55 | `session_blob` | bulk | V | V | as `session_entry` | observed | M11 |
| 56 | `auto_verdict` | action | V | route | the daemon or sdk whose safety classifier decided, in the person's auto mode (DESIGN-COMPUTE.md 27.9) | observed | M13 |
| 57 | `enclave` | action | V | V | the device that runs the step, the approving device for a create or a removal and a person's device for a start, or the enclave's incarnation itself (DESIGN-COMPUTE.md 11.12) | observed | M14 |
| 58 | `program` | action | V | V | a member’s device | observed for a prompt at start, approver for a personal act | M13a |
| 59 | `program_schedule` | action | V | V | a member’s device | approver for a personal act | M13a |
| 60 | `program_share` | action | V | V | a member’s device | approver for a personal act | M13a |
| 61 | `thread` | action | V | V | the daemon or sdk of a member’s device | observed for a scan or an event, agent for a filing, approver for the person’s act | second pass, entry 4 |
| 62 | `redaction` | action | V | V | the owner's daemon or sdk | observed for a rule or sighting, approver for the person's decision | second pass, entry 6 |
| 63 | `redacted` | action | V | V | the owner's daemon or sdk | observed for a rule, approver for the person's decision | second pass, entry 6 |

**Private redaction (QD-1937, QD-2021).** Kinds 62, 63 and 44 carry RedactionBody, RedactedBody and RedactionConfirmBody (section 6.4). They go to the owner's own vault stream alone, in both modes: never by deposit, never spooled, never to T, D or R, and never for an agent. A reader other than the owner's consented devices and their agents' enclaves holds their verified headers and shows no body, without an alarm. No search, packet, export or thread view shows one either.

Derived names appear in search only, from M10: 64 `run` (a run card, or D's run announcement), 65 `worker` and 66 `repo` (D's worker and repo announcements).

Source `approver` means a person's act at a device: a decision, or a command confirmed on /dev/tty or in an app's UI (§5.8). Personal `none` marks a kind no personal network can hold: D's own (it has no directory), a copy of a T entry, and T's and R's log upkeep. A sponsorless tagged sidecar's run kinds go to T alone, as §16.8 routes its approvals. One call is one `tool_call`: a call through the daemon's own MCP server is `observed`, and a PostToolUse-family event becomes the `tool_call`, never a `hook_event` too. PreToolUse, PermissionRequest and lifecycle events are `hook_event`s. In team mode a claim or handoff from a session no run binds answers FAILED_PRECONDITION, since it has no announcement to change (§16.11); its ask, answer, check or note is written, tainted (section 5.3). Kinds 54 and 55 hold a run's session tree, DESIGN-COMPUTE.md's context history (section 21): the author's vault keeps them in both modes and the team record never, so I-20 holds, no log indexes them (section 7.1), and each files its body apart from its header (section 5.2). Kind 57 records an enclave's life, DESIGN-COMPUTE.md's enclave entries (section 21): one event each, a create, running, stop, start, move, loss, removal or egress change, with its cause, naming no secret and no key, in its sponsor's vault in both modes, as DESIGN-COMPUTE.md 11.12 writes them, the team record taking an enclave's SSH sessions alone, as `reach` entries of reach kind 7 `ssh` (section 6.2). It is of class action, though its number sits among raw capture's, by section 6.1's exception.

### 6.4 Bodies

**Open threads (QD-1922, QD-1929, QD-1960).** Kind 61 is one version of a thread. Only the person's daemon or sdk writes it, sealed in their own vault stream in either mode. It never goes through `record_append`, a deposit or a team projection. Journal it directly. A spooled draft has no entry id for a successor. Keep the filing run's taint. The newest version is the one no other names in replaces or joins; where two devices left two, DESIGN-COMPUTE.md 36.5's apart row makes one thread of them.

`ThreadBody.what` has the following values (DESIGN-COMPUTE.md 36.5 to 36.10 and 42.15).

```text
question  1 ask_person still waiting, 2 question in the last message, 3 the person's unanswered ask,
          4 the redactor's question
work      10 uncommitted changes, 11 commits no remote ref holds, 12 branch outside the default branch,
          13 worktree, 14 stash, 15 open pull request, 16 unreadable repository, 20 later list, 21 parked
          call past its run, 22 unread job result, 23 undelivered checkpoint, 24 unmerged child branch,
          25 unsaved workspace on ur/<run>/open, 26 editor draft (one path and its nonzero thread id,
          naming the separately sealed draft in this vault)
problem   0, no subtype. Group by normalized title and program (empty outside a program). Put the program
          in where.message, the profile in source.session and blocking state in next. Keep the run count
          in where.count. Only here, where.fingerprint is a domain-separated SHA-256 of run, agent and
          tool call ids, excluding arguments (QD-1997). Count distinct calls in the authenticated history
          under the writer lock, even after closure. A retry returns the acknowledgment without a write.
          A changed replay or a sixth distinct call in the run is refused.
```

`ThreadClose.evidence` is 1 the person's answer, 2 the agent's withdrawal, 3 the person's next message, 4 reachable from the default branch, 5 a merged pull request, 6 each commit's patch id, 7 the whole diff's patch id, 8 pushed, 9 a settled leftover, 10 dropped, 11 finished, 12 cleared (committed changes, cleared stash, cleaned or removed worktree, repository readable again), and, of a waiting action that the person dropped on another device than the one that asked for it, that device's own word: 13 its request is taken back or 14 the action had already started. Keep the evidence in Recently closed. A deleted branch whose work is missing or a pull request closed unmerged stays counted.

**Program versions (CA-115, QD-1516).** The registry includes `program` (58), `program_schedule` (59) and `program_share` (60) under the exception in section 6.1. Each is class 2, action, owner-bound, sealed and V only in both modes. A member’s device writes them. Personal acts use the approver source. Observe the prompt at start and record the person’s acts, reading launches from the run as QD-1647 requires. Each version names the entry it replaces, empty on the first. Use section 5.5’s newest row.

DESIGN-COMPUTE.md §29.13 gives the `ProgramBody` and `ProgramAgentBody` declarations in `protocol/program.proto`. The definition names the program, prior entry, kind, name, description, parent, source, entry, agents with canonical spec and role, edges, inputs, trust, favorite and manifest hash. Field 15 holds the entry plan as canonical RFC 8785 JSON when declared.

**Definition kinds (QD-1944).** Kinds 1, 2 and 3 are prompt, imported and derived. A template (4) requires `template_json` at 16. An import (5) requires `import_json` at 17. Bind the matching RFC 8785 definition in the execution manifest under `template` or `import`. Reject a missing, duplicate, noncanonical or mismatched definition and reject both fields on earlier kinds. A kind 2 imported program cannot use field 17. Preserve earlier bytes and hashes when additions are absent.

**Private check history (QD-2093 and QD-2104).** Only kind 4 may include field 21, `template_health_json`, on this same sealed version chain. It carries canonical RFC 8785 history by check and revision, with up to 50 latest findings, outcomes, personal marks, pause state and last explicit resumption. Reject unknown, ambiguous, malformed, mismatched or oversized state. Keep history through unrelated edits. A verified revision change resets only that check. Only the confirmed person can mark or resume. Never put the history in the execution manifest, an archive, a share, model input or a public report.

Apart from the initial prompt, Observed permits only a kind 4 replacement by its authenticated designated runner. Bind the exact parent and commitment. Preserve every field except the predecessor link and the permitted new findings or monotone outcomes in field 21. Preserve personal marks and resumption. At append, under the write lock, verify the member vault, unchanged version and active signed schedule (59), activation, exact standing approval (29), person, scope, runner eligibility and current running claim. Refuse cancellation, expiry, supersession or missing proof. Private references in the sealed history identify the schedule, activation, approval, running claim and run. They grant no authority.

On replay check the sealed predecessor and the writer's authenticated history. Use signed positions and commitments to establish the matching activation, approval and unambiguous running claim before the observation and to exclude intervening closure or revocation. A later expiry does not invalidate a proven observation. Missing or conflicting proof, erasure or an invalid transition makes dependent use unavailable. Do not fall back to an earlier or empty state. A new execution always needs fresh live authority. No health entry authorizes a change to CI, push or pull request.

**Personal model selection (QD-2035).** Only a confirmed choice of the exact agent and model sets `ProgramAgentBody.plan_model_picked` at 3. Bind it in the signed personal execution manifest only when true. Keep it on unchanged personal edits, clear it on model change or export, and ignore any marker supplied by a share or import. An observation or a missing marker cannot authorize the plan. Recheck the current selection on every run, including schedules.

**Signed windows (QD-2046).** A finite program may set `deadline_seconds` at 19. An open-ended program may set `item_deadline_seconds` at 20 for each item from its arrival. Bind the positive whole seconds as `deadline` or `item_deadline` in the execution manifest and `agentx.json`. Omit unset fields. Reject conflicting or inapplicable windows, fractions and values beyond `time.Duration`. A changed window needs fresh standing approval. The schedule's signed elapsed window takes precedence over the program window, followed by a bounded estimate. The person may override a manual start.

**A question's timeout (DESIGN-COMPUTE.md §33.5, K-95).** Any program may set `question_timeout_seconds` at 22: how long a question of its attended run waits for the person before the recommended choice stands. It holds for the entry agent and every agent the run launches, and goes before the device's own setting. Bind the positive whole seconds as `question_timeout` in the execution manifest and `agentx.json`, beside the window of either kind. Omit it unset, which leaves earlier bytes and digests as they were. Refuse fractions, zero, a second value and values beyond `time.Duration`. A changed timeout needs fresh standing approval.

`ProgramScheduleBody` holds schedule and program ids, prior entry, trigger, zone, runner, catch-up and pause limits, approval id, manifest hash, state (active, paused or off), off reason and last run id, outcome and time, a narrowed scope (16, QD-1790) and, for a template's run, its result (17, DESIGN-COMPUTE.md §41.8). Only the runner that claimed the run writes `last_result_json`, with the run's terminal outcome. A new claim clears it. A skipped occurrence and a person's edit carry it unchanged. Readers refuse any other change, more than `ProgramSettings.TemplateResultMaxByteCount` bytes, and JSON that is not canonical. `ProgramShareBody` holds share and program ids, prior entry, host, the Genesis hash of the island that the host was made on, if it was (QD-1984), piece, history choice, audience (1 any URnetwork account, 2 the network's members, anything else read as 2), file hash and size, blob entry ids, description, creation and revocation times, and the audience its approval named (1 anyone signed in, 2 the team’s members, and none reads as the team’s; QD-1876).

**Starting prompt (QD-1841, QD-2047).** Field 18 of `ProgramBody`, `string starting_prompt`, is optional for kind 1 with no declared inputs. A session captures the whole first admitted prompt under kind 58's secret and PII redaction before deriving its name. Store the exact redacted UTF-8, bounded by `ProgramSettings.RunInputMaxByteCount`. Refuse duplicate fields, explicit empty values, invalid text and other kinds. Only the first version can use the observed source. Edits still require the person's approval. Format 1 includes the string as `starting_prompt` in the RFC 8785 manifest when present. Changing it requires fresh standing approval. Legacy versions omit it and retain their original hashes. Replay and scheduling use the verified manifest alone. The reviewed archive writes the scanned text into `agents/<entry>.md`, after the entry's instructions and a blank line if there are instructions. Its import treats the combined text as untrusted instructions. The sealed prompt creates no server metadata field.

A frozen file uses up to eight kind-55 `session_blob` pieces of at most 8 MiB each, 64 MiB total by default, with the file hash in `part_sha256`. A pruned piece makes the share unavailable and its download returns 404. Only the root `SessionEntryBody` of an agent’s run sets `program_id` at 13 and, when scheduled, `schedule_id` at 14. Its agent card shows `program` as 32 hex digits or the empty string. Older readers skip the addition.

The stored bytes of each message below are the whole body. DESIGN.md holds the first ten. DESIGN-COMPUTE.md gives the support, session and automatic verdict messages. DESIGN-COMPUTE.md 29.13 gives the three program kinds declared in `protocol/program.proto`.

```text
approval             ApprovalRequest (§16.8)              announce          Announcement (§16.11)
approval_decision    Signed ApprovalDecision (§16.8)      request           DirectoryRequest (§16.11)
approval_cancel      Signed ApprovalCancel (§16.8)        decision          DirectoryDecision (§16.11)
reach                ReachReceipt (§16.8)                 erasure_request   DirectoryErasureRequest (§16.11)
coverage             Coverage (§16.8)                     retention         Signed RetentionPolicy (§16.8)
support_message      SupportMessageBody (§16.8's Compute's record primitives; DESIGN-COMPUTE.md 28.12's fence writes it,
                     `V:` marking what T's projection leaves empty: the text, the agent's label, the bundle's manifest
                     and the files)
session_entry        SessionEntryBody (§16.8's Compute's record primitives; DESIGN-COMPUTE.md 24.5's fence writes it,
                     with its parts as SessionPart: one node of the run's session tree, its item at most 16 KiB and
                     at most 64 parts, each kept whole in at most 8 session_blob pieces up to 64 MiB and by hash and
                     size past it)
session_blob         SessionBlobBody (§16.8's Compute's record primitives; DESIGN-COMPUTE.md 24.5's fence writes it:
                     one piece of a part, its content at most section 5.2's 8 MiB)
auto_verdict         AutoVerdictBody (§16.8's Compute's record primitives; DESIGN-COMPUTE.md 27.9's fence writes it,
                     with its inputs as AutoInput: one verdict, allow or ask, journaled before the effect or the
                     request to the person, holding hashes and scores, never a text an input held)
program              ProgramBody (§16.8, the manifest of DESIGN-COMPUTE.md 29.4 and 29.13)
program_schedule     ProgramScheduleBody (§16.8, the schedule and standing approval of DESIGN-COMPUTE.md 29.13)
program_share        ProgramShareBody (§16.8, the frozen share of DESIGN-COMPUTE.md 29.13)
```

**Requested Harness management (QD-2083, QD-2084).** CanonicalAction version 8 is kind 15 only. It sets a positive expiration in field 8, one concrete `sidecar:<id>` destination in 10, `ssh` alone in 11, the exact requests rule id in 28 and the requesting device in 29. The signing device approves this exact set of fields for a single use. No template, other fields, ports or sealed detail are allowed. The verified destination owner's human decision is mandatory even when an administrator approves. Unknown versions are refused whole. Directory requests retain version 3.

`ApprovalRequest` takes section 6.1's version rule as `CanonicalAction` does, since an approver renders only fields it can name and refuses a version it does not know. Its version 2 (QD-1010, owner decision 574), a format change after M3's freeze, adds `uses = 18`: how many distinct actions the agent asks the approval to cover, 2 or more for a template (`scope = true`) and 1 for any other action, never 0, daemon-built, under `request_sha256`, and rendered among the request's daemon-built fields after `socket_name`, `local_port`, `weight` and `alpn`. The approver signs that count as `ApprovalDecision.uses`, or for a template a smaller count of 2 or more, never a larger one, and the requester keeps no decision for more uses than its request names. A requester files at version 2 by default. The sole exception is version 3 (QD-2011), with no new fields, for a person's explicit choice to complete one mail send or create one personal address on approval. It requires `uses = 1`, no group, template, run, agent, taint or agent summary, and no other action kind qualifies. The trusted display says before approval that approving sends this message or creates this address. Only the live action on the requesting device can spend that exact device or presence decision, once. An approver limited to versions 1 and 2 refuses version 3 whole. A version-1 request sets no `uses`: it asks for 1, and a version-1 template names no count, so its approver gives one, 2 or more, and an app, whose `Decide` carries none (§18.5), lists it with deny alone. An approver that knows only version 1 refuses a version-2 request whole, as it refuses any version it does not know: the closed direction.

`Coverage.first_seq` and `last_seq` are the writer's chain in the log that holds the entry, so the V and T entries of one run differ there, and with several runs on a sidecar the range brackets the run without being exclusive to it. `sources` are `mcp`, `hooks`, `transcript`, `scan`, `telemetry`, `file_events`, `harness`, the Harness recording a run natively, and `gateway`, the gateway recording its model calls (DESIGN-COMPUTE.md 24.5, 24.8). `gaps` are `code` or `code:count` strings, codes `hook_failure`, `missed_event`, `config_changed`, `downtime`, `truncation`, `oversize`, `bypass_mode`, `redaction`, `no_tool_id`, `no_vault`, `run_file_missing`, `spool_drop` and `context_partial`, a model call a hook or telemetry reported whose request the gateway never saw (DESIGN-COMPUTE.md 24.8), with no path or text in them, so T's entry holds the same lists as V's. `private`, field 10, is the vault's alone: a run's counts of its person's secrets, by the redactor's rule names, and of the fills and private inputs of its calls (DESIGN-COMPUTE.md 37.22), never a value, its hash, a label or a destination; T's projection, `record_query`, `run_coverage` and every export leave it out. `files`, field 9, counts what the run found and opened (DESIGN-COMPUTE.md 39.21). A later entry of the run replaces the counts of an earlier one, never adds to them. `bodies_dropped`, field 8, repeated `SeqRange{first, last}` (§16.8's fence), names the writer's seqs in this log whose session bodies its spool dropped, from 1, ascending and apart, in a coverage entry it files for the run at the drop beside gap `spool_drop`, so readers show those bodies dropped (section 5.5's `bodies` row; DESIGN-COMPUTE.md 24.10).

**Redaction (QD-1937, QD-2021).** Kinds 62 and 63 take section 6.1's class exception, class 2, kind 44 its number's class, log, so no policy expires a confirmation before what it confirms, and all three `RecordEntry.version` 1. A consented device or enclave of this vault's owner signs the header with its identity key for purpose `record-entry`. Verify its signature, chain, owner, consent and writer grant at the push, or for a push from before the reader's own log at the state it holds, as for every entry (section 5.5's step 3), the body commitment and every referenced header and commitment in this same vault (section 5.1). Refuse deposits, team projections, audit readers, agents and `record_append`. Keep both bodies and all lookup data private, outside every `audit` block and ordinary search, export and thread views.

```proto
// sidecar/protocol/record.proto
message RedactionBody {                     // redaction: one version for (epoch, value_hmac)
  bytes value_hmac = 1;                     // whole 32 B HMAC-SHA256(K_r, value)
  ContentRef replaces = 2;                  // absent on the first, otherwise the preceding decision
  uint64 epoch = 3;
  string rule = 4;
  string class = 5;
  uint32 length = 6;                        // bytes, only for a value its rule may not find again by its own form
  bytes fingerprint = 7;                    // then 8 B keyed rolling fingerprint
  int64 first_seen_ms = 8;
  bytes first_seen_run_id = 9;              // absent or 16 B
  string first_seen_place = 10;
  string service = 11;
  uint32 state = 12;                        // 1 asked, 2 redact, 3 kept, 4 forgotten
  string decided_by = 13;                   // you or rule
  string decided_how = 14;                  // card, redact, rule, dropped or forget
  int64 decided_ms = 15;
  repeated RedactionPosting postings = 16;  // <= 1,000
}
message RedactionPosting {
  bytes entry_id = 1;                       // 16 B in this vault
  string field = 2;
}
message RedactedBody {                      // redacted: replacement for one signed entry
  ContentRef original = 1;
  uint32 original_kind = 2;
  bytes body = 3;                           // rewritten body of original_kind
  bytes erasure_id = 4;                     // the following reason-5 erasure
  ContentRef first = 5;                     // the first entry, where original is itself a replacement
  bool reasoning_dropped = 6;               // a provider's encrypted reasoning went from the body as well
}
message RedactionConfirmBody {              // redaction_confirm: one holder's word on a redaction, or its rewriter's
  repeated bytes decision_ids = 1;          // <= 256 redaction entries this holder applies to all it writes after this
  repeated bytes erasure_ids = 2;           // <= 256 reason-5 erasures no copy this holder keeps outlives
  repeated RedactionSweep sweeps = 3;       // <= 64, by the device that rewrote
  repeated bytes full_ids = 4;              // <= 256 redaction entries this holder's list has no room for, so it cannot apply
  uint32 rules_version = 5;                 // the detector's rules this holder looked all of the history through with; 0 = says nothing
  int64 rules_read_ms = 6;                  // evs's time up to which it had read every push then
}
message RedactionSweep {                    // one decision's rewrite of the whole log, read past confirm_ids
  bytes decision_id = 1;                    // the redaction entry
  repeated bytes confirm_ids = 2;           // <= 256 holders' confirmations of it that the sweep read past
  repeated bytes erasure_ids = 3;           // <= 256 the erasures it made
  uint32 place_count = 4;                   // the entries it rewrote
  uint32 reasoning_count = 5;               // the entries of their runs that encrypted reasoning went from
  int64 read_ms = 6;                        // evs's time up to which the sweep read every push; 0 = unknown, read anew
}
```

For kind 62 take only schema labels for the rule, class, first place, service and posting field. Keep free text, local context, token suffixes, the value itself and unsaved human input out of the record. K_r stays in its owner-only secret repo, enveloped to each consented ReaderKey (DESIGN-COMPUTE.md 37.6). Rebuild asks by run and outward-use reports from private history. The marker's eight hex digits and the rolling fingerprint are only hints. Match the whole HMAC and epoch. An asked entry has no decider, method or decision time. Check the decision's provenance against its writer and source. Verify the exact predecessor, with the same identity, and resolve concurrent valid versions by section 5.5. A replay cannot undo a redaction or resurrect an epoch. A forgotten entry marks a dropped epoch. Ask again if the value recurs under a new one.

A version follows the one it names, and versions that stand side by side resolve by strength, not by time: a redaction holds over a value kept, and a decision over a question. Every device so ends with the same state whatever order it read them in, and two devices' clocks are never compared. A redaction that follows a redaction begins a round: its writer met the value in earlier history again, and what was confirmed or swept under the versions before it counts no more, but for the places they rewrote. A rule's version whose `decided_ms` is later than its `first_seen_ms` says that earlier history holds the value as written, and one where they are equal that nothing was ever written. A predecessor whose key is gone counts by its header, which still states the commitment. A device writes an entry only while no version the vault holds decides it as strongly, and only under an epoch the shared key record holds. It writes an expired one anew, naming no predecessor, and so one that only a removed device's versions decide, naming a standing device's version where there is one: a reader whose log starts later takes no word of a removed device. Where versions of standing devices redact the value in its last round, only those are confirmed and swept. `length` and `fingerprint` are absent for a rule that finds its value by the value's own form, present for `redact` and a session variable, and either way for a rule that needs the words around the value. A device that does not know a version's rule applies nothing of it and confirms nothing of it, so the redaction stays pending there. Postings are optional: a rewrite reads the whole log, so no writer lists them yet.

For kind 63 check the kind and commitment of the named original, and that its writer was an admin of the vault when it was pushed, as section 8 has it of an erasure: any other replacement stands for nothing, and no device erases for it. A later rewrite names its prior replacement but keeps the first kind and one layer of body bytes. Use the signed header for who and when. Keep the original visibility, retention bounds and size limits. Never take a replacement for an approval, grant, signature or other authority: where a decision is read from a kind, show the replacement beside the entry, never as its body. A program's replacement is its body, without the Trust and the plan model picks its writer gave the old words. A copy's replacement keeps each opening that holds the value as its header alone, with neither salt nor body. `first` names the entry itself in a replacement of a replacement, and is absent otherwise. A signed kind, a private kind and the log's own state take no replacement. Where two stand for one entry the newest is shown, by its writer's time and then its id, and the other is erased under an erasure of its own. The pieces of a session's part are replaced together: replacements that carry one `erasure_id`, `part_sha256` and `count` are one part's, none of them stands for its entry or has it erased before a standing one of every `index` was read, unless that entry's key is gone already and no standing replacement of the whole part is there, and of two parts' the one with the newest piece is shown for every piece. A piece whose part has one that never comes is replaced by itself, as a part of one piece. Where a log holds a part more than once, replace one whole copy at a time, so that a rewriter which stops leaves each copy as it was or replaced. Leave immutable log structure intact. Suppress the old bytes as soon as a replacement that stands is known. Replace every decoded occurrence with its marker, drop affected links and opaque reasoning, recompute file hashes over the rewritten bytes, and read back the sealed replacement before ERASE. File `ErasureBody.reason` 5 for that erasure and close the affected index files. Preserve the old header and verify the chain. Serve the verified view as redacted. Rebuilds count an unverifiable node without claiming its original bytes verified.

Require authenticated confirmations binding holder, erasure and head, after read-back and purge at every mirror, device, enclave, cache, spool, queue, Community holder and island (DESIGN-COMPUTE.md 37.9). Reconcile returning holders before serving. A missing confirmation stays pending unless authenticated removal retires that device. A holder is a consented device of the owner's, a page Worker aside, or an enclave of their agents. Kind 44 is its word, by its own signed header. `decision_ids` name one redact version of the value's last round for each value its list applies, so its later entries hold none. `erasure_ids` name the reason-5 erasures whose bodies its reader dropped, at the ERASE and whether or not the erasure's entry ever came, and those a counted sweep names: at the ERASE its reader read, or, where it takes no word of one, a removed device's from before its log, once it read the whole vault again after that sweep. `full_ids` name the redact versions this holder's full list has no room for: they confirm nothing, and say why the redaction waits for it. `sweeps` are the rewriting device's, one for each value a whole scan found nowhere: the confirmations that scan had read past, the erasures not every holder had confirmed (the reason-5 ones, and those of any other reason begun since the first of those confirmations, or since the value's last sweep where that is later, less an hour for the clocks, since no scan reads what they took and a holder asleep since then has it still), how many entries held the value so far, and up to when it had read every push. No device sweeps while an entry that a standing replacement stands for, or a replacement another took the place of, still has its key: the device that wrote the replacement owes its ERASE, and another device makes it 10 minutes after the replacement's time or its push, whichever is earlier. Nor does one sweep while its own journal holds a reason-5 erasure of the vault, or while the newest ERASE of one, whoever's, does not say complete: the search index may still list what it took. The same holds of an erasure of any other reason that was open when a scan had a new confirmation to read past, since no scan reads what it took. Nor does one sweep while a copy of an erased entry still has its key, one that landed late, until the late copy's ERASE. A later scan starts there and never at the sweep's own push, since a scan can last long past the last entry it read. A sweep counts only from a device that was an admin of the vault at its push, and never from an enclave. The value is gone once one sweep names a confirmation of every holder, and every holder confirmed every erasure its sweeps name. Only then report completion, naming any copies already sent elsewhere. The vault owner has no authority to erase a team's copy (section 8).

The rest are new, in `record.proto`, and sealed like every body, so §2.8's evs rows stand. Sections 10-13 hold their own sections' messages. A comment starting `V:` marks a field that T's projection leaves empty. Every cap is the writer's: it refuses an overrun, and a reader ignores a version past one and alarms (§16.11's caps row). Prose and identifier fields follow §16.11's classes, and the daemon redacts them before it signs.

```proto
// sidecar/protocol/record.proto, beside §16.8's messages (M3 unless a comment says otherwise)
message CoordinationBody {                  // claim, handoff, ask, answer, check, note
  string text = 1;                          // prose: claim and handoff <= 512 B, the others <= 1,024 B
  repeated string targets = 2;              // <= 16; grammar below
  int64 expires_millis = 3;                 // claim, ask; else 0
  bytes claim_id = 4;                       // a claim restated: the opening entry's entry_id; empty when opening
  uint32 claim_state = 5;                   // claim: 1 active, 2 released (§16.11's Claim.state)
  uint32 result = 6;                        // check: 1 pass, 2 fail, 3 objection (a person's "no")
}
message ContextBody {                       // context
  uint32 stage = 1;                         // 1 start, 2 restatement (section 4.3)
  string harness = 2; string harness_version = 3;
  string agent_label = 4;                   // [a-z0-9-]{1,64}, as §16.11's AnnounceWho
  repeated string session_ids = 5;          // <= 4, each <= 64 B
  string model = 6;                         // an identifier <= 64 B, or empty
  string permission_mode = 7;               // the harness's own string, <= 32 B
  bytes repo_id = 8;                        // the run's evs repo, else empty
  string project = 9;                       // §16.11's project key rule, <= 128 B; T: empty when the repo is private
  string branch = 10;                       // V: a git ref name <= 128 B
  string title = 11;                        // V: §16.10's run title, <= 120 B after redaction
  repeated InstructionFile instruction_files = 12;  // <= 64
  repeated string truncations = 13;         // V: <= 16 warnings, each <= 128 B: a base name and its cut
  bytes config_sha256 = 14;                 // the harness config hash §16.6 checks
  bytes continues_run_id = 15; bytes continues_entry_id = 16;
  repeated string prompts = 17;             // V: the run's user prompts as they arrive (§16.7), each redacted and
                                            // none empty, in order, <= 2,048 B together; stage 2 entries carry
                                            // them, which a vault's run card reads (section 7.4; owner decision 467)
  AttachedRun run = 18;                     // V: one attached task at its start, stage 2 only (QD-1604)
  reserved 19 to 21;
  reserved "run_thread", "asked_sidecar_id", "asked_agent_label", "asked_tainted";
  bytes helper_of_run_id = 22;              // V: 16 bytes in a helper's run, one that an agent started within its own
                                            // session: that agent's run. Else empty
}
message AttachedRun {
  bytes thread_id = 1;                      // 16 bytes, the asking thread
  bytes sidecar_id = 2;                     // 16 bytes, the asking device
  bytes member_id = 3;                      // 16 bytes, the asking member
  string agent = 4;                         // the agent label or empty for a person
  bool tainted = 5;                         // the asking run's taint
}
message InstructionFile {
  uint32 scope = 1;                         // 1 managed, 2 user, 3 project
  string name = 2;                          // V: the file's base name, <= 128 B; T keeps the hash (§16.7)
  bytes sha256 = 3; uint64 size = 4;
}
message ChangeBody {                        // change: one scan's changes (§16.7), the tree's manifest
  bytes repo_id = 1; string project = 2;    // as ContextBody
  string base_commit = 3;                   // the git oid the interval started from
  repeated string commits = 4;              // <= 64 commits the run made in the interval: commit-to-run links
  uint32 path_count = 5;                    // changed paths in all
  uint32 edit_count = 6; uint32 shell_count = 7; uint32 foreign_count = 8;  // by §16.7's attribution
  uint32 capture = 9;                       // bits: 1 hooks, 2 scan, 4 file events
  repeated ChangedPath paths = 10;          // <= 4,096; past it path_count stands, and coverage has truncation
}
message ChangedPath {                       // in T a row keeps its hashes, as §16.7's `change` entry with hashes
  string path = 1;                          // V: relative to the worktree
  bytes before_sha256 = 2; bytes after_sha256 = 3;  // after redaction (section 5's file hashes); empty when absent or unknown
  uint32 mode = 4;                          // git's file mode
  uint32 attribution = 5;                   // 1 edit, 2 shell, 3 foreign, 4 person: a save through
                                            // DESIGN-COMPUTE.md 39's `open` (§16.7)
  bytes blob_entry_id = 6;                  // V: the blob with the after bytes; empty past §16.7's 8 MiB
}
message PermissionBody {                    // permission: a harness's own step, never an I-8 decision
  uint32 decision = 1;                      // 0 unknown, 1 asked, 2 allowed, 3 denied
  uint32 decided_by = 2;                    // 0 unknown, 1 user, 2 config, 3 hook, 4 classifier
  string permission_mode = 3;
  uint32 tool_class = 4;                    // 1 shell, 2 edit, 3 mcp, 4 web, 5 other
  string tool_name = 5;                     // V: <= 64 B
  bytes arguments_sha256 = 6;               // V: §16.6's hash of the arguments
}
message ApprovalUseBody {                   // approval_use: §16.6's "an approval entry per use"
  bytes approval_id = 1; uint32 use_index = 2; bytes payload_sha256 = 3; bytes effect_key = 4;
  uint32 state = 5;                         // §16.6's Outcome: 1 done, 2 not_done, 3 uncertain; 4 retired: no use
  bytes effect_ref = 6; int64 reserved_millis = 7; int64 outcome_millis = 8;
}                                           // state 4: the device that asked no longer waits (§16.6's withdrawn), with
                                            // no effect_key, effect_ref, use_index or reserved_millis. It counts only
                                            // by the request's own requester and for its payload_sha256, takes nothing
                                            // off a list, cancels nothing and is never counted as a use; a reader
                                            // that doesn't know a state counts no use from it
message RouteBody {                         // route (M4)
  uint32 event = 1;                         // 1 opened, 2 closed
  uint32 kind = 2;                          // 1 forward, 2 expose, 3 route, 4 map (§17.8)
  bytes rule_id = 3;                        // bridge rules; a forward's grant is the header's grant_id
  bytes target_sidecar_id = 4; uint32 target_port = 5; repeated string cidrs = 6;
  int64 expires_millis = 7; bytes approval_id = 8;
  uint32 reason = 9;                        // closed: 1 expired, 2 revoked, 3 withdrawn, 4 suspended
}
message PublishBody {                       // publish (M5)
  uint32 event = 1;                         // 1 opened, 2 closed
  string host = 2; uint32 port = 3; uint32 audience = 4; uint32 app_mode = 5;
  int64 expires_millis = 6; bytes approval_id = 7; uint32 reason = 8;  // reason as RouteBody
}
message RestoreBody {                       // restore: one apply of run_restore (§16.7)
  bytes restored_run_id = 1; bytes preview_id = 2;
  bytes approval_id = 3;                    // a tainted run's, or shell paths', else empty
  uint32 restored_count = 4; uint32 conflict_count = 5;
  repeated RestoredPath paths = 6;          // V: <= 4,096
}
message RestoredPath {
  string path = 1;
  string result = 2;                        // restored, or §16.7's conflict name
  repeated string copies = 3;               // <= 2: §16.7's copies beside the path
}
message MembershipBody {                    // membership: §16.8's mirror of §5.4's SidecarEvents, by their names
  uint32 event = 1;                         // 1 member_added, 2 member_removed, 3 admission_alarm, 4 recovery_rebind,
                                            // 5 recovery_window, 6 recovery_unseen
  bytes member_id = 2; bytes sidecar_id = 3; bytes group_id = 4;
  uint64 auth_position = 5;                 // the statement's log position; 0 for an alarm
  bytes statement_sha256 = 6;               // the statement's Signed as stored
  uint32 evidence = 7;                      // a member's own device revocation (§5.6): 1 presence, 2 confirmation
  bytes assertion = 8;                      // evidence 1: the WebAuthnEvidence as stored (§6.9)
  uint32 reason = 9;                        // the revocation's reason, as its statement gives it
  uint32 signed_type = 10;                  // §6.11's SignedType of the statement that raised it, such as SidecarAdmit
  repeated RecordJudgedHead judged_heads = 11;  // event 2: <= 64 chains of this log with an entry sidecar_id wrote or
                                            // took in, as far as the device that writes this one judged them itself
}
message RecordJudgedHead {                  // every entry of the writer's chain from seq 1 to this one was judged
  bytes writer_sidecar_id = 1; uint64 seq = 2; bytes leaf = 3;  // the entry's RFC 9162 leaf, as prev_sha256 has it
}
message KeyBody {                           // key: §5.4's key_changed
  uint32 event = 1;                         // 1 key_changed
  bytes group_id = 2; uint64 generation = 3; uint32 cause = 4;  // a rotation: §10.5's GenRotate cause
  bytes key_id = 5; uint64 auth_position = 6; bytes statement_sha256 = 7;
  uint32 signed_type = 8;                   // §6.11's SignedType: KeyRegister, KeyRevoke, RecoveryBind or
                                            // RecoveryRebind; 0 for a rotation
}
message ReadBody {                          // read: §16.8's read receipt
  repeated bytes object_ids = 1;            // <= 64: a 16 B entry_id, or a 32 B index file's content_sha256 (§11.14)
  uint32 purpose = 2;                       // 1 read, 2 search, 3 export, 4 disclosure
  bytes read_log_id = 3;                    // in T: the log read; else empty
}
message ErasureBody {                       // erasure: §16.8's entry in the eraser's stream
  bytes erasure_id = 1;                     // §11.12's id; its ERASE and CLOSURE notes name it
  repeated bytes entry_ids = 2;             // <= 1,024; a larger erasure writes several
  uint32 reason = 3;                        // 1 person, 2 retention, 3 moderation, 4 revocation, 5 redaction
  bytes request_id = 4;                     // reason 4: the DirectoryErasureRequest
  repeated bytes announcement_ids = 5;      // reason 3: the 16 B announcement ids a moderation took off a card,
                                            // which every ERASE note of its erasure names (§16.11's moderation
                                            // row; owner decision 664); never an entry's id, which entry_ids
                                            // alone names
}
message ShownAgainBody {                    // shown_again: a person's answer to an erasure nobody can check
  bytes eraser_sidecar_id = 1;              // 16 B: the removed device whose unchecked erasures it answers
  repeated bytes entry_ids = 2;             // 1 to 1,024, each once: the entries whose text comes back; more take several
}
message ThreadBody {                        // thread (second pass, entry 4)
  bytes thread_id = 1;                      // 16 bytes, the same in every version
  bytes replaces = 2;                       // the entry id of the version this one replaces, empty on the first
  uint32 kind = 3;                          // 1 question, 2 work (including editor drafts), 3 problem, 4 reserved (QD-1960)
  uint32 what = 4;                          // what it is (the list above), 26 an editor draft of kind 2
  ThreadSource source = 5;
  string title = 6;                         // at most 120 characters
  string why = 7;                           // at most 300, the agent's
  string next = 8;                          // the next step, in a few words
  ThreadWhere where = 9;
  int64 opened_ms = 10;
  int64 activity_ms = 11;                   // its last activity, from which its age counts
  int64 seen_ms = 12;                       // when a scan or an event last saw it
  uint32 state = 13;                        // 1 open, 2 finishing, 3 finished, 4 dropped, 5 gone unmerged
  ThreadClose close = 14;                   // at its close
  uint32 waits_on = 15;                     // 1 the person, 2 a reviewer, 3 CI, 4 upstream
  string default_choice = 16;               // for a question, the choice the agent takes meanwhile
  bool found = 17;                          // the end check found it and the agent did not file it
  bool unverified = 18;                     // the check could not decide it
  int64 drop_ms = 19;                       // when the person dropped it from a device that does not hold its folder,
                                            // the drop waiting for that one (K-99); 0 for none
  repeated bytes joins = 20;                // the entry ids of the thread's other versions that nothing had
                                            // replaced, written by devices apart from each other, which this one
                                            // settles too; a reader from before it goes by replaces alone
}

message ThreadSource {
  uint32 kind = 1;                          // 1 a run, 2 an attached session, 3 a folder the person added
  bytes run_id = 2;
  string session = 3;
  string folder = 4;
  bytes sidecar_id = 5;                     // the device
  string harness = 6;
  string model = 7;
  bytes agent_id = 8;
}

message ThreadWhere {
  string repository = 1;                    // its folder, or its ur:// path
  string branch = 2;
  repeated string paths = 3;                // names only, never a file's contents
  string pull_request = 4;
  string message = 5;                       // a question's call or message id
  bytes oid = 6;                            // the tip, stash or HEAD it names
  uint32 count = 7;                         // commits or changed files
  string worktree = 8;
  bool at_risk = 9;                         // a worktree under a temporary folder
  int64 refs_read_ms = 10;                  // the remote-tracking refs' age where the host was not read; 0 where it was
  bytes fingerprint = 11;                   // SHA-256 of uncommitted state, or the problem digest above
  repeated bytes approval_ids = 12;         // a parked call's requests, the newest last: its Drop takes them back
}

message ThreadClose {
  uint32 by = 1;                            // 1 the person, 2 the agent, 3 evidence, 4 someone else, 5 a bot, 6 unknown
  int64 at_ms = 2;
  uint32 evidence = 3;                      // the list above
  string text = 4;                          // "merged as 4f2a9c1 into main", "your answer: B"
  string who = 5;                           // the host's name for who closed it, else empty
}
message InventoryBody {                     // inventory: one a sidecar a UTC day it ran anything
  bytes sponsor_member_id = 1;              // the member, or a tagged sidecar's sponsor
  uint32 day = 2;                           // days since 1970-01-01, UTC
  bytes credential_ref = 3;                 // a delegation_id or auth key id; never a value (I-7)
  repeated InventoryAgent agents = 4;       // <= 64
}
message InventoryAgent {
  bytes agent_id = 1; string agent_label = 2; uint32 agent_source = 3;
  repeated string harnesses = 4;            // <= 8, each name/version
  repeated string models = 5;               // <= 16
  repeated bytes repo_ids = 6; repeated string projects = 7;  // <= 64 each; a private repo's id, with no project
  uint32 runs = 8; int64 first_seen_millis = 9; int64 last_seen_millis = 10;
}
message AgentSignedBody {                   // the sealed plaintext of RecordEntry.versions 2 and 3 (M6; 5.3)
  bytes body = 1; bytes agent_id = 2; bytes key_id = 3; bytes signature = 4;
  bytes agent_cert = 5;                     // the AgentCert the subkey's signature checks under, covered by the
                                            // header's signature; absent, the agent reads agent_asserted (QD-159)
}
message Opening {                           // an entry with what opens it
  bytes header = 1;                         // RecordEntry.header, the whole Signed, as stored
  bytes salt = 2; bytes body = 3;           // both empty: the header alone
  uint32 version = 4;                       // RecordEntry.version of the entry this was made from, absent reading
                                            // 1: body is the kind's message at 1 and the AgentSignedBody holding it
                                            // at 2 and 3; the opener's word, unsigned, since the commitment binds body
                                            // (owner decision 466)
}
message CopyBody { repeated Opening entries = 1; }  // copy (M6): <= 64 entries the daemon deposited to T, or
                                                    // the decisions a directory requester's notice names (§16.11)
message TranscriptBody {                    // transcript: a chunk of §16.7's tail
  uint64 first_line = 1; uint32 line_count = 2;
  bytes lines = 3;                          // the harness's JSONL lines after redaction, <= 1 MiB
  bool truncated = 4;
  repeated FileLink links = 5;              // <= 1,024: the files the lines mention or their calls touched,
                                            // made at ingest (DESIGN-COMPUTE.md 39.8)
}
message ToolCallBody {                      // tool_call: §16.7's PostToolUse family and the daemon's MCP calls
  string tool_name = 1; string tool_use_id = 2; uint32 tool_class = 3;  // tool_class as PermissionBody
  bytes input = 4; bytes output = 5;        // after redaction, <= 1 MiB together (§16.7)
  int64 started_millis = 6; int64 ended_millis = 7; int32 exit_code = 8;
  repeated string paths = 9;                // <= 256: the paths the call names
  bool truncated = 10;
  repeated FileLink links = 11;             // <= 256: each path resolved to its file (DESIGN-COMPUTE.md 39.8)
}
message FileLink {                          // a link from text, or from a call, to a file (DESIGN-COMPUTE.md 39.8)
  uint32 kind = 1;                          // 1 mention, 2 read, 3 wrote, 4 created, 5 moved, 6 deleted,
                                            // 7 opened, 8 exported
  uint32 who = 2;                           // 1 the person, 2 an agent, 3 a harness
  bytes agent_id = 3;                       // who 2
  uint64 start = 4; uint32 length = 5;      // the span's bytes in its item's or line's text; 0, 0 for a call
  uint32 where = 6;                         // 1 a repo's ref, 2 a workspace, 3 a folder on a device, 4 an enclave
  bytes repo_id = 7; bytes ref_id = 8;      // where 1
  bytes sidecar_id = 9;                     // where 2 to 4: the device or enclave that holds the file
  bytes file_id = 10;                       // 16 B: the names index's (DESIGN-COMPUTE.md 39.5)
  string written = 11;                      // the path as the text wrote it, <= 512 B
  string path = 12;                         // the path it resolved to then, <= 512 B
  bytes sha256 = 13;                        // the content's SHA-256 then, where this device held it
  uint64 version = 14;                      // its entry version then, in EVS
}
message HookEventBody {                     // hook_event: the payload ur hook passed, after redaction, <= 1 MiB
  string event = 1;                         // the harness's event name
  bytes payload = 2;
  bytes arguments_sha256 = 3;               // §16.6's hash, for harness_ok's match
}
message FileEventBody {                     // file_event (M6)
  string path = 1; uint32 op = 2;           // 1 create, 2 write, 3 delete, 4 rename
  bytes after_sha256 = 3; int64 millis = 4;
}
message BlobBody {                          // blob: one changed file's after bytes
  string path = 1; bytes content = 2;       // after redaction, <= 8 MiB (§16.7)
  bytes sha256 = 3;                         // the bytes as sealed, after redaction: the change's after_sha256
  bool redacted = 4; uint64 size = 5;
}
message EnclaveEntryBody {                  // enclave (M14): one event of an enclave's life, in its sponsor's vault
  bytes enclave_id = 1;                     // 16 B
  uint64 incarnation = 2;                   // the incarnation the event is of; 0 for an event of the enclave alone
  uint32 event = 3;                         // 1 create, 2 running, 3 stop, 4 start, 5 move, 6 lost, 7 remove,
                                            // 8 egress (DESIGN-COMPUTE.md 11.11, 11.12)
  uint32 cause = 4;                         // 1 person, 2 run, 3 balance, 4 loss, 5 keeper, 6 age; 0 none
  bytes cause_run_id = 5;                   // cause 2: the run whose act it was, 16 B
  bool cause_run_tainted = 6;               // cause 2: that run's taint at the act
  bytes sidecar_id = 7;                     // the incarnation's sidecar, its admission's id
  uint32 role = 8;                          // 1 agents, 2 indexer (DESIGN-COMPUTE.md 11.10)
  string provider = 9;                      // the provider's code in the catalog, <= 64 B
  AttestationResult attestation = 10;       // event 2: the incarnation's verified attestation (DESIGN-COMPUTE.md
                                            // 5.8's fence)
  string egress = 11;                       // event 8 alone: the egress mode now, <= 32 B (DESIGN-COMPUTE.md 11.8)
  bytes approval_id = 12;                   // kind 19's or kind 22's approval behind a create or a removal
}
```

```text
targets     claim    path prefixes under §16.11's Claim.targets rules; or, to release a claim, exactly one
                     claim:<id hex> with expires <= now (section 7.3)
            handoff  claim:<id hex> for each claim it hands off, and at most one member:<id hex> and one agent:<label>;
                     a claim's id is its opening entry's entry_id, or in team mode §16.11's claim_id
            ask      any of member:<id hex>, agent:<label>, project:<label>
            answer   entry:<id hex> first, the ask it answers; then as ask
            check    result:pass, result:fail or result:objection first, setting result; then entry:<id hex>,
                     action:<id hex> or path prefixes
            note     any of these
            the daemon refuses another form (INVALID_ARGUMENT); a target is an identifier, not prose
```

### 6.5 R logs

§16.8's matrix gives R logs writers, but `record_append` names no log and §16.5's catalog is static, so no agent chooses a log (Q-RECORD-4; owner decision 454). A log admin writes a `ledger_scope` entry naming the repos and projects the ledger covers, and a sidecar with write on that log copies there each of those runs' entries bound for T: T's projection, never a vault body. No tool changes, and `ur status` names each `record` log a daemon copies to, so a member can see it.

```proto
message LedgerScopeBody {                   // ledger_scope (M6)
  repeated bytes repo_ids = 1;              // <= 256
  repeated string projects = 2;             // <= 256, §16.11's project keys
  repeated uint32 kinds = 3;                // the kinds copied here, from context, change, the approval family,
                                            // restore, coverage and cost; empty: all of them; cost only while
                                            // the Team's ServiceSettings.record_cost sends it to T (section 13.1)
}
```

```text
ur record ledger set --log l [--repo r]... [--project p]... [--kind k,...]    (a log admin; /dev/tty or an app)
```

The newest `ledger_scope` by section 5.5's `newest` row, from a repo admin at its push's pin, governs. A sidecar applies it from its next run, and each copy is an ordinary entry of that log: T's projection, its own chain position, key and commitment. This is MK2:797's per-client partition, under its own keys, and per-client erasure is that repo's erasure or shred (§11.12).

## 7. Search text

### 7.1 Rules

```text
documents   V: one run card per run and stream (section 7.4); one turn document per turn of a run and stream
            (section 7.4's turn documents); in personal mode each claim, handoff, ask, answer, check and note
            entry
            D: §16.11's announcements, announce entries folding into them, and one document per other stream entry
            T: one run card per run and stream, and nothing else (§16.10)
            R: each entry except class log
            never: raw kinds, of class capture or bulk (§16.12's "Later", once §22.8 measures it), copy, class log
row         §11.14's row: doc kind record for an entry, derived for a run card; flag bit 0 the header's tainted;
            time the header's time_millis in seconds; started and expires 0 for an entry; locator the stream path,
            which a hit opens in its ref (§11.14's SearchHit), so two ingesters' copies of an entry are two
            documents, each under its own ref and doc_key
fields      4 title, 5 text; 6 the kind's registry name, or for an unknown kind kind-<number>; 7 writer sidecar_id,
            8 agent_id and 10 run_id in lowercase hex; 9 agent label and 11 session ids (space-joined): a run
            card's from the newest context among the entries folded; an entry's from the first context entry of
            its run that its own stream holds at the push's pin and no erasure with a CUT below the push's epoch
            names, empty if none, so rows written before an erasure of a context entry keep what it gave them,
            and between the ERASE and the CUT a builder that holds the ERASE builds no entry document of that run
            (owner decision 460); 12-14 by section 7.3 and 7.4; 15 empty
            D's documents use §16.11's registry instead: 7-10 as above; 11 member_id (the writer's member or
            sponsor), 12 project, 13 branch and 14 repo_id from the run's announcement at writing; 15 state
times       a time in a field is RFC 3339 UTC to the second
title       first(s): s up to its first U+000A, trailing spaces dropped, cut to 120 B on a code point
caps        each display field <= 256 B cut on a code point, its flag bit set, a row <= 2 KiB (§11.14); field 5 is
            indexed whole, up to the body's own cap, and displays its first 256 B
filters     SearchFilters.kinds carries numbers; a reader maps them to field 6's names, and a number it does not
            know matches nothing and is named in coverage
determinism a row and its text are functions of the entry, its copy's path and the context entry the fields row
            names, so a rebuild writes the same bytes (§11.14); this section is record extractor 1, named in each
            index file's header, and any change to it is a new extractor id and a rebuild
trust       §16.10's rule, from the row's writer and tainted bit; §16.11 narrows it in D
```

### 7.2 Title and text by kind

**Program references (CA-115, QD-1516).** Read launches from the run root (section 6.4). The agent card’s `program` is its id as 32 hex digits or the empty string. Only a scheduled run carries `schedule_id`.

Text is the listed values in the listed order, one a line. Numbered enumerations appear by their names in sections 6.2 and 6.4. D's rows show field 15 in their notes.

| Kind | 4 title | 5 text | Logs indexed; notes |
|---|---|---|---|
| `claim` | first(text) | text; each target | V; 13 and 14 by section 7.3 |
| `handoff` | first(text) | text; each target | V; 14 `handed_off` |
| `ask`, `answer`, `note` | first(text) | text; each target | V in personal mode; D |
| `check` | first(text) | text; result; each target | V in personal mode; D |
| `announce` | §16.11 | §16.11 | D: its document is the announcement's, kind `run`, `worker` or `repo` |
| `request` | empty | reason; target as hex | D; 15 `pending`; 14 the repo, if a repo |
| `decision` | empty | note | D; 15 `approved`, `denied` or `cancelled` |
| `erasure_request` | empty | empty | D; 14 repo_id |
| `context` | harness and agent label | model; project; permission mode | R |
| `change` | "change" and project | each commit | R |
| `permission` | permission mode | tool class; decided_by | R |
| `approval` | the action kind's name | the CanonicalAction's string fields in field order; never `summary` or `preview` | R |
| `approval_decision` | decision and channel | approval_id | R |
| `approval_cancel` | "cancel" | approval_id | R |
| `approval_use` | state | approval_id | R |
| `route` | event and kind | target_sidecar_id; target_port; each cidr | R |
| `publish` | event and host | host; audience | R |
| `reach` | kind | each relay; stream_count; byte_count | R |
| `restore` | "restore" | restored_run_id | R |
| `model` | served name | engine; quantization; weights digest | R |
| `cost` | "cost" | each model | R |
| `attestation` | statement | each commit; note | R |
| `membership` | event | member_id; sidecar_id; group_id | R |
| `key` | event | group_id; key_id | R |
| `coverage` | "coverage" | harness; version; each source; each gap | R |
| `read` | "read" | purpose | R |
| `erasure` | "erasure" | erasure_id; reason | R |
| `inventory` | "inventory" | each agent label, harness, model and project | R |
| `disclosure` | act | recipient; purpose | R |
| `support_message` | empty | empty | none: section 7.1 gives it no document, V's and T's being run cards, which fold no support message (section 7.4), and no `ledger_scope` copying it to R (section 6.5) |
| `auto_verdict` | empty | empty | none: section 7.1 gives it no document, V's being run cards, which fold no verdict (section 7.4), and its copy to T is the approval route's (section 6.3) |
| `enclave` | empty | empty | none: section 7.1 gives it no document, V's being run cards, which fold no enclave entry (section 7.4), and no `ledger_scope` copying it to R, which takes only entries bound for T (section 6.5) |
| `program` | empty | empty | none. The sealed version stays in V. Its run card identifies the program from the root session entry. |
| `program_schedule` | empty | empty | none. The sealed version stays in V. Its run card identifies the program from the root session entry. |
| `program_share` | empty | empty | none. The sealed version stays in V. Its run card identifies the program from the root session entry. |
| `thread` | empty | empty | none. The member’s device reads the sealed entries from V to show the current thread. |
| `redaction` | empty | empty | none. The member’s devices read the sealed decisions from V into their redaction lists. |
| `redacted` | empty | empty | none. A reader shows it in the place of the entry it replaces. |

### 7.3 Claim state

Entries never change, and a row is encoded from its own document (§11.14), so a claim's state is folded when read.

```text
field 13    claim: expires
field 14    claim: active or released, its claim_state; handoff: handed_off; run card: the newest claim's own
            claim_state, or handed_off, as of the card's fold, never expired, which a reader computes (section 7.4;
            owner decision 467)
release     record_append(kind: claim, targets: [claim:<id>], expires <= now) writes a claim entry with claim_state 2;
            in team mode it sets that Claim's state to 2, raising the item's version (§16.11)
fold        per claim, its opener's newest entry by seq gives text, targets and expires; closing is a state each
            entry adds, so the fold needs no order across writers: a handoff naming the claim from any writer makes it
            handed_off, else a claim entry with claim_state 2 from any writer makes it released, and neither is undone;
            with neither it is active until its run ends, then released; past expires it reads expired, which is
            computed and never stored
read        a claim hit's fold reads the doc table's rows by field 10 in the partitions this device holds, never evs;
            a device holding only part of them shows the state it can see, and claims stay advisory (MK2:714)
group       §16.10's claims rows carry the folded state, and its active rule reads it
team mode   claims and handoffs live in the run's announcement (§16.11), so no claim entry exists and D's field 15 and
            Claim.state carry state
```

### 7.4 Run cards

§16.10 gives the card's contents, name (`run/` || run_id, under its stream's ref_id), caps and cadence. A card is one per run and stream: the fold of the run's source entries that stream holds, written by the stream's writer in its companion push, so one push carries it and one coverage row counts it, and §16.10's group row joins a run's cards by run_id, started the earliest, last activity the latest, title and fields from the card whose row time is newer (owner decision 459). Its version is the index_epoch its push names times 2^32 plus the stream version of the run's newest source entry in its stream, so every device that folds one stream at one epoch writes one card, and an erasure's CUT lists it through its epoch; a stream version or epoch at or past 2^32 writes no card (`IndexFormatSettings.CardVersionBitCount`). A record log's companion push runs every `CardInterval` (5 min, section 18) while the run moves, with a build at once at the run's first source entry and at the coverage entry that ends it; source entries fold in the order of their seq in their writer's chain, then their entry_id bytes, and a run whose every source entry is erased has no card (owner decision 461). Here is the mapping, so that a rebuild reproduces it:

```text
                 V's card                                     T's card
4 title          the newest context's title, else             empty: T holds no title (§16.10)
                 first(the first prompt its context entries
                 carry)
6 kind           run                                          run
7-11             as section 7.1, from the newest context      the same
12 tools         name:count, by count then name, <= 32        empty
13, 14           personal mode: the newest claim's expires,   empty
                 and its own claim_state or handed_off as of
                 the fold, never expired (section 7.3)
row started      the first entry's time                       the same
row expires      the newest coverage's time while the run is  the same
                 ended, else 0
row time         the run's last event                         the same
5 text, in       harness and version; model; project and      harness and version; model; project;
order, one       branch; every tool name:count; each commit;  each commit; each action kind asked for
a line           up to 256 touched paths, byte order; user    approval:count; each published host; each
                 prompts in order, from its context entries'  route target; each coverage gap code
                 prompts, cut at 2 KiB
                 at most 16 KiB, cut on a code point          at most 16 KiB
sources          context, tool_call, change, transcript,      context, change, approval, publish, route, reach,
                 coverage; in personal mode claim and         coverage (§16.10)
                 handoff (owner decision 467)
```

A vault card reads its prompts from its context entries' `prompts`, which ingest writes in stage 2 entries as they arrive, so no harness's transcript format enters record extractor 1 (owner decision 467). A team card counts the action kinds asked for approval, since `approval_decision` stays outside its sources. An erasure lists the card through its CUT's epoch, and the eraser folds it again without the erased entry (§16.8). A card's `active` reading is §16.10's, with "no Coverage entry" read as section 4.3's "not ended". `search_agents` asks for `kind [claim, handoff, ask, note, run]` (§16.10).

**Turn documents** (DESIGN-COMPUTE.md 39.10; CO-78). A turn document is one per turn of a run and stream, named `turn/` || run_id || the turn's first node id under its stream's ref_id, and built as a card is: by its stream's writer, in the same companion push, at the same cadence and from the same source entries, its version by the card's rule, so a rebuild reproduces it and an erasure folds it again. Its 4 title is the first line of the turn's first prompt, else of the agents' visible text; 6 its kind, `turn`; 7 to 11 as the card's; 12 the turn's linked files, each its kind and path, space-joined and cut at 256 B; and 5 its text, in order, one a line: the person's prompts, steers and follow-ups, the agents' visible text, never reasoning, and each tool call's name with its paths and command, never its result, at most 16 KiB, cut on a code point, the person's words kept first.

## 8. Retention and erasure

**Deleting support messages (QD-1761).** After Delete, offer “Erase my record of it too” separately. Ask again, use the record’s own erasure and show progress. In a Team say the Team keeps its row and an admin can erase it.

§16.8 gives the mechanism, and §11.12 and §11.13 the pushes. This section gives `RetentionPolicy.class`, what each field means, and how an erasure reads.

```text
class         1 capture        transcript, tool_call, hook_event, file_event, blob, model_call, session_entry
              2 action         context, change, permission, the approval family, route, publish, reach, restore,
                               model, cost, attestation, support_message, auto_verdict, enclave,
                               program, program_schedule, program_share, thread, redaction, redacted
              3 coordination   claim, handoff, ask, answer, check, note
              4 announce       announce (§16.11's keep_days 30, from a newer entry or file or the item's expiry)
              5 request        request, decision, erasure_request
              6 accounting     membership, key, coverage, read, erasure, inventory, disclosure, copy
              7 log            retention, log_settings, checkpoint, ledger_scope, redaction_confirm, shown_again: no
                               policy applies, and they last as long as the log, or a tree could no longer be rebuilt
                               (section 10)
              8 bulk           session_blob: a run's large parts, which a policy of their own expires while the
                               nodes that name them stay, a pruned part reading by its size and hash in a rebuild
                               (DESIGN-COMPUTE.md 24.10)
              an unknown kind takes class 2
defaults      T and R: every class keep_days 400, searchable_days 90 (§16.8; R-MCP-8)
              D: §16.11's retention row and settings
              V: keep_days 0 and searchable_days 0 until its owner sets them (§16.8)
keep_days     0 keeps entries until a person erases them; else entries of the class expire that many days after
              their push time (section 5.5), which evs bounds (§11.14's entry row), never time_millis, which a
              writer asserts, so two ingesters' copies of an entry expire together, on the earlier push
searchable    0 is no limit; else §16.10 masks older documents at query time, and they stay readable by id (FS-76);
              at most keep_days, where keep_days is not 0
archive       true: past keep_days an entry is archived, not expired: its key stays, default views and search leave
              it out, and record_query reads it by entry or with archived true; false: it expires
newest        a log's policy for a class is the newest retention entry for it, by section 5.5's newest row, from a
              repo admin of the log at its push's pin (owner-bound: a consented device of its owner)
change        a policy takes effect at the next expiry pass, on existing entries too; it is forward-only for
              entries already erased
expiry        once a UTC day on each log admin's daemon, 0-10 min after it first syncs the work, the first commit
              winning and a NOTHING_TO_ERASE counting as done (§11.12; in D, §16.11's runner): ERASE the expired
              entries, every copy of each (§16.8; below), write one erasure entry per batch with reason 2, a batch of
              more search documents than one erasure lists in halves, an entry that alone is too many left for a later
              pass, and a batch that stopped before anything of it went made again by the next pass alone, under the
              policies of then; then weekly
              an admin BASE re-listing the live set, which removes only entries whose erasure is complete (owner
              decision 461); a BASE removes no class 7 entry, and a reader that held one and sees a BASE remove it,
              or an ERASE name its key, alarms; a preservation hold pauses only §11.13's GC (§21.9)
floor         on T, a keep_days of 1 to 364 or a searchable_days of 1 to 89 is refused, and a reader ignores such an
              entry and alarms (R-MCP-8); 0, keeping entries or leaving them searchable with no limit, meets the floor;
              a shorter life for particular entries is a per-entry erasure, which no policy blocks, class 7 aside
```

```text
ur record retention show [--log l]
ur record retention set --log l --class c --keep d [--searchable d] [--archive]    (a log admin; /dev/tty or an app)
ur record erase --log l --entry id... --reason r                                   (a log admin; /dev/tty or an app)
ur record show-again [--log l] [--device id [--entry id...] [--dry-run]]           (a list without --device; else /dev/tty or
                                                                                   an app, on a device that approves: in V its
                                                                                   owner's, elsewhere a log admin's)
```

**What an erasure leaves.** The header stays: kind, ids, time, source, tainted and the commitment, readable by the log's readers (§16.8). A leaf and any `checkpoint` naming it stay. A commitment whose salt is gone links to nothing (REC:219-223). Expiry adds BASE and GC, after which the entry file is gone as well, and its push statement and leaf remain.

**Redaction.** A reason-5 erasure names the entries a replacement stands for (section 6.4), under the `erasure_id` that replacement carries, so a device that finds the replacement and no erasure makes it. Its source is the person's where a decision of theirs is among those it carries out, else observed. Any other erasure of an entry, and its expiry, names each replacement of it too. One that its eraser had not read stands for nothing all the same, whichever of the two a reader met first: the entry reads erased, and the replacement goes under a reason-5 erasure of its own, as one that another took the place of. A policy holds a replacement to the class and time of the entry it stands for.

**Who erases.** Only `admin` on the log (§11.12): V's owner, T's and R's repo admins, D's admins and runner (§16.11). An author cannot erase a T entry: a member asks an admin, and an `erasure` entry names nothing to a reader or an ingester unless it sits in the own stream of a device that administered the log at its push. An Owner's or Admin's device that administers T by its role alone files its own `RepoAdmin{add}` before the first erasure a person confirms there, as a vault owner's other device does in V, whether or not it keeps T by then, so the network's log says which device erases before anything goes; an expiry files none. That row, like the one of the `RepoCreate`, counts only while its device writes config heads and is consented (§8.8), so a person whose role ended erases, deletes and reads nothing there by it. An erasure names entries in one log, and §11.12's closure covers an entry's own representations, never its twin or `copy` in another log, so taking a run's facts out of V and T is an erasure in each. `ur record erase` runs §16.8's erasure and writes the `erasure` entry, reason 1 or 3, source `approver`. Erasure cannot be undone, so, like `ur directory erase` (§16.11) and a history drop (D-MCP-32), a person does it: the command lists what it will destroy, saying for a context entry that the run's other entry documents written before the erasure keep the agent label and session ids it gave them, so a person who wants those gone erases the run's other indexed entries too (owner decision 460), and signs only once confirmed on /dev/tty or in an app's UI (§5.8), no MCP tool reaches it, and a command with a harness process as its ancestor is refused, so a prompt-injected agent's shell cannot run it. It refuses a class 7 entry, which lasts as long as the log. A `ur record retention set` that shortens a class's life takes the same refusal, since its next expiry pass erases those entries with no further act. Only expiry, under a policy a person signed, erases with no person at the keys.

**Show them again** (owner decisions 1125 and 1689). An unchecked erasure hides a text and destroys nothing (section 5.5's hidden row). The person answers it in one of two ways, with none chosen ahead. "Keep them erased" is the ordinary erasure above. "Show them again" writes a `shown_again` entry (section 6.4) into the log, source `approver`, naming the removed device and the texts of its that come back. Only a person's act makes one, confirmed on /dev/tty or in an app's UI: no MCP tool reaches it, no schedule, program or agent writes one, and a command with a harness process as its ancestor is refused, as an erasure's is. A reader takes it only where all of this holds, and passes over any other: the writer's right is judged and not only vouched for; it stands in the writer's own stream, since a deposit is no person's word; it names no agent and no action; the writer was at its push's pin a device that answers approvals, so untagged and neither read_only nor ephemeral nor an enclave, and one of V's owner, or in another log its admin; and the writer wasn't removed as lost or stolen since. One in a merged vault's history has no effect, since a merge carries no hidden text: it refuses before it writes, or, where a device gives its whole store over, says how many entries stay behind and leaves the text in the source, hidden there with both answers, and with it a waiting deposit that such an erasure names. A text shown again goes over shown, and one kept erased goes over erased. It undoes no erasure that counts, brings back nothing whose key is gone, and holds for that one eraser: whatever else that device's key signs over the same texts, at whatever pin, hides them no more, while a second removed device's erasure asks again. There is no entry that takes it back: a person who wants the texts gone after all erases them. Search, a page, an export, a fork and an agent's read all take the state from the reader, so a text that is back is back in each.

**Every copy.** An entry's copies are representations of it, so an erasure reaches them all (owner decision 61; REC:221). The eraser reads every stream and deposit ref of the log to its head first, then names in one ERASE each copy's `(key_slot_id, key_index)` (section 5.4's `twice`) and any unconsumed deposit's slot holding the entry, which §11.12's closure row asks for. That slot's key opens a whole batch, so the eraser first ingests the deposit, step 6 refusing the erased entry, and its CONSUME deletes the slot; an ERASE names the slot itself only where ingest cannot run, such as at the storage limit, and the batch's other entries then read as a gap. An ingester's push can still race that read, so ingest refuses an erased entry (section 5.4's step 6), and a log admin's daemon that later reads a live copy of an entry an erasure names ERASEs that copy's row under the same `erasure_id`, at its next sync, with no time limit. So it does where the erasure found no copy at all, the entry still on its way from its device: it made no ERASE then, and its erasure entry names the entry. A reader that holds the ERASE treats every copy as erased, whichever row it named. Where search indexes the entry each copy is its own document (section 7.1), so the erasure's CUT lists each.

**Run cards and packets.** An erased entry leaves its run card when the erasure folds the card again, after its CUT (§16.8). A packet can no longer open it (§16.8's `disclosure` row), though a packet already sent stays out of reach, as every copy does.

**A person's own erasure.** `ur record erase --run=<id> [--session] [--helpers] [--context | --blobs-only]` and the page of every app name a run, a session or an entry, count what goes and say what stays before the yes (DESIGN-COMPUTE.md §24.10; DESIGN.md owner decision 1614). An entry of somebody else's in the Team's record is erased as moderation, one's own as the person's. What came of it is read from the record.

## 9. Exports

Exports run on a reader's device, from what it decrypts. No server takes part, and no server route, webhook or queue carries an entry (the directive). §7.11's SIEM webhooks carry only api's `network_admin_event`, which is a different log.

```text
ur record export --log l [--since t] [--until t] [--run id] [--kind k,...] [--bodies] [--format jsonl|ocsf|otel]
                 [--out path] [--follow]
```

```text
who         a reader of the log, a person's command; no MCP tool exports, and §16.5's catalog is unchanged
confirm     --bodies, --format ocsf and --format otel, which carry body data, and --follow, a job that outlives the
            command, only for a command confirmed on /dev/tty or in an app's UI (§5.8); such a command with a harness
            process as its ancestor first taints each such run, as §16.10's cli rule does; a plain jsonl export holds
            header fields alone, no text, so it needs neither
receipt     a reader that is not a writer of an owner-bound log deposits read receipts first, purpose 3, under
            D-MCP-18's budget; a receipt that cannot land stops the export
record      write-ahead, before the first line is written: a writer of the log commits a disclosure entry with act 3
            (section 11), naming the range, kinds, run, format and whether bodies leave, and a reader that deposits
            more than receipts deposits one and holds evs's 200, so other readers see who exported what; a receipt-only
            reader files none, since ingest takes only read from it (section 5.4's step 5), and its purpose 3
            receipts stand as the record, which the author reads; a reader that can do neither cannot export; if
            the record cannot land the export is refused
target      a file or stdout, never a network address: a customer's own forwarder ships it, so the export adds no
            egress path for an agent to reach
follow      a local job in the daemon, confirmed once, resumed from a cursor in the record component's state; a line
            per entry as it verifies; the job ends with the sidecar's read of the log
cost        reads debit the transfer balance as any read does (owner decision 10): on Community only what a relay
            carries between the reader and the store's holder, never a read of a local store itself (owner
            decision 816)
copies      an exported line is a copy beyond recall (§11.12's residual); a later erasure does not reach it
```

**Canonical lines.** `jsonl` is the format every other format maps from. A line is one JSON object: keys sorted, no insignificant whitespace, ids in lowercase hex, `header`, `salt` and `body` in standard base64, times in RFC 3339 UTC with milliseconds.

```json
{"action":"","agent":"7c1e...","agent_label":"limiter-fix","agent_source":1,"body":"CgV...","content":[{"commitment":"a590...","object":"4b7e...","repo":"e3f1..."}],"entry":"9a0c...","fields":{"path_count":3},"grant":"","header":"Cgh...","kind":"change","kind_no":17,"leaf":"1b80...","log":"aaaa...","policy_version":412,"prev":"124c...","run":"4b7e...","salt":"ERE...","seq":12,"source":1,"state":"live","tainted":false,"time":"2026-11-05T07:12:09.123Z","v":1,"writer":"d0c4..."}
```

`header`, `salt` and `body` verify a line given its writer's public key, which no line carries: a verifier takes it from the team, as a packet's `DisclosedKey` states it. `salt`, `body`, `fields` and `agent_label`, which comes from a `context` body, appear only with `--bodies`, so a plain line holds what the header holds. `fields` is the body by proto field name, a convenience: repeated fields as arrays, bytes as lowercase hex, enumerations as numbers, unknown fields left out and kept in `body`; a reach receipt's adds `relays_known`, a boolean that is false where no relay is known (§16.8's Relays in receipts), which `ocsf` and `otel` carry too. A line with bodies whose entry is above version 1 carries `entry_version`, the answer an `Opening`'s `version` gives (owner decision 466): `body` is then what that version seals, the `AgentSignedBody` holding the kind's message at 2 or 3 (section 5.3; owner decision 815's follow-up 17), and a line without the key is version 1. An erased or expired entry is §11.12's stub: `state`, `token_path` and `entry_hash`, plus the header fields while the header is held.

**`ur evs export`** of a log keeps §11.12's plain-git form and counts as `ur record export --bodies`: on every log, V, D, T and R alike, the `who`, `confirm`, `receipt`, `record` and `copies` rows above bind it, its `disclosure` entry saying format 4 and bodies true. This document fixes only the blob: each entry's file holds its canonical line with bodies, so a clone reads without a sidecar (R-RECORD-12). An erased entry's file holds the stub. Slot rows are never exported.

**`ocsf`** is for SIEMs: OCSF 1.3.0, one event a line, pinned again at M6's entry. Every event sets `metadata.uid` to the entry id, `metadata.version` to `1.3.0`, `metadata.product` to name `sidecar` and vendor `URnetwork`, `time`, `severity_id` 1 (3 for `admission_alarm`, the recovery alarms and a `coverage` with gaps), `cloud.provider` `urnetwork`, `osint` empty, and `type_uid` as class_uid × 100 + activity_id. `actor.user.uid` is the member or sponsor, `actor.session.uid` the run, and `src_endpoint.uid` the writer's `sidecar_id`. `unmapped` carries `kind`, `source`, `tainted`, `action`, `leaf` and, of the body's `fields`, its numbers, booleans, ids, hashes and identifier strings, never prose, captured bytes, `canonical_action`, `relays` or `cidrs`, and `otel`'s `sidecar.*` attributes are the same set, so neither `ocsf` nor `otel` carries an IP address the record holds (I-13); an identifier can still spell one, as a branch name can (§16.11's residual). A `jsonl` export with `--bodies` does carry them, in `fields` and `body`, because `reach`, `route` and `approval` bodies hold relays', routes' and actions' addresses, captured bytes can hold any text, and `body` must verify, and its confirmation says so.

| Kind | OCSF class (category) | activity_id |
|---|---|---|
| `membership` | Account Change 3001 (3): `user.uid` the subject | `member_added` 1 Create; `member_removed` 6 Delete; others 99 |
| `route`, `publish` | Network Activity 4001 (4): `action_id` 1, `dst_endpoint.uid` the target or host | opened 1 Open, or 7 Listen for `publish`; closed 2 Close |
| `reach` | Network Activity 4001 (4): `action_id` 1, `dst_endpoint.uid` the peer | 6 Traffic |
| every other kind | API Activity 6003 (6): `api.operation` `sidecar.<kind>`, `api.service.name` the log | 1 Create; 3 Update for `coverage`, `retention` and a stage 2 `context`; 4 Delete for `erasure`; 2 Read for `read` and `disclosure` |

**`otel`** is for telemetry stacks: OTLP JSON log records under the GenAI semantic conventions. On 2026-11-06 opentelemetry.io says those moved to their own repository, and REC:234 found them still "Development", so names are pinned again at M6's entry. `context` and `model_call` map `model` to `gen_ai.request.model`, `input_tokens` and `output_tokens` to `gen_ai.usage.input_tokens` and `gen_ai.usage.output_tokens`, `provider` to `gen_ai.provider.name`, `run_id` to `gen_ai.conversation.id`, `agent_label` to `gen_ai.agent.name` and `agent_id` to `gen_ai.agent.id`. `tool_call` adds `gen_ai.tool.name` and `gen_ai.tool.call.id`. Other kinds go out as plain log records with `sidecar.*` attributes.

**Not in v1:** in-toto statements, SCITT and COSE envelopes (MK2:799). REC:243 and the IETF's AUDIT BoF of 2026-11-17 make the format a moving target, so M6's entry review picks one against whatever the BoF yields, as a further `--format`. Nothing here blocks it: an envelope wraps the leaf and the packet's proofs.

## 10. The verifiable log

From M6, a log's admin may turn on a tamper-evident log over T or an R log (R-RECORD-9; §16.18). V and D take none. It is an RFC 9162 Merkle tree over §16.8's leaves, held in the log's own `checkpoint` entries and summarized by C2SP checkpoints that witnesses countersign, a checkpointer's own HTTPS call to each being no URnetwork carrier (D-ARCH-2; owner decision 214). No URnetwork server takes part, and nothing here adds a server-visible value.

### 10.1 The tree

```text
leaf        §16.8's SHA-256(0x00 || Signed.body); node SHA-256(0x01 || left || right); root RFC 9162's MTH
batch       the unit of growth: one checkpoint entry appends one batch of leaves, then signs the new tree
frontier    the rows (ref_id, version, C_v) of each stream that moved: the batch takes every push after the last
            batch's version of that stream, through this one
order       batch by batch; in a batch, streams by ref_id bytes; in a stream, §16.8's order: (evs push version,
            position in the push), position by (writer, seq) (section 5.3); a leaf already in the tree is skipped, so a
            second ingester's copy adds nothing, and a fork's two leaves both stay, as evidence
covers      every entry of the log, every kind, checkpoint entries included: batch k's own entry falls in batch k + 1
index       a leaf's position in the tree; a derived number that no header or envelope carries
```

A push version counts one ref, and a log has a stream per writer and per ingester, so no order by push version alone is append-only across streams: a new stream's version 1 would sort before an older stream's version 100. §16.8's `order` row therefore orders within one stream by (evs push version, position in the push), each push's entries by (writer, seq), and across a log's streams by the batch order above, with no log-wide sequence and no format change (Q-RECORD-1; QD-203). It reduces to the stream's own order on a log with one stream, so the verifiable log and packets, which need a checkpoint (section 11), run on logs with many streams too, which is most T logs: a second ingester, or a `retention`, `log_settings`, `erasure` or `disclosure` entry from a second admin device, adds a stream.

The tree needs no separate store. A `checkpoint` body lists its batch's leaves, so a reader rebuilds the tree from `checkpoint` entries alone, and a leaf outlives its entry's expiry. This is why class 7 never expires (section 8).

```proto
message LogSettingsBody {                   // log_settings
  string origin = 1;                        // ur.io/app/log/<log_id hex>: a name, never dialed
  bytes checkpointer_sidecar_id = 2;        // a device with rw on the log: an admin's device or indexer
  bytes note_public_key = 3;                // its log key's Ed25519 half, 32 B
  bytes note_mldsa_public_key = 7;          // its ML-DSA-44 half, 1,312 B (owner decision 821)
  uint32 interval_seconds = 4;              // 3,600 by default; 300 to 86,400; 0 turns the log off
  repeated LogWitness witnesses = 5;        // <= 8, each called by section 10.2's witness step
  uint64 from_batch = 6;                    // the first batch this entry governs
}
message LogWitness {
  string name = 1;                          // its cosigner name
  string url = 2;                           // its submission prefix, https only (c2sp.org/tlog-witness)
  string vkey = 3;                          // its verifier key
}
message LogCheckpointBody {                 // checkpoint
  uint64 batch = 1;                         // from 1, +1 each
  uint64 first_index = 2;                   // the tree index of this batch's first leaf
  repeated LogFrontier frontier = 3;        // sorted by ref_id
  bytes leaves = 4;                         // this batch's leaves, 32 B each, in order
  bytes note = 5;                           // the signed checkpoint, by the log key alone (step 5 below)
  repeated LogCosigned cosigned = 6;        // the cosignature lines got since the last entry
}
message LogFrontier { bytes ref_id = 1; uint64 version = 2; bytes chain = 3; }  // chain is C_v (§11.8)
message LogCosigned {
  uint64 batch = 1;                         // the batch whose note these lines cosign
  bytes lines = 2;                          // each witness's signature lines, as it returned them
}
```

### 10.2 Checkpoints

```text
note        c2sp.org/tlog-checkpoint: origin, tree size in decimal, root in standard base64, no extension lines
log key     two signature lines on each note, both of which a verifier needs (owner decision 821): an Ed25519 log
            signature (c2sp.org/signed-note, type 0x01), key name the origin, key id
            SHA-256(origin || 0x0A || 0x01 || public key)[:4], and the log's own ML-DSA-44 cosignature
            (c2sp.org/tlog-cosignature, type 0x06) by the key's second half, its id made the same way under 0x06; a key of its own, never the identity key, which signs
            only §6.9's Signed; drawn on the checkpointer, kept in the record component's state, testHookSecret at its
            creation, in no slot, export or packet
who         for batch k the checkpointer the governing log_settings names: of the entries from a repo admin at its
            push's pin with from_batch at or below k, the highest from_batch, then section 5.5's newest row; readers
            ignore a batch from any other signer and alarm; in the governing chain, a second entry for one batch
            with the same note is a copy, and with another note a fork, which alarms
when        every interval_seconds while entries other than checkpoint entries wait; at once when 32,768 leaves wait,
            a batch ending at a push boundary; and, with witnesses, at least every 24 h, taking whatever waits, the
            last checkpoint entry at least, so their times stay fresh
steps
  1 read    each stream to its head, verifying as section 5.5, however many the log holds (section 10.1); stop if this
            device does not govern the next batch
  2 batch   the frontier, then the leaves in order
  3 sign    the root over all leaves, then the note
  4 journal the signed checkpoint entry holding the note, by section 5.3's journal, before anything leaves the device
  5 entry   that entry's push commits, before any witness sees the note, so every note a witness can hold is in the
            log, where a successor replays it
  6 witness after reading log_settings again, the checkpointer's own HTTPS call, which is no URnetwork carrier
            (D-ARCH-2; owner decision 214): to each witness, POST add-checkpoint with `old <its last size>` and a
            consistency proof (c2sp.org/tlog-witness), at most 60 s in all; a 409 names
            its size and the proof is rebuilt once; a 403 says it does not trust this key (successor, below); a
            witness still failing is left out of this note, and alarms past three misses
  7 file    the lines got wait in the record component's state and ride the next checkpoint entry's cosigned, so a
            note's cosignatures sit in a later entry than the note; the journal's row then goes
cosign      each witness's lines as it returns them; verifiers take Ed25519 (type 0x04) and ML-DSA-44 (0x06, the type
            c2sp.org/tlog-checkpoint recommends); M6's entry picks the ML-DSA code under §4's dependency rules
resume      after a crash, step 5 re-sends the journaled entry with its bytes unchanged (section 5.3's retry), and an
            entry already in this stream counts as sent, so a crash files no second entry for a batch; step 6 then
            re-sends the filed note, as it does for a daemon that stopped while its witnesses were asked, which counts
            none of them as missed; a witness already there answers 200 with old equal to size; a log never signs two
            roots at one size (c2sp.org/tlog-checkpoint), so step 3 never re-runs for a journaled batch
successor   when a checkpointer is gone, a log admin names another with a new log_settings: its own log key, from_batch
            the first batch the admin has not read; the successor replays every batch first, and since every note a
            witness holds is in the log (step 5), its tree extends each of them and a consistency proof from any
            witness's size can be built from the leaves; a note journaled and never pushed reached no one, and goes
            with the old device; a witness verifies only keys it trusts for the origin and answers 403 to another
            (c2sp.org/tlog-witness), so a new key waits on each witness's operator, who adds it beside or instead of the
            old: until then that witness stays out of each note, ur record log status names it, and the log's notes
            are the team's own statement there
old signer  a checkpointer that returns stops at step 1; one racing a new log_settings stops at step 6's read; a note
            that passes that read and reaches a witness is a void note the witness now holds: readers ignore its entry
            and the witness answers the successor 409 or 422, which alarms until its operator resets that origin
monitor     every reader of the log, at each sync: batch is the last + 1; first_index the tree's size; the signer is
            the governing checkpointer; the note's size and root match the leaves; its signature verifies; each
            cosigned row's lines verify under a witness the governing settings name; versions only rise; and, for the
            entries it still holds, its own derivation gives the same leaves in the same places; a leaf no held entry
            backs is no miss, since an entry file goes at expiry: it reads expired once a committed BASE removed a
            path at or below its batch's frontier for that stream, else lost; a miss alarms, naming the batch; an
            entry at or below a frontier's version of its stream and not in the tree alarms too, a position and never a
            time, since an ingested entry's time_millis can long precede its push
lost        after a site loss, checkpoint entries re-seed verbatim (D-MCP-10), and a leaf with no entry and no such
            BASE shows as lost. A reader that took the loss (section 5.5's cut row) verifies the log from its first
            batch again: a frontier row past the cut is held to what is left of its stream, and what the loss took of a
            batch is no miss. Where the loss took the newest batches themselves, their log key signs no other tree at a
            size it signed, since a witness may hold those notes: the checkpointer stops, and ur record log on goes on
            from the last batch left with a new log key, as a successor's
```

**What a witness learns.** The origin, the tree size and its times, so how many entries a log holds and when it grew (REC:241). It reads no entry. A customer or auditor runs it: the public witness network was not in production when REC read it (REC:203). Without a witness a checkpoint is the team's own statement, and a verifier should say so.

**What it stops.** A server cannot forge or reorder a leaf, which §16.8's signatures and chains already stop. The tree adds that a team cannot quietly rewrite its own past after a witness has cosigned it: a different root at an old size has no consistency proof. It does not show that every action was written (section 4.6), and an admin can always refuse to write.

Limits: a Team of 2,000 members adds about 12 MiB of leaves a working day to T, by inference (section 13).

```text
ur record log on --log l [--interval d] [--witness name,url,vkey]...     a log admin; /dev/tty or an app
ur record log off --log l                                                a log admin; /dev/tty or an app
ur record log checkpoint [--log l]                                       a log admin
ur record log status [--log l]
on          takes a log of one stream or many (section 10.1); each --witness is one LogWitness, its url an https
            submission prefix, and a log_settings names at most 8 (section 10.1's LogSettingsBody)
```

## 11. Disclosure

A disclosure is a person giving someone outside the log proof of some entries (R-RECORD-8, R-RECORD-9). §16.8 fixes its base: `body_commitment` opens with (salt, body), which only key holders have until erasure, and a packet carries both. Erasure makes later disclosure impossible, by design. Packets arrive with the verifiable log, at M6.

```proto
message DisclosurePacket {                  // one file; the verifier needs no other
  uint32 version = 1;                       // 1
  bytes log_id = 2; string origin = 3; int64 created_millis = 4;
  repeated DisclosedEntry entries = 5;      // <= 1,024
  repeated bytes checkpoints = 6;           // signed notes, each with the lines of its cosigned rows appended
  repeated DisclosedKey keys = 7;
  string purpose = 8;                       // <= 512 B, as the person typed it
}
message DisclosedEntry {
  Opening opening = 1;                      // section 6.4; salt and body empty for a header alone
  uint64 leaf_index = 2; uint32 checkpoint = 3;  // checkpoint: an index into checkpoints
  repeated bytes inclusion_path = 4;        // RFC 9162 §2.1.3, <= 63 hashes
  repeated Opening content = 5;             // the author's openings of its ContentRefs, if given
}
message DisclosedKey {
  bytes key_id = 1; bytes sidecar_id = 2; uint32 alg = 3; bytes public_key = 4;
  string label = 5;                         // the person or device, as the team states it
}
message DisclosureBody {                    // disclosure: the log's own record of the act
  uint32 act = 1;                           // 1 packet, 2 opening, 3 export, 4 file: the person shared or
                                            // exported a file (DESIGN-COMPUTE.md 39.19)
  bytes packet_sha256 = 2;                  // acts 1, 2: the file's SHA-256
  repeated bytes entry_ids = 3;             // acts 1, 2: <= 1,024
  string recipient = 4;                     // <= 128 B (prose), as typed
  string purpose = 5;                       // <= 512 B (prose)
  int64 since_millis = 6; int64 until_millis = 7;  // act 3: the range, 0 where none was given
  uint32 format = 8;                        // act 3: 1 jsonl, 2 ocsf, 3 otel, 4 git (ur evs export)
  bool bodies = 9;                          // act 3: bodies left the log
  repeated uint32 kinds = 10;               // act 3: --kind's list, empty for all
  bytes run_id = 11;                        // act 3: --run, else empty
  uint32 destination = 12;                  // act 4: 1 a share sheet, 2 a file or folder on this device,
                                            // 3 a download
  string target = 13;                       // act 4: what the platform reports, such as Mail or AirDrop, or
                                            // the folder's name, <= 64 B; never the content
  FileLink file = 14;                       // act 4: the file, with its version and hash
}
```

```text
ur record disclose --log l (--entry id... | --approval id | --run id) [--profile p] [--recipient r] [--purpose t]
                   [--content file]... [--dry-run] --out file
ur record open --entry id... [--recipient r] [--purpose t] --out file      the author's vault openings, one file
ur record verify <packet> --log-key vkey... [--witness vkey]... [--quorum n] [--ssh-key allowed_signers] [--format f]
```

```text
who         a person, on /dev/tty or in an app's UI, on a device that reads the log; no MCP tool; a command with a harness
            process as its ancestor is refused, so a prompt-injected agent's shell cannot build one
profiles    approval: approval, approval_decision and approval_use opened, and the run's coverage entry's header
            decision: approval_decision opened, approval as a header alone: a person decided on a hash, and no more
            run: context and coverage opened, each change opened, approval family as approval
            entries: exactly the ids named, opened
show        the confirmation and --dry-run list every field the packet opens; approval opens ApprovalRequest whole,
            summary and preview included, since request_sha256 and payload_sha256 hash them (§16.8), so a person who
            will not show them sends the decision profile
checkpoint  a packet needs a checkpoint covering each entry; disclose asks for one and waits, or says when it will come,
            and refuses on a log whose verifiable log is off
content     a T entry's ContentRef opens only with an Opening from the author: ur record open, on the author's consented
            device, writes a DisclosureOpenings file, which ur record disclose --content reads, and its own disclosure
            entry in the vault, act 2, whose packet_sha256 is that file's SHA-256; admins cannot make one (§8.5)
openings    DisclosureOpenings {version, log_id, repeated Opening openings, repeated DisclosedKey keys, purpose}, a
            message of its own, so no reader can take the file for a DisclosurePacket (owner decision 456); it joins
            record.proto at M6's entry review, with Open writing it, Disclose reading it and a section 20 vector, so
            this section writes no fence for it until record.proto declares it
record      write-ahead, by section 9's record row, before the file is written: a writer of the log commits the
            disclosure entry, with act 1 or 2; a reader that deposits more than receipts deposits one and holds evs's
            200; a receipt-only reader files none, since ingest takes only read from it, and deposits read receipts,
            purpose 4, which stand as the record; an act that cannot land is refused
erased      an erased entry goes as a header alone, showing it existed and is gone
no keys     a packet holds salts and bodies of what it opens, never an entry key, slot row or log key
```

**Verifying** needs no daemon, network or keychain, and `ur record verify` is the open offline verifier (MK2:796). The client pins each log key from the team and each witness key from its operator. All pins come from the command line. The packet supplies none. Exit 0 means every check passed, 1 that one failed, 2 that the file cannot be read. Of an opened reach receipt it prints the relays its endpoint proved, a mail receipt's, and otherwise "no relay is known" (§16.8's Relays in receipts).

For each generation of the log key, give two consecutive `--log-key` values, Ed25519 (0x01) and ML-DSA-44 (0x06) in either order. Use the pair the team supplied for that generation. The caller pins which halves belong together by placing them side by side. A shared origin alone cannot establish that association.

After a rotation, `--log-key` repeats for the successor's pair. A packet whose notes span a rotation verifies under both keys and fails under one. For example, in `--log-key old-ed --log-key old-ml --log-key new-ml --log-key new-ed`, the first two values pin the old log key and the last two pin its successor. Each note needs both signatures from a single pair.

Each witness must have a name distinct from the log origin and a public key distinct from every pinned log half. Each witness name and each public key count only once per note.

```text
1 note       each checkpoint parses and both log signatures verify under one pinned --log-key pair.
             At least --quorum cosignatures by --witness keys verify, every --witness given by default.
             Each cosignature's time is reported.
2 inclusion  leaf(opening.header) reaches the note's root at its size by the path (RFC 9162 §2.1.3.2)
3 header     VerifySigned(record-entry) under a key in keys; log_id equals the packet's
4 body       where opened, body_commitment recomputes, and body parses as its Opening's version says: the kind's
             message at 1 or absent, the AgentSignedBody holding it at 2 or 3, never by how the bytes parse (owner
             decision 466)
5 content    each content Opening's own header verifies, and its entry_id and body_commitment equal a ContentRef's
6 approval   approval_decision: VerifySigned(approval, SIGNED_APPROVAL_DECISION) under a key in keys; beside its
             approval entry, request_sha256 is SHA-256 of that body and payload_sha256 SHA-256 of its canonical_action
7 ssh        with --ssh-key: each sshsig verifies under its namespace over section 5.1's bytes, the approval's or the
             attestation's
8 report     for each entry what passed, each key's label marked team-stated unless step 7 passed for it
```

| A packet shows | It does not show |
|---|---|
| The entry was in the team's log before the witnesses' times | That the log holds every action (section 4.6) |
| Its writer sidecar's key signed the header | That the writer told the truth, where `source` is `hook` or `agent` |
| A body, by commitment | Anything else in that run, or anything erased |
| A key approved one exact CanonicalAction, by channel | That the key is a named person, unless the verifier holds that person's SSH key: a device or presence key's owner is the team's statement, since the config repo stays sealed |
| No code: a packet opens only what it names, and no T body holds file contents | That no sensitive text was opened: an `approval` opens its CanonicalAction, `summary` and `preview`, shown to the person before sending |

**Scope of "approved".** §16.8's approvals bind O actions. A merge or a commit is no O action, so no `approval` entry names one, and copy must not claim more than this table: P5:728's proof for a client is an `attestation`, below, and its copy says what one is (owner decision 453).

**Attestations** (Q-RECORD-7; owner decision 453). An `attestation` entry, filed by `ur record attest` on /dev/tty or in an app's UI, is a person's signed statement, reviewed, tested or approved, about named commits, with an SSHSIG where the member holds a key (section 5.1's attestation sshsig). It sits outside the I-8 gate and is never called an approval: it shows who said so, not that a review happened, and it binds no merge. The person's yes on /dev/tty also makes their vault where they have none, as `ur install`'s does (DESIGN.md §11.12): the terminal says so above the question, only a statement the record took asks for it, so a refused caller makes none, and where it cannot be made the statement waits in the device's spool and the command says why. A packet opens it as it opens any entry it names.

```proto
message AttestationBody {                   // attestation (M6), by a person's device
  uint32 statement = 1;                     // 1 reviewed, 2 tested, 3 approved
  repeated string commits = 2;              // <= 64 git oids
  bytes repo_id = 3; string note = 4;       // note <= 512 B (prose)
  bytes sshsig = 5;                         // section 5.1's attestation sshsig
}
```

**Client partitions.** A per-client ledger with its own keys is an R log (section 6.5). A packet from it reveals no other client's tree. Field-by-field disclosure is not offered (section 17).

## 12. Model receipts

**Plan exits (QD-1737, QD-1740, QD-1775, QD-1947).** A plan call records route `plan`. Direct and plan calls keep their chosen exit on the receipt. A local call and a hook leave it empty. DESIGN-COMPUTE.md 6.8 defines the extension fields 11 through 17, including `tier` at 16 and `seller_choice` at 17. A reader of an older receipt treats the absent exit as unknown.

D-CTX-5 keeps per-request signing out of scope, because it needs an HTTP proxy that PLAN.md lacks, and this document adds no proxy. So a model receipt is not a signature on each request. It is three records that need no proxy, joined by run, grant and time, so product copy says per grant and 5-minute window, with calls recorded per request from the harness at `hook` strength (Q-RECORD-5; QD-581):

```text
manifest    a model entry: what a model host states it serves on a port, each field labeled by evidence
receipt     that host's reach entry for a forward to that port, per (grant, peer) per 5 min (§16.8), whose header content
            names the manifest in force: the provider, which enforces the grant, signs it (§16.8; §17.9)
call        a model_call entry per call the harness reports (§16.18), in the author's vault (I-20), source hook
```

```proto
message ModelManifest {                     // model (M6), by the model host's daemon
  uint32 port = 1;                          // the local port: a forward's target_port
  ModelField served_name = 2;               // the name clients ask for
  ModelField engine = 3;                    // vllm, sglang, ollama, llama.cpp or other
  ModelField engine_version = 4;
  ModelField quantization = 5;
  ModelField weights_digest = 6;            // the lowercase hex digest below
  uint64 weights_bytes = 7;
}
message ModelField {
  string value = 1;                         // an identifier <= 128 B
  uint32 evidence = 2;                      // below
}
message ModelCallBody {                     // model_call (M6)
  string model = 1; string provider = 2; string request_id = 3;  // each <= 128 B, as the harness reports them
  uint64 input_tokens = 4; uint64 output_tokens = 5;
  uint64 cache_read_tokens = 6; uint64 cache_write_tokens = 7;
  uint64 reported_micro_usd = 8;            // the harness's own amount, else 0
  int64 started_millis = 9; uint32 duration_millis = 10;
  // Fields 11 through 17 are in DESIGN-COMPUTE.md 6.8.
  string exit = 18;                         // device, auto, auto:<country>, exit:<name> or enclave:<name>
}
```

```text
evidence    1 declared   a person typed it (ur record model set, confirmed on /dev/tty or in an app's UI): an
                         operator's statement
            2 reported   the engine said so over loopback on the host, by its model listing; adapters fixed at M6's entry
            3 measured   the host's daemon hashed the files a person named, section 5.1's weights_digest; it shows the
                         bytes on disk at hashing, not what the engine loaded
            4 attested   reserved for hardware attestation; a v1 writer never sets it, and software evidence is never
                         presented as it (D-RECORD-11)
change      the daemon reads the listing at most once a window while the grant has flows, and rehashes a named file when
            its size or mtime changes; a change writes a new model entry, and later receipts name it; a port that
            needs a credential is not probed, its reported fields staying empty (I-7)
join        a reader joins a run to a manifest by the run's sidecar in peers, the grant and the window; this is an
            inference, since no byte ties one request to one window, and it is labeled so
hosted      a hosted model has no manifest: the record stops at harness and model name (P5:766)
```

```text
ur record model set --port p [--engine e] [--engine-version v] [--quantization q] [--weights path]...
                     (a person; /dev/tty or an app)
ur record model show [--port p]
```

A port serving many models (Ollama) has one manifest naming none of them singly, so D-CTX-5's per-model grant holds only where each model has its own port, and the manifest says what the host states. Weight digests stay in the host's author's log and T (section 6.3), and reach no server.

DESIGN-COMPUTE.md amends this section; section 21 holds its additions.

## 13. Cost

"Cost" is two things: what a run cost its owner (§1.7 leaves this here), and what the record costs to keep.

### 13.1 Run cost

```proto
message RunCostBody {                       // cost (M6): written with each coverage entry, which supersedes as it does
  repeated ModelUsage usage = 1;            // <= 16, by model
  uint64 metered_bytes = 2;                 // the sum of the run's tool results' metered_bytes (§16.6)
}
message ModelUsage {
  string model = 1;
  uint64 input_tokens = 2; uint64 output_tokens = 3;
  uint64 cache_read_tokens = 4; uint64 cache_write_tokens = 5;
  uint64 calls = 6;
  uint64 reported_micro_usd = 7;            // the sum of what the harness reported, else 0
  bool complete = 8;                        // false where coverage has a gap that may hide calls
}
```

```text
sources     model_call entries, from Codex's PostModelRequest and harness OpenTelemetry (§16.18); a run with neither has
            no cost entry and coverage says so; source hook throughout
amounts     only what a harness reports: no price table ships, since a price the sidecar computed would be a claim it
            cannot back; a self-hosted model reports none, and tokens stand
not a bill  §20 owns billing; a cost entry is a harness's report
T           per-run totals (tokens by model and reported amounts) go to T by default, never a model_call, which I-20
            keeps in the vault, so P5:845's per-client cost and MK2:688's cost in the ledger hold (section 6.3); a Team
            turns that off with ServiceSettings.record_cost (§7.9's field 8), signed by an Owner or Admin, and every
            member's ur status names the setting; every Team's admins then hold a per-person cost series from the
            first run; counsel reviews alongside (Q-RECORD-6; owner decision 302; owner decision 1196)
```

```text
ur record cost [--log l] [--since t] [--until t] [--by project|client|model|month] [--map file] [--format text|csv|jsonl]
```

`ur record cost` reads one log, the vault by default, and sums, per run, only the newest `cost` entry by seq in its writer's chain, since a re-opened run writes a newer entry of whole-run totals and a seq counts one (log, writer) chain. `--map` is a local file of `project,client` lines, which gives P5:845's per-client view with nothing new in any log: under `--by project` a mapped project shows as its client, and `--by client` needs a map naming a project's client, refused before the daemon is asked without one, a project the map names no client for showing as `(no client)` (DESIGN.md §7.9's Settings fields, whose `ur admin settings` sets `record_cost`; owner decision 657). There is no `--by member` and no ranking of people (MK2:774). A group holding fewer than 5 members folds into `other` (owner decision 302), a minimum group size that REC:259 says may narrow works-council exposure and that needs legal review. Admins hold the entries regardless, so this shapes the tool and is no privacy control.

### 13.2 What the record costs

On compute plans and Team record bytes are hosted storage, charged by the hour (DESIGN-COMPUTE.md 48.11), and reads count toward the transfer balance (§20.6; §16.7); on Community and on Pro without a compute plan, whose logs live on the network's own devices or its indexer enclave's persistent volume (section 4.1; owner decision 816), they count toward no quota, filling the store's holder's disk or volume under any cap its person sets (§11.13.1), and only what a relay carries between a device and the holder debits transfer. Agents themselves are never metered (P5:849). All figures are by inference, on §16.11's model of 10 agent runs a member-day and 5 working days in 7, until §22.8 measures them. A run writes about 20 T entries (a context, 6 changes, 8 permissions, 3 of the approval family, a coverage and a restore or route) of about 1 KiB each, Padmé included, a `change` of more than a few paths running larger, at about 80 B a path (section 6.4's hashes).

```text
                                    5 members   150         500         2,000 (Team limit)
T entries a working day             1,000       30,000      100,000     400,000
T kept at 400 days                  0.3 GiB     8.2 GiB     27 GiB      109 GiB
leaves a working day                31 KiB      0.9 MiB     3.1 MiB     12 MiB
a T reader's sync a working day     1 MiB       29 MiB      98 MiB      391 MiB
deposit, ingest, CONSUME pushes     850         25,500      85,000      340,000
```

- **Pushes.** About 170 a member-day (80 deposits at the 5 min cadence, 80 CONSUMEs, 10 ingests) beside the ~2,400 a member's runs already make (§16.11): about 7%, or ~7 MiB a member-day a drive at ~43 KiB a push (§11.13).
- **Storage.** A 2,000-member Team's T alone takes about half of Team's included 200 GiB by 400 days, before any vault (§20.4). Vault copies add T's size again, across its members' vaults.
- **`reach`.** Adds up to 288 entries a day per (grant, peer) in constant use, on top of the table.
- **Checkpoints.** 24 pushes a day a log, and 32 B a leaf, about 3% of T's bytes.

## 14. Alternatives considered

| Option | Pros | Cons | Verdict |
|---|---|---|---|
| One `approval` kind with a stage field | one name for the family | §16.8 makes `ApprovalRequest` the whole body, so a stage needs a wrapper around hashed bytes | rejected: a kind per body |
| `prev_sha256` over the whole `Signed` | the chain covers signatures | a second hash per entry; the leaf already binds the header, which the signature covers | rejected: the chain link is the leaf |
| One team entry per action, with no vault twin | one write in the literal sense | T would hold paths and tool names, or V would lose them | rejected: two entries, a salted pointer between them (MK2:709) |
| Claim state written back into rows | one read | entries never change, and a row is encoded from its own document (§11.14) | rejected: folded when read |
| A chain per writer across logs | one counter | a reader of one log would see gaps for the others | rejected: per (log, writer) |
| A `copy` as a verbatim entry in a vault stream | no wrapper | a foreign `log_id` in a stream every vault reader must special-case | rejected: a `copy` kind |
| A merged vault's entries (owner decision 816) as the union of the source's streams at their own paths, or wrapped as `copy` entries | no new ingest; or no foreign `log_id` | the first writes into streams other sidecars own and skips §11.12's merge by deposit; the second hides runs behind wrappers that DESIGN-COMPUTE.md 24.6's rebuilds and 24.7's continues would have to open | rejected: §11.12's deposit and ingest, the source's `log_id` taken only for history a merge brought, below its boundary (D-RECORD-16) |
| A warning, not a floor, under 365 days on T | a customer's own term may be shorter | R-MCP-8 is a requirement, and per-entry erasure already serves a shorter duty | rejected: a floor |
| Export to a network destination, or through a server | turnkey SIEM | a new egress path an agent could aim at; a server route would see plaintext (the directive) | rejected: a file or stdout |
| One designated ingester, making §16.8's order literal | no merge rule | ingest stops when that device sleeps, and R logs have direct writers | rejected: section 10.1's batches (Q-RECORD-1; QD-203) |
| A Merkle tree per stream, under a top root | no batch lists | a top root over changing streams has no consistency proof, so a witness cannot cosign it | rejected |
| Tessera with served tiles (MK2:796) | a standard log server | a second store, and tiles any outsider could fetch, when only the log's readers hold leaf preimages and a packet carries its own proofs | not taken: C2SP checkpoints and witnesses kept, the tree in `checkpoint` entries |
| Checkpoints on a shared file-mode ref | path CAS orders rival checkpointers | a ref outside the entry model, with its own retention rule | rejected: one named checkpointer |
| Witnesses first, then the entry, as the entry could then hold its cosignatures | a note and its cosignatures in one entry | a note a witness holds can then sit only in a dead device's journal, and no successor can extend it | rejected: the entry first, cosignatures in a later entry |
| One log key shared among a log's admins | no witness re-keying at a failover | the key needs a slot or a wrap per admin, and every admin device's theft becomes the log's | rejected: a key per checkpointer, a witness's operator adding the next |
| One claim per deposit before an ingester writes, so no second copy exists | no copies to erase | a shared write on refs that take none, and a stalled claimant holds the deposit | rejected: copies stay, and an erasure names each |
| Name the deposit's push in `RecordEntry`, so a reader can re-judge its pin | an exact check on every reader | a new field in §16.8's envelope, which this document may not add | not taken: the ingester judges the pin, readers the header's `policy_version` |
| Order policies by the auth pin of their push | a position every reader shares | the log may not move for months, and a stale device's pin sorts a late act early | rejected: push time, then writer |
| The identity key signs notes | no new key | §6.9: identity keys sign typed `Signed` statements only | rejected: a log key |
| Per-field salted digests in every body (SD-JWT, RFC 9901; MK2:797) | field-level disclosure | cannot reach `ApprovalRequest` or `CanonicalAction`, whose hashes §16.8 fixes; every body grows; §16.8's packet "carries both" salt and body | not taken: bodies hold only what may be opened |
| An approval's fields opened singly | hides `summary` and `preview` | `request_sha256` and `payload_sha256` hash them whole, and changing that is §16.8's | rejected: the decision profile |
| A local HTTP proxy for per-request model signing | P5:779's first wording | D-CTX-5: needs an HTTP proxy PLAN.md lacks; a proxy in the model path is a failure point | out of scope |
| A price table for run cost | a dollar figure for every run | a price the sidecar computed is a claim it cannot back, and it goes stale | rejected: tokens and reported amounts |

## 15. Decisions proposed

**D-RECORD-1 (proposed).** The registry is section 6.3's: permanent numbers in four blocks, each kind with one body message, unknown kinds kept and verified, new kinds additive. *Why:* §16.8 freezes an open registry; one body per kind lets a reader parse by kind alone, and `ApprovalRequest` and its peers are already whole bodies.

**D-RECORD-2 (proposed).** `prev_sha256` is the previous entry's leaf in the (log, writer) chain, `ContentRef.commitment` is the named entry's `body_commitment`, and section 5.1 names every hashed value, or the section that holds it. *Why:* §23.8 requires the hashed bytes named at M3's entry; one hash per entry serves both the chain and the tree.

**D-RECORD-3 (proposed).** A kind bound for V and T is two entries: the vault's holds everything, and T's projection holds no title, prompt, path, branch, tool name or argument, and one `ContentRef` to the vault entry. Each depositing daemon keeps a `copy` in the author's vault. *Why:* R-RECORD-1 and R-RECORD-2; I-20; §16.8's "authors keep copies"; MK2:709's salted pointer.

**D-RECORD-4 (proposed).** Routing reads the config: a live `team_record` or `directory` repo puts its kinds in team mode. *Why:* readers cannot see a network's tier (§20.5), and a team whose logs do not yet exist must keep recording.

**D-RECORD-5 (proposed).** Idling ends a run's record but not the run: a later event on the session re-opens it, its newest `coverage` superseding, and taint stands. A row per session outlasts the run file, so a session resumed after the file is gone binds its old run, tainted. *Why:* §16.8 writes Coverage after 10 min idle, while §16.6's monotone row must survive that, or idling would launder a tainted run, and §16.6 deletes the file 30 days on, or waiting would.

**D-RECORD-6 (proposed).** Search text is section 7's, a deterministic function of an entry, its copy's path and the context entry section 7.1's fields row names, the first of its run that its own stream holds at the push's pin and no erasure with a CUT below the push's epoch names, or for a run card the newest one folded (owner decision 460), as record extractor 1; claim state is folded when read. *Why:* §11.14's determinism and its row rule; R-RECORD-13.

**D-RECORD-7 (proposed).** Retention classes are section 8's; class 7 never expires, and expiry counts from the signed push time of the earliest copy. *Why:* §16.8 leaves `class` here; a tree must outlive its entries; `time_millis` is a writer's assertion.

**D-RECORD-8 (proposed).** Exports run on a reader's device, to a file or stdout, in canonical JSONL with OCSF and OTel mappings, each export recorded before its first line, `ur evs export` of a log among them, a receipt-only reader's receipts standing as that record. *Why:* the directive; I-7; no new egress path; R-RECORD-9.

**D-RECORD-9 (proposed).** The verifiable log is an RFC 9162 tree over §16.8's leaves, in batches that `checkpoint` entries hold, with C2SP checkpoints signed by a log key and cosigned by customer-chosen witnesses, each note in the log before any witness sees it. *Why:* no format change and no server role; a leaf outlives its entry; witnesses speak an existing protocol; a successor must be able to extend every note a witness holds; the order across streams is §16.8's (Q-RECORD-1; QD-203), and a witness call is no URnetwork carrier (Q-RECORD-8; owner decision 214).

**D-RECORD-10 (proposed).** A packet opens whole bodies, a person builds it, never through MCP or under a harness, and its record lands first: a `disclosure` entry, or a receipt-only reader's read receipts. `ur record verify` needs nothing else. *Why:* §16.8's packet row; I-8's spirit, since a packet leaves the team; R-RECORD-8.

**D-RECORD-11 (proposed).** A model receipt is a `reach` entry naming a `model` manifest, each field labeled declared, reported or measured, plus harness-reported `model_call` entries. No software evidence is labeled attested. *Why:* D-CTX-5; P5:779's evidence levels; improvements4.md:64's point that no engine serves a weights digest and that software receipts must not pass as hardware evidence.

**D-RECORD-12 (proposed).** Run cost is tokens and harness-reported amounts, never computed prices, and the tools never rank people. *Why:* §1.7; MK2:774; a figure the record cannot back is worse than none.

**D-RECORD-13 (proposed).** An erasure reaches every copy of an entry: readers keep each copy's location, an erasure names each slot row and any unconsumed deposit's slot, ingest refuses an erased entry, and a later copy is erased under the same id. A person runs it, on /dev/tty or in an app. *Why:* two ingesters each hold the same key under their own row, so erasing one leaves the body open, against owner decision 61; D-MCP-32's reasoning for an act that cannot be undone.

**D-RECORD-14 (proposed).** Where entries restate one thing across writers, each writer's newest by seq stands for it, and the latest signed push time wins; a claim folds by a closing state instead. *Why:* seq counts one writer, `time_millis` is a writer's assertion, and an old entry from a higher id must not win for good.

**D-RECORD-15 (proposed).** `tainted` is false only for an entry no session touched: an unbound session's entries are tainted, and an empty `run_id` proves nothing. *Why:* §16.6's rejoin row; I-9; a label that fails open taints no reader.

**D-RECORD-16 (proposed).** On Community a log lives in the network's current store (owner decision 816), every rule here unchanged, a writer away from the holder pushing from its write queue. A whole move carries a log as any repo, its entries keeping their ids, paths, chains, key slots and erasures. In a merge a member's vault is a singleton, merged or skipped, never kept beside, and an R log keeps both or skips, never merged (§11.12); a vault's merge is §11.12's: every entry from both in time order, each source entry deposited into the destination's vault by a device that may write there and ingested (section 5.4), keeping its bytes, signature and writer's chain under a new key slot, an entry the source erased staying erased; ingest and readers take such an entry, whose `log_id` names the source vault and whose right was judged in the source's log, as §11.13.1 takes a merged repo's history below its `EvsMoved`, checking signature and chain and judging no pin, while a repo admin stands who signed for that boundary, whether the device that merged or another that vouches for it since (§11.13.1's vouch row). *Why:* owner decision 816; §11.12's merge by kind and D-EVS-82's boundary; section 4.2 routes a kind to one log, which two vaults of one member would break (section 4.1), and an entry's signed `log_id` and writer cannot change without losing its signer. Not wired in yet (section 4.1).

**D-RECORD-17 (proposed).** Its hash signature is decided by owner decision 815, follow-up 17. Agent-signed entries are `RecordEntry.version` 3: the agent's subkey signs `"urnetwork-sidecar-v1/record-agent-hash" || 0x00 || log_id || entry_id || SHA-256(body)`, so a signed body streams through its hash and is held whole neither to sign nor to check; writers emit 3, readers accept 2 and 3, and format 1 carries both before `record.proto` freezes at M3, so no deployed entry migrates (section 5.3); version 3's tag differs from version 2's `record-agent`, so that no version-3 signature verifies as a version-2 one over a 32-byte body. *Why:* the owner's answer 17, "Sign a hash, new version (Recommended)": "Entry version 3 signs log_id + entry_id + SHA-256(body), so the body streams through the hash; readers accept v2 and v3, writers emit v3. Before record.proto freezes at M3, so no deployed data to migrate."; version 2's pure Ed25519 signs the whole body, which §11.15's 4 MiB working set cannot hold for a large one (owner decision 815); `RecordEntry.version` is outside the signed header, so the tags, not the version, keep the two messages apart.

## 16. Open questions and readings

### 16.1 Raised to the owner

Each was filed with its context and options, and whatever hung on one stayed off, failing closed, until it was answered (owner decision 193 returns such findings as Q- items). All eight are answered: the owner decided seven on 2026-11-06, among them the build's items accepted in bulk that day, and the design settles Q-RECORD-5.

**Q-RECORD-1.** How does a log with several streams get the total order §16.8 promises? Cross-cutting (§16.8, §11.8). **Decided by owner 2026-11-06 (QD-203, accepted in bulk as recommended):** (a), section 10.1's batches. §16.8's `order` row orders within one stream by (evs push version, position in the push), each push's entries sorted by (writer, seq), and across a log's streams appends in batches, batch by batch and streams by ref_id bytes within one, each checkpoint entry listing its frontier and leaves: no log-wide sequence and no format change, fixed with the envelope at M3's entry review, since D-MCP-6 freezes log order with it. The verifiable log and packets run on logs with many streams, most T logs among them. *Residual:* none.

**Q-RECORD-2.** What does `ApprovalDecision.evidence_sha256` hold for channel presence? §16.8 said "the WebAuthn assertion", but a `webauthn-es256` assertion signs the decision's bytes (§16.6's challenge), so its hash cannot sit inside them, and an `ecdsa-p256-sha256` key makes no assertion. **Decided by owner 2026-11-06 (QD-261, accepted in bulk as recommended):** (a), a comment fix with no change to what a decision binds. §16.8's comment reads harness: the matched hook event, which stays in the record; device and presence: empty, a presence decision's assertion riding in `Signed.webauthn`; writers leave field 10 empty on channels 1 and 2. Section 5.1 stands, and `record.proto`'s comment reads the same. *Residual:* none.

**Q-RECORD-3.** Who files the team record's `RepoCreate`? §11.12 makes it one per network, §8.8 said only "a sidecar the kind or policy lets create it", and D-TEAM-28 covered the directory alone. **Decided by owner 2026-11-06 (owner decision 303; QD-050):** (a), with a `RepoDelete` that stands. `team-create`'s first Owner device files `RepoCreate{kind team_record}` right after the directory's, and an admin device that finds a team whose access logs hold none files it; api and readers refuse a second live one in a network, and api one outside the team tier; its admins are its creator and every config writer, as the directory's. A `RepoDelete` of it stands: only a person's /dev/tty-confirmed admin command files a new one, so a Team may decline the ledger and route as personal (section 4.2; §7.5, D-TEAM-28, §8.8, §11.12). *Residual:* none.

**Q-RECORD-4.** How do entries reach an R log? §16.8 gives agents write, but `record_append` names no log. **Decided by owner 2026-11-06 (owner decision 454; QD-138):** (a), section 6.5's `ledger_scope`. A log admin's `ledger_scope` entry names the repos and projects a ledger covers, and a sidecar with write on that log copies there each of those runs' entries bound for T, T's projection, never a vault body; no tool changes, no agent chooses a log, and `ur status` names each `record` log a daemon copies to, so a member can see it (§16.8's logs table). *Residual:* none.

**Q-RECORD-5.** May product copy keep "per request" (P5:779), when D-CTX-5 rules out per-request signing? **Closed by the design 2026-11-06 (QD-581):** (a). D-CTX-5 keeps per-request signing out of scope and D-CTX-3 makes copy follow, so P5:779 says per grant and 5-minute window, with calls recorded per request from the harness at `hook` strength, and P5:766's "can prove" takes section 12's evidence labels; sections 12 and 17 stand, and no code changes. *Residual:* none.

**Q-RECORD-6.** Do per-run cost totals go to T? I-20 keeps model calls in the vault unless a member shares them, while P5:845 and MK2:688 put cost in the ledger, and a per-run figure is monitoring-capable (REC:259). **Decided by owner 2026-11-06 (owner decision 302; QD-019):** (a), on by default, with a switch a Team turns off. Per-run totals (tokens by model and reported amounts, never a `model_call`) go to T; `ur record cost` groups by project, client or month, never ranks people and folds groups under 5 members into `other`, which shapes the tool and is no privacy control; a Team turns it off with `ServiceSettings.record_cost` (§7.9's field 8), signed by an Owner or Admin, and every member's `ur status` names the setting (sections 6.3 and 13.1). Every Team's admins then hold a per-person cost series from the first run. Counsel reviews that alongside, and RS2 doesn't wait (owner decision 1196). *Residual:* none.

**Q-RECORD-7.** What is P5:728's "a person approved a change", when §16.8's approvals bind only O actions and a commit is none? **Decided by owner 2026-11-06 (owner decision 453; QD-127):** (a), section 11's `attestation`. A person's signed statement, reviewed, tested or approved, about named commits, filed by `ur record attest` on /dev/tty or in an app's UI, with an SSHSIG where the member holds a key; it sits outside the I-8 gate, is never called an approval, and P5:728's copy says what it is (sections 6.3, 11 and 17). It shows who said so, not that a review happened, and it binds no merge. *Residual:* none.

**Q-RECORD-8.** Is a checkpointer's HTTPS POST to a customer's witness a new carrier? D-ARCH-2 holds the architecture to §3.5's six planes, none of which runs from a sidecar to a customer's service, and says a new carrier needs an owner's decision. **Decided by owner 2026-11-06 (owner decision 214; QD-242):** (a). A checkpointer's own outbound HTTPS call to a witness a log admin named in a signed, /dev/tty-confirmed `log_settings` is no URnetwork carrier: it carries a signed note and a consistency proof, never an entry, no agent can set the host, and §2.8 stands, since no URnetwork server takes part. §3.5's map names it outside the six planes (D-ARCH-2), and section 10.2's step 6 runs; a witness learns only the log's origin, size and growth times. *Residual:* none.

What each answer settled or turned on, and where it runs:

| Question | Settled or on | Where |
|---|---|---|
| Q-RECORD-1 | the verifiable log and packets on a log with more than one stream | section 10.1's batch order; `ur record log on`, section 10.2's step 1 and its monitor take a log of many streams |
| Q-RECORD-2 | `evidence_sha256`'s bytes for channel presence, empty | `record.proto`'s spec at M3's entry, which section 20 holds to the answer |
| Q-RECORD-3 | a team record's `RepoCreate` by the directory's rule, and a `RepoDelete` that stands | section 4.2's routing |
| Q-RECORD-4 | `ledger_scope`, and its copies of T-bound run entries to an R log | `ur record ledger set`; each daemon follows every `ledger_scope` of a log it can write (section 6.5) |
| Q-RECORD-5 | copy saying per grant and 5-minute window, never "per request" | P5:779 and P5:766 (section 12); RS2's copy review (D-CTX-3); no code hangs on it |
| Q-RECORD-6 | `cost` in T while the Team's `ServiceSettings.record_cost` is on, its default | `RecordWriter`'s routing by section 6.3, and a `ledger_scope`'s copies (section 6.5) |
| Q-RECORD-7 | `attestation` | `ur record attest` (section 11); a packet opens an attestation as any entry it names |
| Q-RECORD-8 | every witness call | `ur record log on --witness`, step 6 of section 10.2, and readers taking a `log_settings` that names a witness |

### 16.2 Readings taken

Each is one reading of text that does not settle the point, changing no D- item, format or invariant:

1. "Flagged entries" (§16.6, §16.10, I-9) are entries whose header's `tainted` is true, MK2:710's trust flag.
2. An ingested entry sits in its ingester's stream: §16.8's "its writer's stream" cannot bind a deposit, since an owned stream takes only its sidecar's pushes (§11.8).
3. Chains are per (log, writer), since a reader of one log cannot see another.
4. §16.8's "approval" names a family: request, decision, cancel and §16.6's "approval entry per use" are four kinds.
5. §16.8 lists `read` under T with no writer. Here the audit reader deposits a second `read` to T, after the vault's, so admins can answer who read what. An `EvsShare` subject's reads stay between it and the author.
6. §16.7 sends PermissionRequest events to T, and §16.8's list has no kind for a harness's own permission step, so `permission` is new, and T's projection drops the tool's name under I-20's wording.
7. "Authors keep copies" is the `copy` kind.
8. §16.10's run-card `active` rule reads "no Coverage entry" as section 4.3's "not ended", after a re-open.
9. A run card's row: `started` the first entry, `expires` the end, `time` the last event, since §16.10 needs those and §11.14's class registers no field for them.
10. `sshsig` covers section 5.1's fixed bytes, since it cannot cover its own field.
11. `record_append(kind: claim)` with a `claim:` target and a past `expires` releases a claim, the one way §16.11's `released` state is reached before a run's end.
12. `archive` means kept and hidden past `keep_days` (MK2:753's "archive instead of deleting").
13. Run cards also index commit oids, which §16.10's list does not name, so a search for a commit finds its run (R-RECORD-7).
14. §16.8's "every kind in a personal network" means every kind such a network can hold: section 6.3's Personal `none` rows are D's, a `copy` of T and T's and R's log upkeep.
15. §16.7's "instruction files by hash" and "a `change` entry with hashes" bind T's projection: `ContextBody` keeps each file's scope, hash and size with no name, and `ChangeBody` each path's hashes, mode and attribution with no path, which also serves MK2:688's change-set hashes, and neither breaks section 4.2's "no path".
16. A search row's flag bit 0 is the header's `tainted`, not §11.14's "the push's provenance", which an ingested entry's push cannot give, since it is the ingester's and format 1 carries no such bit (§11.6).
17. §5.4's `key_changed` covers a generation's rotation and a key's or recovery binding's registration, revocation or rebind; `Suspend`, `Unsuspend` and `OwnerConfirm` raise no §5.4 event, so they write no `membership` entry, and the authorization log keeps them.
18. An ingested entry's right is judged at its deposit's push pin by the ingester and at the header's `policy_version` by readers, since §16.8 and §11.8 give an entry in an ingester's stream no link to that push.
19. A session resumed after §16.6's retention deleted its run file is §16.6's missing file: tainted, on the same `run_id`. A session with no row that reports earlier context starts tainted too, the closed reading of §16.6's "a new run starts untainted unless a run of its harness process is tainted", since its harness still holds whatever it read.
20. `harness_ok`'s typed-command branch has no hook event, so its `evidence_sha256` cites a `hook_event` the daemon writes for the confirmation.
21. A deposit ref's entries sit flat under their random ids, as §11.6 gives them no other path.
22. "A person" for `ur record erase` follows `ur directory erase`'s signing row (§16.11) and D-MCP-32, which §16.6's refusal list states only for directory items and drops.
23. §16.8's "into each affected log" reads, for a member's vault, as what §8.5's matrix lets in: M's own devices mirror a statement there, an admin's device never does, and a member removed whole has no entry of that removal in its vault, only in T.

## 17. Departures from the product sources

DESIGN.md's departures stand. These are this document's, against what P5 and MK2 say:

| Source | Says | Here | Why |
|---|---|---|---|
| P5:779 | signs per request | per grant and 5-minute window, calls recorded per request at `hook` strength, as P5:779 now says (Q-RECORD-5; QD-581) | D-CTX-5 |
| P5:728 | proof a person approved a change | proof of an O action's approval, and of a person's `attestation` about named commits, never an approval, as P5:728 now says (Q-RECORD-7; owner decision 453) | §16.8 binds O actions |
| MK2:797 | field-by-field SD-JWT disclosure | whole bodies; per-client partition by R log (section 6.5; owner decision 454) | §16.8's packet row and fixed hashes |
| MK2:796 | Tessera | an in-log tree; C2SP checkpoints, witnesses and an offline verifier kept | section 14 |
| MK2:799 | in-toto, SCITT and COSE exports | deferred to M6's entry | section 9 |
| MK2:714 | leases enforced at commit | advisory only; §16.8 and §16.11 have no enforcement | no D- item enforces them |
| MK2:701 | agents read routes | `route` is in T, admins' and auditors' (§16.8) | the matrix is fixed |
| MK2:800 | an export to measurement platforms | a file a customer ships (section 9) | no egress path |
| PM:41-45 | a run record as one git commit; a check file for eval tools | not added: PM marks these as later readings, and `check` is a note for the next run | PM:47 |

## 18. Interfaces

- **Provides:** the kind registry, bodies and enumerations for `record.proto`; section 5.1's hashed bytes; each kind's search text and claim state for §11.14's record extractor and §16.10; filters for `record_query`, `run_coverage` and `approval_status`; retention classes; `ur record` (`export`, `retention`, `log`, `disclose`, `open`, `verify`, `model`, `cost`, `erase`, `show-again`, `attest`, `ledger`); the packet and checkpoint formats.
- **Consumes:** §16.8's envelope, matrix and read receipts; §16.6's ledger, taint and `action_id`; §16.7's capture, redactor and ledger; §16.10's search surface; §16.11's `directory.proto`; §11's streams, deposits, slots, ERASE, BASE and export; §6.9's `Signed`; §7.9's `KeyRegister` and `AuthPin`; §8.5's kinds and consent; §17.9's enforcement; §20's meters.
- **Subprotocol messages, API routes, tables:** none. Witnesses are customer services, which the checkpointer calls over HTTPS, never through a URnetwork server, a call that is no URnetwork carrier (D-ARCH-2; owner decision 214). No other part of this document reaches outside a device.
- **Server-visible values:** none new, so §2.8 is unchanged (I-18). Every new message is sealed. evs sees only §2.8's rows for each entry, deposit and push, so a checkpointer's hourly push shows a device with `rw` pushing on a schedule, inside what evs-11 and evs-12 list. On Community no URnetwork server holds a log: the store's holder, a device of the network, a VM in the person's own cloud among them, or its indexer enclave, whose provider's or cloud's host then sees the same sizes and timing, sees what those rows name, and relays only the `evs/store` socket's sizes and times (section 4.1; owner decision 816).
- **Services and config:** `SidecarSettings.Record`, below; component state `<state>/net/<network_id>/record/` (§5.9): entry journal and chain heads, session rows, log key, witness lines and export cursors, under a key from R_n.

```go
// Seals and appends entries to one network's logs, section 5.3's order. Safe for concurrent use. Append routes
// by section 4.2 and returns once each entry is durable in the journal or spool, never waiting on evs. A kind
// bound for V and T takes both messages.
type RecordWriter interface {
	Append(draft *RecordDraft) ([]*RecordEntryRef, error)
}

// One entry to write. Its zero value seals tainted, section 5.3's closed reading.
type RecordDraft struct {
	Kind       RecordKind
	Source     RecordSource
	RunId      *Id           // nil where no run binds the entry
	NoSession  bool          // no session or harness ancestor filed it; a nil RunId without this seals tainted
	AgentId    *Id
	ActionId   []byte
	GrantId    *Id
	Body       proto.Message // the vault's, or the only one
	Projection proto.Message // T's; nil where section 6.3 sends the kind to one log
}

// settings_mcp.go's struct, whose names stand, with the fields this document adds below its first six.
type SidecarRecordSettings struct { // defaults only from DefaultSidecarSettings()
	PushEntryCount           int           // 64 entries a push (§16.8)
	PushCoalesce             time.Duration // 1 s (§16.8)
	ReachReceiptCoalesce     time.Duration // 5 min (§16.8)
	CoverageIdleTimeout      time.Duration // 10 min (§16.8's Coverage)
	TeamRecordKeepDays       int           // 400 days (§16.8)
	TeamRecordSearchableDays int           // 90 days (§16.8)
	DepositInterval          time.Duration // 5 min (section 5.3)
	AnswerRetryInterval      time.Duration // 15 s (section 5.3's retry row)
	LandReplanCount          int           // 2 new plans at once for an act that waits (section 5.3's retry row)
	HoldNoticeAfter          time.Duration // 15 s (section 5.3's held row); zero says nothing
	HoldNoticeInterval       time.Duration // 1 h (section 5.3's held row)
	HoldReasonByteCount      int           // 240 of a hold's reason
	DepositByteCount         int           // 1 MiB a deposit batch (section 5.4)
	RefusedEntryCount        int           // 1,024 refused entries a log, kept on the ingester's device (section 5.4)
	RefusedByteCount         int64         // 64 MiB of them together, a log
	RefusedAge               time.Duration // 30 days each
	ReadBodyByteCount        int           // 1 MiB a reader holds whole; past it a body stays in a Blob (D-RECORD-17)
	ReadBodyWholeByteCount   int           // 2 MiB a kind with no streamed caps check is read whole
	ReadAgentVersion2ByteCount int         // 8 MiB + 64 KiB a version-2 agent body is read whole (D-RECORD-17)
	ReadAgentFieldByteCount  int           // 64 KiB an AgentSignedBody's small field
	SignatureCheckCount      int           // half the device's cores: header signatures a sync checks at once (section 5.5)
	TimeSkewTimeout          time.Duration // 10 min past its push reads as skewed (section 5.3)
	ChainGapTimeout          time.Duration // 1 h a depositing writer's gap stays open (section 5.5)
	JudgedWordAge            time.Duration // 14 days: how old a device is that speaks of one removed before it came (section 5.5)
	CardInterval             time.Duration // 5 min (§16.10's re-index)
	ExpiryInterval           time.Duration // 24 h (section 8)
	ExpiryDelay              time.Duration // up to 10 min after first syncing the work (section 8)
	BaseInterval             time.Duration // 7 d (section 8)
	CheckpointInterval       time.Duration // 1 h, interval_seconds' default (section 10.1)
	WitnessTimeout           time.Duration // 60 s (section 10.2)
	WitnessFreshInterval     time.Duration // 24 h (section 10.2)
	WitnessMissCount         int           // 3 misses before an alarm (section 10.2)
	LeafBatchCount           int           // 32,768 leaves (section 10.2)
}
```

**Asks of other sections.** The `design-records` track owns these. None changes a semantic in §16.8's row. DESIGN.md carries all nine: the six that section 16.1's answers and section 6.2's numbers settled, and the last three, which the draft's final design sweep folded on 2026-11-21.

| Section | Change | Why | In DESIGN.md |
|---|---|---|---|
| §16.8 `order` row | name the across-stream rule | Q-RECORD-1 | §16.8's `order` row (QD-203) |
| §16.8 `evidence_sha256` comment | presence reads empty | Q-RECORD-2 | §16.8's `ApprovalDecision` comment (QD-261) |
| §7.5, §8.8, §11.12 | who files `team_record`'s `RepoCreate` | Q-RECORD-3 | §7.5, D-TEAM-28, §8.8, §11.12 (owner decision 303) |
| §16.5 or none | how R logs are written | Q-RECORD-4 | none in §16.5: §16.8's logs table (owner decision 454) |
| §5.4 | numbers for `SidecarActionKind` and `SidecarRisk`; say that `head_alarm` carries chain gaps and forks, or add a kind | section 6.2; section 5.5 | §5.4's kinds and §16.8's `values` row (QD-429); §5.4's `record_alarm`, its `RecordAlarm` field and 14 reasons, beside `head_alarm` (QD-168) |
| §16.16 | list `ur record` beside `ur search` and `ur directory`; name `SidecarRecordSettings`' fields | section 18 | §16.16's Provides and its services row |
| §3 (D-ARCH-2) | say that a checkpointer's HTTPS call to a customer's witness is no URnetwork carrier | Q-RECORD-8 | §3.5 and D-ARCH-2 (owner decision 214) |
| §22.5, §22.8 | section 20's cases; a `record` row measuring section 13's table | section 13 | §22.5's §16 row and §22.8's storage benchmark `record` row |
| §23.6 | M6's row names the checkpoint and packet vectors | section 20 | §23.6's M6 row |

## 19. Risks

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| A body field frozen at M3 proves wrong once the team record ships at M6 | Medium | Medium | versions add fields; only M3's kinds freeze at M3; M6's kinds stay a draft to M6's entry |
| An author reads erasure as total, and the `copy`, a twin or an export survives | Medium | Medium | section 8 and `ur record erase` say which log an erasure reaches; §2.18's residual |
| A header left after erasure names a person's run and time | Medium | Medium | headers carry ids, not text; retention then removes them; counsel on the EDPB pattern (REC:219-223) |
| T's projection leaks by a field added later | Low | High | `V:` marks in the proto; a test that T's bytes hold no fixture path, title or tool name |
| A person opens `summary` or `preview` text in a packet without meaning to | Medium | Medium | the confirmation lists every opened field; the decision profile |
| Witness cosignatures lapse, so checkpoints are only the team's word | Medium | Medium | `ur record log status` names it, alarms past three misses, and `verify` reports each witness |
| A sleeping checkpointer stalls the log | Medium | Low | any log admin signs a new `log_settings`; a late batch loses nothing, since entries wait in streams; each witness's operator must add the successor's key, and until then that witness cosigns nothing and `ur record log status` says so (section 10.2) |
| A log key is stolen with its device | Low | Medium | a new `log_settings`; each witness's operator drops the old key, until when a thief's note at a new size can still reach it; witnesses refuse a fork of what they cosigned; `SidecarRevoke` for the device |
| A note signed under a stale `log_settings` reaches a witness | Low | Medium | step 1 and step 6 both read `log_settings`; readers ignore the entry; the witness's 409 or 422 alarms until its operator resets the origin |
| A restored backup forks a depositor's chain | Low | Low | readers keep both branches and alarm (section 5.5); section 5.3's restart row |
| Per-run cost becomes a per-person metric | Medium | High | no ranking in the tools, and groups under 5 members fold into `other`; a Team turns `record_cost` off, and every member's `ur status` names the setting; counsel reviews alongside, since cost reaches T by default (owner decisions 302, 1196) |
| Model evidence is read as proof of what was served | Medium | Medium | evidence labels on every field; `measured` says what it shows; `attested` unused |
| A 2,000-member T fills Team's storage | Medium | Medium | section 13.2's table; retention; §20's metered overage |
| On Community, an island's vault reaches no other device, and the loss of a store's holder loses whatever no device's cache, export, phone's OS backup or migration kept (owner decision 816 and its answer 16) | High | Medium | section 4.1; the migration bar and wizard, which merge an island's vault into the network store once that is wired in (D-RECORD-16; until then the clash offers skip alone); a store indexer; the storage screen's plain statement and its export (§11.12) |
| Standards move under exports and checkpoints (OCSF, OTel GenAI, C2SP, the AUDIT BoF) | High | Low | versions pinned at M6's entry; canonical JSONL stays the source |

## 20. Phasing and tests

```text
G0, M2-in   this document reviewed; section 5.7's open rows settled and its finding confirmed before format 1 freezes
M3          the envelope and enumerations; kinds 1-6, 16-22, 26, 32-37, 48-50, 52 in the vault; section 5's rules;
            record_query, run_coverage and approval_status; Q-RECORD-2 settled on 2026-11-06 (section 16.1)
M4          route, with forwards                      M5   publish, with §13
M6          team mode: T, D's kinds, copy, T's inventory, reach, model, model_call, cost, file_event, retention;
            exports; the verifiable log; packets; the audit reader's read; attestation, ledger_scope and witness
            calls; Q-RECORD-1, 3, 4, 5, 6, 7, 8 settled on 2026-11-06 (section 16.1)
M10         section 7, with search: run cards, the record extractor, kinds 64-66, and team-record and D projections;
            until M10, §16.11's directory_list and record_query serve reads, with no index
Later       an in-toto or SCITT format if M6's review does not take one; hardware attestation (evidence 4);
            a team's own legal holds (§16.18)
```

Gates are §23.8's: `record.proto`'s spec at M3's entry, its bytes at M3's exit on vectors over stored bytes, fuzzing and FS-25 to FS-29; FS-30 at M3's exit and its audit case at M6's; FS-76's and FS-80's team-record cases as §23.6 places them. This document adds these, all deterministic, as `testdata/record/` vectors and top-level tests:

- **Hashed bytes (M3):** each section 5.1 value over stored bytes, with a re-encoded copy failing; a `/dev/tty`-confirmed harness decision citing its `ur-tty-confirm` leaf; the vectors below.
- **Registry (M3):** a v1 reader keeps, verifies and shows generically an unknown kind and an unknown body field (§22.6); each kind parses only as its message; `make check` holds the table's numbers to `record.proto`.
- **Agent signatures (M3's readers, M6's writers; owner decision 815's follow-up 17):** a version-3 entry with an 8 MiB body signs and verifies with the body streamed through SHA-256, never held whole, within §11.15's 4 MiB working set; a version-2 fixture verifies; a version-3 signature presented as version 2 over its 32-byte hash, and a version-2 one presented as version 3, each fail; a body changed after signing fails at either version; a reader that knows neither version keeps the entry and shows it generically (D-RECORD-17).
- **Projection (M6):** T's entries, from a fixture run with a known title, path, branch and tool name, hold none of them.
- **Ingest (M3 in V, M6 in T):** two ingesters, a crash between push and CONSUME, a forged writer consumed unrecorded with an alarm, a body that will not open, a member removed between deposit and ingest keeping what it filed, a receipt-only depositor's other kind (FS-30), an erased entry refused, and a 9 MiB deposit of one 8 MiB blob.
- **Chains (M3):** a writer's crash at each step between sign and push leaving no gap and no reused seq; two ingesters' pushes crossing, with a gap held open and closed with no alarm; a gap past `ChainGapTimeout` alarming; a chain that starts past seq 1 after a BASE raising nothing, and a BASE removing an entry early alarming a reader that held it.
- **Runs (M3):** an idle `coverage`, then a later event: same run, same taint (FS-27), newer `coverage`; a session resumed after its run file is gone binding its old `run_id`, tainted; a `resume` report with no session row starting tainted; a forged SessionStart reporting a fresh start under a harness process with a tainted run opening a run that starts tainted, and a forged SessionEnd clearing nothing (FS-27; owner decision 448); an unbound MCP session's `record_append` sealing `tainted` true, read as flagged, with a claim or handoff in team mode refused for want of a run.
- **Erasure (M3):** two ingesters' copies of one entry erased in one ERASE, no slot row left to open it; a copy landing after the ERASE erased at the next sync; `ur record erase` refusing with no confirmation, under a harness process and for class 7; expiry of two copies on the earlier push.
- **Search (M10):** a rebuild of each kind's row and of both run cards gives equal bytes; a run that two streams hold has a card in each; a release, a handoff and a run end fold to section 7.3's states; an erasure lists a card through its CUT's epoch and folds it again without the erased entry (FS-80).
- **Retention (M6):** class 7 survives an expiry pass and BASE; a backdated `time_millis` does not extend an entry's life; two admins' policies a year apart resolving to the later whatever their ids; `keep_days` 0 accepted on T and 364 refused.
- **Log (M6):** a batch rebuilt by a second reader equals the first; a crash at each step, a witness at each error code, and a successor checkpointer sign no second root at one size; every note a witness holds found in the log after a crash at each step; a successor's note extending it; a witness without the successor's key answering 403, left out and named by `ur record log status`; a second entry for one batch kept once; two streams batched, by ref_id within a batch, and rebuilt equal by a second reader; a `--witness` whose url is no https submission prefix refused; the leaf list survives its entries' expiry, raising no alarm on a later reader; a tampered batch alarms.
- **Packet (M6):** `ur record verify` passes a good packet offline and fails on each altered byte class: note, path, header, salt, body, decision, `sshsig`; a packet spanning a key rotation verifying under both keys and failing under one; a `disclosure` that cannot land refuses the file; a receipt-only reader's packet filing only receipts; a command under a harness process is refused.
- **Migration (M2 for an island merged into the hosted store at an upgrade, M5 when DESIGN's network store lands; owner decision 816 and its answer 17):** two islands' vaults merged, into the hosted store and into a network store: each source entry lands once, in time order, a deposit not yet ingested among them, its bytes, signature and writer's chain kept under a new key slot, every writer's chain verifying across the destination's streams, its source `log_id` accepted for that history alone and its right judged at no pin, and its runs open and continue on another device; an entry the source erased stays erased; a vault offered as a clash shows merge and skip, never keep both, and an R log keep both and skip.
- **Exports (M6):** a line verifies given its writer's key; an erased entry is a stub; a plain line holds no body field; a fixture's relay, route and action addresses appear in neither `ocsf`, `otel` nor a plain `jsonl`; a receipt that cannot land stops the export; a receipt-only reader's export files only receipts; `ur evs export` of T taints a harness ancestor's run and writes its `disclosure` first.

**Vectors.** Computed for this draft, for implementers to check their first build against. `h0`, `h1` and `h2` stand for `Signed.body` bytes.

```text
body_commitment    salt = 32 bytes of 0x11; body = 0a 05 68 65 6c 6c 6f
                   a5905f7dcb65b2715e3909811e0ca83cdee12b11fefd3abeb43ba7684d2d9d90
leaf("h0")         350510645fd65ddae8f5b9098665088df2d026b30b9325df11dcec0fa27eb7c2
leaf("h1")         124c9798d584477abb8fb018dfb61be5d436dc834970e19f60c72a12a21a4c8a
leaf("h2")         1b803349c53bd6865827b68e585171787b948fbad01e52c0336f901f7be944f5
root, size 2       d9265ea843135249bf15b04a94e0b0da3ebafafbd8eeb9f48de671d8c55faf82
root, size 3       5f1c3a8b1cd491c2acf4d7ca5c92689efe2d470a7bb33653131cc28f9458768d
inclusion          index 1 at size 3: leaf("h0"), then leaf("h2")
consistency        size 2 to size 3: leaf("h2")
note text          ur.io/app/log/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
                   3
                   Xxw6ixzUkcKs9NfKXJJonv4tRwp7szZTExzCj5RYdo0=
tool action_id     run_id = 16 bytes of 0x77; tool_use_id = "toolu_01"
                   c0ba9574399cb5e0db7500d93a58122e5d9e3d6a87a2650ee38442df46fcbf1a
sshsig message     approval_id = 16 x 0x22; request_sha256 = 32 x 0x33; payload_sha256 = 32 x 0x44; decision 1; uses 1;
                   not_after_millis 1762387200000; requester_sidecar_id = 16 x 0x55; approver_member_id = 16 x 0x66
                   171 bytes, SHA-256 ec4f2024c20f564f529f3fd75274887c35d9836f84eb8d44fe8834e6d290b5ec
attestation sshsig statement 1; commits 40 x "1" and 40 x "2"; member_id = 16 x 0x66
                   148 bytes, SHA-256 13f1fda6374d687f94e7e568e15d14dd7be5f32bf9cab242c828d0cba1ecbec2
weights_digest     a.bin of file SHA-256 32 x 0x11; b/c.bin of file SHA-256 32 x 0x22
                   fe6beeb3275d648269c92a0ba1c24917f9030a8e9b5271a31045194bf14c5456
stream path        n 1: e/0/0/1; n 2,047: e/0/0/2047; n 2,048: e/0/1/2048; n 4,194,303: e/0/2047/4194303;
                   n 4,194,304: e/1/0/4194304
detail nonce v4    QD-771's sealed_detail nonce: the first 16 bytes of SHA-256 over a CanonicalAction as stored with
                   its field-38 record cut out; a bridge_forward of kind 3, expires_millis 1762387200000, grant_dst
                   "sidecar:5152535455565758595a5b5c5d5e5f60", grant_allow "dial", version 4, rule_id = 16 x 0x46,
                   subject = 16 x 0x47, in field order
                   632433b055aec9dfe3bd036d88318ca7
detail nonce v3    an access_request of kind 15, expires_millis 1762387200000, grant_dst
                   "sidecar:0102030405060708090a0b0c0d0e0f10", grant_allow "dial", version 3, repo_id = 16 x 0x31,
                   target_sidecar_id = 16 x 0x32, subject = 16 x 0x33, in field order
                   fdb5388cdb287f4c28f31e2b5d1a0718
```

## 21. DESIGN-COMPUTE.md's additions

DESIGN-COMPUTE.md, the owner's compute design of 2026-11-23 (DESIGN.md's owner decisions 733-776), with its support skill of 2026-11-24 (owner decisions 783 and 784), amends this document as its Appendix D lists, and DESIGN.md's eighth late fold and the folds after it write the amendments here. Each takes the registry rows, enumerations and fields it names with its code. Section 6.2 gives `CanonicalAction.kind` 19 to 32 and `ApprovalDecision.channel` 4 `auto` and 5 `standing`, which record.proto declares, and DESIGN.md §16.8's fence the fields and messages of `CanonicalAction` version 5, field 80's among them, and `ApprovalDecision.selected`; sections 6.3, 6.4, 7.2 and 8 give kind 30, `support_message`, which record.proto and record_kind.go declare, its body staying in DESIGN-COMPUTE.md 28.12's fence (DESIGN.md's twelfth fold). Sections 5.2 to 5.7, 6.1, 6.3, 6.4, 7.1 and 8 give context history's session entries, kinds 54 `session_entry` and 55 `session_blob`, class 8 `bulk`, the body filed apart at `s/<n>` and `Coverage`'s sources `harness` and `gateway`, gap `context_partial` and field 8, which record.proto, record_kind.go and the record's writer, reader, ingester and evs binding declare (CTXH-M11-01, CTXH-M11-02), their bodies staying in DESIGN-COMPUTE.md 24.5's fence and `RecordEntry.body_apart` and `Coverage.bodies_dropped` in DESIGN.md §16.8's (DESIGN.md's thirteenth fold). Sections 6.2 to 6.4, 7.2 and 8 give DESIGN-COMPUTE.md's enclave entries, kind 57 `enclave` with its body, `EnclaveEntryBody`, and the SSH session receipt, `ReachReceipt`'s kind 7 `ssh`, whose fields 12 to 16 DESIGN.md §16.8's fence writes, which record.proto and record_kind.go declare (CTXH-M11-08), their writers ENC-M14-08 and SSH-M14-02 to come (DESIGN.md's sixteenth fold). Sections 6.3, 6.4, 7.2 and 8 give kind 56 `auto_verdict`, class action, its body `AutoVerdictBody` with its inputs as `AutoInput` in DESIGN-COMPUTE.md 27.9's fence, which record.proto and record_kind.go declare (SAFE-M13-08), routed as `approval_decision` is, SAFE-M13-09 filing the channel-4 decision on it (sidecar 93c67ae6), its copy to the team record waiting for its code, the writer filing it in the author's vault alone meanwhile (DESIGN.md's eighteenth fold). Section 6.1 gives the exception by which the compute kinds from 56 take the numbers after 55 whatever their class, so kind 56 `auto_verdict` and kind 57 `enclave`, both of class action, keep the numbers DESIGN-COMPUTE.md and the compute plan give them (DESIGN.md's owner decision 802, answering QD-1426). The same exception covers the program versions in section 6.4, kinds 58 to 60 of class action (QD-1516).

- **Bindings (section 4.3; DESIGN-COMPUTE.md 8.9; owner decision 736).** A gateway call under a run handle is an event of its token's harness process: it binds the session its headers name as a hook's first event would, and the router checks it against the union of the marks and taint of that process's runs and of any harness process above it before choosing a route. A call without a handle binds no process, is recorded by harness, agent and time as an inference, and is checked against the union of every run of the grant's live harness processes.
- **Continuations (section 4.3; DESIGN-COMPUTE.md 24.7, 24.8; owner decisions 757, 775).** A Harness continuation or fork, and a gateway session its harness reports resumed, set `continues_run_id` and `continues_entry_id` too, naming the run and node they continue; such a run starts tainted if any node it takes into its context is flagged, or untrusted: written by a tagged sidecar other than the member's own enclave, or recorded under an inferred binding. No field marks the second: the gateway taints the run an unbound call records into, `untrusted_data`, before it journals, so each of its entries is flagged whatever its grant's live runs' taint, and every reader, those already released included, reads such a node untrusted by its tainted bit alone (DESIGN-COMPUTE-AMENDMENTS.md's QD-1445).
- **Session entries (sections 5.2 to 5.5; DESIGN-COMPUTE.md 24.5, 24.10; owner decision 757).** A session entry (kinds 54 and 55) is two files: its `RecordEntry` at `e/<n>`, `sealed_body` empty and `body_apart` (field 6) set, chained as every entry is, and its sealed body alone at `s/<n>`, the same n, opened with the key row its entry names. A writer's headers leave in seq order and never wait, its bodies in the same push or a later one, a cap holding back only bodies; an ingester files a deposited session entry so in its own stream, past a cap holding its body. Readers read every header, so chains, pins, gaps and forks stand as section 5.5 has them, and at step 5 show such a body `deferred` (in the stream, not fetched), `withheld` (not yet pushed) or `dropped` (named in its writer's `coverage` `bodies_dropped`, or its writer revoked or removed), none alarming; a fetched body that fails `body_commitment` alarms as any body's; a file at `s/<n>` with no header at `e/<n>` in its push or before is ignored and alarmed. Section 5.2's `body apart` row, 5.3's `sessions` row, 5.4's `stream` row and 5.5's `bodies` row hold it, and record_evs.go finds `s/<n>` files as it finds `e/<n>` files, refusing a stream file at any other path.
- **What format 1 must carry (section 5.7; DESIGN-COMPUTE.md 24.5).** `RecordEntry.body_apart` and the `s/` prefix are reserved before record.proto freezes at M3 (D-MCP-6): every reader from format 1 lists `s/`, never refusing a stream for a file there, and reads `body_apart` at step 5, so a reader released before M11 verifies a vault's chains whole and shows session entries generically, their bodies deferred, and M11 needs no activation point for the layout. Section 5.7's last check holds it.
- **The batch (section 5.3; DESIGN-COMPUTE.md 24.5).** Kinds 54 and 55 leave in the push of their call's `model_call` entry, at a turn's end, or 60 s after the oldest waits (`record.session_push_secs`, 30 to 300), never in a push of their own at each call; any earlier push of their writer carries their headers, its stream landing in seq order, and may leave their bodies to a later one. Section 5.3's `sessions` row holds it.
- **Kinds (sections 5.6, 6.3, 6.4 and 8; DESIGN-COMPUTE.md 24.5, 24.10, 27.9; owner decisions 757, 772).** Kinds 54 `session_entry` (source observed, hook for items the gateway records from a harness's request) and 55 `session_blob`, in V only, raw and never indexed, their bodies returned by `record_query` only when named, a node a tagged sidecar other than the member's own enclave wrote shown as an untrusted stub; `ModelCallBody` field 15, `CallContext`, its `request_sha256` covering parts by hash; class 8 `bulk` (`session_blob`), a reader raising no removed-early alarm for an unknown kind whose erasure gives reason 2; sources `harness` and `gateway`, gap `context_partial`; and `ur record erase --run <id>` with `--context` or `--blobs-only`, every entry of the run unless narrowed. Sections 6.3, 6.4 and 8 hold kinds 54 and 55 with their bodies and class 8, section 5.6's `stubs` row their bodies returned only when named, 5.5's `expired` row the reason-2 exemption and 6.4 the sources and gap; the untrusted stub and `ur record erase --run` wait here for their code, kind 56 joining sections 6.3, 6.4, 7.2 and 8 since DESIGN.md's eighteenth fold, and field 15, which record.proto declares, stays in DESIGN-COMPUTE.md 6.8's fence, which extends section 12's. Kind 56 `auto_verdict`, class action, in V and routed as `approval_decision`, one per verdict in auto mode, holds hashes and scores, never text, each input by its session entry, part, size and the form the record holds it in, so a decision stands as a recorded verdict whatever later becomes of an input; kind 20 for channel `auto` is written by the classifying daemon or sdk, source observed, never approver.
- **Tool calls (section 6.4; DESIGN-COMPUTE.md 24.4, 24.5).** A Harness's `tool_call` leaves `input` and `output` empty and names the `session_entry` holding its result in the header's `content`, a `ContentRef`, its action id joining the two.
- **Coverage (section 6.4; DESIGN-COMPUTE.md 24.5, 24.10).** `Coverage` field 8, `bodies_dropped`, repeated `SeqRange{first, last}`: the writer's seqs in this log whose session bodies its spool dropped, gap `spool_drop`, in a coverage entry it files for the run at the drop. Section 6.4 holds it.
- **Runs from another device (section 6.4, DESIGN-COMPUTE §7.12, CO-52, QD-1604, QD-1989).** The daemon writes one `AttachedRun` in the receiving session’s stage-2 context when the task starts. Never put task text in that object. Redact ingest as usual. Strip the whole object in the Team projection. Field 18 carries the single object. The four draft names and numbers 19 to 21 stay reserved.
- **Model receipts (section 12; DESIGN-COMPUTE.md 6.8, 11.12; owner decisions 733, 737).** Evidence level 4 is a verified TEE platform; `ModelCallBody` takes fields 11 to 14; and the record takes enclave entries.
- **Enclave entries and SSH sessions (sections 6.2 to 6.4, 7.2 and 8; DESIGN-COMPUTE.md 11.12, 12.7; owner decisions 737, 802).** Kind 57 `enclave`, class action, its body `EnclaveEntryBody`: an enclave's id and incarnation, the event, create, running, stop, start, move, lost, remove or egress, and its cause, never a secret or a key; and an SSH session's receipt, `ReachReceipt`'s kind 7 `ssh`, one a session and never coalesced, the enclave's sidecar its owner and the client sidecar its one peer, with the login user, the open and close times and the bytes each way in its fields 12 to 16. record.proto and record_kind.go declare both (CTXH-M11-08), so section 6.2 gives reach kind 7, section 6.3 kind 57's row, a sentence on it and its writer, the device that runs the step or the enclave's incarnation, section 6.4 its body, section 7.2 its row, which gives it no document, and section 8 its class, each kind's lines leaving record_kind_test.go's additions lists and the receipt's fields design_unfenced_test.go's, and DESIGN.md §16.8's fence writes fields 12 to 16 (DESIGN.md's sixteenth fold); their writers, ENC-M14-08 and SSH-M14-02, write them with no format change of their own, and section 6.3 takes kind 56 with SAFE-M13-08's.
- **Support messages (sections 4.2, 6.1, 6.3, 6.4 and 8; DESIGN-COMPUTE.md 28.12; owner decisions 783, 784).** Kind 30 `support_message`, in section 6.1's actions block, class action, in V and T: one entry for each message the member's devices or a tagged sender sent in the support conversation, and each event they received on it, a tagged sender depositing its own into its sponsor's vault (section 4.2). Its writer is the daemon or sdk that sent or received it, its source approver for the person's own message, typed in an app's UI or confirmed on `/dev/tty`, and observed otherwise. Its body, `SupportMessageBody` (DESIGN-COMPUTE.md 28.12's fence), holds the direction, the product, FB's entry id and event seq, the event's type, the tier (human, released or agent), the `client_ref` that joins a sent message to its acknowledgment, the text exactly as sent or received, the sending agent's label, the support log's bundle manifest, the files' names, types, sizes and SHA-256, the body's SHA-256 and size, a status event's status and `fixed_in`, a kind-27 use's approval id and, field 17, `disclosure_version`, the `support:urnetwork` version a sent message went under; the text, the label, the manifest and the files are V's alone, so T's projection, the team record's copy, takes the other fields with one `ContentRef` to the vault entry (sections 4.2 and 5.1) and holds no text, a Team's audit reader opening the text in the vault by receipt. Where two of the member's devices record one received event, readers show one per entry and seq, as they show membership mirrors (section 4.2). The class is action: in V the owner's retention, in T 400 days. `ur support delete` removes an item at the service and offers to erase its kind-30 entries too, a person's erasure as section 8 has it. Section 6.3 holds its row, 6.4 its body, 7.2 its search row, no log indexing it, and 8 its class.

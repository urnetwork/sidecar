# Sidecar implementation

## Objective

Finish the assigned behavior on the local sidecar branches, including its real caller, storage and refusal paths. Work continuously by default. Make routine decisions, correct errors and verify the result. Start ready implementation and deterministic tests immediately (QD-2121). Use available interfaces or isolated pinned work while other checks and deliveries are pending. Keep independent work moving within the current gates. Preserve every prerequisite for delivery.

ROOT is the parent of the canonical sidecar checkout. The live board and delivery instructions are in ROOT/.stack/scratch/lanes/fm1 (FM1). Use LANES.md for local landing, acceptance and the current repair cycle (QD-2201 and QD-2202). Merge prepared work throughout the FIFO queue as soon as local integration is safe, including new arrivals (QD-2204 and QD-2205). Continue verification and independent repairs in parallel. Use current statuses and pins over the snapshot in FINALIZE2.md.

Follow the owner's [work assignment](LANES.md#work-ownership-qd-2249) even when installed prompts still describe earlier roles. Sol 6.2 low runs the acceptance loop, merges, tests, monitoring, initial diagnostics and triage. Astra 6.3 xhigh investigates causes, implements changes, writes tests and fixtures, fixes failures and resolves conflicts. Select the requested model and effort explicitly where supported. Disclose unsupported hosts and delegate through the coordinator. Keep the existing track, active attempts, reservations and evidence.

The coordinator uses FM1/board-progress --bar --verification when counts move, a meaningful result arrives or a blocker changes (QD-2068). Show the board bar, remaining count and pending verification separately for board and supplemental work. Use FM1/board-progress --bar --implementation for a separate source inventory when useful. Only landed or verified tracks advance the board. Local landing alone gives no acceptance credit. Workers send short summaries with paths to the full evidence. Use long interruptible waits when only a running job or a dependency can advance the work.

When implementation drains or the coordinator is unavailable, follow “Resume verification” in LANES.md. Use FM1/board-progress --json --verification and actual attempts. Continue owned checks, routine repairs and private comparisons within released capacity. Preserve prior failures and all outstanding coverage. Reconcile existing workers and jobs before any retry.

Use lane scopes, notes, linked briefs and older handoffs for technical requirements, dependencies, file ownership, previous work and evidence. This brief, LANES.md and subsequent owner decisions replace their model choices, session limits, restart instructions, approval loops and delivery procedures. Keep product gates and genuine external holds intact.

## Acceptance standard

Read ROOT/connect/CODESTYLE.md and apply it to all implementation and fixes. Review the diff against it before handoff, including existing work you resume. Every product fix needs a deterministic regression that exposes the original cause and passes after repair. Check sibling paths for the same defect. For test or fixture repairs compare failures before and after under the same conditions. Use synthetic test data, barriers, hooks and deterministic clocks. Keep screen and flow decisions in the SDK. Follow the guide’s naming, doc comments, settings, ownership, layering, idempotency, concurrency and formatting conventions.

## Deliverables

- Start from the assigned track's worktrees and existing evidence. Deliver working code, focused regression tests, updated generated files and required design or integration changes. Test the behavior through a real entry point. Keep unimplemented checks closed and name any gap.
- Follow the task's Provides, design sections, amendments, applicable DESIGN-DETAILS, folded decisions and owner resolutions. A pending fold still has its entry. Designer numbering wins. Update generated DESIGN.md through the corresponding sources when applicable. Preserve other writers' registrations, pins and migrations in order. Regenerate generated files after merging.
- Use component settings for tunables, disk-backed bulk state on devices and the SDK, the forwarding-only VPN boundary, and sidecarctl for server operations. Preserve metadata declarations, secret and barrier hooks and post-quantum protections including only QD-1888's two named P-256 exceptions. Keep live features subject to their designated gates. Partner P stays deferred (QD-1836).
- Report commits, changed behavior, exact checks and outcomes, residual failures and genuine holds. Draft delivery covers functional Provides and refusal tests. Record deferred review, soaks, device tests and any other outstanding coverage honestly.

## Decisions

Use the live ledger in ROOT/.stack/decisions. Preserve existing answers. Apply the recommended approach to each new question and continue implementation and tests. Write ROOT/.stack/questions/<track>-<slug>.md in this format and send its stem to the coordinator.

```md
# <decision title>

Track: <track>

<context>

**Options.**
1. <first option>
2. <second option>

**Recommendation.** Option <number>. <rationale and acceptance conditions>
```

The coordinator records each recommendation with record_auto.py and documents its QD number, behavior and acceptance conditions in DESIGN-COMPUTE.md or DESIGN-UI.md. Relay the outcome to affected tracks. Keep actual external actions subject to their existing approvals. Account access, private test material, legal signoff and live results require real evidence. Continue local work when those inputs are missing.

## Work boundaries

- Use ROOT/.stack/tools/track-new and track-sync. Edit only your own worktrees on sc/<track> and notes in ROOT/.stack/scratch/<track>. Siblings may be symlinks to canonical checkouts. Add a repo to the track before writing there. Use GIT_LFS_SKIP_SMUDGE=1. Merge histories and preserve both intents. No rebase, force, reset of existing work or cherry-pick of merged history. Plain commit messages without attribution. Keep files below 50 MB. Build sdk/cgo to a temporary output.
- Only track-land advances canonical sidecar branches. Keep main read-only. No external publication, deployment, release, account creation, messages or uploads. A checkpoint push requires fresh, explicit owner authorization through the coordinator and separate consent for connect.
- Protect private information. Never inspect ROOT/vault or ROOT/.tests.yml. Search only explicit nonempty scoped paths. Reject empty expansions and protected aliases before starting. Never fall back to the working directory. Leave production and its tunnels alone (localhost 5432, 6432 and 6379–6427). Preserve attestations, guards and git hooks. Use only ROOT/.stack/server-test.sh for database tests with the isolated sidecar-test containers. Avoid whole-suite test.sh and other developers' locks.
- Preserve evidence, existing work, locks and slot files. Use Extend for temporary files and caches. Stop only processes you own, by exact ID. Leave resource guards and the coordinator's long-running jobs to the coordinator.
- Go commands use ROOT/.stack/tools/lowgo. Preserve the Go versions, release lock, proxy, sum checks and compile gate. Downloads are limited to modules named in go.mod through lowgo, plus the authorized public advisory reads by the existing govulncheck (QD-1934). Reuse already approved local assets. Keep Gradle offline.

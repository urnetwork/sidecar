# Fork PiG, or keep sidecar's Harness? The options compared, 2026-12-11

The owner, 2026-12-11, verbatim: "can we include the learnings from Google Harness2 in our harness? `https://github.com/google-research/harness2` would it be easier for us to maintain a fork of PiGo that includes additional features like Harness2 recursive harness improvement?"

"PiGo" is PiG: `github.com/MichaelKinsy/PiG`, now `github.com/Pi-in-Go/PiG`.

This note answers the fork question only. The Harness2 notes beside it cover Harness² itself, so the feature sizes below are ranges with their assumptions stated. They are not a scope; entry 22 sets it.

The facts behind this note:

- PiG today: `pig-recheck.md`.
- sidecar's Harness today: `sidecar-harness-measured.md`.

## The short answer

No. A fork would be much harder to maintain than adding the features to sidecar's own Harness.

1. **The trade.** A fork swaps the roughly 9,200 lines of sidecar's Harness that do what Pi does for 145,000 lines (a fork of `agent` + `ai` only) or 1.23 million lines (the whole module).
   - Those lines change at about 14,000 lines a day: +256,596 / −73,484 lines of non-test Go in the 23 days since 40b509fb.
   - sidecar's own rules would still have to be rebuilt on top: about 8,800 lines of approvals, taint, signed origins, the native record and workspace confinement.
2. **The blockers.** All four of §7.3's code blockers still hold at PiG's newest commit:
   - no `GOOS=js` build;
   - the `init()` that rewrites `http.DefaultTransport`;
   - tools that shell out to bash, `rg` and `fd`;
   - a pre-stable API.

   The fifth, size, is 17.5% worse. A fork would carry patches against these through a weekly port of upstream Pi.
3. **Harness² needs no fork.** It drives unmodified harnesses, Codex and OpenCode, through a small adapter: a `Substrate` with `surface()`, `materialise()`, `execute()` and `read_trajectory()`. Its adapters are 480 and 397 lines of Python.
   - What it changes is the harness's "eight editable components": "system prompt, guardrails, memory, tool guidance, subagents, skills, scripts, and plugins" ([README](https://github.com/google-research/harness2/blob/6868817518876de8fd170c6a8354daca273b6191/README.md), [substrate/base.py](https://github.com/google-research/harness2/blob/6868817518876de8fd170c6a8354daca273b6191/harness2/substrate/base.py)).
   - These are data that sidecar's Harness already sets per model: the skill, prompts, tool sets, and the strong/weak harness switches of entry 14.
4. **PiG asks for the same.** It wants derivative harnesses built as extensions or Piglets, not forks: "Put product behavior in an extension or explicitly selected Piglet" ([CONTRIBUTING.md:15](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/.github/CONTRIBUTING.md#L15)). It even added host seams in v0.9.0 so that derivative harnesses can work "without forking PiG core" ([additive-features.md:2546](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/docs/additive-features.md#L2546)).

## The options

- **(a)** Keep sidecar's Harness, `harness_*.go`, and add the Harness² learnings to it.
- **(b)** Fork PiG and add them there. There are two forms:
  - **(b1)** fork the whole module and use it as the Harness;
  - **(b2)** fork only `agent` + `ai` and their imports, and keep sidecar's own rules on top.
- **(c)** Contribute them upstream to PiG, and keep shipping a pinned PiG in enclaves. Under PiG's rules, this in practice means:
  - a sidecar-owned PiG extension or Piglet;
  - plus, if needed, small product-neutral seams upstream, which PiG's owner must approve.
- **(d)** Other routes:
  - **(d1)** Run Harness² itself as the outer improvement loop, in an enclave, with an adapter for `ur harness` (and optionally `pig`). Its results go into the bench as per-model settings.
  - **(d2)** Keep only Pi's formats in common with PiG. This is today's design; it is the baseline of (a).

## The costs, with numbers

### Lines to own

| Option | Lines to own |
|---|---|
| (a) | Already owned: about 21,200 non-test and about 14,100 test lines across the Harness's files (root, cli, sdk, record). New: the Harness² learnings, which I estimate at 3,000 to 8,000 lines of Go plus tests.¹ |
| (b1) | The whole PiG module: 1,227,572 non-test plus 1,802,079 test lines of Go, and 27,407 tracked files (TS, JS, Python and Rust SDKs, the Node runtime pack), 510 MB. Plus about 8,800 lines of sidecar's rules rebuilt on PiG's hooks. Plus the features. |
| (b2) | 144,797 lines (`GOOS=linux`) to 147,954 lines (every tag): 52 to 53 packages, 46 to 47 of them `internal/`. Plus the 8,800 lines of rules. Plus the features. It replaces at most about 9,200 lines of sidecar code. |
| (c) | The features, as a PiG extension or Piglet. They run out of process, and only in enclaves. The local Harness on devices and ur.io still needs (a) to get them. Any upstream seam would be a few hundred lines, D664-sized, inside PiG. |
| (d1) | One adapter per harness, about 400 to 500 lines of Python (Harness²'s own are 480 and 397). Plus the work to feed results into the bench. Harness² itself is pinned in an image: 18,685 Python lines, 5,838 of them its core. |

¹ The estimate assumes:

- Harness²'s algorithm is 5,838 lines of Python in `harness2/core/` (measured).
- Go runs about 1 to 1.5 times as many lines.
- Parts of it already exist in sidecar's design: the harness bench (§7.4), parallel attempts, judges and memory (§31), and per-model switches with the sunset rule (entry 14, §42.9–42.10).
- Entry 22 narrows it: the loops are built in the bench's pipeline and the eval suite, not in the Harness's own loop.

### How often you merge from upstream

| Option | Merge cadence |
|---|---|
| (a) | Never. The only tracking is the planned re-check of Pi's formats at M11's and M14's entries (`third_party/pig/URNETWORK.md`). Those formats barely moved since 40b509fb. PiG's docs: rpc.md +55/−6, almost all PiG-only `--listen`; session format still version 3. |
| (b1), (b2) | Continuous. PiG wrote about 53 non-merge commits a day after 2026-11-18. It released v0.8.0 (11-24), v0.9.0 (11-29) and v0.9.5 (12-11), each with an "Upgrading" list of breaking changes. v0.9.5 renamed the module path. Since 40b509fb, 75% of non-test Go files changed. `ai/` alone changed +24,852 / −13,465 lines, and `ai/` is the provider layer sidecar would bypass for its own router (§7.13). Upstream Pi puts out a minor release about weekly, 8 releases since 1.5.0 on 11-02, and PiG ports each one within 2 to 4 days. A fork either takes those ports, and resolves conflicts with its own patches each time, or ports Pi itself. |
| (c) | Per PiG release: re-test the extension. Its SDK broke in v0.8.0 (`setModel`, `waitForIdle`, types), in v0.9.0 (telemetry methods) and in v0.9.5 (the module path; `pig doctor --fix` migrates). Then re-pin the image. Upstream seams wait on the PiG owner's approval. Since 11-18, 2 PRs from people other than the creator were merged and 16 closed unmerged, bots included. |
| (d1) | Light. Harness² has 21 commits, the last on 2026-11-01. The adapter moves only with `ur`, which is ours. |

### Size against DESIGN.md §18.10's budgets

The budgets, and where the Harness sits in them:

- **The `ios_extension` leg.** It may add 7.5 MiB, or 7,864,320 B (DESIGN.md:23123).
- **The `sidecar_http` js leg.** Its goal is 41,943,040 B (DESIGN.md:23181), and about 57.8 MB is measured. Its miss gate is 74,965,628 B (DESIGN.md:23196).
- **The Harness is on neither leg.** Every Harness file carries `!ios_extension && !sidecar_http`.
- **The Harness does run in two other places:**
  - the app bindings, which §18.10 gives no numeric ceiling. The sdk's own check holds the iOS arm64 SDK binary to **96 MiB** (`sdk/build/check_apple_size.sh:7`). It was last measured at 85,431,152 B on 2026-10-06, before the sidecar role (`sdk/build/APPLE_EXTENSION_MEMORY_BUDGET.md:72`, origin/sidecar), which leaves about 14.5 MiB;
  - from M13a, the `sidecar_page` js leg (DESIGN.md:23200). Its gate is "the spike's measured stripped size plus 10%".

| Option | Size impact |
|---|---|
| (a) | A few thousand lines of in-process Go, on the legs where the Harness already runs. Anything added before M13a's size spike becomes part of the baseline; anything after counts against the 10%. Not measured, because no builds were allowed. |
| (b) | PiG's own gates put a headless embed (session API, MCP, one provider) at 28,852,224 to 34,816,000 B on darwin/arm64, and 30,380,032 to 36,413,440 B on linux/amd64 ([ratchet.toml:262-269](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/automation/perf/ratchet.toml#L262-L269)). That is 27.5 to 33.2 MiB before any sidecar code, against about 14.5 MiB of iOS SDK headroom. This is an inference: the sdk check measures the framework's archive, not a linked executable, and overlap in the Go runtime would reduce the sum. On `sidecar_page` it does not compile; even patched, it would be about 29 MB or more against a +10% gate. |
| (c), (d1) | No app leg changes. The enclave image already plans to carry `pig`, whose ceiling is 63,987,712 B on linux/amd64. Harness² needs Python 3.12 or 3.13 and has no required packages (`dependencies = []`). |

### wasm

| Option | wasm |
|---|---|
| (a) | The Harness already builds on js: "the loop and its types build, so the browser Harness can build on them" (`harness_workspace_js.go`). Features designed in process, with no shell, stay portable. |
| (b) | PiG has no js or wasip1 build. At least 5 files would need patches: 2 functions defined only for unix and windows in `ai/`, and 3 files a js build includes that import `golang.org/x/sys/unix`. `syscall` is imported in 8 packages of the js closure. Any further failures only show at compile time, and the patches diverge again at every upstream port. |
| (c), (d1) | Not applicable: these run in enclaves only. Phones and ur.io would not get the features this way. |

### Security patches

| Option | Security patches |
|---|---|
| (a) | No new third-party modules: the Harness imports only the standard library, x/text, protobuf and urnetwork packages. Patches come through sidecar's existing x/* policy (DESIGN.md §4's versions rule). One new risk: a harness that edits its own prompts, skills or guidance could keep a prompt injection it learned from untrusted input. sidecar's taint and approvals (§7.8, I-9) are where to stop that. |
| (b) | We would own the backports. PiG fixes only its latest release: "Older releases can require an upgrade to receive a fix" ([SECURITY.md:9](https://github.com/Pi-in-Go/PiG/blob/69c7e798de1040652e9f78d56595c78b7b0b42a9/.github/SECURITY.md#L9)). Its 0.8.0 changelog names 16 Go vulnerability IDs. About 66 security-related bug-ledger fixes since 0.7.0 (a keyword count, so an upper bound). PiG's 240 go.mod requirements would join sidecar's module graph, against DESIGN.md §4's rule that shared module versions move together. PiG marks no untrusted text, so taint would have to be added. |
| (c) | To get fixes, the enclave must run PiG's latest release. sidecar pins v0.7.0, now three releases and one module-path change behind. PiG's own boundary is the OS ("PiG does not sandbox …"), which in sidecar is the agents' container (§11.10). |
| (d1) | Harness² and Python in an image. Light upstream. As a bench tool, it runs only in URnetwork's test accounts. |

### License obligations

| Option | License obligations |
|---|---|
| (a) | None if the learnings are reimplemented from the paper. If Harness² code is ported, it is Apache-2.0: keep its LICENSE and NOTICE, and mark each modified file (Apache-2.0 §4). That is compatible with sidecar's MPL-2.0. |
| (b) | PiG's MIT and Pi's MIT notices. NOTICE's roughly 40 embedded components: MIT, BSD-3-Clause, ISC, BlueOak-1.0.0 and Apache-2.0. The vendored Apache-2.0 awssdk and jsonschema need their NOTICE kept and changes marked. Keeping up the SPDX SBOM and THIRD_PARTY_NOTICES if we redistribute. All permissive. |
| (c) | DCO sign-off for any upstream PR, under MIT. The extension in sidecar's repo can be MPL-2.0. The image redistributes `pig` with its NOTICE, which `dependencies.yml` already covers (CARCH-M11-02). |
| (d1) | Apache-2.0 for Harness² in the image (license text and NOTICE). The adapter is ours. |

### Time to first value

| Option | Time to first value |
|---|---|
| (a) | Can start now, on the M11 Harness. For pace: the current Harness took 12 days, 29 commits and +30,919 lines with tests (2026-11-24 to 12-05). |
| (b) | Weeks of work before reaching today's sidecar Harness: wasm patches, rebuilding 8,800 lines of rules, and size cuts. The features come only after that. |
| (c) | Waits on M14's enclave PiG path (HARN-M14-07), which isn't built. Reaches enclave users only. |
| (d1) | The fastest way to try the loop. `ur harness --agent --model --json` (HARN-M11-09) and `ur harness export` (Pi JSONL v3) exist to build an adapter on. |

## What a fork would gain

This is the honest list:

- Pi's whole feature set right away: extensions in five languages, an MCP client, the TUI, durable sessions and a catalog of 1,666 chat models. These are the reasons enclaves ship PiG as an alternative (Q-HARN-4).
- PiG's parity tests against Pi.

None of it reaches phones or ur.io, because of wasm and size. sidecar does not use the provider layer, because the router owns attestation and budgets. Enclave users already get all of it from the pinned PiG.

## Recommendation

**(a), with (d1) supporting it.**

- Put the Harness² learnings into sidecar's own Harness, as per-model data and settings that the bench measures and the sunset rule can retire (entry 14).
- Use Harness² itself, or a port of it, as an outer loop in an enclave, through an adapter for `ur harness`, to propose and test harness edits for the bench.
- Keep PiG pinned in enclaves as the alternative harness (unchanged, Q-HARN-4), re-pinned at the planned checks. The owner dropped PiG from the image instead (CO-117).
- Do not fork PiG.
- Contribute upstream only if the enclave PiG path someday needs a product-neutral seam that D664 and D665 don't already give.

## Questions for the owner

Each one gives the recommended option first. The owner decided them on 2026-12-11, as entry 22's Q-HIMP-1, Q-HIMP-7 and Q-HIMP-8 (CO-117): 1 (a), sidecar's own Harness; 2 (c), drop PiG from the image; 3 moot, with no PiG left in enclaves.

1. **Fork PiG, or keep sidecar's Harness?** This reopens Q-HARN-1 (QD-1313).
   - (a) **Keep the Harness, and add the Harness² learnings there (recommended).** It owns about 9,200 lines where a fork owns 145,000 to 1.23 million, merges nothing from upstream, keeps the js and phone builds, and adds no third-party code. sidecar's taint and approvals already guard self-edits.
   - (b) Fork PiG: merges from an upstream that changes about 14,000 lines a day and ports a Pi minor release about weekly, the 4 code blockers patched and carried through each merge, and no js build.
   - (c) A PiG extension or Piglet in enclaves only: enclave users only, with an SDK that broke in each of the last three releases.
   - (d1) Harness² as an outer bench loop. Recommended as well, alongside (a), not instead of it.
2. **The enclave's PiG pin.** sidecar pins v0.7.0 under `github.com/MichaelKinsy/PiG`. v0.9.5 is `github.com/Pi-in-Go/PiG`, pins Pi 1.9.0, and PiG fixes security issues only in its latest release.
   - (a) **Keep the planned re-checks at M11's and M14's entries, and record in the second pass that the image always takes PiG's latest release at each image build, under the new module path (recommended).** It costs nothing now, since no code links PiG and the image isn't built. It also avoids shipping an enclave PiG that gets no fixes.
   - (b) Re-pin the goldens to v0.9.5 now. The formats barely moved, so this gains little before M14.
   - (c) Drop PiG from the image. CO-1 names PiG, and Q-HARN-4 keeps it one flag away.
3. **Do PiG users in enclaves get the Harness² learnings too?**
   - (a) **Not now; the ur Harness first (recommended).** Its taint, approvals and record are what make self-editing safe. A PiG extension can follow if people ask for it.
   - (b) Yes, as a sidecar-owned PiG extension or Piglet. That adds per-release re-testing against PiG's extension SDK.

## What's unknown

- **No builds were run.** So these are not measured:
  - real binary deltas;
  - the full list of js compile failures;
  - what the Harness² features would add to the `sidecar_page` leg.
- **The feature line counts** are estimates; entry 22 puts its effort at about 4 to 6 engineer-months, refined runs and the Harness's own package among them.
- **The iOS headroom comparison** sets an archive against a linked executable. It shows direction, not an exact margin.

# sidecar's own Harness, measured on 2026-12-11

## Scope and method

- **Repositories, read only.**
  - the sidecar repository, branch `sidecar`, at `2aef0615` (2026-12-10 23:57 -0600). Its working tree was clean.
  - the sdk repository, at `origin/sidecar`, read through `git show`.
- **Nothing was built, tested or changed.** Counts come from `ls`, `wc -l`, `grep` and `git log` (measured).
- **Paths.** Relative paths in this file are inside the sidecar repository unless named otherwise.

## Files and lines

| Set | Non-test files | Non-test lines | Test files | Test lines |
|---|---|---|---|---|
| `harness_*.go` (the task's glob) | 46 | 17,469 | 41 (`harness_*_test.go`) | 10,201 |
| plus `harness.go` and `harness_test.go` | 47 | **18,053** | 42 | **11,116** |
| `cli/cmd_harness*.go`, `cli/status_harness*.go` | 5 | 1,384 | 5 | 776 |
| `record_harness.go` | 1 | 225 | 1 | 234 |
| `protocol/harness.proto` | 1 | 51 | – | – |
| sdk `origin/sidecar`: `sidecar_harness*.go` | 3 | 1,506 | 8 | 2,017 |
| **Total Harness footprint** | | **≈ 21,219** | | **≈ 14,143** |

- **Test functions.**
  - 162 top-level `func Test…` in the 42 root test files, with no fuzz or benchmark functions.
  - 15 of the 42 test files also build on js, because they carry no `!js` tag.
- **Goldens copied from PiG v0.7.0 under MIT** (`third_party/pig/URNETWORK.md`, `testdata/harness/pi-1.5.0/SOURCES.md`):
  - `testdata/harness/pi-1.5.0/`: 3 files, 84 lines;
  - `testdata/harness/rpc/`: 3 files, 78 lines;
  - `testdata/harness/events/`: 2 files, 15 lines.
  - PiG's code is linked nowhere. `dependencies.yml:209-211` reads "never linked into ur, so no leg ever links it".
- **Size in context.**
  - The root package has 1,508 non-test files and 569,337 lines, so the Harness is about 3.2% of it.
  - The repo's non-test Go, `third_party/` excluded, is 1,106,551 lines.
  - For scale: PiG's non-test Go (1,227,572 lines) is 68 times the Harness, and 1.1 times all of sidecar's Go.
- **Third-party imports.** The Harness files import only the standard library, `golang.org/x/text`, `google.golang.org/protobuf` and `github.com/urnetwork/*` (measured with grep over the import blocks). It adds no module of its own.
- **Build legs.**
  - Every Harness file carries `//go:build !ios_extension && !sidecar_http`, so neither size-budgeted leg links it.
  - `harness_daemon.go` is desktop-only (`!js && !ios && !android && !sdk_mobile_bind`).
  - The file tools and workspace are `!js`, and `harness_workspace_js.go` covers js. It says: "On js no workspace is made, so the Harness starts no local agent there; the loop and its types build, so the browser Harness can build on them."
- **History.**
  - 29 commits touch `harness*.go`, from 2026-11-24 (`055de00b`, CARCH-M11-01) to 2026-12-05 (`91d4a7dc`).
  - Together they add +30,919 and remove −424 lines, tests included. That is the Harness written in about 12 days.

## Where the 18,053 lines sit: the Pi-equivalent core and sidecar's own rules

This is my own grouping, by each file's header comment. The first group is the part a PiG base could replace. The second has no counterpart in PiG and would be needed on top of any base.

| Pi-equivalent: loop, formats, renderer (20 files, 9,246 lines) | sidecar's own rules (27 files, 8,807 lines) |
|---|---|
| `harness.go` 584 | `harness_approval.go` 330: the outward-action gate (§7.8) |
| `harness_agent.go` 848 | `harness_run.go` 218: taint written ahead, and marks |
| `harness_turn.go` 589 | `harness_send.go` 67: kind 24 `tainted_send` |
| `harness_tools_run.go` 283 | `harness_untrusted.go` 68: untrusted-data markers |
| `harness_compact.go` 229 | `harness_origin.go` 349: signed origins (D-HARN-6) |
| `harness_retry.go` 162 | `harness_record.go` 910, `harness_reopen.go` 365: the native record (§7.7, §24) |
| `harness_event.go` 614 | `harness_context_projection.go` 353: the `context_edit` planner |
| `harness_event_batch.go` 465 | `harness_guard.go` 412: MCP's guard table, in process |
| `harness_pi_json.go` 286 | `harness_tool_design.go` 533, `_evs.go` 933, `_evs_git.go` 21, `_search.go` 218, `_record.go` 525 |
| `harness_pi_message.go` 468 | `harness_tool_agents.go` 405, `harness_launch.go` 402 (§7.9) |
| `harness_pi_entry.go` 327 | `harness_tool_set.go` 130: the tool budget |
| `harness_rpc.go` 908 | `harness_workspace.go` 321, `_workspace_js.go` 38, `harness_git_path.go` 78: workspace confinement, IC-7 |
| `harness_render_terminal.go` 1,032 | `harness_support.go` 520 (§28) |
| `harness_tool.go` 356 | `harness_failure.go` 158: the failure choice, `insufficient_quota` |
| `harness_tool_registry.go` 138 | `harness_component.go` 389, `harness_host.go` 151 |
| `harness_tool_files.go` 683 | `harness_daemon.go` 447, `harness_view_log.go` 269 |
| `harness_tool_grep.go` 403 | `harness_event_sidecar.go` 197: approvals, badges, usage, `ui_request` |
| `harness_ui.go` 512 | |
| `harness_settings.go` 238 | |
| `harness_sanitize.go` 121 | |

So swapping the core for PiG could save at most about 9.2k lines. The roughly 8.8k lines of sidecar's own rules would have to be rebuilt on PiG's hooks:

- approvals;
- taint;
- signed origins;
- recording into the vault;
- MCP-parity tools;
- workspace confinement;
- the disclosure dialog.

PiG has none of these. DESIGN-COMPUTE §7.10 says "PiG marks no untrusted text".

## How much of DESIGN-COMPUTE §7 is built

The evidence is each file's header comment, the commit subjects (task IDs HARN-M11-01..10, HARN-M14-01, CTXH-M11-0x, SRCH-M13-10) and `cli/compute_surface_test.go`'s list of unbuilt forms. No compute milestone has exited: `compute_invariants_test.go` says "no compute milestone's exit has passed".

| §7 part | State | Evidence |
|---|---|---|
| 7.3, Pi's three formats (events, RPC lines, session v3 entries) | **Built** | `harness_event.go`, `harness_pi_json.go`, `harness_pi_message.go`, `harness_pi_entry.go`, `harness_rpc.go` (formats only, HARN-M14-01). Goldens come from PiG v0.7.0, which is Pi 1.5.0. |
| 7.4, the loop: prompt, steer, follow-up, abort, wait, subscribe; parallel batches with a mutation queue; length stop; retry; the failure choice; the tool budget; max turns | **Built** | `harness_turn.go`, `harness_tools_run.go`, `harness_agent.go`, `harness_retry.go`, `harness_failure.go`, `harness_tool_set.go`. `MaxTurnCount: 100` (`harness_settings.go:173`); length stop (`harness_turn.go:448, 539`). |
| 7.4, compaction | **Built, one stage** | `harness_compact.go`. The two stages of §31.6/§31.8 are not built. |
| 7.4, modes (guided/lean, strong/weak since entry 14), the meter line, the harness bench, `tools_load`, `result_read`, loop guardrails, outcome checks (§31.7) | **Not built** | grep finds no `tools_load`, `result_read`, bench, guided/lean or strong/weak. `harness_context_projection.go` is only a planner: "This planner does not register a tool". |
| 7.5, tools on the local profile | **Built** | Pi's file tools; `grep` and `find` in Go, "never rg or fd"; `evs_*`, `search`, `record_*`; local `agent_*`; `support_*`; `web_search`; `git` (`git_tool.go`); `models_list`; `compute_*` (each from its `RegisterHarnessTool` call site). |
| 7.5, tools still missing | **Not built** | The enclave profile (container file tools and `bash`, HARN-M14-05); `rg` over EVS (§32); `ask_person` (§33). `web_fetch` is in `SmallToolNames` (`harness_settings.go:185`), but no Harness tool registers it yet. |
| 7.6, events, sidecar's events, the batcher, the ui broker with disclosure | **Built** | `harness_event*.go`, `harness_ui.go` |
| 7.7, the native record, reopen, continue/fork/export | **Built** | `harness_record.go`, `harness_reopen.go`; commit `22298613`; `ur harness export`, `continue`, `runs`, `show` (CTXH-M11-0x) |
| 7.8, approvals, taint, marks, kind 24, untrusted markers, origins | **Built for the local Harness** | `harness_approval.go`, `harness_run.go`, `harness_send.go`, `harness_untrusted.go`, `harness_origin.go` |
| 7.9, agents launching agents | **Built locally**; remote reach not built (HARN-M14-04) | `harness_launch.go`, `harness_tool_agents.go` |
| 7.10, attach and management | **Formats only.** `ur harness rpc`, `--enclave`, `--manage`, own devices and PiG in the image are not built (HARN-M14-02..11) | `cli/compute_surface_test.go:154-158`: "registered, and refused until HARN-M14-03's attach lands" |
| 7.11, the console | **The line renderer is built** (HARN-M11-09). The CO-61..63 console (three regions, Stop pill, `--plain`) is not. | `harness_render_terminal.go`; no `--plain` in `cli/cmd_harness.go` |
| 7.12, models in attached harnesses (CO-52) | **Not built** | Pending rows for HARN-M11-11 and HARN-M11-12 at `compute_invariants_test.go:1298-1312` |
| M13a, the page Worker's Harness | **Not built** | The `sidecar_page` leg does not exist yet. `check/compute_browser_leg_test.go:6` points ahead to HARN-M13-01. |

In short:

- **Built:** M11's core, which is the loop, local tools, events, record, approvals and taint, and local sub-agents. It is roughly the M11 half of §7.
- **Not built:**
  - the attach link (M14);
  - the enclave profile;
  - the modes, meter and bench (CO-56/57);
  - the console (CO-61..63);
  - CO-52;
  - the §31 amplifier waves past single-stage compaction.

Every one of these is sidecar-specific work. Nothing in PiG supplies it.

## Tests

- **Unit tests.** 162 root test functions over the Harness: 11,116 lines in 42 files. Areas they cover, by file name:
  - approval, compaction, compute attribution, context projection;
  - daemon, events, failure, git-path, guard and guard parity;
  - host, IC-7 (no process or socket from a local agent), launch, origin, Pi entries;
  - record, terminal render, reopen, RPC, run hooks, run;
  - sanitize, send, support, system journal;
  - tool agents, tool evs and its working set, tool files, tool record, tool search, tool set, tools;
  - turn, ui, untrusted, work receive, workspace.
- **Elsewhere.** 776 lines of cli tests, 234 for `record_harness`, and 2,017 in the sdk.
- **Planned.** DESIGN-COMPUTE §18's Harness rows include "event JSON goldens against Pi 1.5.0; RPC interop with pinned `pig --mode rpc`; exports that PiG opens" (DESIGN-COMPUTE.md:4988). INTEGRATION-SECOND-PASS.md adds HSTR-1..19 for entry 14.

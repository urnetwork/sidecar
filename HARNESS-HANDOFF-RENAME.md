# Renaming the code for owner decisions 818 and 820

The design side is commit bad00df8 on `design/co52` (from origin/sidecar at 7abd5247). The code side is a task of its own; this lists, for it, every tracked file outside design/ at 7abd5247 that holds a name owner decision 818 changes or keeps. Paths are from the sidecar repo's root. **[memory work]** marks the nine files that the memory-streaming commit 99714999 also changes. It's on `sidecar` and `main`, so rename on top of it.

## What changes, and what stays

- `ur install-harness` is `ur install`, and `ur uninstall-harness` is `ur uninstall` (DESIGN.md §16.7; DESIGN-COMPUTE.md §8.8).
- Harness ids take their binaries' names: `claude-code` is `claude`; `cursor` is `grok`, Grok Build, formerly Cursor, whose `grok` CLI, Agents Window and legacy Cursor CLI all read the `~/.cursor` files `ur install grok` writes; `codex` stays; the Harness's `ur-harness` is `ur`.
- The product recURd is sidecar: the skill `recurd` is `sidecar` (skill/recurd/SKILL.md moves to skill/sidecar/SKILL.md), `tag:recurd` is `tag:sidecar`, FB's product `recurd` is `sidecar`, and the record exports name `sidecar` (OCSF `metadata.product`, `api.operation` `sidecar.<kind>`, OTel `sidecar.*`).
- Kept, external: Claude Code's `x-claude-code-session-id` header and the `service.name` its telemetry sends, `claude-code`, which the daemon maps to `claude`; Cursor's hook and setting names (`beforeMCPExecution`, `afterFileEdit`, `failClosed`, ...) and the `~/.cursor` paths; github.com/anthropics/claude-code and claude.com/claude-code URLs.
- Moved by owner decision 820: every ur.io/recurd/ path is under ur.io/app/ (release tree, release key, hosts list, the key sets, mmm's page) and the record log's origin is `ur.io/app/log/<id>`. Kept, ours: the domain recurd.dev (deprecated; it redirects to https://ur.io/app). Reserved labels: `sidecar` joins `recurd` (owner decision 818).
- Outside this repo: recurd.dev's 301 and the apex's redirect (mmm, warp), the ur.io/app/ files (mmm), and warp's copy of dns_reserved_labels.txt; the design commit's report lists them.
- The two design-reading tests that quoted the old names, TestAclPolicyFixturesAreTheDesigns and TestRecordMdExportClaimsHold, follow the design since b9e689a9.

## Done on design/co52

- b9e689a9: `tag:recurd` is `tag:sidecar` in the code, tests and testdata, and the record's export names are `sidecar` (OCSF `metadata.product`, `api.operation` `sidecar.<kind>`, OTel `sidecar.*` events and attributes); record_md_test.go holds RECORD.md's new phrase. Left for the rest of this task: the OTel service name `recurd` and scope `urnetwork.recurd`.
- 65c2b6b6: every ur.io/recurd/ path moves to ur.io/app/ (owner decision 820), the record log's origin `ur.io/app/log/<id>` among them, with the packet vector regenerated; and `sidecar` joins `recurd` among the reserved labels (owner decision 818). Outside this repo, still to do: mmm's page, hosts list, release tree, release key, key sets and recurd.dev's 301; warp's copy of dns_reserved_labels.txt and the apex's redirect.
- 955a4841: what b9e689a9 and 65c2b6b6 left stale, found by the merged tree's tests. Team's starting document compiles to other rows under `tag:sidecar` (the tag's atom, and with it grant 1's rule id), so `testdata/acl/vectors/team_start_rows.hex` holds the rows its test prints and `testdata/agents/rows/team_start_agent_repos_rows.hex` is regenerated with `SIDECAR_REGENERATE_AGENTS_ROWS=1`; `dns_screen_test.go` counts six of URnetwork's own names (five again since b95a0e45). Neither golden holds a name in plain text, so neither is in the lists below: a grep for `recurd` does not find a vector that embeds a name's hash, and the rest of this task should run every test that compiles or hashes what it renames.
- b95a0e45: `sidecar` is reserved as a network name only (the owner's answer of 2026-12-02, in 818). It stays in `dns_reserved_labels.txt` and section 12.5's block and leaves the two brand files, so a host such as `sidecar.<net>.<root>` passes; `dns_screen_test.go` counts five again, and `testdata/dns/screen.json` and `labels.json` hold both sides.

## 1. `install-harness` and `claude-code`

Every tracked file outside design/ that holds either at 7abd5247 (236 files), by what it is.

### 1a. The CLI command: registration, usage, messages and comments naming `ur install-harness` or `ur uninstall-harness`

- `cli/admin_settings_cmd.go`: install-harness ×1
- `cli/cmd_daemon.go`: install-harness ×2
- `cli/cmd_disclosures.go`: install-harness ×1
- `cli/cmd_gateway.go`: install-harness ×3
- `cli/cmd_gateway_config.go`: install-harness ×3
- `cli/cmd_gateway_install.go`: install-harness ×2 (uninstall-harness ×1)
- `cli/cmd_gateway_refresh.go`: install-harness ×4
- `cli/cmd_gateway_run.go`: install-harness ×1
- `cli/cmd_gateway_status.go`: install-harness ×1
- `cli/cmd_gateway_uninstall.go`: install-harness ×4 (uninstall-harness ×3); the inverse command, `uninstall-harness`
- `cli/cmd_hook.go`: install-harness ×1
- `cli/cmd_install_harness.go`: install-harness ×9 (uninstall-harness ×1), claude-code ×1, the path names it; the command, `install-harness`; the file name with it
- `cli/status_context.go`: install-harness ×1
- `cli/status_harness.go`: install-harness ×1
- `cli/status_settings.go`: install-harness ×6
- `cli/status_telemetry.go`: install-harness ×1
- `config_settings.go`: install-harness ×2
- `config_settings_admin.go`: install-harness ×1
- `enclave_container_socket.go`: install-harness ×2
- `gateway_grant.go`: install-harness ×2
- `gateway_responses.go`: install-harness ×1
- `gateway_search.go`: install-harness ×3
- `gateway_server.go`: install-harness ×1
- `gateway_token.go`: install-harness ×1
- `harness_guard.go`: install-harness ×1
- `mcp/guard.go`: install-harness ×1
- `mcp/harness_cloud.go`: install-harness ×1
- `mcp/harness_config.go`: install-harness ×1
- `mcp/harness_hash.go`: install-harness ×3
- `mcp/harness_install.go`: install-harness ×6, claude-code ×1
- `mcp/harness_install_gateway.go`: install-harness ×14 (uninstall-harness ×8)
- `mcp/harness_install_gateway_codex.go`: install-harness ×2
- `mcp/harness_install_skill.go`: install-harness ×1, claude-code ×1
- `mcp/harness_telemetry.go`: install-harness ×3
- `mcp/hook_bind.go`: install-harness ×1
- `mcp/hook_codex.go`: install-harness ×1
- `mcp/ingest_model.go`: install-harness ×2
- `mcp/ingest_telemetry.go`: install-harness ×4
- `protocol/config.pb.go`: install-harness ×1
- `protocol/config.proto`: install-harness ×1
- `settings_mcp.go`: install-harness ×5
- `sidecartest/conformance/codex.go`: install-harness ×1; a comment naming `ur install-harness`
- `sidecartest/conformance/live.go`: install-harness ×1
- `sidecartest/conformance/target.go`: install-harness ×1
- `skill_text.go`: install-harness ×2
- `support_skill.go`: install-harness ×1

### 1b. Harness ids in production code (`claude-code`, which becomes `claude`)

- `agents_card.go`: claude-code ×1
- `directory_run.go`: claude-code ×1
- `gateway_settings.go`: claude-code ×3, keep the external name on lines 107, 240; the map keys `"claude-code"` are ids; the header value `X-Claude-Code-Session-Id` is Claude Code's and stays
- `mcp/harness_install_claude.go`: claude-code ×1
- `mcp/hook.go`: claude-code ×1
- `mcp/hook_claude.go`: claude-code ×2
- `models_key.go`: claude-code ×2
- `protocol/directory.pb.go`: claude-code ×1; generated from directory.proto
- `protocol/directory.proto`: claude-code ×1; the `harness` field's comment
- `sidecartest/approval_suite.go`: claude-code ×1
- `sidecartest/directory_load.go`: claude-code ×1 **[memory work]**
- `sidecartest/fake_harness.go`: claude-code ×1
- `sidecartest/fs98.go`: claude-code ×1
- `sidecartest/fs98_app.go`: claude-code ×1

### 1c. Tests

- `acl_grant_keep_test.go`: claude-code ×1
- `agents_card_test.go`: claude-code ×2
- `cli/cmd_devices_test.go`: claude-code ×1
- `cli/cmd_gateway_install_test.go`: install-harness ×16 (uninstall-harness ×3)
- `cli/cmd_gateway_test.go`: claude-code ×2
- `cli/cmd_hook_test.go`: claude-code ×9
- `cli/cmd_install_harness_test.go`: install-harness ×20, claude-code ×10, the path names it; the file name with it
- `cli/compute_surface_test.go`: install-harness ×2
- `cli/daemon_harness_websearch_test.go`: install-harness ×1
- `cli/daemon_record_s9_test.go`: install-harness ×1
- `cli/daemon_search_claim_test.go`: claude-code ×1
- `cli/daemon_search_host_test.go`: claude-code ×1
- `cli/daemon_search_record_filters_test.go`: claude-code ×1
- `cli/daemon_tls_edge_login_test.go`: claude-code ×1
- `cli/relay_test.go`: claude-code ×1
- `cli/status_context_test.go`: install-harness ×1, claude-code ×3
- `cli/status_harness_test.go`: claude-code ×2
- `cli/status_settings_test.go`: install-harness ×2, claude-code ×2
- `cli/status_telemetry_test.go`: claude-code ×1
- `directory_claim_test.go`: claude-code ×2 **[memory work]**
- `directory_decode_reader_test.go`: claude-code ×1
- `directory_fields_test.go`: claude-code ×3
- `directory_fold_test.go`: claude-code ×1 **[memory work]**
- `directory_index_test.go`: claude-code ×2
- `directory_run_test.go`: claude-code ×2
- `directory_stub_test.go`: claude-code ×2
- `directory_worker_test.go`: claude-code ×1
- `enclave_container_socket_test.go`: claude-code ×4
- `evs_index_erase_test.go`: claude-code ×3
- `evs_index_record_test.go`: claude-code ×4
- `gateway_bind_test.go`: claude-code ×3
- `gateway_grant_test.go`: claude-code ×4
- `gateway_search_test.go`: install-harness ×2, claude-code ×18
- `gateway_token_test.go`: claude-code ×4
- `harness_guard_parity_test.go`: install-harness ×1
- `mcp/catalog_test.go`: claude-code ×1
- `mcp/harness_cloud_test.go`: claude-code ×3
- `mcp/harness_install_gateway_test.go`: install-harness ×3 (uninstall-harness ×3)
- `mcp/harness_install_test.go`: install-harness ×1, claude-code ×23
- `mcp/harness_telemetry_test.go`: install-harness ×1, claude-code ×23
- `mcp/hook_locked_test.go`: claude-code ×1
- `mcp/hook_test.go`: claude-code ×42
- `mcp/ingest_context_test.go`: claude-code ×1
- `mcp/ingest_directory_test.go`: claude-code ×8
- `mcp/ingest_model_test.go`: claude-code ×5, keep the external name on line 53; line 53 feeds Claude Code's own `service.name`, `claude-code`: keep it, and expect `claude`
- `mcp/ingest_prompts_test.go`: claude-code ×4
- `mcp/ingest_runcard_test.go`: claude-code ×3
- `mcp/ingest_telemetry_test.go`: install-harness ×1, claude-code ×3
- `mcp/ingest_test.go`: claude-code ×9
- `mcp/restore_apply_test.go`: claude-code ×1
- `mcp/restore_attribute_test.go`: claude-code ×4
- `mcp/restore_point_test.go`: claude-code ×2
- `mcp/server_test.go`: claude-code ×1
- `mcp/tools_agents_test.go`: claude-code ×2
- `mcp/tools_bridge_test.go`: claude-code ×1
- `mcp/tools_directory_test.go`: claude-code ×1
- `mcp/tools_dns_test.go`: claude-code ×1
- `mcp/tools_evs_test.go`: claude-code ×1 **[memory work]**
- `mcp/tools_mail_test.go`: claude-code ×1
- `mcp/tools_record_test.go`: claude-code ×1
- `mcp/tools_restore_test.go`: claude-code ×2
- `mcp/tools_search_test.go`: claude-code ×1
- `mcp/tools_socket_test.go`: claude-code ×1
- `models_key_test.go`: claude-code ×2
- `record_approval_state_test.go`: claude-code ×1
- `record_body_test.go`: claude-code ×1
- `record_disclose_ancestor_test.go`: claude-code ×2
- `record_disclose_test.go`: claude-code ×2 **[memory work]**
- `record_effect_bridge_test.go`: claude-code ×1
- `record_erase_index_test.go`: claude-code ×2
- `record_export_test.go`: claude-code ×1 **[memory work]** **Done in b9e689a9:** expects the `sidecar` export names.
- `record_model_test.go`: claude-code ×3
- `record_other_ledger_test.go`: claude-code ×1
- `record_projection_test.go`: claude-code ×3
- `record_run_ancestor_test.go`: claude-code ×3
- `record_run_test.go`: claude-code ×1
- `record_seal_test.go`: claude-code ×1
- `record_team_test.go`: claude-code ×3 **[memory work]**
- `record_vectors_fixture_test.go`: claude-code ×3
- `search_run_card_test.go`: claude-code ×13
- `session_gateway_test.go`: claude-code ×2
- `sidecartest/fault/fs84_test.go`: claude-code ×1 **[memory work]**
- `sidecartest/fault/fs88_search_test.go`: claude-code ×1
- `sidecartest/fault/fs88_test.go`: claude-code ×1 **[memory work]**
- `sidecartest/fault/s13_search_test.go`: claude-code ×1
- `support_client_test.go`: claude-code ×1
- `support_files_test.go`: claude-code ×2
- `websearch_daemon_test.go`: claude-code ×2

### 1d. Testdata (contents, or the path itself)

- `testdata/fuzz/FuzzDirectoryDecode/announce-cut`: claude-code ×1
- `testdata/fuzz/FuzzDirectoryDecode/announce-run`: claude-code ×1
- `testdata/fuzz/FuzzDirectoryDecode/announce-title-past-cap`: claude-code ×1
- `testdata/fuzz/FuzzDirectoryDecode/announce-worker`: claude-code ×1
- `testdata/fuzz/FuzzDirectoryDecode/announce-worker-platform-unknown`: claude-code ×1
- `testdata/gateway/install/codex_ur.config.toml`: install-harness ×1
- `testdata/harness/claude-code-permission-request.json`: the path names it
- `testdata/harness/claude-code-post-tool-use-bash.json`: the path names it
- `testdata/harness/claude-code-pre-tool-use-edit.json`: the path names it
- `testdata/harness/claude-code-pre-tool-use-mcp.json`: the path names it
- `testdata/harness/claude-code-pre-tool-use-webfetch.json`: the path names it
- `testdata/harness/claude-code-session-end.json`: the path names it
- `testdata/harness/claude-code-session-resume.json`: the path names it
- `testdata/harness/claude-code-session-start.json`: the path names it
- `testdata/harness/claude-code/2.1.295/events/01-SessionStart.json`: the path names it
- `testdata/harness/claude-code/2.1.295/events/02-UserPromptSubmit.json`: the path names it
- `testdata/harness/claude-code/2.1.295/events/03-PreToolUse-Edit.json`: the path names it
- `testdata/harness/claude-code/2.1.295/events/04-PostToolUse-Edit.json`: the path names it
- `testdata/harness/claude-code/2.1.295/events/05-PreToolUse-Bash.json`: the path names it
- `testdata/harness/claude-code/2.1.295/events/06-PostToolUse-Bash.json`: the path names it
- `testdata/harness/claude-code/2.1.295/events/07-PermissionRequest-mail_send.json`: the path names it
- `testdata/harness/claude-code/2.1.295/events/08-PreToolUse-mail_send.json`: the path names it
- `testdata/harness/claude-code/2.1.295/events/09-PostToolUse-mail_send.json`: the path names it
- `testdata/harness/claude-code/2.1.295/events/10-Stop.json`: the path names it
- `testdata/harness/claude-code/2.1.295/events/11-SessionEnd.json`: the path names it
- `testdata/harness/claude-code/2.1.295/expected.json`: the path names it
- `testdata/harness/claude-code/2.1.295/manifest.json`: claude-code ×1, the path names it
- `testdata/harness/install/claude-code-required.diff`: claude-code ×11, the path names it
- `testdata/harness/install/claude-code-telemetry.diff`: claude-code ×11, the path names it
- `testdata/harness/install/claude-code.diff`: claude-code ×11, the path names it
- `testdata/harness/install/claude-code/home/.claude.json`: the path names it
- `testdata/harness/install/claude-code/home/.claude/settings.json`: the path names it

### 1e. External facts to keep

- `.githooks/commit-msg`: claude-code ×1; filters AI attribution by claude.com/claude-code: keep
- `gateway_bind.go`: claude-code ×1, keep the external name on line 16; a comment naming Claude Code's header: keep

### 1f. Documents outside design/

- `DESIGN-COMPUTE-AMENDMENTS.md`: install-harness ×1; QD-1382 cites `ur install-harness` as the hyphenated style of 2026-11-24: kept as written
- `DESIGN-COMPUTE.md`: install-harness ×37 (uninstall-harness ×2), claude-code ×7, keep the external name on lines 2250, 2331, 9145; changed by the design commit
- `DESIGN-REVIEW3.md`: install-harness ×1; a review of an earlier build: kept as written
- `DESIGN-REVIEW3b.md`: install-harness ×1; a review of an earlier build: kept as written
- `DESIGN.md`: install-harness ×11, claude-code ×4; changed by the design commit
- `FEEDBACK-SYSTEM.md`: claude-code ×1; changed by the design commit
- `HANDOFF.md`: install-harness ×1; changed by the design commit
- `INTEGRATION.md`: install-harness ×2; changed by the design commit
- `cli/UI.md`: install-harness ×2; records the spellings `ur` implements: change it with the command
- `support_skill_notes.md`: install-harness ×1; changed by the design commit

### 1g. Research notes (external facts: issue links and quotes about Claude Code; keep)

- `research_notes/Agent sidecar message landscape/feedback_loops.md`: claude-code ×4
- `research_notes/Agent sidecar message landscape/messaging_audit.md`: claude-code ×7
- `research_notes/Agent work record gaps and features/ai_impact_measurement.md`: claude-code ×6
- `research_notes/Agent work record gaps and features/assurance_demand.md`: claude-code ×1
- `research_notes/Agent work record gaps and features/oss_ai_provenance.md`: claude-code ×28
- `research_notes/Agent work record gaps and features/record_feature_benchmark.md`: claude-code ×41
- `research_notes/Agent work record gaps and features/user_voice_record.md`: claude-code ×156
- `research_notes/Agent work record gaps and features/verifiable_record_tech.md`: claude-code ×6
- `research_notes/Bittensor TEE inference and enclaves/saygm_gamma_terms.md`: claude-code ×1
- `research_notes/Brave web search tool/hosted_search_in_harnesses.md`: claude-code ×28
- `research_notes/Compute extension building blocks/gateway_harness_compat.md`: claude-code ×23
- `research_notes/Private agent network market hypothesis/community_complaints.md`: claude-code ×11
- `research_notes/Sidecar pitch4 differentiation directions/L1-1.01-open-harness-user-voice.md`: claude-code ×1
- `research_notes/Sidecar pitch4 differentiation directions/L1-1.02-coordination-parallel-agents.md`: claude-code ×10
- `research_notes/Sidecar pitch4 differentiation directions/L1-1.03-cloud-agent-private-reach.md`: claude-code ×21
- `research_notes/Sidecar pitch4 differentiation directions/L1-1.05-model-access-and-provenance.md`: claude-code ×5
- `research_notes/Sidecar pitch4 differentiation directions/L1-1.06-competitive-refresh-and-standards.md`: claude-code ×3
- `research_notes/Sidecar pitch4 differentiation directions/L2-2.02-can-a-userspace-sidecar-run-inside-each-vendor-s.md`: claude-code ×17
- `research_notes/Sidecar pitch4 differentiation directions/L2-2.06-are-the-hubs-and-bridges-that-join-agents-from-d.md`: claude-code ×1
- `research_notes/Sidecar pitch4 differentiation directions/L2-2.08-in-companies-with-5-150-engineers-below-the-ente.md`: claude-code ×37
- `research_notes/Sidecar pitch4 differentiation directions/L2-2.14-would-local-model-developers-and-their-security.md`: claude-code ×8
- `research_notes/Sidecar pitch4 differentiation directions/L2-2.15-would-teams-pay-for-a-network-identity-per-agent.md`: claude-code ×7
- `research_notes/Sidecar pitch4 differentiation directions/L3-3.03-are-the-platforms-nearest-to-pitch4-s-record-add.md`: claude-code ×5
- `research_notes/Sidecar pitch4 differentiation directions/L3-3.04-what-can-the-sidecar-do-on-a-developer-s-machine.md`: claude-code ×2
- `research_notes/Sidecar pitch4 differentiation directions/L3-3.05-what-do-us-defense-and-federal-rules-and-defense.md`: claude-code ×2
- `research_notes/Sidecar pitch4 differentiation directions/L3-3.06-how-common-are-clients-ai-use-terms-in-the-contr.md`: claude-code ×4
- `research_notes/Sidecar pitch4 differentiation directions/L3-3.07-can-an-organization-insert-a-recording-proxy-bet.md`: claude-code ×1
- `research_notes/Sidecar pitch4 differentiation directions/L3-3.08-in-the-hosted-sandboxes-that-2-02-rated-conditio.md`: claude-code ×14
- `research_notes/Sidecar pitch4 differentiation directions/L3-3.12-is-there-buyer-demand-beyond-lawyers-advice-for.md`: claude-code ×2
- `research_notes/Sidecar pitch4 differentiation directions/L4-4.01-what-share-of-coding-agent-sessions-run-in-surfa.md`: claude-code ×10
- `research_notes/Sidecar pitch4 differentiation directions/L4-4.02-are-the-platforms-nearest-to-pitch4-s-record-abo.md`: claude-code ×3
- `research_notes/Sidecar pitch4 differentiation directions/L4-4.04-are-clients-writing-ai-use-mandates-and-producti.md`: claude-code ×3
- `research_notes/Sidecar pitch4 differentiation directions/SYNTH-1.01-open-harness-user-voice.md`: claude-code ×2
- `research_notes/Sidecar pitch4 differentiation directions/SYNTH-1.06-competitive-refresh-and-standards.md`: claude-code ×5
- `research_notes/Sidecar pitch4 differentiation directions/SYNTH-1.08-buyer-evidence-artifacts.md`: claude-code ×3
- `research_notes/Sidecar pitch4 differentiation directions/SYNTH-1.10-willingness-to-pay.md`: claude-code ×40
- `research_notes/Sidecar positioning and market gaps/coordination_alternatives.md`: claude-code ×9
- `research_notes/Sidecar positioning and market gaps/demand_segments_pricing.md`: claude-code ×5
- `research_notes/Sidecar positioning and market gaps/incumbent_bundling.md`: claude-code ×8
- `research_notes/Team launch competitive landscape/agent_infrastructure.md`: claude-code ×21
- `research_notes/Top sidecar overlap tools/memory_usage.md`: claude-code ×6
- `research_notes/User gaps in top tools/agent_user_gaps.md`: claude-code ×17
- `research_notes/User gaps in top tools/inbox_audit_user_gaps.md`: claude-code ×3
- `research_notes/User gaps in top tools/mcp_memory_user_gaps.md`: claude-code ×11

## 2. `cursor` as a harness id (becomes `grok`)

Files whose code, comments or paths use `cursor` as the harness id: `cursorHookHarness`, `FakeHarnessCursor`, `ur hook cursor`, `install-harness cursor`, a run's `Harness: "cursor"`, the models key's `"cursor"` entry, the telemetry mapping and testdata/harness/cursor*. Pagination cursors are not listed. Cursor's own hook names and the `~/.cursor` paths stay; the adapters' file names (`hook_cursor.go`, `harness_install_cursor.go`) may follow the id or keep the files' origin.

### 2a. Production code

- `cli/cmd_install_harness.go`: 1 line; usage `<claude-code|codex|cursor>`
- `directory_run.go`: 1 line; a comment listing the ids
- `mcp/harness_evidence.go`: 4 lines
- `mcp/harness_install.go`: 2 lines
- `mcp/harness_install_cursor.go`: the path names it; the install adapter; its `~/.cursor` paths stay
- `mcp/harness_install_gateway.go`: 1 line
- `mcp/harness_telemetry.go`: 1 line; the message "cursor documents no OpenTelemetry exporter setting"
- `mcp/hook.go`: 2 lines
- `mcp/hook_cursor.go`: 5 lines, and the path names it; `const cursorHookHarness = "cursor"`, the hook adapter
- `mcp/ingest_context.go`: 1 line
- `mcp/ingest_model.go`: 2 lines; `service.name` containing "cursor" maps to the id: keep the match, map to `grok`
- `mcp/ingest_tools.go`: 1 line
- `mcp/restore_hold.go`: 1 line
- `protocol/directory.pb.go`: 1 line; generated
- `protocol/directory.proto`: 1 line; the `harness` field's comment
- `settings_mcp.go`: 1 line; a comment on `ur hook cursor`; its `.cursor` paths stay
- `sidecartest/fake_harness.go`: 5 lines; `FakeHarnessCursor = "cursor"`

### 2b. Tests

- `cli/cmd_gateway_install_test.go`: 2 lines
- `cli/cmd_hook_test.go`: 1 line
- `cli/cmd_install_harness_test.go`: 9 lines
- `cli/status_harness_test.go`: 2 lines
- `cli/status_settings_test.go`: 2 lines
- `mcp/actions_suite_test.go`: 1 line
- `mcp/conformance_test.go`: 5 lines
- `mcp/harness_cloud_test.go`: 2 lines
- `mcp/harness_evidence_test.go`: 1 line
- `mcp/harness_install_gateway_test.go`: 2 lines
- `mcp/harness_install_test.go`: 3 lines
- `mcp/harness_telemetry_test.go`: 4 lines
- `mcp/hook_test.go`: 1 line
- `mcp/ingest_test.go`: 7 lines
- `mcp/restore_point_test.go`: 2 lines
- `mcp/restore_suite_test.go`: 4 lines
- `models_key_test.go`: 3 lines; the models key's `"cursor"` entry
- `search_run_card_test.go`: 4 lines
- `sidecartest/fault/fs26_test.go`: 3 lines
- `sidecartest/fault/fs88_search_test.go`: 1 line
- `sidecartest/fault/fs88_test.go`: 1 line **[memory work]**
- `websearch_daemon_test.go`: 2 lines

### 2c. Testdata

- `testdata/harness/cursor-after-file-edit.json`: the path names it
- `testdata/harness/cursor-after-mcp-execution.json`: the path names it
- `testdata/harness/cursor-after-shell-execution.json`: the path names it
- `testdata/harness/cursor-before-mcp-execution.json`: the path names it
- `testdata/harness/cursor/docs-2026-11-05/events/01-beforeSubmitPrompt.json`: the path names it
- `testdata/harness/cursor/docs-2026-11-05/events/02-afterFileEdit.json`: the path names it
- `testdata/harness/cursor/docs-2026-11-05/events/03-afterShellExecution.json`: the path names it
- `testdata/harness/cursor/docs-2026-11-05/events/04-beforeMCPExecution-mail_send.json`: the path names it
- `testdata/harness/cursor/docs-2026-11-05/events/05-afterMCPExecution-mail_send.json`: the path names it
- `testdata/harness/cursor/docs-2026-11-05/events/06-stop.json`: the path names it
- `testdata/harness/cursor/docs-2026-11-05/expected.json`: the path names it
- `testdata/harness/cursor/docs-2026-11-05/manifest.json`: the path names it
- `testdata/harness/install/cursor-required.diff`: 6 lines, and the path names it
- `testdata/harness/install/cursor.diff`: 6 lines, and the path names it
- `testdata/harness/install/cursor/home/.cursor/hooks.json`: the path names it
- `testdata/harness/install/cursor/home/.cursor/mcp.json`: the path names it

## 3. `recurd`, any case (the product's name, the skill, the tag, FB's product, the exports)

Every code and testdata file outside design/ that holds "recurd" in any case at 7abd5247. The counts name what each holds; `recURd` alone is the product's name in prose or comments. The skill directory skill/recurd/ moves to skill/sidecar/, its `name: recurd` and `<!-- recurd:profiles … -->` markers with it.

### 3a. Production code, the skill and policy files

- `acl_team_start.go`: tag:recurd ×1 **Done in b9e689a9:** `tag:recurd` is `tag:sidecar`.
- `acl_team_start.hujson`: tag:recurd ×3, recURd ×1; Team's starting policy and its `tag:recurd` **Done in b9e689a9:** `tag:sidecar`, its comment too.
- `agents_graph.go`: recURd ×1
- `agents_person.go`: recURd ×1
- `agents_tools.go`: recURd ×7, "recurd" ×1
- `approval_compute_support.go`: recURd ×1, Recurd ×1, "recurd" ×1; `supportProductRecurd = "recurd"`, FB's product: becomes `sidecar`
- `cli/cmd_gateway_uninstall.go`: recURd ×1
- `harness.go`: recURd ×5
- `harness_agent.go`: recURd ×3
- `harness_component.go`: recURd ×1
- `harness_record.go`: recURd ×1
- `harness_support.go`: recURd ×1
- `harness_tool_registry.go`: recURd ×1
- `harness_tool_set.go`: recURd ×1
- `harness_untrusted.go`: recURd ×1
- `mcp/harness_hash.go`: recurd ×1
- `mcp/harness_install.go`: recurd ×4, recURd ×1
- `mcp/harness_install_skill.go`: recurd ×2, recURd ×1
- `mcp/tools_agents.go`: recURd ×2
- `record_body.go`: Recurd ×1; checks the support product against `supportProductRecurd`
- `record_export_ocsf.go`: recurd.<kind> ×1, "recURd" ×1, recurd ×1, recurd.* ×1; OCSF `metadata.product` `recURd` and `api.operation` `recurd.<kind>` **Done in b9e689a9:** the operation prefix `sidecar.` and `metadata.product` `sidecar`.
- `record_export_otel.go`: recurd.<attribute> ×11, recurd ×2, recurd.* ×1, "recurd" ×1, urnetwork.recurd ×1; OTel service `recurd`, scope `urnetwork.recurd`, event and attribute prefix `recurd.` **Done in b9e689a9:** the event prefix, attribute stem and keys are `sidecar.`; the service name `recurd` and scope `urnetwork.recurd` remain.
- `settings.go`: recURd ×1
- `sidecartest/fault/fs_acl_m6.go`: tag:recurd ×6, recurd ×2, "recurd" ×1 **Done in b9e689a9:** `tag:recurd` is `tag:sidecar`.
- `sidecartest/fault/fs_team_m6.go`: "recurd" ×6, recurd ×6, tag:recurd ×2 **Done in b9e689a9:** `tag:recurd` is `tag:sidecar`.
- `sidecartest/fault/gate_m6.go`: recURd ×1
- `sidecartest/suite_team.go`: "recurd" ×3 **Done in b9e689a9:** `tag:recurd` is `tag:sidecar`.
- `skill/recurd/SKILL.md`: recurd:profiles ×6, name: recurd ×1, recURd ×1, the path names it; the skill: moves to skill/sidecar/SKILL.md, `name: sidecar`
- `skill_settings.go`: recURd ×2
- `skill_text.go`: skill/recurd ×2, recurd ×2, recurd:profiles ×2, recURd ×1, "recurd" ×1
- `support_push_topic.go`: recURd ×2, Recurd ×1; the support product `recurd`, the dock's thread
- `support_skill.go`: recurd ×2

### 3b. Tests

- `acl_compile_test.go`: recurd ×10, tag:recurd ×7, "recurd" ×3, recurd.<attribute> ×3 **Done in b9e689a9:** `tag:recurd` is `tag:sidecar`.
- `acl_policy_test.go`: "recurd" ×7 **Done in b9e689a9:** `tag:recurd` is `tag:sidecar`.
- `acl_selector_test.go`: tag:recurd ×2, "recurd" ×1, tag:Recurd ×1 **Done in b9e689a9:** `tag:recurd` is `tag:sidecar`.
- `acl_team_start_test.go`: recurd ×1, "recurd" ×1, tag:recurd ×1 **Done in b9e689a9:** `tag:recurd` is `tag:sidecar`.
- `agent_repos_acl_forms_test.go`: recurd ×13, "recurd" ×3, tag:recurd ×3 **Done in b9e689a9:** `tag:recurd` is `tag:sidecar`.
- `agents_kinds_team_test.go`: recurd ×2, "recurd" ×1 **Done in b9e689a9:** `tag:recurd` is `tag:sidecar`.
- `agents_tools_test.go`: recURd ×3
- `approval_compute_support_test.go`: "recurd" ×1
- `bridge_compile_route_self_test.go`: "recurd" ×5, recurd ×5 **Done in b9e689a9:** `tag:recurd` is `tag:sidecar`.
- `cli/compute_surface_test.go`: recURd ×1
- `disclosure_registry_test.go`: recurd ×1; `support:recurd` among the ids it parses
- `harness_support_test.go`: recurd ×4, recURd ×2
- `harness_test.go`: recURd ×1
- `mcp/harness_install_test.go`: recURd ×1
- `record_export_test.go`: recurd.<attribute> ×3, "recURd" ×1 **[memory work]** **Done in b9e689a9:** expects the `sidecar` export names.
- `record_md_test.go`: recurd.* ×1 **Done in b9e689a9:** expects RECORD.md's `sidecar.*` phrase.
- `session_continue_test.go`: recURd ×1
- `sidecartest/computetest/scripted_model_router_test.go`: recURd ×1
- `skill_text_test.go`: recURd ×1, skill/recurd ×1
- `support_push_topic_test.go`: recURd ×4, Recurd ×2

### 3c. Testdata

- `testdata/acl/policy/every_field.hujson`: tag:recurd ×13 **Done in b9e689a9:** `tag:recurd` is `tag:sidecar`.
- `testdata/acl/policy/worked_example.hujson`: tag:recurd ×4; DESIGN.md §8.5's worked example, which TestAclPolicyFixturesAreTheDesigns holds to the design **Done in b9e689a9:** `tag:sidecar`, the design's block again.
- `testdata/fuzz/FuzzParseAclPolicy/every_field`: tag:recurd ×13 **Done in b9e689a9:** `tag:recurd` is `tag:sidecar`.
- `testdata/fuzz/FuzzParseAclPolicy/worked_example`: tag:recurd ×4 **Done in b9e689a9:** `tag:recurd` is `tag:sidecar`.
- `testdata/harness/install/claude-code-required.diff`: skills/recurd ×1, name: recurd ×1, recURd ×1
- `testdata/harness/install/claude-code-telemetry.diff`: skills/recurd ×1, name: recurd ×1, recURd ×1
- `testdata/harness/install/claude-code.diff`: skills/recurd ×1, name: recurd ×1, recURd ×1
- `testdata/harness/install/codex-required.diff`: skills/recurd ×1, name: recurd ×1, recURd ×1
- `testdata/harness/install/codex.diff`: skills/recurd ×1, name: recurd ×1, recURd ×1
- `testdata/harness/install/cursor-required.diff`: skills/recurd ×1, name: recurd ×1, recURd ×1
- `testdata/harness/install/cursor.diff`: skills/recurd ×1, name: recurd ×1, recURd ×1
- `testdata/session/corpus/harness-run.jsonl`: recURd ×1
- `testdata/skill/recurd.enclave.md`: name: recurd ×1, recURd ×1, the path names it
- `testdata/skill/recurd.installed-enclave.md`: name: recurd ×1, recURd ×1, the path names it
- `testdata/skill/recurd.installed.md`: name: recurd ×1, recURd ×1, the path names it
- `testdata/skill/recurd.local.md`: name: recurd ×1, recURd ×1, the path names it
- `testdata/skill/recurd.managing.md`: name: recurd ×1, recURd ×1, the path names it

### 3d. Addresses, the log origin and reserved labels

- `api_hosts.go`: recurd ×4; the hosts list `/recurd/hosts/v1.json` and the key sets `/recurd/smtpproof/keys`: move to /app/ (owner decision 820) **Done in 65c2b6b6:** `/app/hosts/v1.json` and `/app/smtpproof/keys`.
- `api_hosts_test.go`: recurd ×4, "recurd" ×1; the key sets' URLs and mmm's published list: move to /app/ **Done in 65c2b6b6:** the `/app/` paths, and mmm's list read from public/app/hosts/v1.json.
- `cli/cmd_record_disclose_test.go`: ur.io/recurd… ×1; a log origin: ur.io/app/log/ **Done in 65c2b6b6:** a log origin under `ur.io/app/log/`.
- `cli/cmd_record_log_test.go`: ur.io/recurd… ×1; a log origin: ur.io/app/log/ **Done in 65c2b6b6:** a log origin under `ur.io/app/log/`.
- `dns_brand_labels.txt`: recurd ×1; the reserved brand `recurd`: kept, and `sidecar` joins it (owner decision 818) **Done in 65c2b6b6 and b95a0e45:** `sidecar` added beside `recurd`, then taken off again: it is reserved as a network name only (owner's answer, 2026-12-02).
- `dns_label_test.go`: recurd ×1; its copy of §12.5's block: `sidecar` joins `recurd` **Done in 65c2b6b6:** its copy of the block names `sidecar`.
- `dns_reserved_labels.txt`: recurd ×1; the reserved label `recurd`: kept, and `sidecar` joins it; warp's copy follows in the same landing **Done in 65c2b6b6:** `sidecar` beside `recurd`; warp's copy still to follow.
- `dns_screen_brands.txt`: recurd ×1; the screened brand `recurd`: kept, and `sidecar` joins it with no domain **Done in 65c2b6b6 and b95a0e45:** `sidecar` added beside `recurd`, then taken off again: it is reserved as a network name only (owner's answer, 2026-12-02).
- `dnsservice/settings.go`: recurd.dev ×1; a comment saying recurd.dev is no root: kept
- `protocol/record.pb.go`: ur.io/recurd… ×1; the same comment, generated from record.proto **Done in 65c2b6b6:** the origin comment.
- `protocol/record.proto`: ur.io/recurd… ×1; the log origin's comment: `ur.io/app/log/<log_id hex>` **Done in 65c2b6b6:** the origin comment.
- `record_log_note.go`: ur.io/recurd… ×1; the log origin `ur.io/recurd/log/<id>`: moves to `ur.io/app/log/<id>` (owner decision 820) **Done in 65c2b6b6:** the origin prefix `ur.io/app/log/`.
- `sidecartest/fault/gate_m4.go`: ur.io/recurd… ×2; M4's gate items name the page: ur.io/app **Done in 65c2b6b6:** M4's gate item names ur.io/app.
- `sidecartest/fault/gate_m4_test.go`: ur.io/recurd… ×1; the same gate item **Done in 65c2b6b6:** the same gate item.
- `testdata/record/log.json`: ur.io/recurd… ×1; the log vector's note body, which is not signed: follows the origin **Done in 65c2b6b6:** the note body names `ur.io/app/log/`.
- `testdata/record/packets/approval.json`: ur.io/recurd… ×1; the packet vector, signed under the origin: regenerate with `-update-record-packets` **Done in 65c2b6b6:** regenerated by its test with `-update-record-packets`.

## 4. `ur-harness`, the Harness's own name (becomes `ur`)

DESIGN-COMPUTE.md §20.5's card example now reads `ur 1.0`, as `ur harness rpc --harness ur|pig` and `harness_list` already name the Harness. `HarnessRunHarnessName` and the cards' harness follow; `harness_compact.go`'s entry type and `harness_workspace.go`'s temp-dir prefix are internal names, not harness ids, and may stay.

- `agents_card.go`: 1 line
- `agents_deliver_test.go`: 1 line
- `agents_graph_test.go`: 1 line
- `agents_list_test.go`: 2 lines
- `agents_me_test.go`: 3 lines
- `agents_reader_test.go`: 3 lines
- `agents_register_test.go`: 14 lines
- `agents_status_test.go`: 1 line
- `agents_thread_test.go`: 4 lines
- `agents_tools.go`: 2 lines
- `agents_tools_test.go`: 2 lines
- `harness_agent.go`: 1 line
- `harness_compact.go`: 1 line
- `harness_record.go`: 2 lines
- `harness_run.go`: 3 lines
- `harness_run_test.go`: 1 line
- `harness_workspace.go`: 1 line
- `session_rebuild_test.go`: 1 line
- `testdata/agents/card/cards.json`: 3 lines


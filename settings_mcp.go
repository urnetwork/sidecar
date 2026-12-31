// §16's local settings. Each field is a limit §16 states in prose, under the name this file gives it,
// so the track that builds §16 extends these structs and keeps the names. Every number here must be
// positive, as settings.go's header says.

package sidecar

import (
	"time"
)

// §16.4's bounds on one MCP session.
type SidecarMcpSettings struct {
	// Characters of the installed-skill paragraph that opens the instructions and stands alone, whole sentences
	// within it (§16.4; DESIGN-COMPUTE §20.9): 512.
	InstructionsHeadCharCount int
	// Characters of the whole instructions, that paragraph and the claims text after it (§16.4): 2,048.
	InstructionsCharCount int
	// Calls in flight a session: 8.
	SessionCallCount int
	// W calls a session may start: 20 a second, and burst 20, a reading, since §16.4 states none.
	SessionWriteRate SidecarRate
	// A result over this becomes a resource_link from 2025-06-18, else a text naming the ur://
	// resource: 256 KiB (D-MCP-13).
	ResultByteCount int
	// When a call times out: 30 s, under Codex's 60 s tool_timeout_sec default. A call awaiting a
	// person returns pending at once, but for an import's and one for a private input, which wait outside this time
	// (mcp/limits.go).
	CallTimeout time.Duration
	// The most of one file a read through MCP holds in memory, evs_read's and ur://evs's: 16 MiB, a reading, since
	// §16.4 bounds a result, not a resource, and an over-limit result links to its resource. A larger file is refused,
	// naming ur evs for the person's own terminal.
	ResourceByteCount int64
	// How long an approval's ledger file stays past its not_after: 30 days (§16.6's retention row),
	// long after a local use stops completing at not_after + 10 min.
	ApprovalFileRetention time.Duration
	// How long an ApprovalRequest waits for a decision, its not_after_millis from its filing: 24 h, MCP.md's
	// reading 3, since §16.8 states no default. An action's own expiry wins where it is sooner, since a decision
	// past it could activate nothing.
	ApprovalRequestTimeout time.Duration
	// How long past not_after a local use reserved before it may still complete its effect under its effect_key:
	// 10 min (§16.6's expiry row). Past it a retry only reconciles, by the kind's Lookup.
	ApprovalCompleteTimeout time.Duration
	// How long a use that proved it did nothing answers the same action asked again: 1 min, for whoever waited on the same
	// approval and comes a little later. Past it the action asks afresh (owner decision 1461).
	ApprovalNotDoneAnswerTimeout time.Duration
	// How often the requester's inbox asks the approval log for the decisions of its pending requests with no hint that
	// one came, the fallback behind ur://approval/{id}: 30 s, a reading, since §16.8 names hints and no poll.
	ApprovalPollInterval time.Duration
	// When the inbox polls again after its start, while a request waits: 1 s. A decision made right before the app closed
	// is in this device's journal then, and reaches the log a moment after the next start.
	ApprovalStartPollInterval time.Duration
	// How many times it does so, each at twice the time of the one before: 5, so at 1, 2, 4, 8 and 16 s.
	ApprovalStartPollCount int
	// How long the inbox waits for this device's record to send a decision made here before it reads the log all the same:
	// 10 s.
	ApprovalSendTimeout time.Duration
	// How soon after one ask a hint of the approval log has the inbox ask again, so that a busy log is read once an
	// interval while a request waits: 1 s, a reading.
	ApprovalHintInterval time.Duration
	// How old a phone's lease of an approval log is when its next resync renews it: 24 h, evs's renewal age (§11.10's
	// renew row), renewed at once rather than within the hour since a phone may not run an hour
	// (record_approval_app.go).
	ApprovalPhoneLeaseRenewAge time.Duration
	// How long a phone's lease of an approval log lasts at evs past its last renewal: 7 days (§11.10's renew row). One
	// held this long had lapsed, so its log is read again once it is held.
	ApprovalPhoneLeaseExpiry time.Duration
	// How often an open app resyncs its approval part with no hint: 1 h (record_approval_app.go's phone row).
	ApprovalPhoneResyncInterval time.Duration
	// How long an open app waits before it asks again for a lease evs did not give, or for a log it could not read,
	// doubled at each failure up to ApprovalPhoneResyncInterval: 5 s, a reading. A vault's first request can come
	// seconds after the vault, before the app has its key.
	ApprovalPhoneRetryWait time.Duration
	// How long after an approver's device filed the activation of a grant it files it again where the network's log
	// holds no such grant by then, doubled each time up to ApprovalActivateRetryLimit (acl_grant_deliver.go): 1 min, a
	// reading, well past the time a grant takes to be read back.
	ApprovalActivateRetryWait time.Duration
	// The longest it waits between two of them: 1 h, a reading, so a request open for a day asks some 30 times at most.
	ApprovalActivateRetryLimit time.Duration
	// How long a person's answer, once it is in the log, waits for its delivery to a requester that reads no log it is in
	// (record_approval_deliver.go): 10 s, a reading, within CallTimeout. The device's later rounds file what gkm or api
	// did not take by then.
	ApprovalDeliverTimeout time.Duration
	// How long a presence key ur keys add-presence or ur login registers lasts, its KeyRegister's not_after from now:
	// 365 days, a reading, since §7.9 requires a not_after and states no value. A key past it countersigns nothing and
	// is registered again.
	PresenceKeyLifetime time.Duration
	// How long an sshsig key ur keys add-ssh registers lasts, its KeyRegister's not_after from now: 365 days, as a
	// presence key's, a reading, since §7.9 requires a not_after and states no value. A key past it is registered again.
	SshSigningKeyLifetime time.Duration
	// How long a run's file stays once its Coverage entry is sealed: 30 days (§16.6's retention row),
	// for restore (§16.7). A later Coverage starts it again.
	RunFileRetention time.Duration
	// The most a run file's JSON may hold, a bound on what a read takes: 1 MiB. Its lists grow by a session id, a gap
	// code, a reason or a mark, each deduplicated, so a real file stays far below it. A file past it does not read,
	// which reads its run tainted and marked. Non-positive reads no file.
	RunFileByteCount int
	// What Sidecar.SecretMatcher matches a tool result against (I-7; record_secret_match.go).
	SecretMatch *SecretMatchSettings
	// How the run tools follow the runs a session started (DESIGN-COMPUTE §15.2; DESIGN-MCP.md §51.11).
	HarnessRun *SidecarMcpHarnessRunSettings
}

// harness_run_wait's bounds, and how many runs the daemon keeps for their askers.
type SidecarMcpHarnessRunSettings struct {
	// How long a wait that names no timeout waits: 20 s, a reading, since §15.2 states none.
	WaitTimeout time.Duration
	// The most a wait may name, a longer one taken as this: 25 s, a reading.
	WaitTimeoutMax time.Duration
	// What a wait leaves of SidecarMcpSettings.CallTimeout, so its answer always goes out: 5 s, a reading.
	WaitCallMargin time.Duration
	// The open runs of sidecar's own Harness the daemon keeps for their askers, a finished one's place taken first:
	// 256, a reading. A connected harness's run is kept by its thread, not here.
	RunMaxCount int
}

// A fresh value each call.
func DefaultSidecarMcpHarnessRunSettings() *SidecarMcpHarnessRunSettings {
	return &SidecarMcpHarnessRunSettings{
		WaitTimeout:    20 * time.Second,
		WaitTimeoutMax: 25 * time.Second,
		WaitCallMargin: 5 * time.Second,
		RunMaxCount:    256,
	}
}

// A SecretMatcher's bounds (record_secret_match.go).
type SecretMatchSettings struct {
	// A credential shorter than this is not matched: 16 bytes, under every key and token the daemon
	// holds (32-byte seeds, JWTs of hundreds), so a short value can never match ordinary text.
	CredentialMinByteCount int
}

// A fresh value each call.
func DefaultSecretMatchSettings() *SecretMatchSettings {
	return &SecretMatchSettings{
		CredentialMinByteCount: 16,
	}
}

// §16.7's capture bounds. Every cut, missed event or changed config is a coverage gap.
type SidecarIngestSettings struct {
	// One hook payload or tool body: 1 MiB, past which it is cut.
	PayloadByteCount int64
	// A file over this is recorded by hash and size: 8 MiB.
	FileByteCount int64
	// Captured bytes per run-hour, since vault bytes count toward storage (§20): 256 MiB.
	RunHourByteCount int64
	// The run-hour RunHourByteCount counts in, from the first byte charged to it: 1 h.
	RunHourInterval time.Duration
	// The local encrypted spool, which keeps capturing while the daemon is locked: 1 GiB.
	SpoolByteCount int64
	// The redaction list's and the redactor's settings (DESIGN-COMPUTE §37.5 to §37.8; scrub_settings.go): nil takes
	// DefaultScrubSettings.
	Scrub *ScrubSettings
	// One spool segment, past which the next record starts another: 16 MiB, a reading, so a drain
	// removes what it has taken in steps and never holds a gigabyte in one file.
	SpoolSegmentByteCount int64
	// Records a drain hands over between writes of its cursor: 64, a reading. After a kill at most
	// this many come again, each with its SpoolRecordId, which the consumer skips.
	SpoolCursorRecordCount int
	// A transcript is tailed this often, and at Stop, SubagentStop, PreCompact and SessionEnd: 30 s.
	TranscriptTailInterval time.Duration
	// How much of a transcript line past PayloadByteCount one read skips, until its newline: 64 KiB, a read buffer's
	// size and no bound on the line, which is skipped whole. Non-positive reads a byte at a time.
	TranscriptSkipByteCount int
	// How much of a transcript before the tail's place is compared at each read, so that one the person had rewritten is
	// found again by line (DESIGN-COMPUTE §37.13): 4 KiB, past a line's ids and time, which no other place holds.
	// Non-positive finds the place by line at every read.
	TranscriptPlaceByteCount int
	// `ur hook` passes its stdin to the daemon and exits 0 within this: 300 ms. With --required, whose exit stops the
	// harness, it waits up to HookPathTimeout.
	HookExitTimeout time.Duration
	// A hook is answered once its taint and path holds are durable, and its entry follows, unless the answer needs it or
	// the Team requires the record (DESIGN-COMPUTE §53.10's Q-MANY-5, decided 2026-12-23: on). Off, every answer waits
	// for its entry too.
	HookAnswersFirst bool
	// The entries that may follow their hooks' answers at once, over every run, past which a hook waits for its own: 256,
	// a reading.
	HookFollowCount int
	// The bytes of the payloads those entries hold until then, past which a hook waits for its own too: 64 MiB, a
	// reading, a quarter of what that many payloads of PayloadByteCount hold.
	HookFollowByteCount int64
	// How long the daemon may take to offer an open session, or to change its offer, after a hook or a handshake
	// reports it (§7.12): 30 s, a reading. Its lease, its agent's card and the offer are each written to the network,
	// which outlasts HookExitTimeout on an ordinary connection, so the caller leaves and the daemon goes on. Past it
	// the session is withdrawn.
	AttachedObserveTimeout time.Duration
	// How long the daemon's presence prompt may wait for the person, and ur hook on a PermissionRequest it answers by
	// one, past which the hook gives no decision and the call returns pending: 60 s (plan-MCP-presence-hook-timing).
	PresencePromptTimeout time.Duration
	// How long `ur hook` waits on a PreToolUse until the daemon holds the paths it names, past which it exits 0 and
	// those paths' before is unknown (§16.7): 10 s, a reading, far under a harness's own hook timeout.
	HookPathTimeout time.Duration
	// How long `ur hook` waits at the end of a session's turn for the daemon to hand it a waiting task (§7.12): 20 s,
	// a reading, under the 30 s a harness gives a hook by default. The task leaves the daemon only after its signed
	// start is on the network, which outlasts HookExitTimeout on an ordinary connection. Only a session the daemon
	// already has a task for waits; any other turn ends within HookExitTimeout.
	HookTaskTimeout time.Duration
	// How long `ur hook` waits at the end of a session's turn for the daemon to say whether it has a task for the
	// session, before it passes the event on: 150 ms, half of HookExitTimeout, so the event keeps the rest where the
	// daemon does not say. The daemon answers from memory. Past it there is no task.
	HookTaskAskTimeout time.Duration
	// How long `ur hook` waits at a session's start for the open threads of its folder, which its harness adds to the
	// session as context (§36.14): 8 s, a reading, past ThreadSettings.OpeningWait, within which the daemon answers,
	// and under the 30 s a harness gives a hook by default. Past it the session starts without them.
	HookContextTimeout time.Duration
	// The most a session's start gets, the text on ur (SkillSettings.StandingText) and those threads and open pull
	// requests together: 10,000 bytes, the most text Claude Code adds to a session from one hook.
	HookContextByteCount int
	// A hook whose event reaches no daemon leaves a note of it, from which the daemon counts the gap (§16.7). It writes
	// the note this long before its own end while its event is still not handed over: 100 ms, a reading, so the call keeps
	// its whole time and the harness waits for nothing more.
	HookNoteTimeout time.Duration
	// The most notes that wait for the daemon: 256. Two hooks that count at once may pass it by one. Past it a missed
	// event is said on stderr alone.
	HookNoteCount int
	// The most of those notes that are one session's: 16, so no session takes the others' room.
	HookNoteSessionCount int
	// The largest note: 4 KiB, which the session's id and 64 ancestors fit in.
	HookNoteByteCount int64
	// How long a note waits for a network that takes it, past which the daemon removes it: 30 days, as long as a run's
	// file stands after its coverage.
	HookNoteKeepTimeout time.Duration
	// A hook coverage lapse: a tool call of a bound session with no hook event of its run within this either side
	// of it taints the run and counts a missed_event gap (§16.6's taint row): 60 s.
	HookLapseTimeout time.Duration
	// The harness config hashes are checked at each SessionStart and this often while a run lives (§16.6): 5 min.
	ConfigCheckInterval time.Duration
	// Tools whose use taints the run before the hook is acked (§16.6's taint row; MCP.md's reading 12): a tool of
	// one of these names, or a shell call whose pipeline has a stage whose first word is one, by its base name.
	// Matched exactly, so a wrapped call such as `python -c` goes unseen, as harness-native egress does.
	WebToolNames []string
	// Programs a harness may run a hook or an MCP server through, which the ancestry rules step over to find the
	// harness process itself (plan-MCP-taint-new-session): shells, by base name without .exe, lowercase.
	ShellNames []string
	// The most ancestors a pid's ancestry reads before it stops, a bound on the work one lookup does: 64, far past
	// any real process tree.
	AncestorDepthCount int
	// The processes those ancestries are read from; nil is the system's. The tests give one in which their own process
	// has no starter, since the harness of an agent that runs them stands above it.
	Processes ProcessTable
	// A run's restore point on disk: 256 MiB.
	RestorePointByteCount int64
	// A path's bytes are held from its PreToolUse to its PostToolUse at most this long: 10 min.
	RestoreHoldTimeout time.Duration
	// How much of a file that hold keeps: 8 MiB.
	RestoreHoldByteCount int64
	// The largest per-run ingest state file read whole: 1 MiB, its blob hashes bounded by IngestBlobHashCount.
	IngestStateByteCount int64
	// The blob hashes a run's ingest state remembers, so a blob already captured is not captured again, the oldest
	// forgotten past it: 4,096, a bound on the state file.
	IngestBlobHashCount int
	// The largest file of a restore point read whole, its manifest, ledger, preview list or one preview: 64 MiB, past
	// any real point's, so one that is larger reads as failed rather than being held in memory.
	RestoreManifestByteCount int64
	// The dry runs' previews one restore point keeps, the oldest removed past it: 16, a reading. An apply names one by
	// its preview_id, and a removed one is previewed again (§16.7's apply row).
	RestorePreviewCount int
	// The random bytes in each hidden name an apply stages, moves aside or probes under in a path's directory: 16, so a
	// fresh name never meets one that exists (§16.7's stage and aside rows).
	RestoreHiddenNameByteCount int
	// The names one conflict copy tries, <name>.ur-restored-<h>, then -2 and on (§16.7's copies row), before the bytes
	// stay under their hidden name, which the result names instead: 1,024, a reading. Non-positive tries the first
	// name alone.
	RestoreCopyNameCount int
	// Permission modes under which a run is recorded and gapped bypass_mode, and whose harness evidence never counts
	// (§16.6; D-MCP-9): Claude Code's bypassPermissions and dontAsk, and Codex's auto, as the harness names them.
	BypassPermissionModes []string
	// The instruction files a harness loads from the project, relative to the session's cwd, which the context entry
	// names by hash, never by text (§16.7): a directory among them lists its files. A reading, since §16.7 names no
	// list: Claude Code's, Codex's and Cursor's documented files.
	InstructionProjectFileNames []string
	// The instruction files a harness loads from the person's home, relative to it, scope user.
	InstructionUserFileNames []string
	// The most paths one scan's change entry carries, RECORD.md's ChangedPath cap, past which path_count stands
	// and the run's coverage has truncation: 4,096.
	ChangePathCount int
	// How much of the user prompts a run card keeps: 2 KiB (§16.10).
	RunCardPromptByteCount int
	// The most touched paths a run card keeps: 256 (§16.10).
	RunCardPathCount int
	// A tool's name a tool_call or permission entry carries, after redaction, cut on a code point: 64 B, RECORD.md
	// section 6.4's tool_name cap, which capture may set lower, never higher.
	ToolNameByteCount int64
	// The paths one tool_call entry carries, past which the rest are left out and the call is truncated: 256, RECORD.md
	// section 6.4's cap.
	ToolPathCount int
	// The run title a context entry carries, its first line after redaction, cut on a code point: 120 B,
	// ContextBody.title's cap. This and the caps below are RECORD.md section 6.4's format values, which capture may set
	// lower, never higher, since the writer refuses a body past the format's caps (QD-702).
	ContextTitleByteCount int64
	// The session ids a context entry names, the run's newest: 4.
	ContextSessionIdCount int
	// Each session id a context entry names: 64 B.
	ContextSessionIdByteCount int64
	// The harness version a context entry names: 64 B, a reading, since RECORD.md gives the field no cap of its own.
	ContextHarnessVersionByteCount int64
	// The model a context entry names: 64 B.
	ContextModelByteCount int64
	// The permission mode a context entry names, as the harness spells it: 32 B.
	ContextPermissionModeByteCount int64
	// The project a context or change entry names: 128 B, which a worktree's base name can pass.
	ProjectByteCount int64
	// The git branch a context entry names: 128 B.
	ContextBranchByteCount int64
	// The instruction files a context entry lists by scope, base name, hash and size: 64, past which each one left out
	// is a truncation warning.
	ContextInstructionFileCount int
	// An instruction file's base name in a context entry: 128 B.
	ContextInstructionFileNameByteCount int64
	// The truncation warnings a context entry carries: 16.
	ContextTruncationCount int
	// The file a truncation warning names: 100 B, so that with ": not listed" the warning stays within its 128 B.
	ContextTruncationNameByteCount int64
	// The agent-config files of a shared repo, which evs_write and evs_delete reach only as an outward action
	// (§16.5's row; sidecar/design/pitch5.html:737): instruction files, .mcp.json and each harness's hook and
	// settings files. An entry with no / matches a path's last name, at any depth, as harnesses load nested
	// CLAUDE.md and AGENTS.md files; one with a / matches the path itself or its tail after a /. Whole names
	// match, in any case and as any member's disk opens them, since one may open claude.md or "CLAUDE.md." as CLAUDE.md.
	AgentConfigPaths []string
	// The harness directory names that can contain agent instructions in a project (§16.5).
	AgentConfigDirectories []string
	// Every file below one of these directory names anywhere beneath a harness directory instructs the harness.
	AgentConfigContentDirectories []string
	// In a shared repo, all files under these hook directories require approval, including in nested projects.
	AgentConfigHookDirectories []string
	// The largest harness config file `ur install` and the config check read whole: 16 MiB, past the
	// counters and per-project state Claude Code keeps in ~/.claude.json. A larger one is refused, and its check reads
	// changed.
	HarnessConfigByteCount int64
	// How deep a harness config's JSON or TOML values may nest before it is refused: 64, far past any real one.
	HarnessConfigDepthCount int
	// The most exact edits one install makes in one file before it stops: 1,024, far past the entries ur writes (an
	// MCP entry, an ask rule per outward tool, a hook per event) and any stale copies of them a file could hold.
	HarnessConfigEditCount int
	// The lines of context `ur install` shows around each change of its diff: 3, unified diff's own.
	HarnessDiffContextLineCount int
	// The timeout `ur install` writes on the hook entries that may wait on the daemon's presence prompt, Claude
	// Code's and Codex's PermissionRequest and Cursor's beforeMCPExecution: 75 s, past Ingest.PresencePromptTimeout's
	// 60 s, since Claude Code and Codex default to 600 s and Cursor states only a platform default
	// (plan-MCP-presence-hook-timing). Written in whole seconds.
	PermissionHookTimeout time.Duration
	// How many times `ur install` plans a file again when the harness rewrote it between the plan and the
	// write: 3. Past that the install stops, naming the file.
	HarnessInstallRetryCount int
	// How old a hook event may be and still count as harness evidence, and how long a harness decision on it lasts:
	// 10 min (§16.6's harness_ok; MCP.md's reading 4).
	HarnessEvidenceTimeout time.Duration
	// The most unused harness evidence events kept in memory per network, the oldest dropped first: 1,024, far past
	// the prompts a person answers in ten minutes. A dropped event is lost evidence, the closed direction.
	HarnessEvidenceEventCount int
	// The most of ur's own calls a run keeps in memory until the harness's hook reports each, the oldest dropped first:
	// 64, past what one turn asks at once. The hook of a dropped call is recorded beside the daemon's entry of it.
	ObservedCallCount int
	// The permission modes a hook event's session may report for its event to count as harness evidence, as each
	// harness names them: Claude Code's default, acceptEdits and plan. Any other mode, an unknown or missing one
	// included, voids it (§16.6's harness_ok; D-MCP-9), so a harness whose modes this list does not name gives no
	// evidence until hook conformance (MCP-M3-28) names them. Cursor reports none: its beforeMCPExecution counts only
	// where `ur hook cursor` answered ask, which makes Cursor prompt.
	HarnessPromptingModes []string
	// The harnesses `ur install` offers in this release, by the ids `ur hook` takes (QD-1589): claude, codex and grok.
	// `ur hook` and the daemon read every registered harness; one whose install is built but whose conformance run
	// against a pinned release has not passed, Gemini CLI's at this release, is refused as not in this release, and
	// joins this list in the change that records its passing live run.
	InstallHarnesses []string
	// §16.18's filesystem capture (MCP-M6-03): file events narrow a run's scan intervals. On by default.
	FileEvents bool
	// The most directories one worktree's watch holds, those git ignores left out: 4096. A worktree past it is not
	// watched, and its runs are captured by their hooks' scans alone.
	FileEventDirectoryCount int
	// How long a worktree must be quiet before what changed is scanned: 300 ms, a reading, a save's writes together.
	FileEventQuiet time.Duration
	// The least time between two of a worktree's file event scans, and the longest its changes wait for quiet: 5 s, a
	// reading, about a busy run's own hooks, so that a log a server writes to costs no more than they do.
	FileEventInterval time.Duration
	// The most file_event entries one scan writes: 16, a reading. The change entry lists every path past it, and the
	// run counts a truncation gap.
	FileEventEntryCount int
	// §16.18's model calls (MCP-M6-03): Codex's PostModelRequest and harness OpenTelemetry as model_call entries. On by
	// default.
	ModelCalls bool
	// The largest OTLP export the telemetry receiver reads, in bytes: 4 MiB. A larger one is a dropped export, a gap.
	TelemetryByteCount int64
	// A model_call entry's model, provider and request id each, in bytes: RECORD.md's ModelCallBody, 128 B, which a
	// longer value is cut to, a truncation gap. The format's value, which every writer of the entry shares.
	ModelCallFieldByteCount int64
	// The random bytes of the telemetry token `ur install` draws once for the instance, which each harness's
	// exporter presents as its bearer and the daemon's telemetry listener checks (QD-822): 32, the owner's.
	TelemetryTokenByteCount int
	// The exports the telemetry listener takes from callers holding its token, a token bucket, past which it answers
	// 429 and records nothing: 4 a second, burst 16, a reading, far past an exporter's batch every few seconds, so a
	// caller with the token cannot make the daemon parse exports without bound.
	TelemetryRequestRate SidecarRate
	// How long one request to the telemetry listener may take from its first byte to its answer, and how long an idle
	// connection stays open: 30 s, a reading, far past a loopback exporter's.
	TelemetryRequestTimeout time.Duration
	// The largest request header the telemetry listener reads, in bytes: 64 KiB, a reading, past any exporter's.
	TelemetryHeaderByteCount int
	// How long a reload of the telemetry listener, or the daemon's end, waits for the requests in flight before it
	// closes their connections: 5 s.
	TelemetryShutdownTimeout time.Duration
}

// §16.8's record defaults, with RECORD.md section 18's fields below the first six, whose names stand
// (plan-RECORD-small-readings#1).
type SidecarRecordSettings struct {
	// Entries one push carries into a stream: 64, which is also the most one slot object holds, so a push
	// past it still carries 64.
	PushEntryCount int
	// How long a push waits for more entries, whichever comes first: 1 s. Also the first wait before a push
	// or deposit whose outcome is unknown, or that evs refused, goes again, doubling up to DepositInterval,
	// since §16.8 names no backoff of its own.
	PushCoalesce time.Duration
	// ReachReceipts coalesce per (grant, peer) over this: 5 min.
	ReachReceiptCoalesce time.Duration
	// A run with no SessionEnd closes its Coverage after this idle: 10 min.
	CoverageIdleTimeout time.Duration
	// The team record's retention until its admin signs a RetentionPolicy: 400 days, in days as
	// RetentionPolicy.keep_days counts them.
	TeamRecordKeepDays int
	// How much of that stays searchable: 90 days.
	TeamRecordSearchableDays int
	// A deposit batch waits this long for more entries, unless an approval-family entry, a run's end, sleep
	// or exit sends it at once: 5 min, the slower pace owner decision 172 sets companion pushes (RECORD.md
	// section 5.3's deposits row).
	DepositInterval time.Duration
	// The longest wait between two attempts at a log while a person's request, or the answer to one, a decision or a
	// cancel, has not reached evs: 15 s, in place of DepositInterval's bound on the doubling, since whoever asked waits
	// for it: no device shows the request before it lands, and the one that answered shows it until then
	// (plan-RECORD-small-readings#1).
	AnswerRetryInterval time.Duration
	// How often an act that waits until its entry is in evs, as a run's end and the removal of an import do, has the entry
	// planned again at once after evs refused its push for the paths alone: 2. evs so refuses a push built before another
	// push of this device moved the stream, a new path epoch's among them. Zero never: the act fails, and the writer's loop
	// sends the entry later.
	LandReplanCount int
	// What keeps entries from evs is said in the log, and shown by ur status, once it has for this long: 15 s, past a
	// push's first four attempts and as long as AnswerRetryInterval, so a push that goes at its second or third is no
	// news. Zero says nothing (record_hold.go; plan-RECORD-small-readings#1).
	HoldNoticeAfter time.Duration
	// The log says it again after this while it lasts: 1 h.
	HoldNoticeInterval time.Duration
	// The bytes of its reason the log and ur status show: 240, a line or two of a terminal.
	HoldReasonByteCount int
	// The most one deposit batch carries, unless one entry alone passes it: 1 MiB (section 5.4).
	DepositByteCount int
	// How many of the entries its ingest refused a device keeps, a log (section 5.4's refused row): 1,024. 0 keeps none.
	RefusedEntryCount int
	// The most those entries hold together, a log: 64 MiB. An entry past a quarter of it is not kept.
	RefusedByteCount int64
	// How long one of them is kept: 30 days.
	RefusedAge time.Duration
	// A reader holds an opened body in RecordReadEntry.Body up to this; past it the body stays in
	// RecordReadEntry.BodyBlob, streamed through its open, its commitment and an agent signature's hash and never held
	// whole: 1 MiB (owner decision 815's follow-up 17; D-RECORD-17; §11.15's working set).
	ReadBodyByteCount int
	// A body past ReadBodyByteCount of a kind whose caps no streamed check reads is read whole up to this, under §11.15's
	// 4 MiB working set, and past it is over its kind's caps: 2 MiB, room above the 1 MiB capture bound.
	ReadBodyWholeByteCount int
	// A version-2 agent-signed body, whose subkey signed it whole, is read whole up to this, the blob cap and room for
	// its AgentSignedBody: 8 MiB and 64 KiB, a named exception, since no version-2 entry is deployed (D-RECORD-17).
	ReadAgentVersion2ByteCount int
	// An AgentSignedBody's agent id, key id, signature or certificate past this does not read: 64 KiB.
	ReadAgentFieldByteCount int
	// Header signatures a sync checks at once, ahead of the entries it takes in order: half the device's cores, so a
	// first sync of a long log leaves the rest to the person, and 1 in the network extension; 1 checks each entry as it is
	// taken (section 5.5's step 2).
	SignatureCheckCount int
	// An entry whose time_millis is past its push's time_ms by more than this reads as skewed: 10 min
	// (section 5.3's time row). An ingester takes the same tolerance for section 5.4's right step, §16.11's
	// 10 min between a log entry ending a depositor's right and the deposit's push.
	TimeSkewTimeout time.Duration
	// A depositing writer's chain gap stays open this long before it alarms, since one ingester's push can
	// land before another's: 1 h (section 5.5's chain step).
	ChainGapTimeout time.Duration
	// A device admitted after another was removed says what it judged of that one's entries once it is this old: 14
	// days (section 5.5's old pin row).
	JudgedWordAge time.Duration
	// A run card is re-projected this often: 5 min (§16.10's re-index).
	CardInterval time.Duration
	// The expiry pass runs this often on a log admin's daemon: 24 h (section 8).
	ExpiryInterval time.Duration
	// Up to this long after first syncing the work, so admins' daemons do not all start at once: 10 min
	// (section 8).
	ExpiryDelay time.Duration
	// An admin BASE re-lists a log's live set this often: 7 d (section 8).
	BaseInterval time.Duration
	// A checkpoint batch is cut this often, interval_seconds' default: 1 h (section 10.1).
	CheckpointInterval time.Duration
	// How long a witness has to cosign: 60 s (section 10.2).
	WitnessTimeout time.Duration
	// A cosignature older than this is not fresh: 24 h (section 10.2).
	WitnessFreshInterval time.Duration
	// Misses before a witness alarms: 3 (section 10.2).
	WitnessMissCount int
	// Leaves one checkpoint batch takes at most: 32,768 (section 10.2).
	LeafBatchCount int
}

// A fresh value each call, as DefaultSidecarSettings's is.
func defaultSidecarMcpSettings() *SidecarMcpSettings {
	return &SidecarMcpSettings{
		InstructionsHeadCharCount:    512,
		InstructionsCharCount:        2048,
		SessionCallCount:             8,
		SessionWriteRate:             SidecarRate{Count: 20, Burst: 20, Interval: 1 * time.Second},
		ResultByteCount:              256 * 1024,
		CallTimeout:                  30 * time.Second,
		ResourceByteCount:            16 * 1024 * 1024,
		ApprovalFileRetention:        30 * 24 * time.Hour,
		ApprovalRequestTimeout:       24 * time.Hour,
		ApprovalCompleteTimeout:      10 * time.Minute,
		ApprovalNotDoneAnswerTimeout: 1 * time.Minute,
		ApprovalPollInterval:         30 * time.Second,
		ApprovalStartPollInterval:    1 * time.Second,
		ApprovalStartPollCount:       5,
		ApprovalSendTimeout:          10 * time.Second,
		ApprovalHintInterval:         1 * time.Second,
		ApprovalPhoneLeaseRenewAge:   24 * time.Hour,
		ApprovalPhoneLeaseExpiry:     7 * 24 * time.Hour,
		ApprovalPhoneResyncInterval:  time.Hour,
		ApprovalPhoneRetryWait:       5 * time.Second,
		ApprovalActivateRetryWait:    time.Minute,
		ApprovalActivateRetryLimit:   time.Hour,
		ApprovalDeliverTimeout:       10 * time.Second,
		PresenceKeyLifetime:          365 * 24 * time.Hour,
		SshSigningKeyLifetime:        365 * 24 * time.Hour,
		RunFileRetention:             30 * 24 * time.Hour,
		RunFileByteCount:             1024 * 1024,
		SecretMatch:                  DefaultSecretMatchSettings(),
		HarnessRun:                   DefaultSidecarMcpHarnessRunSettings(),
	}
}

// A fresh value each call, as DefaultSidecarSettings's is.
func defaultSidecarIngestSettings() *SidecarIngestSettings {
	return &SidecarIngestSettings{
		PayloadByteCount:       1024 * 1024,
		FileByteCount:          8 * 1024 * 1024,
		RunHourByteCount:       256 * 1024 * 1024,
		RunHourInterval:        1 * time.Hour,
		SpoolByteCount:         1024 * 1024 * 1024,
		Scrub:                  DefaultScrubSettings(),
		SpoolSegmentByteCount:  16 * 1024 * 1024,
		SpoolCursorRecordCount: 64,
		TranscriptTailInterval: 30 * time.Second,
		HookExitTimeout:        300 * time.Millisecond,
		HookAnswersFirst:       true,
		HookFollowCount:        256,
		HookFollowByteCount:    64 * 1024 * 1024,
		AttachedObserveTimeout: 30 * time.Second,
		PresencePromptTimeout:  60 * time.Second,
		HookPathTimeout:        10 * time.Second,
		HookTaskTimeout:        20 * time.Second,
		HookTaskAskTimeout:     150 * time.Millisecond,
		HookContextTimeout:     8 * time.Second,
		HookContextByteCount:   10000,
		HookNoteTimeout:        100 * time.Millisecond,
		HookNoteCount:          256,
		HookNoteSessionCount:   16,
		HookNoteByteCount:      4 * 1024,
		HookNoteKeepTimeout:    30 * 24 * time.Hour,
		HookLapseTimeout:       60 * time.Second,
		ConfigCheckInterval:    5 * time.Minute,
		WebToolNames:           []string{"WebFetch", "WebSearch", "web_search", "web_fetch", "curl", "wget"},
		ShellNames: []string{
			"sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "fish", "tcsh", "csh", "nu", "cmd", "powershell", "pwsh",
		},
		AncestorDepthCount:    64,
		RestorePointByteCount: 256 * 1024 * 1024,
		RestoreHoldTimeout:    10 * time.Minute,
		RestoreHoldByteCount:  8 * 1024 * 1024,
		IngestStateByteCount:  1024 * 1024,
		IngestBlobHashCount:   4096,
		// a restore point's files and the apply's names and copies (MCP-M3-21)
		RestoreManifestByteCount:   64 * 1024 * 1024,
		RestorePreviewCount:        16,
		RestoreHiddenNameByteCount: 16,
		RestoreCopyNameCount:       1024,
		BypassPermissionModes:      []string{"bypassPermissions", "dontAsk", "auto"},
		InstructionProjectFileNames: []string{
			"CLAUDE.md", "CLAUDE.local.md", ".claude/CLAUDE.md", "AGENTS.md", ".cursorrules", ".cursor/rules",
		},
		InstructionUserFileNames: []string{".claude/CLAUDE.md", ".codex/AGENTS.md"},
		ChangePathCount:          4096,
		RunCardPromptByteCount:   2 * 1024,
		RunCardPathCount:         256,
		ToolNameByteCount:        64,
		ToolPathCount:            256,
		TranscriptSkipByteCount:  64 * 1024,
		TranscriptPlaceByteCount: 4 * 1024,
		// ContextBody's caps, and the project's ChangeBody shares (RECORD.md section 6.4)
		ContextTitleByteCount:               120,
		ContextSessionIdCount:               4,
		ContextSessionIdByteCount:           64,
		ContextHarnessVersionByteCount:      64,
		ContextModelByteCount:               64,
		ContextPermissionModeByteCount:      32,
		ProjectByteCount:                    128,
		ContextBranchByteCount:              128,
		ContextInstructionFileCount:         64,
		ContextInstructionFileNameByteCount: 128,
		ContextTruncationCount:              16,
		ContextTruncationNameByteCount:      100,
		AgentConfigPaths: []string{
			"CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "GEMINI.md",
			".github/copilot-instructions.md", ".mcp.json", ".cursorrules",
			".claude/settings.json", ".claude/settings.local.json",
			".codex/config.toml", ".codex/hooks.json",
			".copilot/mcp-config.json",
			".cursor/mcp.json", ".cursor/hooks.json",
			".gemini/settings.json", ".gemini/config/mcp_config.json", ".gemini/config/hooks.json",
			".ur",
		},
		AgentConfigDirectories:        []string{".claude", ".agents", ".gemini", ".grok", ".cursor", ".github"},
		AgentConfigContentDirectories: []string{"skills", "rules", "instructions"},
		AgentConfigHookDirectories:    []string{".copilot/hooks", ".github/hooks"},

		HarnessConfigByteCount:      16 * 1024 * 1024,
		HarnessConfigDepthCount:     64,
		HarnessConfigEditCount:      1024,
		HarnessDiffContextLineCount: 3,
		PermissionHookTimeout:       75 * time.Second,
		HarnessInstallRetryCount:    3,
		HarnessEvidenceTimeout:      10 * time.Minute,
		HarnessEvidenceEventCount:   1024,
		ObservedCallCount:           64,
		HarnessPromptingModes:       []string{"default", "acceptEdits", "plan"},
		InstallHarnesses:            []string{"claude", "codex", "grok"},
		// §16.18's v1 capture (MCP-M6-03)
		FileEvents:              true,
		FileEventDirectoryCount: 4096,
		FileEventQuiet:          300 * time.Millisecond,
		FileEventInterval:       5 * time.Second,
		FileEventEntryCount:     16,
		ModelCalls:              true,
		TelemetryByteCount:      4 * 1024 * 1024,
		ModelCallFieldByteCount: 128,
		// the telemetry listener and its token (QD-822)
		TelemetryTokenByteCount:  32,
		TelemetryRequestRate:     SidecarRate{Count: 4, Burst: 16, Interval: 1 * time.Second},
		TelemetryRequestTimeout:  30 * time.Second,
		TelemetryHeaderByteCount: 64 * 1024,
		TelemetryShutdownTimeout: 5 * time.Second,
	}
}

// A fresh value each call, as DefaultSidecarSettings's is.
func defaultSidecarRecordSettings() *SidecarRecordSettings {
	return &SidecarRecordSettings{
		PushEntryCount:             64,
		PushCoalesce:               1 * time.Second,
		ReachReceiptCoalesce:       5 * time.Minute,
		CoverageIdleTimeout:        10 * time.Minute,
		TeamRecordKeepDays:         400,
		TeamRecordSearchableDays:   90,
		DepositInterval:            5 * time.Minute,
		AnswerRetryInterval:        15 * time.Second,
		LandReplanCount:            2,
		HoldNoticeAfter:            15 * time.Second,
		HoldNoticeInterval:         1 * time.Hour,
		HoldReasonByteCount:        240,
		DepositByteCount:           1024 * 1024,
		RefusedEntryCount:          1024,
		RefusedByteCount:           64 * 1024 * 1024,
		RefusedAge:                 30 * 24 * time.Hour,
		ReadBodyByteCount:          1024 * 1024,
		ReadBodyWholeByteCount:     2 * 1024 * 1024,
		ReadAgentVersion2ByteCount: 8*1024*1024 + 64*1024,
		ReadAgentFieldByteCount:    64 * 1024,
		SignatureCheckCount:        defaultSignatureCheckCount(),
		TimeSkewTimeout:            10 * time.Minute,
		ChainGapTimeout:            1 * time.Hour,
		JudgedWordAge:              14 * 24 * time.Hour,
		CardInterval:               5 * time.Minute,
		ExpiryInterval:             24 * time.Hour,
		ExpiryDelay:                10 * time.Minute,
		BaseInterval:               7 * 24 * time.Hour,
		CheckpointInterval:         1 * time.Hour,
		WitnessTimeout:             60 * time.Second,
		WitnessFreshInterval:       24 * time.Hour,
		WitnessMissCount:           3,
		LeafBatchCount:             32768,
	}
}

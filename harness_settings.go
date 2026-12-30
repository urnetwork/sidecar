//go:build !ios_extension && !sidecar_http

// The Harness's settings, DESIGN-COMPUTE §7's, which HARN's tasks fill. Every limit, size, count, time, interval,
// threshold, retry or budget the component reads is a field here, its default set only in DefaultHarnessSettings,
// protocol and format limits included; only identifiers stay constants (QD-702). The struct is created empty by the
// compute skeleton (CARCH-M11-01, CONTRACTS C-38), so no later task edits settings.go: SidecarSettings holds it, and
// DefaultSidecarSettings sets it from DefaultHarnessSettings.
//
// HARN-M11-01 fills it whole with every limit §7 names, so later tasks only read it: the loop's (§7.4), the tool
// budget's, the workspace's and Pi's file tools' (§7.5), the events' (§7.6), sub-agents' (§7.9), and the attach link's
// line, replay and reconnect bounds HARN-M14's tasks read (§7.10).
//
// Only the legs that run compute build this file. The forwarding leg, which runs only IP and port forwarding (owner
// decision 197), and the page Worker's sidecar_http leg, which gets no compute surface (DESIGN-COMPUTE §15.4), declare
// an empty stand-in instead (sidecar_compute_leg.go).

package sidecar

import (
	"runtime"
	"time"
)

// How an agent whose loop is another harness's is run (§43.11). Neither Claude Code's nor Codex's headless interface
// gives its prompts a limit, so each value is a reading.
type HarnessDrivenSettings struct {
	// How long the harness's question or permission prompt waits for the person (K-124): 10 minutes, time to reach a
	// phone. Unanswered, it is denied. Non-positive denies each at once.
	PromptTimeout time.Duration
	// How many of the harness's prompts may wait for the person at once: 64, past what a pack's agents ask side by side.
	// One past them is denied. Below one is one.
	PromptMaxCount int
	// How long the harness may take to open its conversation: 2 minutes. Non-positive starts none.
	StartTimeout time.Duration
	// How long a stopped turn, or a closing harness, has to end by itself before it is killed: 10 seconds.
	StopTimeout time.Duration
	// The longest line the harness may write on its interface: 32 MiB, above a turn's largest attachment. A longer one
	// ends the harness. Non-positive takes none.
	LineMaxByteCount int
	// How many answers to the harness's own requests may wait for it to read them before nothing more of its output is
	// read, so one that asks and reads nothing takes no more of this side's memory: 64. Below one is one.
	AnswerMaxCount int
	// How many bytes of Codex's output may wait for its answer to turn/start, which says what of them is the message's
	// own turn: 32 MiB, as much as one line. More ends the harness. Non-positive lets nothing wait.
	HeldMaxByteCount int
	// What is kept of the end of the harness's error output, for the error a failed one ends with: 4 KiB.
	ErrorMaxByteCount int
	// The longest name of a tool that a permission card's one line shows whole: 120 characters.
	ToolNameCharCount int
	// A command's one line in the composer's list: 200 characters.
	CommandAboutCharCount int
}

// The settings' defaults.
func DefaultHarnessDrivenSettings() *HarnessDrivenSettings {
	return &HarnessDrivenSettings{
		PromptTimeout:         10 * time.Minute,
		PromptMaxCount:        64,
		StartTimeout:          2 * time.Minute,
		StopTimeout:           10 * time.Second,
		LineMaxByteCount:      32 * 1024 * 1024,
		AnswerMaxCount:        64,
		HeldMaxByteCount:      32 * 1024 * 1024,
		ErrorMaxByteCount:     4 * 1024,
		ToolNameCharCount:     120,
		CommandAboutCharCount: 200,
	}
}

// DESIGN-COMPUTE §7, the Harness: its sessions, events, tools, approvals and agents.
type HarnessSettings struct {
	// Limits shared with a device rendering a failed delivery.
	DeliveryReview *DeliveryReviewSettings
	// What ur help <command> tells an agent, for the command's words and its usage line as the agent has it. Nil, or an
	// empty answer, leaves the usage line alone. ur's daemon has the texts of ur's own help here.
	CommandText func(command []string, usage string) string `json:"-"`
	// Per-host sample cadence, headroom and placement settings (§35).
	Hosts HarnessHostSettings
	// Maximum bytes of a run-only refinement and its fenced trajectory evidence.
	RefineByteCount int
	// Upper bound on copy-only worker turns for each reference or probe.
	RefineTurnCount int
	// Per-run limits and the person's preferred zone (§35).
	Deadline HarnessDeadlineSettings
	// Compactions between session handoffs. Non-positive disables this trigger.
	RotationCompactionCount int
	// Bounded file or page evidence for one rubric. Non-positive omits the judge.
	RubricEvidenceByteCount int
	// The most bytes of a program's plan its run journals as a plan: 8 KiB, half the session record's item
	// (RecordBodySettings.SessionItemByteCount). A plan is many small strings, which the journal can't set apart, so a
	// longer one is journaled as one text.
	ProgramPlanByteCount int
	// Maximum criteria a single jury can evaluate. Non-positive omits the judge.
	RubricCriterionCount int
	// Maximum bytes of repository instructions. Non-positive disables loading.
	RepositoryGuidanceByteCount int64
	// The most of a repository's own skills that are named under its instructions, 0 for none.
	RepositorySkillCount int
	// Number of the most relevant earlier tasks. Non-positive omits them.
	MemoryRecallCount int
	// Retained entries in the member's vault. Non-positive disables recording.
	MemoryRecordCount int
	// How long a run reads on through versions of the memory that weren't read yet before its own notes wait for the end
	// of the next prompt. Non-positive lets them wait at once.
	MemoryReadTime time.Duration
	// Bytes per preference and reminder. Non-positive admits none.
	MemoryPreferenceByteCount int
	// Bytes for all standing preferences. Non-positive omits them.
	MemoryPreferencesByteCount int
	// Bytes of task and evidence per checked result. Non-positive disables recording.
	MemoryEvidenceByteCount int
	// How long a run that has its answer waits for the store to keep what it learned before the write goes on behind it
	// (D-PAR-10): 2 s.
	MemoryKeepTimeout time.Duration
	// Maximum calls in one repeating cycle. Non-positive disables loop detection.
	LoopCycleCount int
	// Person's messages kept whole up to this many bytes. Zero always excerpts the middle messages.
	PersonSummaryByteCount int
	// Characters kept per middle message beyond the limit. Non-positive leaves only its source id.
	PersonExcerptCharCount int
	// The most of a compaction summary's list of the files touched and commands run, the newest kept.
	SummaryWorkByteCount int
	// Most recent results that stay whole when clearing. Non-positive keeps none by age.
	ClearingKeepCount int
	// Keep errors shorter than this many bytes. Non-positive keeps none by size.
	ClearingErrorByteCount int
	// Minimum working budget share to recover in a batch. Zero accepts every saving.
	ClearingMinimumFraction float64
	// Consecutive repetitions per detection, guided and lean. Below two disables.
	LoopRepeatCount     int
	WeakLoopRepeatCount int
	// Continuations of a cut final answer per prompt. Non-positive allows none.
	AnswerContinuationCount int
	// How often a prompt's end is told what stands open by the run's own record (harness_run_end.go): 1. Zero never.
	EndFactsCount int `settings:"zero"`
	// How much of the person's own words stands before it: 600.
	EndAskedCharCount int
	// The messages that a run gets once a guard has ended it, to say where it stands, with none of its calls run: 1. Zero
	// ends it without a word.
	GuardAnswerCount int `settings:"zero"`
	// The changed files that a prompt's end names to its person: 10. Zero names none.
	EndChangedCount int `settings:"zero"`
	// Total verification attempts, including the first. Below one gives only the initial check.
	CheckAttemptCount int
	// Bytes of check output included in one prompt or event. Non-positive omits evidence.
	CheckEvidenceByteCount int
	// Files a check of finished work parses at once. Below one parses one at a time.
	CheckParseCount int
	// Consults per run including the reserved delivery consult. Non-positive disables.
	MentorConsultCount int
	// Closed values in a reader's schema. Non-positive refuses readers.
	ReaderValueCount int
	// Target fingerprints per run. Non-positive or full forces person approval.
	ReaderTargetCount int
	// §7.10, QD-1759. The local term and renewal interval, longest peer
	// term understood, direct request timeout, and bounds on one sealed
	// claim and the number of observed held sessions retained for expiry.
	SessionClaimDuration    time.Duration
	SessionClaimRenewAfter  time.Duration
	SessionClaimMaxDuration time.Duration
	SessionClaimTimeout     time.Duration
	// How long a turn waits for an answer before it goes on as offline, and how often the claim is asked for while it isn't proved.
	SessionClaimOfflineAfter  time.Duration
	SessionClaimAskAgainAfter time.Duration
	// How long a session that nothing works in keeps its claim, after which another of the person's devices may go on with it at once.
	SessionClaimRestAfter        time.Duration
	SessionClaimByteCount        int
	SessionClaimObservationCount int
	// Maximum sealed payload for one enclave run's card and tool ceiling.
	SessionEnclaveRunByteCount int
	// Reserved before the enclave's Sidecar starts. The profile never
	// changes, even while its agents' container is unavailable.
	container HarnessContainer
	// No measured boot started the container, which only a test's hook says. Its
	// agents' runs then have no enclave a successor could be admitted for.
	unmeasuredContainer bool
	// This machine's counters, replaced only by a test's hook. Nil reads the platform.
	hostMeter harnessHostMeter
	// A test's clock for the Harness alone (SetClockForTest); nil for the device's.
	clock Clock

	// §7.4's loop. The most turns one prompt runs before the run ends with stop reason max_turns: 100 (Pi has no cap),
	// settable per agent through its spec. A turn is one assistant response and the tool calls it made. Non-positive
	// sets no cap, as Pi has none.
	MaxTurnCount int
	// In weak harness, where a run budget the Harness's ledger enforces caps the run's calls, that budget is the run's
	// limit and this the most turns one prompt runs before the run ends with stop reason max_turns, a backstop against
	// loops: 1,000 (Q-HARN-32). It is also a weak run's cap on a local model or a plan's, which spends no credit. A weak
	// run that spends with no such budget keeps MaxTurnCount. Non-positive sets no backstop.
	WeakMaxTurnCount int
	// Turns without a new result for a strong harness, and the lower bound for the weak model's
	// measured backstop. ProgressHistoryCount limits the number of retained result digests.
	NoProgressTurnCount     int
	WeakNoProgressTurnCount int
	ProgressHistoryCount    int
	// The most files that the status line names of those that the session changed. The others are counted.
	MeterChangedCount int
	// Maximum file cards an agent can request through ur open, which only lists matches.
	OpenCardCount int
	// The tries a retryable failure (capacity, transport) gets after the first, each on the same model, never another
	// (R-INFER-3): 3. Non-positive retries nothing.
	RetryCount int
	// The first retry's wait, doubling each try after it: 2 seconds, Pi's base. Run on the Harness's clock, never a
	// sleep. Non-positive retries at once.
	RetryBase time.Duration
	// The longest a run waits for the time a refusal names, a provider's at capacity or the broker's held: 15 minutes,
	// past the longest the broker gives a model call, a direct call's window of 10. A later time ends the call with its
	// error, which names it. Non-positive waits for no time named.
	RetryMaxWait time.Duration
	// Until 50 observations for this model, provider and prompt band, use the catalog's p95
	// or 30 seconds. Keep the most recent 200 successful first-token measurements.
	HedgeSampleCount int
	// Keep this many recent successful times per model, provider and prompt band.
	HedgeHistoryCount int
	// Use this wait when neither local measurements nor the catalog give a p95.
	HedgeDelay time.Duration
	// The retries insufficient_quota with reason held takes, each at the time the broker gives (§6.6, §9.7), before the
	// run reports the error: 3. Non-positive reports it at once.
	HeldRetryCount int
	// How long a call its network's own open calls hold is tried again, each time at the time the broker gives, before
	// the run reports it (owner decision 1266): 15 minutes, past the longest call. Non-positive reports it at once.
	HeldCallsWait time.Duration

	// §7.4's compaction. The context compacts when its tokens pass the model's window less the reserve, the lesser of
	// CompactionReserveTokenCount and CompactionReserveFraction of the window: 16,384 tokens and a quarter, so a
	// 32k-token model compacts at 24,576. A non-positive count or fraction reserves nothing from that side, and a
	// reserve of nothing compacts only when a provider refuses a request as too large.
	CompactionReserveTokenCount int64
	CompactionReserveFraction   float64
	// What a compaction keeps of the newest messages, the lesser of CompactionKeepTokenCount and
	// CompactionKeepFraction of the window: 20,000 tokens and a quarter, so a 32k-token model keeps 8,192. A call is
	// never split from its result, so what is kept may run a little past it. Non-positive keeps nothing but the
	// summary.
	CompactionKeepTokenCount int64
	CompactionKeepFraction   float64
	// The share of the working budget (§7.4's threshold until the bench sets one, §31.8) past which a compaction merges
	// the summaries the run has appended into one, a planned break of its own, where it otherwise appends its summary
	// after the last (entry 25 §50.4 rule 7, D-CACHE-6): a quarter. Not negative; 0 merges at every compaction.
	CompactionSummaryMergeFraction float64

	// §31.5's result cap (D-AMP-7, entry 25 §50.4 rule 6, D-CACHE-28): a tool result past the lesser of
	// ResultCapByteCount and ResultCapFraction of the model's working budget (in bytes at TokenEstimateByteCount a
	// token) reaches the model as its head, its tail and a notice, result_read reading the rest; an eighth of the budget
	// and at most 256 KiB. ResultCapHeadFraction of the cap goes to the head and the rest to the tail: a half. 0 for
	// either cap leaves the other alone; both 0 cap nothing.
	ResultCapByteCount    int
	ResultCapFraction     float64
	ResultCapHeadFraction float64

	// §7.4's tool budget: a request's tool schemas and the skill take at most this fraction of the model's window,
	// where the catalog gives no tool budget of its own: a quarter, §6.3's. An agent whose spec names no tools gets
	// its profile's whole set where it fits, else SmallToolNames. Non-positive gives no room, so every agent gets the
	// small set and a spec naming tools is refused.
	ToolBudgetFraction float64
	// The small set §7.4 names, each taken where a tool of the name is registered for the agent's profile, with
	// skill_read, so an agent on it reads the area skills its system message lists (DESIGN-COMPUTE §20.9; QD-1869).
	SmallToolNames []string
	// What the small set gains where the agent's model runs on this device (harness_local_text.go): ur_bash, the network's
	// files as bash knows them, and evs_repos, which alone gives the address that git clones. Empty adds nothing.
	LocalToolNames []string
	// Where it names any, all the tools of an agent on a model of this device: a small model takes the first tool that
	// sounds right, so it is given few that don't overlap. Without work_plan among them its changes wait for no plan.
	LocalOnlyToolNames []string
	// The text on ur in the system text of an agent on a model of this device that has ur_bash: skill_standing_local.md.
	// Empty leaves it out.
	LocalStandingText string
	// Whether a weak harness starts with the small set too, as it does where typed tools were measured to help. Without
	// it a weak harness starts with its own few names and loads the rest, so a host whose tools are none of those and
	// that has no loader needs it: the program editor's (DESIGN-COMPUTE §29.7).
	SmallToolsInWeak bool
	// The most bytes of tool declarations one system message carries, each declaration counted as its JSON: 8 KiB,
	// half the session record's item (RecordBodySettings.SessionItemByteCount), and in a message with sections no more
	// than they leave of the item, so a message journals within it (harnessPiSystemToolRuns). A run's start or a historical strength change that declares more journals the rest in system messages that
	// follow it, each adding the next declarations within this; a declaration past it goes alone. Non-positive puts
	// every declaration in one message.
	SystemToolByteCount int
	// The most names one tools_load call names (HARNESS-MODES's runtime contracts): 64. A call naming more is refused
	// whole, loading none. Non-positive refuses every call.
	ToolsLoadNameCount int
	// The most bytes one name in a tools_load call takes: 128. A call with a longer name is refused whole.
	// Non-positive refuses every call.
	ToolsLoadNameByteCount int
	// The most ids one context_edit call names (HARNESS-MODES's runtime contracts): 64. A call naming more is refused
	// whole, editing nothing. Non-positive refuses every call that names one.
	ContextEditIdCount int
	// The most bytes one id in a context_edit call takes: 128. A call with a longer id is refused whole.
	ContextEditIdByteCount int
	// The most bytes of a context_edit summary: 8 KiB, half the session record's item
	// (RecordBodySettings.SessionItemByteCount), so the summary's entry journals within it beside its fence.
	// Non-positive refuses every summary.
	ContextEditSummaryByteCount int
	// The most replaced entries that the first entry of a compaction's or an edit's branch lists each: 512, about a third
	// of the session record's item (RecordBodySettings.SessionItemByteCount). It names more of them as one text, which the
	// journal can set apart.
	ContextEditTargetCount int
	// Bytes counted as one token where the Harness estimates a text's tokens itself (a schema, the skill, a message
	// before a provider has counted it): 4, Pi's chars/4 estimate. Below 1 counts each byte a token.
	TokenEstimateByteCount int
	// How long a tool call runs before the turn hooks hear it is slow (§20.6's status line): 10 seconds.
	// Non-positive calls them at each call's start.
	ToolCallSlowAfter time.Duration
	// The foreground and active job limits of a single agent (§34.6).
	JobForegroundLimit time.Duration
	// How long a call that only reads stays with its turn though the model sent it to the background: 5 seconds. Most are
	// done by then, and a job's result costs the model a turn of its own. Non-positive makes it a job at once.
	JobReadForegroundLimit time.Duration
	// Interval between progress checks for a running job. Non-positive uses the default.
	JobProgressInterval time.Duration
	// How often a read waiting for a store that can't be reached asks it again, where the store's client doesn't wait
	// for its return itself (K-28). Non-positive uses the default.
	StoreRetryInterval time.Duration
	// Active job slots per agent. Extra invocations retain their call ids while queued.
	JobConcurrentCount int
	// The largest head and tail a job exposes in a summary message, in bytes.
	JobExcerptByteCount int
	// The most bytes the model reads in the Harness's refusal of a tool call it made (DESIGN-COMPUTE §31.5): 1 KiB,
	// the design's bound. Non-positive takes the default.
	ToolRefusalByteCount int
	// The most entries of a workspace looked at for the nearest path to one a call named that is not there (§31.5).
	// Non-positive names none.
	NearestPathEntryCount int
	// Return immediately after asking an attended question. Disable for models that need the answer in the tool result.
	AskAndContinue bool
	// How long an attended question waits before the run goes on with nothing decided, where its program names no time of
	// its own (Program.QuestionTimeout). Zero waits until an answer or stop.
	QuestionTimeout time.Duration `settings:"zero"`
	// The most ask_person calls one prompt makes in strong harness (§33.5): 3, unless the bench sets another (§33.12).
	// A call past it is refused.
	QuestionStrongCallCount int
	// The same in weak harness: 5.
	QuestionWeakCallCount int
	// The most bytes one ask_person call and its outcome take in the prompt's sealed question file: 512 KiB, room for
	// the largest call §33.5 allows with every character escaped. A prompt's file is read up to this for each call the
	// larger cap admits, and a call or answer that would pass that is refused before anything is written.
	QuestionRecordByteCount int
	// The longest model tool call id a question record keeps: 512 bytes. A call with a longer id is refused.
	QuestionCallIdByteCount int
	// §33.8's situation note, the trusted note that opens each new prompt before the person's words.
	Situation *HarnessSituationSettings
	// Limits on the work a native agent reports and how much a view reads at once. Nil takes the defaults.
	Work *AgentWorkSettings
	// An agent whose loop is another harness's, an import's (§43.11). Nil takes the defaults.
	Driven *HarnessDrivenSettings
	// DESIGN-COMPUTE §36's open threads: their bounds, the end check's and the scan's. Nil takes the defaults.
	Threads *ThreadSettings
	// How the device saves later what it couldn't as a session ended (harness_kept.go). Nil takes the defaults.
	Kept *HarnessKeptSettings
	// Minimum interval between published work updates for an agent, at least the default.
	WorkUpdateMinInterval time.Duration

	// §34.5's wait helper: the most runs whose waits the Harness keeps for their meters and cards, 256, the run first
	// seen dropped first once none of its waits is open. Below 1 keeps one.
	WaitRunCount int
	// How often a run no one attends looks whether the person confirmed their model settings, at least a second. 30 s.
	SettingsPollInterval time.Duration
	// A completed wait longer than this appears in the run result. Non-positive uses the default.
	LongWaitThreshold time.Duration
	// §34.6's parked calls (D-PAR-2): whether a call that needs the person parks, answering at once while the agent
	// goes on, rather than holding its agent on approval_pending. On by default for every model (§34.1); the bench
	// turns it off for a model where results that come later cost it more than Q-AMP-1's margin (§34.12).
	ParkCalls bool
	// A confirmation, disclosure or connection request waits up to 24 hours.
	// An approval with its own not_after uses that deadline instead.
	ParkedCallTimeout time.Duration
	// How long a run nobody watches waits for the person after a call that may have been paid, before it ends: 7 days, as
	// an outward action whose review failed (K-139). A scheduled run waits no longer than its own pause limit, and a run in
	// an enclave, which costs while it waits, no longer than ParkedCallTimeout.
	LostCallTimeout time.Duration
	// The most calls one agent holds parked at once: 64. A call past it holds its agent on approval_pending, as with
	// ParkCalls off, so a runaway loop of parked calls cannot grow without bound.
	ParkedCallCount int
	// The most new repositories one run asks the person for (harness_tool_repository.go): 5. A request past it is refused.
	RepositoryAskCount int
	// The most new repositories that wait for the person's word at once, of every session. With so many, no session asks for
	// another.
	RepositoryOpenCount int
	// The most cards one call puts to a person because what their yes rested on changed before it was used, the first
	// included: 3. Past them the call is refused.
	ChangedAskCount int
	// The most bytes of a parked call's result its message carries to the agent: 50 KiB, the file tools' output
	// bound. The whole result is in the record.
	ParkedResultByteCount int

	// §7.5's workspace: the most an agent's temp directory may hold, its files and git worktrees counted together,
	// checked before a write lands. 1 GiB on desktops, 256 MiB on phones, 64 MiB in the browser, whose workspace is
	// memory and counts its entries' paths beside their bytes (harness_workspace_memory.go). Non-positive refuses
	// every write.
	WorkspaceDesktopByteCount int64
	WorkspacePhoneByteCount   int64
	WorkspaceBrowserByteCount int64
	// How often a workspace on a disk counts what it holds again, and reads its names again when a git command next
	// ends: 1 hour. Between counts it keeps a running total, so a program writing behind it passes the cap for at most
	// this long. Non-positive counts again only after a command known to write so.
	WorkspaceRecountInterval time.Duration

	// Pi's file tools' limits, Pi 1.5.0's defaults (truncate.js, ls.js, grep.js, find.js), which models are trained
	// on. The most lines read returns at once: 2000. Non-positive returns none.
	ReadLineCount int
	// The most bytes read, ls, grep and find return at once: 50 KiB. Non-positive returns none.
	OutputByteCount int
	// The entries ls returns where the call names no limit: 500.
	LsEntryCount int
	// The matches grep returns where the call names no limit: 100.
	GrepMatchCount int
	// The characters a grep line shows before it is cut: 500.
	GrepLineCharCount int
	// The paths find returns where the call names no limit: 1000.
	FindResultCount int
	// The most bytes grep reads of one file: 16 MiB, so one large file cannot hold a call. Larger files are skipped.
	// Non-positive skips every file.
	GrepFileByteCount int64
	// How much of a file's start grep reads for a NUL, as ripgrep looks for binary files, skipping one that holds it:
	// 8 KiB. Non-positive skips no file as binary.
	GrepBinaryProbeByteCount int

	// The shell on a person's own device (harness_shell.go): how long one script runs, and the most bytes that each of its
	// outputs keeps, of which the middle goes.
	ScriptTimeout         time.Duration
	ScriptOutputByteCount int

	// §7.5's enclave profile (HARN-M14-05; D-HARN-31, Q-HARN-29): bash runs a command for the timeout_s its call
	// names, whole seconds from BashMinTimeout to BashMaxTimeout, 1 second to 24 hours, or for BashTimeout where the
	// call names none, 120 seconds. A call naming anything else is refused before anything runs, and so is every call
	// while the bound it reads is not positive.
	BashTimeout    time.Duration
	BashMinTimeout time.Duration
	BashMaxTimeout time.Duration
	// What bash keeps of each of stdout and stderr: the first 256 KiB, the rest read and dropped, the result marking
	// the stream truncated. Non-positive keeps nothing of either.
	BashStreamByteCount int64
	// How long a command bash stopped, at its limit or at a cancel, has to end with everything it started before the
	// call fails with none of its output: 30 seconds. Non-positive refuses every call before it runs.
	BashStopTimeout time.Duration
	// How long a turn that was stopped may take to write what its outward calls did: 10 seconds. What isn't written by then is asked about
	// (harness_act_mark.go).
	ActResultTimeout time.Duration

	// §7.6's delivery: the most message_update events a second the batcher passes for one agent, text, thinking and
	// tool call deltas folded between them: 30. message_end carries the whole message, so a folded update loses
	// nothing. Non-positive passes every update.
	EventRate int
	// The events a subscriber's queue holds, so a slow view never holds the loop: 1024. A delta joins the text already
	// waiting and takes no place of its own. Past the bound the subscriber is told it fell behind and reads the session
	// from the record. Below 1 holds one.
	EventSubscriberBufferCount int
	// The bytes those events hold: 16 MiB, more text than a model writes in many minutes. Non-positive takes the default.
	EventSubscriberByteCount int64
	// The most text deltas join into one event: 64 KiB, so appending one copies at most that much. Non-positive takes the
	// default.
	EventDeltaRunByteCount int
	// The minimum time between delivered Work snapshots of one agent.
	// Default 500 ms gives the two-per-second release limit. Shorter
	// intervals, including zero, take that minimum.
	WorkEventInterval time.Duration
	// The aggregate bytes of ordinary frames held behind already-stamped Work.
	// Non-positive takes the 16 MiB default.
	WorkEventSuffixByteCount int64

	// §34.8's backstop per run is 32 agents or half the host's logical cores.
	// An explicitly smaller host capacity applies across runs. Non-positive starts none.
	AgentConcurrentCount int
	// The agents one run may have at work on a desktop (DESIGN-COMPUTE §53.7, Q-MANY-8): 200. Phones, browsers and
	// enclaves keep AgentConcurrentCount, and so does a desktop where that is more, or an explicitly smaller capacity.
	AgentDesktopConcurrentCount int
	// How many agents at work a run's shared allowances are set for (DESIGN-THIRD-PASS §53.7): 8. Each one past them adds
	// a part of each allowance, an eighth. 0 never grows them.
	RunAllowanceAgentCount int
	// How long at least an owner's no to a request to manage their device stands, whatever end was asked for (§7.10).
	// Positive.
	ManagementRefusalDuration time.Duration
	// Per-device limit on extra attached sessions and per-session waiting runs (§34.11).
	ExtraSessionCount int
	// Deliver a child's answer between turns unless disabled for this worker.
	PushChildAnswers  bool
	SessionQueueCount int
	AgentDepthCount   int
	// agent_wait's wait for a child to settle (§34.8): 10 minutes where the call names no timeout, and at most 30
	// minutes, past which the call answers that the child is still at work, so a parent's turn is never held past
	// what a person would wait for an answer. Non-positive answers at once.
	AgentWaitTimeout    time.Duration
	AgentWaitMaxTimeout time.Duration
	// How long another device's stop of an agent waits until the stop stands, before it answers with an error.
	AbortTimeout time.Duration
	// How deep sidecar's Harness nests as a connected harness's subagent (DESIGN-MCP.md §51.11; D-AG-24): a subagent's
	// own subagents are allowed to this depth, 2 by default, and refused past it. Non-positive takes the default.
	SubagentDepthMax int
	// The most a connected harness's subagent on another device may spend in its run, as a percentage of the smallest
	// budget of the agent that asks: 40, so $2 of the usual $5 a day. The other device holds the run to it, and no more is
	// ever given than that budget has left. Non-positive takes the default.
	SubagentRemoteBudgetPercent int

	// §7.10's attach link (HARN-M14). The longest JSON line either end reads: 16 MiB, room for a prompt's images in
	// base64. A line past it ends the session. A protocol limit both ends read from these settings. Non-positive ends
	// every session at its first line.
	RpcLineByteCount int
	// What the incarnation's journal keeps of each run's events for a reconnecting client's subscribe from_seq: the
	// newest 4096 events and at most 64 MiB of them. A seq older than what is kept replays from the vault. Non-positive
	// keeps none.
	RpcReplayEventCount int
	RpcReplayByteCount  int64
	// A management link's reconnect waits: 1 second at first, doubling to 60 seconds. Non-positive reconnects at once.
	ManageLinkReconnectBase time.Duration
	ManageLinkReconnectMax  time.Duration

	// The entries of one run that may wait for the disk (§53.3): 64, past a turn's largest batch of tool results. Its
	// next entry then waits, and no other run's does. Below 1 takes one at a time.
	RecordQueueEntryCount int
	// The least text of an answer or a tool's result, in bytes, that an open run lets go once no call carries it, to be
	// read back from its session (harness_record_release.go): 1 KiB, about what a node takes without it. Non-positive
	// lets none go.
	ReleasedTextByteCount int

	// §7.11's terminal renderer (HARN-M11-09). The last lines of a tool's output its card shows: 6. Non-positive
	// shows none.
	TerminalToolOutputLineCount int
	// The lines of a thinking block shown, dimmed, before the rest folds: 3. Non-positive folds it whole.
	TerminalThinkingLineCount int
	// The most characters a one-line summary (a tool card's, a status line's part) shows before it is cut: 120.
	// Non-positive shows the tool's name alone.
	TerminalSummaryCharCount int
	// The most lines of a diff a card shows, colored: 40. Non-positive shows none.
	TerminalDiffLineCount int
	// The longest URL the renderer puts in an OSC 8 link, after it checks it: 2048 bytes. A longer one prints as text.
	// Non-positive links none.
	TerminalLinkUrlByteCount int

	// The daemon's view of its Harness (`ur harness`, §5.8's remote mode, HARN-M11-09): the events kept for each
	// agent, so a view that reattaches or polls late reads what it missed: the newest 4096 events and at most 16 MiB of
	// them. A seq older than what is kept answers a gap. Non-positive keeps none.
	DaemonViewEventCount     int
	DaemonViewEventByteCount int64
	// The bytes of events kept for all agents together (DESIGN-COMPUTE §53.7): 512 MiB, where 200 agents' own would
	// come to 3.1 GiB. Past it the oldest event of any agent is dropped. Non-positive keeps none.
	DaemonViewTotalByteCount int64
	// The largest event kept whole: 4 MiB. A larger one is kept as a stub naming its type, seq and size. Non-positive
	// stubs every event.
	DaemonViewEventMaxByteCount int
	// The log's bound for each agent until a view of the daemon asks for it, when it is kept for the threads of the app this
	// Harness runs in (harness_view_watch.go): 4 MiB, an agent no thread watches within it by its current turn alone. Past
	// it a thread reads the run's record. An event of more than half of it is kept as a stub. Non-positive takes
	// DaemonViewEventByteCount.
	ViewEventByteCount int64
	// The events that stay of an agent because they still hold, such as a job at work, past its current turn: 256. The
	// oldest go past it, but never one that waits on the person. Non-positive takes 1.
	ViewStandingEventCount int
	// What one harness.events reply carries at most: 512 events and 4 MiB, one event always whatever its size. Below 1
	// carries one.
	DaemonViewReplyEventCount int
	DaemonViewReplyByteCount  int
	// The longest a harness.events call waits for an event: 25 seconds, under ur's 35-second call bound, so the
	// daemon's answer comes first. Non-positive answers at once.
	DaemonViewWait time.Duration
	// The closed agents whose events the view still keeps, the oldest dropped past it, so a view sees a closed run's
	// last events: 64. Non-positive keeps none once an agent closes.
	DaemonViewClosedAgentCount int
	// ur.io's page host (harness_page_host.go): the largest request the page may send it, 1 MiB, a prompt's text
	// among it, past which it is refused unread. Non-positive refuses every request.
	PageRequestByteCount int
	// The longest correlation id a page request carries, 64 bytes of [A-Za-z0-9_-], the page Worker's
	// (sidecarworker's RequestIdMaxByteCount). A longer one is refused, its reply naming no id.
	PageRequestIdByteCount int
	// The largest event the page host posts whole to the page: 4 MiB, the daemon view's. A larger one is posted as a
	// stub naming its type, agent, seq and size. Non-positive stubs every event.
	PageEventMaxByteCount int

	// The cache miss labeler's bounds (entry 25 §50.5, D-CACHE-23; harness_cache_miss.go): the provider's reporting
	// step, its minimum prefix and the shortfall a kept prefix may show. Nil takes DefaultInferCacheMissSettings.
	CacheMiss *InferCacheMissSettings
}

// The runaway-launch backstop for the logical cores on this host.
func harnessHostBackstop() int {
	return max(32, runtime.NumCPU()/2)
}

// The component's defaults, the only place one is set.
func DefaultHarnessSettings() *HarnessSettings {
	return &HarnessSettings{
		DeliveryReview: DefaultDeliveryReviewSettings(),
		Hosts: HarnessHostSettings{
			SampleInterval: 5 * time.Second, WriteInterval: 5 * time.Minute, MaximumAge: 10 * time.Second,
			LocalityWait: 5 * time.Second, LocalityInterval: time.Second, PeakInterval: 5 * time.Minute, PeakHistory: time.Hour,
			MemoryMargin: .10, StorageMargin: .10, PeakMargin: .15, OomMargin: .20, OomExtraBytes: 100 * 1024 * 1024,
			ThreadWeight: .25, CpuTarget: .95, LowerTarget: .50, BatteryThreshold: .30, WriterFraction: .75, WriterLimit: 24,
			QuickCount: 4, QuickInterval: 30 * time.Second,
			PersonIdle: 5 * time.Minute, MoveWait: 10 * time.Second, MoveCount: 1, CommandHostCount: 8, EngineSlowdown: .10, FitPassCount: 3,
			PrefetchBytes: 4 * 1024 * 1024, PrefetchEntries: 32, PrefetchBlockBytes: 64 * 1024,
		},
		RefineByteCount: 16 * 1024,
		RefineTurnCount: 3,
		Deadline: HarnessDeadlineSettings{
			Default: time.Hour, ProposalCap: 4 * time.Hour, ProposalMultiple: 2,
			MinimumWrap: time.Minute, MaximumWrap: 10 * time.Minute,
			WrapPercent: 10, GracePercent: 25, HighPercent: 70, FinalizePercent: 30,
			ReminderPercent: 20, DriftTurns: 3, SkeletonPercent: 20, ReviewPercent: 25, ReviewTimePercent: 10,
			BufferPercent: 40, MinimumBufferPercent: 25, HistoryCount: 20, HistoryByteCount: 1024 * 1024, NotifyFirstPass: true, NoticeTimeout: 30 * time.Second, CheckReservePercent: 10, LaterItemCount: 4, IdleWait: 15 * time.Second, IdleTestCount: 4,
			PinnedTestByteCount: 1024 * 1024, CheckedFileCount: 32,
			JournalNameByteCount: 2 * 1024, CheckedPartByteCount: 32 * 1024 * 1024,
		},
		RotationCompactionCount:     2,
		RubricEvidenceByteCount:     16384,
		ProgramPlanByteCount:        8 * 1024,
		RubricCriterionCount:        8,
		RepositoryGuidanceByteCount: 8192,
		RepositorySkillCount:        20,
		MemoryRecallCount:           3,
		MemoryRecordCount:           128,
		MemoryReadTime:              5 * time.Second,
		MemoryPreferenceByteCount:   600,
		MemoryPreferencesByteCount:  2048,
		MemoryEvidenceByteCount:     1024,
		MemoryKeepTimeout:           2 * time.Second,
		LoopCycleCount:              5, PersonSummaryByteCount: 4 * 1024, PersonExcerptCharCount: 200, SummaryWorkByteCount: 2 * 1024,
		ClearingKeepCount:            5,
		ClearingErrorByteCount:       1024,
		ClearingMinimumFraction:      0.25,
		ProgressHistoryCount:         1024,
		MeterChangedCount:            3,
		LoopRepeatCount:              3,
		WeakLoopRepeatCount:          5,
		NoProgressTurnCount:          10,
		WeakNoProgressTurnCount:      30,
		AnswerContinuationCount:      2,
		EndFactsCount:                1,
		EndAskedCharCount:            600,
		GuardAnswerCount:             1,
		EndChangedCount:              10,
		CheckAttemptCount:            3,
		CheckEvidenceByteCount:       4096,
		CheckParseCount:              8,
		MentorConsultCount:           5,
		ReaderValueCount:             32,
		ReaderTargetCount:            1024,
		MaxTurnCount:                 100,
		WeakMaxTurnCount:             1000,
		OpenCardCount:                5,
		RetryCount:                   3,
		RetryBase:                    2 * time.Second,
		RetryMaxWait:                 15 * time.Minute,
		HeldRetryCount:               3,
		HeldCallsWait:                15 * time.Minute,
		HedgeSampleCount:             50,
		HedgeHistoryCount:            200,
		HedgeDelay:                   30 * time.Second,
		SessionClaimDuration:         90 * time.Second,
		SessionClaimRenewAfter:       30 * time.Second,
		SessionClaimMaxDuration:      5 * time.Minute,
		SessionClaimTimeout:          10 * time.Second,
		SessionClaimOfflineAfter:     3 * time.Second,
		SessionClaimAskAgainAfter:    10 * time.Second,
		SessionClaimRestAfter:        time.Minute,
		SessionClaimByteCount:        1024,
		SessionClaimObservationCount: 256,
		SessionEnclaveRunByteCount:   16 * 1024,

		CompactionReserveTokenCount:    16384,
		CompactionReserveFraction:      0.25,
		CompactionKeepTokenCount:       20000,
		CompactionKeepFraction:         0.25,
		CompactionSummaryMergeFraction: 0.25,

		ResultCapByteCount:    256 * 1024,
		ResultCapFraction:     0.125,
		ResultCapHeadFraction: 0.5,

		ToolBudgetFraction: 0.25,
		SmallToolNames: []string{
			"read", "write", "edit", "ls", "find", "rg", "grep", "git", "evs_read", "evs_list", "web_search", "web_fetch",
			"agent_register", "agent_summary", "agent_send", "agent_inbox", AgentToolWorkPlan, HarnessToolAskPerson,
			HarnessToolResultRead, HarnessToolSkillRead, HarnessToolSkillFind, HarnessToolThreadFile, HarnessToolJobRead, HarnessToolJobWait, HarnessToolJobStop, HarnessToolReportProblem,
		},
		LocalToolNames:         []string{HarnessToolUrBash, HarnessToolEvsRepos},
		LocalStandingText:      SkillStandingLocalText(),
		SystemToolByteCount:    8 * 1024,
		ToolsLoadNameCount:     64,
		ToolsLoadNameByteCount: 128,

		ContextEditIdCount:          64,
		ContextEditIdByteCount:      128,
		ContextEditSummaryByteCount: 8 * 1024,
		ContextEditTargetCount:      512,

		TokenEstimateByteCount:  4,
		ToolCallSlowAfter:       10 * time.Second,
		JobForegroundLimit:      30 * time.Second,
		JobReadForegroundLimit:  5 * time.Second,
		JobProgressInterval:     5 * time.Second,
		StoreRetryInterval:      5 * time.Second,
		JobConcurrentCount:      max(8, runtime.NumCPU()),
		JobExcerptByteCount:     4096,
		ToolRefusalByteCount:    1024,
		NearestPathEntryCount:   10_000,
		AskAndContinue:          true,
		QuestionStrongCallCount: 3,
		QuestionWeakCallCount:   5,
		QuestionRecordByteCount: 512 * 1024,
		QuestionCallIdByteCount: 512,
		Situation:               DefaultHarnessSituationSettings(),
		Work:                    DefaultAgentWorkSettings(),
		Driven:                  DefaultHarnessDrivenSettings(),
		Threads:                 DefaultThreadSettings(),
		Kept:                    DefaultHarnessKeptSettings(),
		WorkUpdateMinInterval:   500 * time.Millisecond,
		WaitRunCount:            256,
		SettingsPollInterval:    30 * time.Second,
		LongWaitThreshold:       2 * time.Minute,
		ParkCalls:               true,
		ParkedCallTimeout:       24 * time.Hour,
		LostCallTimeout:         7 * 24 * time.Hour,
		ParkedCallCount:         64,
		RepositoryAskCount:      5,
		RepositoryOpenCount:     10,
		ChangedAskCount:         3,
		ParkedResultByteCount:   50 * 1024,

		WorkspaceDesktopByteCount: 1024 * 1024 * 1024,
		WorkspacePhoneByteCount:   256 * 1024 * 1024,
		WorkspaceBrowserByteCount: 64 * 1024 * 1024,
		WorkspaceRecountInterval:  time.Hour,

		ReadLineCount:     2000,
		OutputByteCount:   50 * 1024,
		LsEntryCount:      500,
		GrepMatchCount:    100,
		GrepLineCharCount: 500,
		FindResultCount:   1000,
		GrepFileByteCount: 16 * 1024 * 1024,

		GrepBinaryProbeByteCount: 8 * 1024,

		ScriptTimeout:         60 * time.Second,
		ScriptOutputByteCount: 64 * 1024,

		BashTimeout:         120 * time.Second,
		BashMinTimeout:      time.Second,
		BashMaxTimeout:      24 * time.Hour,
		BashStreamByteCount: 256 * 1024,
		BashStopTimeout:     30 * time.Second,
		ActResultTimeout:    10 * time.Second,

		EventRate:                  30,
		EventSubscriberBufferCount: 1024,
		EventSubscriberByteCount:   16 * 1024 * 1024,
		EventDeltaRunByteCount:     64 * 1024,
		WorkEventInterval:          time.Second / 2,
		WorkEventSuffixByteCount:   16 * 1024 * 1024,

		ManagementRefusalDuration: time.Hour,

		AgentConcurrentCount:        harnessHostBackstop(),
		AgentDesktopConcurrentCount: 200,
		RunAllowanceAgentCount:      8,
		ExtraSessionCount:           2,
		PushChildAnswers:            true,
		SessionQueueCount:           8,
		AgentDepthCount:             4,
		AgentWaitTimeout:            10 * time.Minute,
		AgentWaitMaxTimeout:         30 * time.Minute,
		SubagentDepthMax:            2,
		SubagentRemoteBudgetPercent: DefaultHarnessSubagentRemoteBudgetPercent,
		AbortTimeout:                10 * time.Second,

		RpcLineByteCount:        16 * 1024 * 1024,
		RpcReplayEventCount:     4096,
		RpcReplayByteCount:      64 * 1024 * 1024,
		ManageLinkReconnectBase: 1 * time.Second,
		ManageLinkReconnectMax:  60 * time.Second,

		RecordQueueEntryCount: 64,
		ReleasedTextByteCount: 1024,

		TerminalToolOutputLineCount: 6,
		TerminalThinkingLineCount:   3,
		TerminalSummaryCharCount:    120,
		TerminalDiffLineCount:       40,
		TerminalLinkUrlByteCount:    2048,

		DaemonViewEventCount:        4096,
		DaemonViewEventByteCount:    16 * 1024 * 1024,
		DaemonViewTotalByteCount:    512 * 1024 * 1024,
		DaemonViewEventMaxByteCount: 4 * 1024 * 1024,
		ViewEventByteCount:          4 * 1024 * 1024,
		ViewStandingEventCount:      256,
		DaemonViewReplyEventCount:   512,
		DaemonViewReplyByteCount:    4 * 1024 * 1024,
		DaemonViewWait:              25 * time.Second,
		DaemonViewClosedAgentCount:  64,

		PageRequestByteCount:   1024 * 1024,
		PageRequestIdByteCount: 64,
		PageEventMaxByteCount:  4 * 1024 * 1024,

		CacheMiss: DefaultInferCacheMissSettings(),
	}
}

// DESIGN-COMPUTE §33.8: the situation note's bounds on one prompt. Each is also a ceiling: a larger value takes the
// default, since the design caps the note at 400 tokens.
type HarnessSituationSettings struct {
	// The most tokens the note takes, counted by the selected model's tokenizer where the network gives one, else by
	// the Harness's estimate (TokenEstimateByteCount): 400. The note is withheld whole where it would pass this or
	// what the model's window has left before its answer and the compaction reserve. Zero turns the note off.
	TokenCount int64 `settings:"zero"`
	// The most bytes of the note's text: 600, which bounds the formatter before any count. A worktree line past what
	// is left is left out.
	ByteCount int
	// The most bytes of a template's program, its goal, its reasons and its done, beside ByteCount: 1200. Longer ones
	// are left out whole. Zero leaves them out.
	ProgramByteCount int `settings:"zero"`
	// The longest device label the note names: 63 bytes, a DNS label's. Zero leaves the device out.
	DeviceLabelByteCount int `settings:"zero"`
	// The commits on the worktree head's first-parent history the note names: 3. Zero leaves history out.
	CommitCount int `settings:"zero"`
	// The person's repositories that the note names to an agent on a model of this device: 30, and as many bytes of them as
	// RepoByteCount. Zero leaves them out.
	RepoCount     int `settings:"zero"`
	RepoByteCount int `settings:"zero"`
	// What the note says is in them: of the first RepoFilesCount, 8, up to RepoFilesNameCount names each, 6, in
	// RepoFilesByteCount bytes together, 400. A prompt waits RepoFilesTimeout at most to learn it, 2 seconds. Zero of any
	// leaves it out.
	RepoFilesCount     int           `settings:"zero"`
	RepoFilesNameCount int           `settings:"zero"`
	RepoFilesByteCount int           `settings:"zero"`
	RepoFilesTimeout   time.Duration `settings:"zero"`
}

// Copies the caller's tighter bounds. Raising a setting cannot relax the design's limits.
func (self *HarnessSituationSettings) limits() HarnessSituationSettings {
	limits := *DefaultHarnessSituationSettings()
	if self != nil {
		limits.TokenCount = min(limits.TokenCount, self.TokenCount)
		limits.ByteCount = min(limits.ByteCount, self.ByteCount)
		limits.ProgramByteCount = min(limits.ProgramByteCount, self.ProgramByteCount)
		limits.DeviceLabelByteCount = min(limits.DeviceLabelByteCount, self.DeviceLabelByteCount)
		limits.CommitCount = min(limits.CommitCount, self.CommitCount)
		limits.RepoCount = min(limits.RepoCount, self.RepoCount)
		limits.RepoByteCount = min(limits.RepoByteCount, self.RepoByteCount)
		limits.RepoFilesCount = min(limits.RepoFilesCount, self.RepoFilesCount)
		limits.RepoFilesNameCount = min(limits.RepoFilesNameCount, self.RepoFilesNameCount)
		limits.RepoFilesByteCount = min(limits.RepoFilesByteCount, self.RepoFilesByteCount)
		limits.RepoFilesTimeout = self.RepoFilesTimeout
	}
	return limits
}

// The note's defaults, which are also its ceilings.
func DefaultHarnessSituationSettings() *HarnessSituationSettings {
	return &HarnessSituationSettings{
		TokenCount:           400,
		ByteCount:            600,
		ProgramByteCount:     1200,
		DeviceLabelByteCount: 63,
		CommitCount:          3,
		RepoCount:            30,
		RepoByteCount:        1200,
		RepoFilesCount:       8,
		RepoFilesNameCount:   6,
		RepoFilesByteCount:   400,
		RepoFilesTimeout:     2 * time.Second,
	}
}

// Collection and terminal display use the same threshold, including for older settings.
func (self *HarnessSettings) longWaitThreshold() time.Duration {
	if self.LongWaitThreshold <= 0 {
		return DefaultHarnessSettings().LongWaitThreshold
	}
	return self.LongWaitThreshold
}

// ViewEventByteCount, as a log holds to it.
func (self *HarnessSettings) viewEventByteCount() int64 {
	if self.ViewEventByteCount <= 0 {
		return self.DaemonViewEventByteCount
	}
	return self.ViewEventByteCount
}

// ViewStandingEventCount, as a log holds to it.
func (self *HarnessSettings) viewStandingCount() int {
	return max(self.ViewStandingEventCount, 1)
}

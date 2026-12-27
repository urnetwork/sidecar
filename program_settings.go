//go:build !ios_extension && !sidecar_http

// Settings for program definitions and the program features that build on them (DESIGN-COMPUTE §29).

package sidecar

import "time"

// Limits for a program's definition, archive, schedules and reviews (DESIGN-COMPUTE §29).
type ProgramSettings struct {
	// Member's public reader, pricing, gate and verified enclave. Nil leaves imports unavailable.
	ImportHost ProgramImportHost `json:"-"`
	// Installed by ProgramPacks for a single authenticated member.
	importStore programImportStore
	// Takes why a page was read again, nil for nobody.
	importReread func(error)
	// How many times an installed import's page is read while the import changes under the read (§43.13): a read that
	// found it changed is made again where it began within ImportReadRetryWindow of the first, however long it took, so
	// a slow device's gets its second. Zero of either reads it once.
	ImportReadTryMaxCount int
	ImportReadRetryWindow time.Duration
	// The pause before the second of those reads, doubled before each later one, so that one change of the import, such
	// as its stop, does not take them all.
	ImportReadRetryWait time.Duration
	// How the device looks after its imports between two acts of its person. Nil for the defaults.
	ImportKeeper *ProgramImportKeeperSettings
	// How the device reaches its imports' enclaves, and which of its imports' setups it keeps. Nil for the defaults.
	ImportRooms  *ProgramImportRoomsSettings
	ImportSetups *ProgramImportSetupSettings
	// Eval-suite runs per arm and task (§41.19), at least three.
	EvalRunCount int
	// Whether a model may be chosen that drafts changes or writes a first skill for a library (§54.5, §54.6). Off until
	// the host of the runs hands a plan its ProgramEvalDraftSources: until then nothing is drafted, so no price is named
	// and no choice offered, and a model chosen earlier can only be taken away.
	EvalDrafts bool
	// Smallest paired benefit required for a draft, expressed as a fraction.
	EvalMargin float64
	// Maximum bytes in one rule, model reply or quoted trajectory.
	EvalDraftByteCount int
	// The share of its known runs, from 0 to 1, under which a skill is rarely opened (§54.3): its text isn't judged, and
	// the next draft works on its description. Zero never says so.
	EvalRarelyOpenedBelow float64
	// Commands one draft may rely on (§54.5), each run once before the draft is measured. Zero allows a draft none.
	EvalDraftCommandCount int
	// The fewest tasks a first skill for a library is measured on (§54.6). With fewer, nothing runs.
	EvalTeachTaskCount int
	// Verified repository and enclave access supplied by the host. Nil leaves the gallery available.
	TemplateHost ProgramTemplateHost `json:"-"`
	// Maximum output bytes read for each check. Zero refuses all machine output.
	TemplateOutputMaxByteCount int
	// Maximum bytes of one pinned executable. Zero disables all tools.
	TemplateToolMaxByteCount int64
	// The system and machine of the agents' enclave, whose pins a preview shows and its runner fetches.
	TemplateToolPlatform string
	// The longest one pinned artifact may take to arrive. Zero fetches nothing.
	TemplateToolFetchTimeout time.Duration
	// The unpacked bytes and the entries of one pinned archive. Zero unpacks nothing.
	TemplateToolExpandedMaxByteCount int64
	TemplateToolEntryMaxCount        int
	// The bytes of verified artifacts a runner keeps for its next run, those the release no longer pins dropped first. Zero keeps the last alone.
	TemplateToolCacheMaxByteCount int64
	// The bytes and files of one repository a template reads. Zero reads none.
	TemplateTreeMaxByteCount int64
	TemplateTreeFileMaxCount int
	// One answer of a git host's: its bytes, the objects in it, and the commits a run's read of the history asks for at
	// once. Zero reads no repository on a git host.
	TemplateFetchMaxByteCount   int64
	TemplateFetchObjectMaxCount int
	TemplateFetchCommitCount    int
	// Branches of one repository on a git host that a runner keeps until their person answers, the oldest dropped first.
	TemplateKeptBranchMaxCount int
	// The commits a reader follows from a branch's tip to find an approved base or a delivery.
	TemplateHistoryMaxCount int
	// Where a runner lays out a checkout inside the agents' container. Each has a new directory of its own.
	TemplateWorkDirectory string
	// How long a stopped command in the agents' container gets to end.
	TemplateStopTimeout time.Duration
	// The longest a first run may take, and its tries where only the way to the repository, a tool or the container failed.
	TemplateInstallTimeout  time.Duration
	TemplateInstallTryCount int
	// How long an install waits on the person's device for its first run on the enclave before it says that it runs.
	TemplateInstallWaitTimeout time.Duration
	// Bytes of canonical template definition including its install files. Zero refuses templates.
	TemplateMaxByteCount int
	// Maximum characters in a template's goal or reasons. Zero refuses templates.
	TemplateGoalMaxCharCount int
	// Maximum characters in the completion criteria. Zero refuses templates.
	TemplateDoneMaxCharCount int
	// Bytes of a template run's result in its schedule's record. Zero keeps none.
	TemplateResultMaxByteCount int `settings:"zero"`
	// Characters in each of its texts.
	TemplateResultTextMaxCharCount int
	// Entries in each of its lists.
	TemplateResultListMaxCount int
	// Findings a run may leave and still name in its result, each in 19 bytes. With more, a question about one that is
	// gone stays its person's to answer (§41.8).
	TemplateResultStandingMaxCount int
	// How long a run fuzzes one target, and all of them together (§41.17). Where more targets share the whole than fit,
	// each gets its part of it, and never less than the least. Zero for the first two fuzzes nothing.
	TemplateFuzzTargetTimeout    time.Duration `settings:"zero"`
	TemplateFuzzRunTimeout       time.Duration `settings:"zero"`
	TemplateFuzzTargetMinTimeout time.Duration
	// Places a run with nothing to fix asks properties for. Zero asks for none.
	TemplateProposalMaxCount int `settings:"zero"`
	// Faults a run puts into the code one at a time to see whether one property notices (§41.17). Zero proves none.
	TemplateSeedMaxCount int `settings:"zero"`
	// How far back a commit that removed a flag still speaks for a deletion (§41.18).
	TemplateSignalMaxAge time.Duration
	// Commits one read of a repository's history follows, the bytes of one object it takes, and the bytes of one
	// commit's changed files. Zero reads no history.
	TemplateHistoryCommitMaxCount     int `settings:"zero"`
	TemplateHistoryObjectMaxByteCount int
	TemplateHistoryCommitMaxByteCount int
	// Set only on a dedicated, verified import runtime.
	importWrites func() *ProgramImportWrites
	// Reserved by an enclave's daemon before it knows whether its room is an import's (ReserveProgramImport).
	importReserved func() *ProgramImportWrites
	// The clock schedules fall due on. Nil is the Sidecar's own, always outside a test.
	scheduleClock Clock
	// Name characters. Zero allows no name.
	NameMaxCharCount int
	// Description characters. Zero requires an empty description.
	DescriptionMaxCharCount int
	// Characters per agent's role. Zero requires an empty role.
	RoleMaxCharCount int
	// Agents per definition. Zero allows none.
	AgentMaxCount int
	// Edges per definition. Zero allows none.
	EdgeMaxCount int
	// Inputs per definition. Zero allows none.
	InputMaxCount int
	// Bytes of one run input's value, a file input's text included, which the run's first prompt carries. Zero allows
	// no value, so a program that asks an input cannot run.
	RunInputMaxByteCount int
	// Bounds of the branch and pull request a template's run delivers (§41.12).
	TemplateEval     *ProgramTemplateEvalSettings
	TemplateDelivery *ProgramTemplateDeliverySettings
	// Age a program can appear in Recent. Zero disables Recent.
	RecentWindow time.Duration
	// Bytes of one agent's instructions as a person writes them in place. Zero allows none.
	InstructionsMaxByteCount int
	// Bytes in a compressed archive. Zero allows no archive data.
	CompressedMaxByteCount int64
	// Bytes in an expanded archive. Zero allows no archive data.
	ExpandedMaxByteCount int64
	// Entries per archive. Zero allows none.
	EntryMaxCount int
	// Bytes per archive path. Zero allows no path.
	NameMaxByteCount int
	// Raw payload bytes one archive export or import keeps in memory; the rest spills to the device's sealed scratch
	// (QD-641). Zero spills every nonempty payload.
	ArchiveMemoryMaxByteCount int64 `settings:"zero"`
	// Schedules per member. Zero allows none.
	ScheduleMaxCount int
	// How many times a run that is claimed has its approval and its claim read, and what a person does with a schedule
	// reads the vault, where the vault's other writers overtook the read, which refused nothing: 4, past evs's own reads
	// again (EvsSettings.ReadStaleRetryCount). Positive.
	ScheduleReadAttemptCount int
	// How long a runner waits before it reads its schedules again after a read that failed, as on a device that is
	// offline. A change wakes it sooner. Zero never reads again.
	ScheduleReadRetryInterval time.Duration
	// How long after its due time a run still starts on time, whatever its catch-up window: a runner that is awake at the
	// time takes a moment to read the schedule before it starts, and a window of 0 skips only what came due while it was
	// off. A run whose timer fired within it stays on time however long that read takes. Zero starts a run only within its
	// catch-up window, or from a timer that fires in the due millisecond.
	ScheduleStartGrace time.Duration
	// Scheduled runs per program per day. Zero allows none.
	ScheduleRunDayMaxCount int
	// Minimum whole hours for an "every" trigger. Zero is outside the trigger's range.
	EveryMinHours int
	// Maximum whole hours for an "every" trigger. Zero allows none.
	EveryMaxHours int
	// Default catch-up window. Zero skips missed runs.
	CatchUpDefault time.Duration
	// Shortest catch-up window. Zero permits skipping missed runs.
	CatchUpMin time.Duration `settings:"zero"`
	// Longest catch-up window. Zero disables catch-up.
	CatchUpMax time.Duration
	// Default wait for approval after pausing. The permitted range excludes zero.
	PauseLimitDefault time.Duration
	// Shortest wait for approval after pausing. The permitted range excludes zero.
	PauseLimitMin time.Duration
	// Longest wait for approval after pausing. The permitted range excludes zero.
	PauseLimitMax time.Duration
	// Random bytes per share id. The wire format requires a positive count.
	ShareIdByteCount int
	// Base32 characters in the share host's member hash. The format requires a positive count.
	HostHashCharCount int
	// Declared steps a frozen share's page lists in one plain list. A longer declaration gets the compact layout.
	// Zero gives every declaration with steps the compact layout.
	ShareStepListMaxCount int
	// To-do steps the compact layout shows beside the doing and blocked ones, in declaration order, before the rest
	// fold into their state groups. Zero folds every to-do step.
	ShareCompactTodoCount int
	// Pieces a share's frozen .agentx is held in, session_blob entries (QD-1516's eight). A share naming more is not
	// served. Zero serves no share.
	SharePieceMaxCount int
	// Bytes of one of those pieces (QD-1516's 8 MiB), which a serving device reads one at a time. A larger piece is
	// not served. Zero serves no share.
	SharePieceMaxByteCount int64
	// Shares one share host serves at once, each two of its front's built-in routes; past it the newest by creation
	// are served and the rest answer 404. Zero serves none.
	ShareServeMaxCount int
	// How often a serving device reads its vault's active shares again, registering a share host that gained one and
	// withdrawing one that has none (§29.11); a page reads them again at each request. Zero is refused, since the
	// server would never look again.
	ShareServeRefreshInterval time.Duration
	// Proposals per editor review. Zero allows none.
	EditorProposalMaxCount int
	// Lifetime of a review. Zero expires it at once.
	ReviewTtl time.Duration
	// How long a review's check waits for other work that holds what it reads, a keychain write say, before it refuses.
	// Zero refuses every review.
	ReviewCheckTimeout time.Duration
	// Bytes of one request ur.io's page sends its programs (program_page_leg.go), a run's inputs included. A larger
	// request is refused unread. Zero refuses every request.
	PageRequestMaxByteCount int
	// Bytes of a page request's correlation id, which a reply repeats. Zero refuses every request.
	PageRequestIdMaxByteCount int
	// Schedule reviews ur.io's page holds for their filing at once. Zero holds none, so the page schedules nothing.
	PageScheduleReviewMaxCount int
	// Status subscriptions ur.io's page holds at once (program_subscribe). Zero holds none, so the page follows no
	// program's status live.
	PageSubscriptionMaxCount int
	// The least time between a page subscription's reads, so it posts each program's status at most twice a second
	// (DESIGN-UI.md "Program progress and activity", UI-27), as the sdk's Subscribe does. Zero refuses every
	// subscription.
	PageStatusMinInterval time.Duration
	// How often a page subscription reads the statuses again for what no change feed reaches, other devices' status
	// files, as the sdk's Subscribe does over a local list. Zero refuses every subscription.
	PageStatusCheckInterval time.Duration
	// Age after which live status is stale. Zero makes it stale immediately.
	StatusStaleAfter time.Duration
	// How long a new session's prompt program's first version may take to write at its first prompt, before the run
	// goes on without it and the session's next prompt tries again. Zero gives it no time.
	PromptRecordTimeout time.Duration
	// Writes of that version within the timeout when the writer's head moved under it. Zero writes none.
	PromptWriteCount int
	// Finishes seen on the Harness waiting for the member's local state to admit them. Zero admits none, so no finish
	// notifies.
	FinishQueueMaxCount int
	// Pending finish notices one read hands a device. Zero hands none.
	FinishPendingMaxCount int

	// The bounds of a declared starting plan, the format's own (format 1), kept apart from the live Work tool's
	// settings so a signed declaration stays readable when those change. Characters in its goal, a step's title and
	// a count's unit. Zero allows no declaration.
	DeclaredWorkTitleMaxCharCount int
	// Characters in a declared step's note. Zero allows no note.
	DeclaredWorkNoteMaxCharCount int
	// Characters in a declared step's id. Zero allows no step.
	DeclaredWorkIdMaxCharCount int
	// Steps in a declared starting plan. Zero allows only a goal with no steps.
	DeclaredWorkStepMaxCount int
	// Bytes of a declaration, as written and after normalization, in the body and in an archive. Zero allows none.
	DeclaredWorkMaxByteCount int
}

// A fresh set of §29's defaults.
func DefaultProgramSettings() *ProgramSettings {
	return &ProgramSettings{
		ImportReadTryMaxCount:      4,
		ImportReadRetryWindow:      10 * time.Second,
		ImportReadRetryWait:        250 * time.Millisecond,
		ImportKeeper:               DefaultProgramImportKeeperSettings(),
		ImportRooms:                DefaultProgramImportRoomsSettings(),
		ImportSetups:               DefaultProgramImportSetupSettings(),
		EvalRunCount:               3,
		EvalMargin:                 0.02,
		EvalDraftByteCount:         64 * 1024,
		EvalRarelyOpenedBelow:      0.5,
		EvalDraftCommandCount:      20,
		EvalTeachTaskCount:         9,
		TemplateOutputMaxByteCount: 8 * 1024 * 1024,
		TemplateToolMaxByteCount:   1024 * 1024 * 1024,
		TemplateToolPlatform:       "linux/amd64",
		TemplateToolFetchTimeout:   10 * time.Minute,

		TemplateToolExpandedMaxByteCount: 2 * 1024 * 1024 * 1024,
		TemplateToolEntryMaxCount:        100_000,
		TemplateToolCacheMaxByteCount:    4 * 1024 * 1024 * 1024,
		TemplateTreeMaxByteCount:         256 * 1024 * 1024,
		TemplateTreeFileMaxCount:         50_000,
		TemplateFetchMaxByteCount:        512 * 1024 * 1024,
		TemplateFetchObjectMaxCount:      500_000,
		TemplateFetchCommitCount:         100,
		TemplateKeptBranchMaxCount:       16,
		TemplateHistoryMaxCount:          10_000,
		TemplateWorkDirectory:            "/var/tmp",
		TemplateStopTimeout:              10 * time.Second,
		TemplateInstallTimeout:           2 * time.Hour,
		TemplateInstallTryCount:          3,
		TemplateInstallWaitTimeout:       20 * time.Second,

		TemplateMaxByteCount:       1024 * 1024,
		TemplateGoalMaxCharCount:   1000,
		TemplateDoneMaxCharCount:   2000,
		NameMaxCharCount:           80,
		DescriptionMaxCharCount:    2000,
		RoleMaxCharCount:           200,
		AgentMaxCount:              64,
		EdgeMaxCount:               512,
		InputMaxCount:              16,
		RunInputMaxByteCount:       256 * 1024,
		RecentWindow:               30 * 24 * time.Hour,
		InstructionsMaxByteCount:   64 * 1024,
		CompressedMaxByteCount:     64 * 1024 * 1024,
		ExpandedMaxByteCount:       512 * 1024 * 1024,
		EntryMaxCount:              10_000,
		NameMaxByteCount:           255,
		ArchiveMemoryMaxByteCount:  1024 * 1024,
		ScheduleMaxCount:           20,
		ScheduleReadAttemptCount:   4,
		ScheduleReadRetryInterval:  time.Minute,
		ScheduleStartGrace:         time.Minute,
		ScheduleRunDayMaxCount:     24,
		EveryMinHours:              DefaultProgramActionSettings().TriggerEveryMinHours,
		EveryMaxHours:              DefaultProgramActionSettings().TriggerEveryMaxHours,
		CatchUpDefault:             6 * time.Hour,
		CatchUpMin:                 0,
		CatchUpMax:                 24 * time.Hour,
		PauseLimitDefault:          24 * time.Hour,
		PauseLimitMin:              time.Hour,
		PauseLimitMax:              72 * time.Hour,
		ShareIdByteCount:           16,
		HostHashCharCount:          DefaultProgramActionSettings().HostHashCharCount,
		ShareStepListMaxCount:      12,
		ShareCompactTodoCount:      3,
		SharePieceMaxCount:         8,
		SharePieceMaxByteCount:     8 * 1024 * 1024,
		ShareServeMaxCount:         256,
		ShareServeRefreshInterval:  time.Minute,
		EditorProposalMaxCount:     3,
		ReviewTtl:                  30 * time.Minute,
		ReviewCheckTimeout:         10 * time.Second,
		PageRequestMaxByteCount:    8 * 1024 * 1024,
		PageRequestIdMaxByteCount:  64,
		PageScheduleReviewMaxCount: 8,
		PageSubscriptionMaxCount:   8,
		PageStatusMinInterval:      500 * time.Millisecond,
		PageStatusCheckInterval:    5 * time.Second,
		StatusStaleAfter:           15 * time.Minute,
		PromptRecordTimeout:        10 * time.Second,
		PromptWriteCount:           3,
		FinishQueueMaxCount:        256,
		FinishPendingMaxCount:      64,

		TemplateEval:     DefaultProgramTemplateEvalSettings(),
		TemplateDelivery: DefaultProgramTemplateDeliverySettings(),

		TemplateResultMaxByteCount:        32 * 1024,
		TemplateResultTextMaxCharCount:    600,
		TemplateResultListMaxCount:        64,
		TemplateResultStandingMaxCount:    512,
		TemplateFuzzTargetTimeout:         10 * time.Minute,
		TemplateFuzzRunTimeout:            time.Hour,
		TemplateFuzzTargetMinTimeout:      time.Minute,
		TemplateProposalMaxCount:          12,
		TemplateSeedMaxCount:              8,
		TemplateSignalMaxAge:              180 * 24 * time.Hour,
		TemplateHistoryCommitMaxCount:     2000,
		TemplateHistoryObjectMaxByteCount: 16 * 1024 * 1024,
		TemplateHistoryCommitMaxByteCount: 32 * 1024 * 1024,

		DeclaredWorkTitleMaxCharCount: 120,
		DeclaredWorkNoteMaxCharCount:  200,
		DeclaredWorkIdMaxCharCount:    120,
		DeclaredWorkStepMaxCount:      100,
		DeclaredWorkMaxByteCount:      4 * 1024 * 1024,
	}
}

// The clock a device's program schedules fall due on.
func (self *SidecarSettings) programScheduleClock() Clock {
	if self.Program != nil && self.Program.scheduleClock != nil {
		return self.Program.scheduleClock
	}
	return self.ClockOrReal()
}

// The Work validator's settings for a declared starting plan, from the format's bounds above.
func (self *ProgramSettings) declaredWorkSettings() *AgentWorkSettings {
	return &AgentWorkSettings{
		TitleCharCount: self.DeclaredWorkTitleMaxCharCount, NoteCharCount: self.DeclaredWorkNoteMaxCharCount,
		IdCharCount: self.DeclaredWorkIdMaxCharCount, StepCount: self.DeclaredWorkStepMaxCount,
		ToolArgumentByteCount: self.DeclaredWorkMaxByteCount,
	}
}

// The bounds of the keeper.
type ProgramImportKeeperSettings struct {
	// The pause between two passes over this device's imports, so an idle stop comes at most this much late.
	CheckInterval time.Duration
	// The pause while an import's enclave starts, so it gets its snapshot back as soon as it can take it.
	WakingInterval time.Duration
	// The most one import's checks take beside a restore, which has a bound of its own.
	CheckTimeout time.Duration
	// The longest pause between two tries at a pull request whose person can still decide it. The first is CheckInterval,
	// and each after it twice the one before.
	PullRetryMaxWait time.Duration
}

// The defaults: a minute, small beside the least idle stop, five.
func DefaultProgramImportKeeperSettings() *ProgramImportKeeperSettings {
	return &ProgramImportKeeperSettings{CheckInterval: time.Minute, WakingInterval: 5 * time.Second, CheckTimeout: time.Minute, PullRetryMaxWait: time.Hour}
}

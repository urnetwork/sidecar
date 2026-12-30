//go:build !ios_extension && !sidecar_http

// The sidecar skill's settings, DESIGN-COMPUTE §20's, which SKILL's tasks fill. Every limit, size, count, time,
// interval, threshold, retry or budget the component reads is a field here, its default set only in
// DefaultSkillSettings, protocol and format limits included; only identifiers stay constants (QD-702). The struct is
// created empty by the compute skeleton (CARCH-M11-01, CONTRACTS C-38), so no later task edits settings.go:
// SidecarSettings holds it, and DefaultSidecarSettings sets it from DefaultSkillSettings.
//
// The format limits here, a name's length, a card's fields and size, are §20.5's: every device of a member reads and
// writes the same cards, so changing one is a format change no deployment makes on one side alone.
//
// Only the legs that run compute build this file. The forwarding leg, which runs only IP and port forwarding (owner
// decision 197), and the page Worker's sidecar_http leg, which gets no compute surface (DESIGN-COMPUTE §15.4), declare
// an empty stand-in instead (sidecar_compute_leg.go).

package sidecar

import (
	"slices"
	"time"
)

// DESIGN-COMPUTE §20, the sidecar skill: agent names, cards, status, summaries and inboxes.
type SkillSettings struct {
	// Whether a new run may use the skill library, where this device's own setting says nothing (DESIGN-COMPUTE §60.4).
	LibraryOn bool
	// Whether an attached session starts with the text on ur (skill_standing.go).
	StandingText bool
	// How many skills one search answers with.
	FindCount int
	// How long the person's own skills are gone by before they are read again, so that a run of searches reads them once.
	OwnReadInterval time.Duration
	// The most own skills that are searched, the most files of one that are listed, and the largest of them that opens.
	OwnCount         int
	OwnFileCount     int
	OwnFileByteCount int64
	// How many files of a skill one push saves or removes.
	OwnWriteCount int

	// Attached sessions and their run threads. Shared by every path on this host.
	Attached AttachedHarnessSettings

	// The longest agent name, §20.5's [a-z0-9][a-z0-9-]{0,47}: 48 bytes, within DESIGN §5.5's 64-byte label, so a name
	// is a label as it stands. A format limit. Positive.
	NameMaxByteCount int
	// How many words of a task a name is derived from when neither the launch nor the harness config names one (§20.5's
	// step 1): 4, enough to tell tasks apart in a list. Positive.
	NameDerivedWordCount int
	// The highest suffix registration tries for a taken name, <name>-2 to <name>-NameSuffixMax (§20.5's step 2): 99, so
	// a member's agents rarely run out of one name's suffixes and a registration's reads stay bounded. At least 2.
	NameSuffixMax int
	// How long a card waits with no status before any device of its member retires it (§20.5): 30 days. Positive.
	RetireAfterIdle time.Duration
	// How often a Sidecar looks for cards to retire (agents_retire.go), besides each time its network's authority is
	// installed: daily, as against RetireAfterIdle's 30 days. Positive.
	RetireCheckInterval time.Duration
	// How soon it looks again after a look that failed: 15 minutes. Positive.
	RetireRetryWait time.Duration
	// How long after a card is retired its name may be taken by another agent (§20.5, as an overlay address's tombstone
	// is, DESIGN §17.4): 30 days. Not negative.
	NameReuseAfter time.Duration
	// The largest card a reader opens: 4 KiB, a card's fields bounded below with room for a later version's. A format
	// limit. Positive.
	CardMaxByteCount int
	// The longest of a card's free fields, its harness and model (§20.5): 128 bytes, a canonical model name's or a
	// harness's name and version with room to spare. A format limit. Positive.
	CardFieldMaxByteCount int
	// How many versions of one card path one read walks, and how many it judges by their bytes (agents_walk.go): 256. A
	// path with more reads as not read to its end, and the next read goes on. Positive.
	CardHistoryMaxCount int
	// How long a card's reads may fail, while its store answers for what stands beside it, before readers take the card
	// for withheld: a minute, two retries of a watch (WatchRetryWait). A list of the cards waits so long for one of
	// them, and so does a message for its sender's, or for the key that confirms another member's (QD-1434); 0 waits
	// for none. Not negative.
	CardUnreadTimeout time.Duration
	// How many cards one listing reads (AgentsClient.Cards): 1,024, a member's agents with room to spare. Positive.
	CardListMaxCount int
	// The most bytes of cards a watch keeps from one pass to the next, and a client from one status it writes to the next
	// (agents_cards_kept.go): 8 MiB for each, some ten thousand agents' cards. One past them is read from evs at each
	// pass; 0 keeps none. Not negative.
	CardKeptByteCount int64
	// How many times a card's write is tried when another write lands first, each try on a fresh read: 3, since only
	// the member's own devices and agents write the repo. Positive.
	CardWriteAttemptCount int
	// How many times a card is read where the repo's other writers overtook the read, which refused nothing: 4, past
	// evs's own reads again (EvsSettings.ReadStaleRetryCount). Positive.
	CardReadAttemptCount int
	// How many parents a message's landing walks up for a child with no repo of its own (AgentsClient.AgentRepo): 16,
	// deeper than any launch tree a Harness's eight concurrent agents make. Positive.
	AncestorWalkMaxCount int
	// How long an enclave's registration waits before it asks again whether a device of its sponsor has formed the group
	// of the agent repo it just created (§16.6, §20.5): 2 s, since a device awake forms it in seconds. Positive.
	EnclaveRepoWait time.Duration
	// How many such waits it makes: 10, 20 s in all, once for each agent. With no device awake the agent starts without
	// its repo, and takes it at a later registration or send. Zero asks once.
	EnclaveRepoWaitCount int `settings:"zero"`
	// How long a registration waits before it reads the member's agents repo again while another device still forms the
	// group of the one it just created (§20.4, §20.5): 250 ms, since that takes a few of its requests. Positive.
	AgentsRepoWait time.Duration
	// How many such waits it makes: 40, 10 s in all, past which the registration fails with the read's error. Zero waits
	// for none.
	AgentsRepoWaitCount int `settings:"zero"`

	// The integration skills (§20.9).
	// Names carried by this release, read in the release table's order. Nil takes the release defaults: every skill
	// whose text the release holds, each area's since its feature is built (HARNESS-818 T25; QD-1869), sidecar-support
	// still behind SupportSettings.ServiceEnabled. A release trims the list for a feature it does not ship. An empty
	// list carries none.
	Installed []string
	// Allowed QuotaLimits.Tier values by skill name. Nil takes the release defaults. A missing row withholds the skill.
	Tiers map[string][]string
	// The device's known network tiers. With none, include only skills every tier allows.
	NetworkTiers []string
	// The maximum number of words in each skill's body.
	WordCounts map[string]int
	// The maximum number of characters in a skill's description. Zero permits settings supplied before this limit.
	DescriptionCharCount int `settings:"zero"`
	// The maximum number of bytes in a skill's body. Zero permits settings supplied before this limit.
	TextBodyByteCount int `settings:"zero"`
	// The least time between two of the daemon's refreshes of the skills ur install wrote into a person's own files
	// (§16.7's "ur rewrites the set ... when it updates and when a feature turns on or off"; cli's
	// cmd_install_refresh.go): 10 minutes. A refresh runs at the daemon's start and is woken by each config check, so
	// this bounds how often a busy daemon reads the skill files, and a switch reaches them within it. Positive.
	InstalledRefreshInterval time.Duration

	// Status and summaries (§20.6; SKILL-M11-03). A turn's start and end and a tool call past the Harness's
	// HarnessSettings.ToolCallSlowAfter (10 s) note a status; HARN's setting alone says when a call is slow, so the
	// threshold has one place.

	// The least time between two of an agent's status writes (§20.6's "at most once a minute"): a minute, one P2 write
	// a minute for a busy run (DESIGN §11.13). Positive.
	StatusMinInterval time.Duration
	// How often an open run's status is written again with nothing new, so a reader tells an idle agent from a gone
	// one: 5 minutes, well within OfflineAfter. Positive.
	StatusRefreshInterval time.Duration
	// How old a status reads offline (§20.6): 15 minutes, the clearly intended reading of "whose sidecar holds no live
	// client", since no reader sees another sidecar's clients. Positive.
	OfflineAfter time.Duration
	// Fresh listings of a status after the first, each where the version the last one named was replaced before its
	// content was read: 3, as EvsSettings.ReadReplacedRestartCount. Zero leaves each read with one listing.
	StatusReadRestartCount int
	// The longest activity a status carries, in characters (§20.6): 200. A format limit. Positive.
	StatusActivityCharCount int
	// The longest task a status carries, in characters (§20.6): 120. A format limit. Positive.
	StatusTaskCharCount int
	// The longest detail of a run's check a status carries, in characters: 200, as an activity's. A format limit.
	// Positive.
	StatusCheckCharCount int
	// The largest status file a reader opens: 2 KiB, the fields' bounds in UTF-8 with room for the names. A format
	// limit. Positive.
	StatusMaxByteCount int
	// The largest summary (§20.6): 8 KiB. A format limit. Positive.
	SummaryByteCount int
	// The minutes of active work between summaries (§20.6, Q-SKILL-3, QD-1353): 15, which the harness config's
	// skill.summary_minutes sets within SummaryMinutesMin to SummaryMinutesMax.
	SummaryMinutes int
	// The bounds of skill.summary_minutes (§20.6's "5-60"): 5 and 60.
	SummaryMinutesMin int
	SummaryMinutesMax int
	// How many reminders an agent leaves unanswered before the Harness writes a mechanical summary for it (§20.6): 2.
	// Positive.
	SummaryReminderCount int
	// Waits for five completed turns without a plan (Q-UI-101). Non-positive disables reminders.
	WorkPlanReminderTurnCount int
	// Allows up to two plan reminders in a run (Q-UI-101). Non-positive disables reminders.
	WorkPlanReminderMaxCount int
	// How many files and how many commands a mechanical summary lists: 16 of each, the newest. Positive.
	SummaryFactCount int
	// How many versions of a status or summary path one read walks for the newest one its writer pushed: 256. Past
	// them a status reads as none, and a summary's next read goes on (agents_walk.go). Positive.
	SummaryHistoryMaxCount int
	// The most bytes of other writers' identifier fields one result carries (§20.6): 4 KiB, further agents counted,
	// not listed, with a cursor. Positive.
	StubByteCount int

	// Messages and threads (§20.7; SKILL-M11-04). Each is a format limit every device of a network shares.

	// The longest subject, in characters (§20.7): 120. Positive.
	SubjectCharCount int
	// The largest body, markdown (§20.7): 32 KiB. Positive.
	BodyByteCount int
	// The most refs a message carries: 16. Positive.
	MessageRefMaxCount int
	// The longest path a ref names: 1,024 bytes. Positive.
	MessageRefPathByteCount int
	// The largest message file a reader opens: 40 KiB, a body and subject at their bounds and its refs. Positive.
	MessageMaxByteCount int
	// The longest effect key a message carries (§16.3's, a SHA-256): 32 bytes. Positive.
	MessageEffectByteCount int
	// How many versions of a message path one read walks to find its first: 256. A path with more reads as not read to
	// its end, and the next read goes on (agents_walk.go). Positive.
	MessageHistoryMaxCount int
	// How many times a message's create-only write is tried when its write fails without an answer: 3, each try
	// reading the path first, so a lost answer writes no second file. Positive.
	MessageWriteAttemptCount int
	// How many messages the device's sealed outbox holds unsent: 256, past which a send is refused until some land.
	// Positive.
	OutboxMaxCount int
	// How long the outbox waits before it writes again what it could not land, doubled after each try that lands nothing,
	// at most OutboxRetryMaxWait: 30 seconds and 15 minutes, so a network that comes back has its messages soon and a
	// store that refuses one for good is asked four times an hour. Positive.
	OutboxRetryWait    time.Duration
	OutboxRetryMaxWait time.Duration
	// How long the outbox goes on sending a message by itself before it drops it, and knows one that it sent for the
	// call that made it: 7 days, as support's (§28.14). Positive.
	OutboxWindow time.Duration
	// How many thread directories, and how many messages in one, a read lists: 1,024. Positive.
	ThreadListMaxCount int

	// Delivery (§20.7's notify, where agents wait and loops rows; SKILL-M11-05).

	// The most wakes an agent takes for inbox messages in WakeWindow without a person's input (§20.7,
	// skill.max_wakes_per_hour): 20. Positive.
	MaxWakesPerHour int
	// The most of those wakes one sending sidecar makes (skill.max_wakes_per_sender): 5, support counting as one
	// sender (Q-SUP-11). Positive.
	MaxWakesPerSender int
	// The window the wake limits count over: an hour. Positive.
	WakeWindow time.Duration
	// The most messages a thread holds (§20.7): 200, past which the delivery stops queuing it. Positive.
	ThreadMessageMax int
	// The least time between two of a watch's reads of its inboxes, however often their leases fire: a second, so a
	// burst of changes costs one read. Positive.
	WatchPassMinInterval time.Duration
	// The longest a watch waits before reading again after a read or a lease failed: 30 seconds. The wait begins at
	// WatchPassMinInterval and doubles up to it (agentsWatchPause). Positive.
	WatchRetryWait time.Duration
	// How many messages one take of untaken threads hands over at once: 1,024, the rest at the next. Positive.
	UntakenMaxCount int
	// How long agent_prompt waits to see what an idle agent elsewhere does with it: 10 seconds, enough for a host that hears
	// of the message at once, so the caller mostly reads that it started. 0 looks once.
	PromptStartTimeout time.Duration
	// The time between two of those looks at its status: 2 seconds. Positive.
	PromptStartPollInterval time.Duration

	// The agent_* tools (§20.8, §20.10; SKILL-M11-07).

	// The most words of a task agent_find ranks agents by: 16, the first ones, enough for any task a person types.
	// Positive.
	FindTermMaxCount int
	// The shortest word agent_find ranks by, in characters: 2, so "ui" and "db" count while "a" does not. Positive.
	FindTermMinCharCount int
	// The shortest word that matches another by prefix, in characters: 4, so "limiter" finds "limiters" and "limit"
	// finds "limiting", while "a" finds nothing. Positive.
	FindPrefixMinCharCount int
	// How much a task's word counts where it matches an agent's status task, its activity, its summary or its name:
	// 3, 2, 1 and 2, the status task naming what the agent works on most directly (§20.8). Not negative.
	FindTaskWeight     int
	FindActivityWeight int
	FindSummaryWeight  int
	FindNameWeight     int
	// How much a hit of the agents repo's search index counts for the agent whose status or summary it names: 1, a
	// near match the index found where the scan's words did not. Not negative.
	FindIndexWeight int
	// The most matches agent_find answers: 8, the best first. Positive.
	FindMatchMaxCount int
	// How far the best match must stand above the next for agent_find to call it clear, in percent of the next's score:
	// 150, so a near tie goes to the person to choose (§20.8). At least 100.
	FindClearMarginPercent int
	// How long agent_find waits for the agents repo's search index before it ranks by the scan alone: 2 seconds, since
	// the scan reads every status and summary anyway. Non-positive skips the index.
	FindIndexWait time.Duration
	// The most hits of the index agent_find reads: 64. Positive.
	FindIndexHitCount int
	// The most messages one agent_inbox answer carries: 64, the rest counted for the next call. Positive.
	InboxResultMessageCount int
	// The most bytes of subjects and bodies one agent_inbox answer carries: 128 KiB, past which the rest are counted
	// for the next call; one message always, whatever its size. Positive.
	InboxResultByteCount int
	// The most repos a thread named by its id alone is looked for in: the caller's inbox, the agents repo, me's and each
	// card's agent repo, at most 1,024, the cards' own bound. Positive.
	ThreadRepoSearchCount int

	// ur agents, Agents() and the agent graph (§20.8, §15.1, §15.3; SKILL-M11-08).

	// The most edges the agent graph draws: 4,096, launches and conversations, the newest conversations kept. Positive.
	GraphEdgeMaxCount int
	// The most summaries, each a version, an agent's view opens: 32, newest first. Positive.
	SummaryVersionListCount int
	// How long the daemon's agents.watch waits for a new message before it answers with none: 25 seconds, under ur's
	// 35-second call bound, so the daemon's answer comes first. Non-positive answers at once.
	DaemonWatchWait time.Duration
	// The most messages one agents.watch answer carries: 256, the rest at the next call. Positive.
	DaemonWatchMessageCount int

	// Cross-member messages (§20.7's cross member row; SKILL-M13-01).

	// The most depositors of one agent repo one ingest pass reads: 1,024, the network's sidecars with room to spare;
	// the rest at the next pass. Positive.
	IngestDepositorMaxCount int
	// The most deposits of one depositor one ingest pass judges: 256, so one sender's flood holds no pass long; the rest
	// at the next pass. Positive.
	IngestDepositMaxCount int
	// The most kind-24 effect records a device keeps, each naming where one use's message went (agents_effect.go), the
	// oldest dropped first: 4,096, well past the uses a reconciliation looks back at; a use past them reads uncertain,
	// never sent again. Positive.
	EffectRecordMaxCount int

	// A test's clock for the agents alone (SetClockForTest); nil for the device's.
	clock Clock
}

// The component's defaults, the only place one is set.
func DefaultSkillSettings() *SkillSettings {
	wordCounts := map[string]int{
		SkillName:             800,
		SkillGitName:          500,
		"sidecar-approvals":   400,
		"sidecar-network":     500,
		"sidecar-sharing":     400,
		"sidecar-publish":     400,
		"sidecar-mail":        500,
		"sidecar-search":      500,
		SkillModelsName:       500,
		"sidecar-calendar":    400,
		SkillProgramsName:     400,
		"sidecar-connections": 400,
		SupportSkillName:      600,
		"sidecar-enclaves":    500,
		SkillGoName:           500,
	}
	tiers := make(map[string][]string, len(wordCounts))
	for name := range wordCounts {
		tiers[name] = slices.Clone(skillQuotaTiers)
	}
	return &SkillSettings{
		Attached:              *DefaultAttachedHarnessSettings(),
		NameMaxByteCount:      48,
		NameDerivedWordCount:  4,
		NameSuffixMax:         99,
		RetireAfterIdle:       30 * 24 * time.Hour,
		RetireCheckInterval:   24 * time.Hour,
		RetireRetryWait:       15 * time.Minute,
		NameReuseAfter:        30 * 24 * time.Hour,
		CardMaxByteCount:      4 * 1024,
		CardFieldMaxByteCount: 128,
		CardHistoryMaxCount:   256,
		CardUnreadTimeout:     time.Minute,
		CardListMaxCount:      1024,
		CardKeptByteCount:     8 * 1024 * 1024,
		CardWriteAttemptCount: 3,
		CardReadAttemptCount:  4,
		AncestorWalkMaxCount:  16,
		EnclaveRepoWait:       2 * time.Second,
		EnclaveRepoWaitCount:  10,
		AgentsRepoWait:        250 * time.Millisecond,
		AgentsRepoWaitCount:   40,

		LibraryOn:        false,
		StandingText:     true,
		FindCount:        3,
		OwnReadInterval:  30 * time.Second,
		OwnCount:         500,
		OwnFileCount:     2000,
		OwnFileByteCount: 8 * 1024 * 1024,
		OwnWriteCount:    100,

		Installed: []string{
			SkillName, SkillGitName, SkillApprovalsName, SkillNetworkName, SkillSharingName, SkillPublishName, SkillMailName,
			SkillSearchName, SkillModelsName, SkillCalendarName, SkillProgramsName, SkillConnectionsName, SupportSkillName, SkillEnclavesName,
			SkillGoName,
		},
		Tiers:                tiers,
		WordCounts:           wordCounts,
		DescriptionCharCount: 300,
		TextBodyByteCount:    8000,

		InstalledRefreshInterval: 10 * time.Minute,

		StatusMinInterval:       time.Minute,
		StatusReadRestartCount:  3,
		StatusRefreshInterval:   5 * time.Minute,
		OfflineAfter:            15 * time.Minute,
		StatusActivityCharCount: 200,
		StatusTaskCharCount:     120,
		StatusCheckCharCount:    200,
		StatusMaxByteCount:      2 * 1024,
		SummaryByteCount:        8 * 1024,
		SummaryMinutes:          15,
		SummaryMinutesMin:       5,
		SummaryMinutesMax:       60,
		SummaryReminderCount:    2,
		SummaryFactCount:        16,
		SummaryHistoryMaxCount:  256,
		StubByteCount:           4 * 1024,

		WorkPlanReminderTurnCount: 5,
		WorkPlanReminderMaxCount:  2,

		SubjectCharCount:         120,
		BodyByteCount:            32 * 1024,
		MessageRefMaxCount:       16,
		MessageRefPathByteCount:  1024,
		MessageMaxByteCount:      40 * 1024,
		MessageEffectByteCount:   32,
		MessageHistoryMaxCount:   256,
		MessageWriteAttemptCount: 3,
		OutboxMaxCount:           256,
		OutboxRetryWait:          30 * time.Second,
		OutboxRetryMaxWait:       15 * time.Minute,
		OutboxWindow:             7 * 24 * time.Hour,
		ThreadListMaxCount:       1024,

		MaxWakesPerHour:      20,
		MaxWakesPerSender:    5,
		WakeWindow:           time.Hour,
		ThreadMessageMax:     200,
		WatchPassMinInterval: time.Second,
		WatchRetryWait:       30 * time.Second,
		UntakenMaxCount:      1024,

		PromptStartTimeout:      10 * time.Second,
		PromptStartPollInterval: 2 * time.Second,

		FindTermMaxCount:        16,
		FindTermMinCharCount:    2,
		FindPrefixMinCharCount:  4,
		FindTaskWeight:          3,
		FindActivityWeight:      2,
		FindSummaryWeight:       1,
		FindNameWeight:          2,
		FindIndexWeight:         1,
		FindMatchMaxCount:       8,
		FindClearMarginPercent:  150,
		FindIndexWait:           2 * time.Second,
		FindIndexHitCount:       64,
		InboxResultMessageCount: 64,
		InboxResultByteCount:    128 * 1024,
		ThreadRepoSearchCount:   1024,

		GraphEdgeMaxCount:       4096,
		SummaryVersionListCount: 32,
		DaemonWatchWait:         25 * time.Second,
		DaemonWatchMessageCount: 256,

		IngestDepositorMaxCount: 1024,
		IngestDepositMaxCount:   256,
		EffectRecordMaxCount:    4096,
	}
}

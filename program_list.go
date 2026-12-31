//go:build !ios_extension && !sidecar_http

// The program list (DESIGN-COMPUTE §29.6, §29.12; PROG-M13-04): ProgramList builds the Harness screen's parts, a
// program's page (T14), Favorite and Stop from the member's program records and the live state of their harnesses,
// each read through ProgramListSources, the seam the agents repo's cards and status fill now and RemoteHarnesses()
// fills at M14 (HARN-M14-09).
//
//	parts     Running: every program with an agent running on any of the person's harnesses, with its agents
//	          running of its total, where they run (this device, another device by the config's name, an enclave)
//	          and today's spend; Scheduled, a paused run first; Favorites; Recent, programs run within
//	          ProgramSettings.RecentWindow, newest first; All, by name; External, agents of no program (§29.5).
//	          Search narrows Recent and All by name and description, case-folded
//	running   an agent runs while its status says working, waiting or blocked and is younger than
//	          ProgramSettings.StatusStaleAfter, or while this device's Harness says it runs a prompt now. A retired
//	          card, an idle or offline status, and a stale one never read as running
//	grouping  a card's program, and a local agent's spec, group agents by program. The card's program is the writer's
//	          word: the signed run's root entry establishes membership (QD-1647), which this list does not check yet
//	spend     today's charges by agent, the spend view's last UTC day (§9.13, Q-BAL-8), summed per program; nil where
//	          the spend view could not be read, never a zero that looks known
//	unread    a source that is nil or failed is named in Unavailable, so the parts it feeds are not taken as complete
//	favorite  a new version with Favorite flipped, the person's act: confirmed by the caller, refused on a tagged
//	          sidecar (tagged_sidecar, §29.12), and refused while this device's journal holds an unpublished version
//	          of the program, so a star cannot drop a change still on its way
//	stop      aborts the program's agents this device's Harness runs, and no agent of another program; agents
//	          elsewhere are listed with where they run until the management link (HARN-M14-03) can stop them
//	status    each program's v1 status object (program_status.go), on a row where the list is asked for it and on a
//	          program's page, with its shown run's plan and each run's busy state and progress
//	support   the programs component's codes (DESIGN-COMPUTE §28.7; QD-1644): favorite_written naming the version by
//	          token, stopped with its count, and list_partial, degraded, with the count of sources that failed (not
//	          those this device has none of); never a program's name, an agent's or a device's
//
// No Harness or MCP tool reaches any of this (D-PROG-2): the daemon's program.* methods, ur program and the sdk's
// Programs() are its callers. Text a card's writer chose is carried as data; each surface escapes it.
//
// Safe for concurrent use: the list holds no state of its own, and each call reads its sources once.

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/text/cases"
)

// A saved favorite's list row from the member's newest verified definition.
type ProgramFavoriteRow struct {
	Id   Id          `json:"id"`
	Name string      `json:"name"`
	Kind ProgramKind `json:"kind"`
}

// Projects saved favorites in the verified definition view's id order.
func programFavoriteRows(snapshot *ProgramDefinitionSnapshot) []ProgramFavoriteRow {
	rows := make([]ProgramFavoriteRow, 0)
	for _, version := range snapshot.Versions {
		program := version.Program
		if program.Favorite {
			rows = append(rows, ProgramFavoriteRow{Id: program.Id, Name: program.Name, Kind: program.Kind})
		}
	}
	return rows
}

// A tagged sidecar, a CI runner or a server, acts for no person, so a person's act is refused there (§29.12).
var ErrProgramTaggedSidecar = errors.New("tagged_sidecar: a tagged sidecar acts for no person")

// The person's act from a caller under a harness (§29.6, DESIGN §16.6), whose confirmation counts for nothing
// (Daemon.ruledContext).
var ErrProgramPersonAct = errors.New("person_act: this is for the person alone: ask them to do it in the app or in their own terminal")

// One part of the list (§29.6).
type ProgramListPart string

const (
	ProgramListPartRunning   ProgramListPart = "running"
	ProgramListPartScheduled ProgramListPart = "scheduled"
	ProgramListPartFavorites ProgramListPart = "favorites"
	ProgramListPartRecent    ProgramListPart = "recent"
	ProgramListPartAll       ProgramListPart = "all"
	ProgramListPartExternal  ProgramListPart = "external"
)

// The part a word names, "" for every part.
func ParseProgramListPart(word string) (ProgramListPart, error) {
	switch part := ProgramListPart(word); part {
	case "", ProgramListPartRunning, ProgramListPartScheduled, ProgramListPartFavorites, ProgramListPartRecent,
		ProgramListPartAll, ProgramListPartExternal:
		return part, nil
	}
	return "", fmt.Errorf("%w: a part is running, scheduled, favorites, recent, all or external", ErrProgramInvalid)
}

// Where an agent runs.
type ProgramPlaceKind string

const (
	ProgramPlaceThisDevice ProgramPlaceKind = "this_device"
	ProgramPlaceDevice     ProgramPlaceKind = "device"
	ProgramPlaceEnclave    ProgramPlaceKind = "enclave"
)

// The sources the list names in Unavailable.
const (
	programListSourceAgents      = "agents"
	programListSourceLocalAgents = "local_agents"
	programListSourceSpend       = "spend"
	programListSourceSchedules   = "schedules"
	programListSourceShares      = "shares"
)

// Why a source is unavailable.
const programListUnavailable = "unavailable"

// A source the answer could not read, so the parts it feeds are incomplete.
type ProgramListUnavailable struct {
	// agents, local_agents, spend, schedules, shares, threads or refinement.
	Source string `json:"source"`
	// unavailable: it failed, or this device has none.
	Reason string `json:"reason"`
}

// One of the member's agents as the list reads it: its card and its newest status (§20.5, §20.6).
type ProgramListAgent struct {
	Name      string
	AgentId   Id
	SidecarId Id
	// The config's client name for SidecarId, "" where it names none; never the card's own host text (§20.6).
	Host string
	// SidecarId is one of the member's agents' enclaves.
	Enclave bool
	Harness string
	Model   string
	// The agent that launched it, "" for an entry agent.
	Parent string
	// The card's program, zero for an agent of none (External).
	Program Id
	Started time.Time
	Retired bool
	// The status's state, "" where none was written, its push time, and the run it is of.
	State      AgentState
	StatusTime time.Time
	RunId      Id
	// The status's line of what the agent does, and its plan, nil for none (§20.6; UI-27).
	Activity string
	Work     *AgentWorkSnapshot
	// A sealed wait on this member when the agent has not reported a plan.
	WorkWaits *AgentStatusWaits
	// What RunId's own check found when it last ended.
	Check *AgentStatusCheck
	// What the run did so far in plain numbers, nil from an older writer.
	Counts *AgentWorkCounts
}

// One of this device's Harness agents, the ones Stop reaches.
type ProgramLocalAgent struct {
	// Actual completed-run charge. Never inferred from account-wide day or window totals.
	charge  *programRunCharge
	AgentId Id
	Name    string
	// The agent whose budgets the run's calls spend, which is not the Harness's own id for it: the agent as it
	// registered, or for a subagent the agent that asked. Zero for a run that ended.
	billingAgentId Id
	subagent       bool
	// The id its card and spend go by, which registering its name gave: the Harness's own id for it is new each run.
	// Zero where it registered none.
	cardId Id
	// When its run started, zero before its first prompt.
	started time.Time
	// Zero for an agent of no program.
	Program Id
	Model   string
	// Working on a prompt now.
	Running bool
	// Ends the agent's turn, as the person's abort does.
	Abort func()
	// The agent's run, zero where the Harness names none.
	RunId Id
	// The Harness's measure of the agent, with its entry's progress on an entry agent; nil where none was taken.
	Measured *AgentWorkMember
	// The run's current plan, and a page of one step's items; nil on an agent that is no run's entry.
	Plan  func() (*HarnessWorkUpdate, error)
	Items func(query HarnessWorkItemQuery) (*HarnessWorkItemPage, error)
}

// One agent's charges in nano-USD: today's, the spend view's last UTC day, and the view's whole window.
type ProgramAgentSpend struct {
	TodayNanoUsd  int64
	WindowNanoUsd int64
}

// A listed schedule's State. A reader that meets one it does not know takes it for off, never for active.
const (
	ProgramStateActive = "active"
	// A run waits on a person (ProgramListSchedule.Paused).
	ProgramStatePaused = "paused"
	ProgramStateOff    = "off"
	// Off because of what a device wrote whose right ended before this device checked it (record_unchecked.go):
	// UncheckedDevice names it, and a new approval turns the schedule on again. A program's and a share's Off is the
	// same.
	ProgramStateOffUnchecked = "off_unchecked"
)

// A schedule as the list shows it, from PROG-M13-11's kind 59.
type ProgramListSchedule struct {
	ScheduleId *Id    `json:"schedule_id,omitempty"`
	State      string `json:"state,omitempty"`
	// The device whose entry stops it, of state off_unchecked alone.
	UncheckedDevice   string `json:"unchecked_device,omitempty"`
	Zone              string `json:"zone,omitempty"`
	CatchUpMinutes    uint32 `json:"catch_up_minutes"`
	PauseLimitMinutes uint32 `json:"pause_limit_minutes"`
	ProgramId         Id     `json:"program_id"`
	Trigger           string `json:"trigger"`
	Runner            string `json:"runner"`
	// Zero where the schedule has no next run.
	NextRun     time.Time `json:"next_run"`
	LastOutcome string    `json:"last_outcome,omitempty"`
	// When the time that LastOutcome is of was due, absent before the first. A run that
	// ended also takes the times that passed while it worked, so there it may be the last
	// of those, but for a failure, whose time is its run's own.
	LastTime time.Time `json:"last_time,omitzero"`
	// Why the last run failed, a ProgramScheduleReason, absent where it didn't. Its
	// time isn't tried again.
	LastReason string `json:"last_reason,omitempty"`
	// What a template's last finished run came to (§41.8), nil for any other program.
	LastResult *ProgramTemplateRunResult `json:"last_result,omitempty"`
	// It has no next run until a person changes what WaitsOn names, a
	// ProgramScheduleReason, and sets the schedule again. It lists first.
	Paused  bool   `json:"paused"`
	WaitsOn string `json:"waits_on,omitempty"`
	// This device's own last change of it, where another device's stands instead, nil for none.
	Overtaken *ProgramScheduleOvertaken `json:"overtaken,omitempty"`
}

// A change of a schedule that doesn't count, because another device changed the same version of it (§29.10).
type ProgramScheduleOvertaken struct {
	// When this device made it.
	Time time.Time `json:"time"`
	// The device whose change stands, absent where neither could.
	Device string `json:"device,omitempty"`
}

// A share as a program's page shows it, from PROG-M13-15's kind 60.
type ProgramListShare struct {
	ProgramId Id        `json:"program_id"`
	ShareId   string    `json:"share_id"`
	Host      string    `json:"host"`
	History   bool      `json:"history"`
	Created   time.Time `json:"created"`
	// Whom it was shared with and whom its page signs in now, as ProgramShareView has them.
	Audience    string `json:"audience"`
	AudienceNow string `json:"audience_now"`
	// Its host awaits verification, so nothing answers the link yet.
	Warning ProgramCommunityServingWarning `json:"warning,omitempty"`
	// Empty, or ProgramStateOffUnchecked with the device whose entry stops it.
	State           string `json:"state,omitempty"`
	UncheckedDevice string `json:"unchecked_device,omitempty"`
	// Its frozen file is no longer held whole, so its page and its download answer 404 (ProgramShareView).
	Unavailable bool `json:"unavailable,omitempty"`
}

// What the list reads. Definitions is required; any other nil source is unbuilt, named in Unavailable.
type ProgramListSources struct {
	// Read only for an owner's program page, separate from the manifest.
	refineSetting func(ctx context.Context, id Id) (*programRefinement, error)
	// The signed member store used for a confirmed entry agent attempt change.
	AttemptStore *ProgramStore
	// Validate an entry combination against the same host and policy as its picker. Nil disables program edits.
	ValidatePick func(context.Context, *InferModelsChange) error
	// The member's verified threads. Only the owner sees the issue count or its text.
	Threads func(ctx context.Context) ([]*ThreadVersion, error)
	// The member's newest verified definitions, from their own vault alone (ProgramStore.List).
	Definitions func(ctx context.Context) ([]*ProgramVersion, error)
	// The programs Definitions leaves out since their newest text was not checked, as Definitions read last. Nil for a
	// source that has none.
	Unchecked func(ctx context.Context) ([]*ProgramUncheckedVersion, error)
	// Every card of the member's agents repo with its status, retired ones too.
	Agents func(ctx context.Context) ([]*ProgramListAgent, error)
	// This device's Harness agents.
	LocalAgents func() ([]*ProgramLocalAgent, error)
	// Charges by agent id.
	Spend func(ctx context.Context) (map[Id]ProgramAgentSpend, error)
	// The member's schedules.
	Schedules func(ctx context.Context) ([]*ProgramListSchedule, error)
	// The member's standing shares.
	Shares func(ctx context.Context) ([]*ProgramListShare, error)
	// Appends a version (ProgramStore.Put). Nil refuses Favorite.
	Put func(ctx context.Context, args *ProgramPutArgs) (*RecordEntryRef, error)
	// Waits until every reader has the appended version (SidecarRecord.Land). Nil answers as soon as it is journaled.
	Land func(ctx context.Context, refs []*RecordEntryRef) error
	// Whether this sidecar acts for no person (§29.12). Nil reads as tagged, the closed reading.
	Tagged func() bool
	// This sidecar's id, whose agents run on this device.
	SidecarId Id
	// The time the list's ages count to. Nil is the real clock.
	Now func() time.Time
	// Where the list's support-log codes go; nil writes none.
	SupportLog SupportLogWriter
}

// A place and how many of the program's agents run there now.
type ProgramListPlace struct {
	Kind      ProgramPlaceKind `json:"kind"`
	SidecarId Id               `json:"sidecar_id"`
	// The config's client name for the sidecar, "" for this device and where the config names none.
	Name    string `json:"name,omitempty"`
	Running int    `json:"running"`
}

// One program as T13's row shows it.
type ProgramListRow struct {
	TemplateOrigin string `json:"template_origin,omitempty"`
	// Open reports grouped by this program and the normalized description.
	ProblemCount int         `json:"problem_count,omitempty"`
	Id           Id          `json:"id"`
	Name         string      `json:"name"`
	Kind         ProgramKind `json:"kind"`
	// An import's source; a derived program's parent.
	Source   string `json:"source,omitempty"`
	Parent   *Id    `json:"parent,omitempty"`
	Favorite bool   `json:"favorite"`
	Trusted  bool   `json:"trusted"`
	// An import the person removed: its record and runs stay, and nothing of it can run.
	Removed bool `json:"removed,omitempty"`
	// Agents running now, and its agents in all: the manifest's, or the standing agents its runs launched if more.
	AgentsRunning int                `json:"agents_running"`
	AgentsTotal   int                `json:"agents_total"`
	Places        []ProgramListPlace `json:"places"`
	// Nil where the spend view could not be read.
	SpendTodayNanoUsd *int64 `json:"spend_today_nano_usd"`
	// When its newest run started, nil for none seen.
	LastRun  *time.Time           `json:"last_run,omitempty"`
	Schedule *ProgramListSchedule `json:"schedule,omitempty"`
	// Its status object where the list was asked for it and the agents' cards were read (program_status.go).
	Status *ProgramStatus `json:"status,omitempty"`
	// Empty, or ProgramStateOffUnchecked with the device that wrote the newest text: the row shows that text and
	// no text of the program runs until the person keeps one (ProgramList.Keep).
	State           string `json:"state,omitempty"`
	UncheckedDevice string `json:"unchecked_device,omitempty"`
}

// An agent of no program (§29.5's External).
type ProgramListExternal struct {
	Name    string            `json:"name"`
	Harness string            `json:"harness,omitempty"`
	Model   string            `json:"model,omitempty"`
	Running bool              `json:"running"`
	Place   *ProgramListPlace `json:"place,omitempty"`
}

// The list (§29.6), each part in its order. Every part is empty where args selected another.
type ProgramListView struct {
	Running     []*ProgramListRow        `json:"running"`
	Scheduled   []*ProgramListRow        `json:"scheduled"`
	Favorites   []*ProgramListRow        `json:"favorites"`
	Recent      []*ProgramListRow        `json:"recent"`
	All         []*ProgramListRow        `json:"all"`
	External    []*ProgramListExternal   `json:"external"`
	Unavailable []ProgramListUnavailable `json:"unavailable"`
	Now         time.Time                `json:"now"`
}

// What a list reads.
type ProgramListArgs struct {
	// One part, "" for every part.
	Part ProgramListPart
	// Narrows Recent and All to names and descriptions holding it, case-folded; "" for none.
	Search string
	// Each row carries its program's status, where the agents' cards were read.
	Status bool
}

// One agent of a program's graph: the manifest's agents, then the others its runs launched (QD-1647).
type ProgramPageNode struct {
	Name  string `json:"name"`
	Role  string `json:"role,omitempty"`
	Model string `json:"model,omitempty"`
	// The newest status's state of the agent of this name, "" where none runs or ran.
	State   string            `json:"state,omitempty"`
	Running bool              `json:"running"`
	Place   *ProgramListPlace `json:"place,omitempty"`
}

// One run: its entry agent's, with its agents and their spend.
type ProgramPageRun struct {
	// Only a measured refined run can have a comparison to a previous plain run.
	RefinementSpend *ProgramRefinementSpend `json:"refinement_spend,omitempty"`
	// The entry agent's run, zero where its status names none.
	RunId   Id        `json:"run_id"`
	Entry   string    `json:"entry"`
	Started time.Time `json:"started"`
	Running bool      `json:"running"`
	Agents  []string  `json:"agents"`
	// Nil where the spend view could not be read.
	SpendTodayNanoUsd  *int64 `json:"spend_today_nano_usd"`
	SpendWindowNanoUsd *int64 `json:"spend_window_nano_usd"`
	// The run's busy state, its waits on the person and its entry agent's progress, unset where the agents' cards
	// were not read or the run names no run id.
	Busy     AgentState             `json:"busy,omitempty"`
	NeedsYou int                    `json:"needs_you,omitempty"`
	Oldest   *AgentStatusWait       `json:"oldest,omitempty"`
	Counts   *AgentWorkCounts       `json:"counts,omitempty"`
	Progress *ProgramStatusProgress `json:"progress,omitempty"`
	// What the entry agent's run found when it checked its result, nil while it works or where no card says.
	Check *AgentStatusCheck `json:"check,omitempty"`
}

// A program's page (T14). It carries no agent's instructions.
type ProgramPage struct {
	// A signed upgrade the person may preview. No update is automatic.
	TemplateDrafts *ProgramTemplateDraftSettings `json:"template_drafts,omitempty"`
	TemplateUpdate *ProgramTemplateUpdate        `json:"template_update,omitempty"`
	// Always present on an authoritative page. An older daemon that
	// omitted this property gives no evidence of a finite run.
	OpenEnded *bool `json:"open_ended,omitempty"`
	// Present when the owner enabled refined runs for this program.
	Refinement *ProgramRefineView `json:"refinement,omitempty"`
	// Elapsed seconds, from the signed definition.
	DeadlineSeconds        uint64 `json:"deadline_seconds,omitempty"`
	ItemDeadlineSeconds    uint64 `json:"item_deadline_seconds,omitempty"`
	QuestionTimeoutSeconds uint64 `json:"question_timeout_seconds,omitempty"`
	// The saved choice, only when this member can edit the program on its host.
	Pick *ProgramPick `json:"pick,omitempty"`
	// One row per open problem of this program, including unattended runs.
	Problems    []*HarnessThreadView `json:"problems,omitempty"`
	Program     *ProgramListRow      `json:"program"`
	Description string               `json:"description"`
	// The name a skill's import is opened and talked to by, "" for every other program: it has no ordinary run (§43.11).
	Import string             `json:"import,omitempty"`
	Entry  string             `json:"entry"`
	Nodes  []*ProgramPageNode `json:"nodes"`
	// The manifest's edges, then the launches its runs' cards show.
	Edges  []ProgramEdge  `json:"edges"`
	Inputs []ProgramInput `json:"inputs"`
	// Newest first.
	Runs     []*ProgramPageRun    `json:"runs"`
	Schedule *ProgramListSchedule `json:"schedule,omitempty"`
	// The sidecar that answers starts its own schedules now (Sidecar.RunsProgramSchedules).
	// One that names it while this is false doesn't run.
	RunsSchedules bool                `json:"runs_schedules"`
	Shares        []*ProgramListShare `json:"shares"`
	// What its trust allows on this sidecar: run, stop, favorite, export, share, and schedule or trust (§29.9).
	Actions     []string                 `json:"actions"`
	Unavailable []ProgramListUnavailable `json:"unavailable"`
	// The texts the person can keep of a program whose newest was not checked, that one first.
	Keep []*ProgramPageText `json:"keep,omitempty"`
	// Its status object, and the plan of the run it shows, its entry agent's: steps, counts and each item list's
	// failed and blocked items; nil where the agents' cards were not read, or no plan is readable.
	Status *ProgramStatus     `json:"status,omitempty"`
	Work   *AgentWorkSnapshot `json:"work,omitempty"`
	// The devices its status counts as offline, for the page to name.
	Unreachable []ProgramListPlace `json:"unreachable,omitempty"`
}

// One text of a program the person can keep, by its version.
type ProgramPageText struct {
	Version Id `json:"version"`
	// The device it is from, and when that device saved it.
	SidecarId   Id        `json:"sidecar_id"`
	Saved       time.Time `json:"saved"`
	Unchecked   bool      `json:"unchecked,omitempty"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	// Its agents on a personal plan, which the person chooses again with the text: Keep's planModels.
	Plans []ProgramPlanChoice `json:"plans,omitempty"`
}

// An agent Stop could not reach from this device.
type ProgramStopElsewhere struct {
	Name  string           `json:"name"`
	Place ProgramListPlace `json:"place"`
}

// What Stop did.
type ProgramStopResult struct {
	// This device's agents it aborted, by name.
	Stopped []string `json:"stopped"`
	// Running on another device or an enclave: "running on <device>" until the management link stops them.
	Elsewhere   []ProgramStopElsewhere   `json:"elsewhere"`
	Unavailable []ProgramListUnavailable `json:"unavailable"`
}

// The person's program list over its sources.
type ProgramList struct {
	// Only the local enrolled constructor can supply the app's extra projections.
	app      *Sidecar
	sources  ProgramListSources
	settings ProgramSettings
	log      SupportLogWriter
}

// A list over sources. Definitions is required.
func NewProgramList(sources *ProgramListSources, settings *ProgramSettings) (*ProgramList, error) {
	if sources == nil || sources.Definitions == nil {
		return nil, fmt.Errorf("%w: the list needs the member's definitions", ErrProgramVaultUnavailable)
	}
	if settings == nil {
		settings = DefaultProgramSettings()
	}
	return &ProgramList{sources: *sources, settings: *settings, log: SupportLogOrNone(sources.SupportLog)}, nil
}

// What one call read from the sources.
type programListRead struct {
	problems      []*ThreadVersion
	problemCounts map[string]int
	now           time.Time
	versions      []*ProgramVersion
	unchecked     []*ProgramUncheckedVersion
	agents        []*ProgramListAgent
	local         []*ProgramLocalAgent
	localFailed   bool
	spend         map[Id]ProgramAgentSpend
	schedules     map[Id]*ProgramListSchedule
	shares        []*ProgramListShare
	unavailable   []ProgramListUnavailable
	// How many of them failed.
	failedCount int
}

// Notes a source that this device has none of, with no error, or that failed.
func (self *programListRead) missing(source string, err error) {
	if err != nil {
		self.failedCount += 1
	}
	self.unavailable = append(self.unavailable, ProgramListUnavailable{Source: source, Reason: programListUnavailable})
}

// The time the list counts to: its source's, else real time.
func (self *ProgramList) now() time.Time {
	if self.sources.Now != nil {
		return self.sources.Now()
	}
	return RealClock{}.Now()
}

// Whether this sidecar acts for no person, true without a source.
func (self *ProgramList) tagged() bool {
	return self.sources.Tagged == nil || self.sources.Tagged()
}

// read for a person's view. What it takes from the agents repo is a look (evs_look.go): while nothing there moves, a
// status read again every few seconds asks evs for no card, status or summary twice. Stop acts on what it reads, and
// reads as every call does.
func (self *ProgramList) look(ctx context.Context, withShares bool) (*programListRead, error) {
	return self.read(withEvsSurfaceLook(ctx, "programs", nil), withShares)
}

// Reads every source once. Only the definitions' failure fails the read.
func (self *ProgramList) read(ctx context.Context, withShares bool) (*programListRead, error) {
	versions, err := self.sources.Definitions(ctx)
	if err != nil {
		return nil, err
	}
	read := &programListRead{now: self.now(), versions: versions, unavailable: []ProgramListUnavailable{}}
	if self.sources.Unchecked != nil {
		if read.unchecked, err = self.sources.Unchecked(ctx); err != nil {
			return nil, err
		}
	}
	if self.sources.Threads != nil && !self.tagged() {
		versions, err := self.sources.Threads(ctx)
		if err != nil {
			read.missing("threads", err)
		} else {
			read.problemCounts = map[string]int{}
			for _, version := range versions {
				if version != nil && version.Thread != nil && version.Thread.Kind == ThreadKindProblem && version.Thread.State.Counted() {
					read.problems = append(read.problems, version)
					read.problemCounts[version.Thread.Where.Message]++
				}
			}
		}
	}
	if self.sources.Agents == nil {
		read.missing(programListSourceAgents, nil)
	} else if read.agents, err = self.sources.Agents(ctx); err != nil {
		read.agents = nil
		read.missing(programListSourceAgents, err)
	}
	if self.sources.LocalAgents == nil {
		read.missing(programListSourceLocalAgents, nil)
	} else if read.local, err = self.sources.LocalAgents(); err != nil {
		read.local, read.localFailed = nil, true
		read.missing(programListSourceLocalAgents, err)
	}
	if self.sources.Spend == nil {
		read.missing(programListSourceSpend, nil)
	} else if read.spend, err = self.sources.Spend(ctx); err != nil || read.spend == nil {
		read.spend = nil
		read.missing(programListSourceSpend, cmp.Or(err, ErrProgramVaultUnavailable))
	}
	if self.sources.Schedules == nil {
		read.missing(programListSourceSchedules, nil)
	} else if schedules, err := self.sources.Schedules(ctx); err != nil {
		read.missing(programListSourceSchedules, err)
	} else {
		read.schedules = map[Id]*ProgramListSchedule{}
		for _, schedule := range schedules {
			if schedule != nil {
				read.schedules[schedule.ProgramId] = schedule
			}
		}
	}
	if withShares {
		if self.sources.Shares == nil {
			read.missing(programListSourceShares, nil)
		} else if read.shares, err = self.sources.Shares(ctx); err != nil {
			read.shares = nil
			read.missing(programListSourceShares, err)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if 0 < read.failedCount {
		self.log.Event(SupportLogCodeProgramsListPartial, SupportLogFieldCount(int64(read.failedCount)))
	}
	return read, nil
}

// One agent with its live state, merged from its card and this device's Harness.
type programLiveAgent struct {
	name    string
	agentId Id
	program Id
	parent  string
	model   string
	harness string
	state   AgentState
	runId   Id
	started time.Time
	retired bool
	running bool
	place   ProgramListPlace
	// The status's line, push time and plan; this device's Harness's measure and agent, nil for another's.
	activity   string
	statusTime time.Time
	work       *AgentWorkSnapshot
	workWaits  *AgentStatusWaits
	check      *AgentStatusCheck
	counts     *AgentWorkCounts
	measured   *AgentWorkMember
	local      *ProgramLocalAgent
	// An earlier run on this device of an agent whose card tells of a later one.
	earlier bool
}

// Merges cards and this device's agents by the id each registered, this device's Harness deciding whether its own
// agents run. Each run started here of one agent shares the card its name registered: the card stands for the latest of
// them, and each other is a run of its own.
func (self *ProgramList) liveAgents(read *programListRead) []*programLiveAgent {
	agents := []*programLiveAgent{}
	byId := map[Id]*programLiveAgent{}
	latest := map[Id]*ProgramLocalAgent{}
	for _, local := range read.local {
		if local == nil {
			continue
		}
		held := latest[local.registeredId()]
		if held == nil || local.Running && !held.Running ||
			local.Running == held.Running && 0 < cmp.Or(local.started.Compare(held.started), local.RunId.Cmp(held.RunId)) {
			latest[local.registeredId()] = local
		}
	}
	for _, card := range read.agents {
		if card == nil {
			continue
		}
		agent := &programLiveAgent{
			name: card.Name, agentId: card.AgentId, program: card.Program, parent: card.Parent, model: card.Model,
			harness: card.Harness, state: card.State, runId: card.RunId, started: card.Started, retired: card.Retired,
			running: self.statusRunning(card, read.now), place: self.placeOf(card.SidecarId, card.Host, card.Enclave),
			activity: card.Activity, statusTime: card.StatusTime, work: card.Work, workWaits: card.WorkWaits, check: card.Check, counts: card.Counts,
		}
		agents = append(agents, agent)
		if card.AgentId != (Id{}) {
			byId[card.AgentId] = agent
		}
	}
	for _, local := range read.local {
		if local == nil {
			continue
		}
		row := &programLiveAgent{
			name: local.Name, agentId: local.AgentId, program: local.Program, model: local.Model, running: local.Running,
			place: self.placeOf(self.sources.SidecarId, "", false), runId: local.RunId, started: local.started, local: local, measured: local.Measured,
		}
		if agent, ok := byId[local.registeredId()]; ok && agent.place.Kind == ProgramPlaceThisDevice {
			if latest[local.registeredId()] != local {
				row.parent, row.earlier = agent.parent, true
				agents = append(agents, row)
				continue
			}
			// this device's Harness knows its own agents' state, run and measure, and its own program for each
			agent.running, agent.program = local.Running && !agent.retired, local.Program
			agent.local, agent.measured = local, local.Measured
			if local.RunId != (Id{}) {
				if agent.runId != local.RunId {
					// the card still tells of the run before
					agent.check = nil
				}
				agent.runId = local.RunId
			}
			if !local.started.IsZero() {
				// the card keeps the time its name was first registered
				agent.started = local.started
			}
			continue
		}
		agents = append(agents, row)
	}
	return agents
}

// The id its card goes by, the Harness's own where it registered none.
func (self *ProgramLocalAgent) registeredId() Id {
	if self.cardId != (Id{}) {
		return self.cardId
	}
	return self.AgentId
}

// A card's status reads as running: working, waiting or blocked, and younger than StatusStaleAfter.
func (self *ProgramList) statusRunning(card *ProgramListAgent, now time.Time) bool {
	if card.Retired || card.StatusTime.IsZero() {
		return false
	}
	switch card.State {
	case AgentStateWorking, AgentStateWaiting, AgentStateBlocked:
	default:
		return false
	}
	return now.Sub(card.StatusTime) < self.settings.StatusStaleAfter
}

// Where sidecarId is: this device, an enclave, or another device by the config's name.
func (self *ProgramList) placeOf(sidecarId Id, host string, enclave bool) ProgramListPlace {
	switch {
	case sidecarId == self.sources.SidecarId && sidecarId != (Id{}):
		return ProgramListPlace{Kind: ProgramPlaceThisDevice, SidecarId: sidecarId}
	case enclave:
		return ProgramListPlace{Kind: ProgramPlaceEnclave, SidecarId: sidecarId, Name: host}
	}
	return ProgramListPlace{Kind: ProgramPlaceDevice, SidecarId: sidecarId, Name: host}
}

// The row of version over the live agents.
func (self *ProgramList) row(read *programListRead, version *ProgramVersion, agents []*programLiveAgent) *ProgramListRow {
	program := version.Program
	row := &ProgramListRow{
		TemplateOrigin: program.templateListProvenance(version.EntryId),
		Id:             program.Id, Name: program.Name, Kind: program.Kind, Source: program.Source, Parent: program.Parent,
		Favorite: program.Favorite, Trusted: program.Trusted, Places: []ProgramListPlace{},
		Removed:  program.Import != nil && program.Import.Removed,
		Schedule: read.schedules[program.Id], ProblemCount: read.problemCounts[program.Id.String()],
	}
	if unchecked := read.uncheckedIn(program.Id); unchecked != nil {
		row.State, row.UncheckedDevice = ProgramStateOffUnchecked, unchecked.Unchecked.WriterSidecarId.String()
		if row.Schedule != nil && row.Schedule.State != ProgramStateOff {
			schedule := *row.Schedule
			schedule.State, schedule.UncheckedDevice = row.State, row.UncheckedDevice
			row.Schedule = &schedule
		}
	}
	standing := 0
	var spend *int64
	if read.spend != nil {
		spend = new(int64)
	}
	for _, agent := range agents {
		if agent.program != program.Id {
			continue
		}
		if !agent.retired && (!agent.earlier || agent.running) {
			standing += 1
		}
		if !agent.started.IsZero() && (row.LastRun == nil || row.LastRun.Before(agent.started)) {
			started := agent.started
			row.LastRun = &started
		}
		if spend != nil {
			*spend += read.spend[agent.agentId].TodayNanoUsd
		}
		if !agent.running {
			continue
		}
		row.AgentsRunning += 1
		index := slices.IndexFunc(row.Places, func(place ProgramListPlace) bool {
			return place.Kind == agent.place.Kind && place.SidecarId == agent.place.SidecarId
		})
		if index < 0 {
			place := agent.place
			place.Running = 0
			row.Places = append(row.Places, place)
			index = len(row.Places) - 1
		}
		row.Places[index].Running += 1
	}
	row.AgentsTotal = max(len(program.Agents), standing)
	row.SpendTodayNanoUsd = spend
	slices.SortFunc(row.Places, func(a ProgramListPlace, b ProgramListPlace) int {
		return cmp.Or(cmp.Compare(programPlaceOrder(a.Kind), programPlaceOrder(b.Kind)), cmp.Compare(a.Name, b.Name),
			a.SidecarId.Cmp(b.SidecarId))
	})
	return row
}

// This device first, then other devices, then enclaves.
func programPlaceOrder(kind ProgramPlaceKind) int {
	switch kind {
	case ProgramPlaceThisDevice:
		return 0
	case ProgramPlaceDevice:
		return 1
	}
	return 2
}

// Orders rows by case-folded name, then id.
func programRowsByName(rows []*ProgramListRow) {
	fold := cases.Fold()
	slices.SortFunc(rows, func(a *ProgramListRow, b *ProgramListRow) int {
		return cmp.Or(cmp.Compare(fold.String(a.Name), fold.String(b.Name)), a.Id.Cmp(b.Id))
	})
}

// §29.6's parts (see the file header).
func (self *ProgramList) List(ctx context.Context, args *ProgramListArgs) (*ProgramListView, error) {
	if args == nil {
		args = &ProgramListArgs{}
	}
	if _, err := ParseProgramListPart(string(args.Part)); err != nil {
		return nil, err
	}
	if !programPlainText(args.Search, false) || self.settings.DescriptionMaxCharCount < utf8.RuneCountInString(args.Search) {
		return nil, fmt.Errorf("%w: invalid search", ErrProgramInvalid)
	}
	wants := func(part ProgramListPart) bool {
		return args.Part == "" || args.Part == part
	}
	read, err := self.look(ctx, false)
	if err != nil {
		return nil, err
	}
	view := &ProgramListView{
		Running: []*ProgramListRow{}, Scheduled: []*ProgramListRow{}, Favorites: []*ProgramListRow{},
		Recent: []*ProgramListRow{}, All: []*ProgramListRow{}, External: []*ProgramListExternal{},
		Unavailable: read.unavailable, Now: read.now,
	}
	agents := self.liveAgents(read)
	fold := cases.Fold()
	search := fold.String(args.Search)
	matches := func(program *Program) bool {
		return search == "" || strings.Contains(fold.String(program.Name), search) ||
			strings.Contains(fold.String(program.Description), search)
	}
	withStatus := args.Status && read.agentsRead()
	versions := slices.Clone(read.versions)
	for _, unchecked := range read.unchecked {
		versions = append(versions, unchecked.Unchecked)
	}
	for _, version := range versions {
		if version == nil || version.Program == nil {
			continue
		}
		row := self.row(read, version, agents)
		if withStatus {
			row.Status = self.statusOf(read, version.Program.Id, agents)
		}
		if wants(ProgramListPartRunning) && 0 < row.AgentsRunning {
			view.Running = append(view.Running, row)
		}
		if wants(ProgramListPartScheduled) && row.Schedule != nil && row.Schedule.State != ProgramStateOff {
			view.Scheduled = append(view.Scheduled, row)
		}
		if wants(ProgramListPartFavorites) && row.Favorite {
			view.Favorites = append(view.Favorites, row)
		}
		if !matches(version.Program) {
			continue
		}
		recent := 0 < self.settings.RecentWindow && row.LastRun != nil && read.now.Sub(*row.LastRun) < self.settings.RecentWindow
		if wants(ProgramListPartRecent) && (recent || 0 < row.AgentsRunning) {
			view.Recent = append(view.Recent, row)
		}
		if wants(ProgramListPartAll) {
			view.All = append(view.All, row)
		}
	}
	if wants(ProgramListPartExternal) {
		for _, agent := range agents {
			if agent.program != (Id{}) || agent.retired {
				continue
			}
			external := &ProgramListExternal{Name: agent.name, Harness: agent.harness, Model: agent.model, Running: agent.running}
			if agent.running {
				place := agent.place
				external.Place = &place
			}
			view.External = append(view.External, external)
		}
		slices.SortFunc(view.External, func(a *ProgramListExternal, b *ProgramListExternal) int {
			return cmp.Compare(a.Name, b.Name)
		})
	}
	programRowsByName(view.Running)
	programRowsByName(view.Favorites)
	programRowsByName(view.All)
	slices.SortFunc(view.Scheduled, func(a *ProgramListRow, b *ProgramListRow) int {
		if a.Schedule.Paused != b.Schedule.Paused {
			if a.Schedule.Paused {
				return -1
			}
			return 1
		}
		return cmp.Or(programNextRunCompare(a.Schedule.NextRun, b.Schedule.NextRun), a.Id.Cmp(b.Id))
	})
	slices.SortFunc(view.Recent, func(a *ProgramListRow, b *ProgramListRow) int {
		return cmp.Or(programLastRunCompare(b.LastRun, a.LastRun), a.Id.Cmp(b.Id))
	})
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return view, nil
}

// Soonest first, a schedule with no next run last.
func programNextRunCompare(a time.Time, b time.Time) int {
	switch {
	case a.IsZero() && b.IsZero():
		return 0
	case a.IsZero():
		return 1
	case b.IsZero():
		return -1
	}
	return a.Compare(b)
}

// Orders last runs, none first.
func programLastRunCompare(a *time.Time, b *time.Time) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return -1
	case b == nil:
		return 1
	}
	return a.Compare(*b)
}

// The newest version of id among the definitions, nil for none.
func programVersionIn(versions []*ProgramVersion, id Id) *ProgramVersion {
	for _, version := range versions {
		if version != nil && version.Program != nil && version.Program.Id == id {
			return version
		}
	}
	return nil
}

// What a program's trust allows on this sidecar (§29.9: an untrusted program cannot be scheduled; §29.12).
func programActions(program *Program, tagged bool) []string {
	if program.Kind == ProgramKindImport {
		return programImportActions(tagged)
	}
	if tagged {
		return []string{"run", "stop"}
	}
	actions := []string{"run", "stop", "favorite", "export", "share"}
	if program.Trusted {
		if program.Kind == ProgramKindTemplate && program.Template != nil {
			if len(program.Template.Checks) != 0 {
				actions = append(actions, "template_checks")
			}
			if program.Template.Id == "evals" {
				actions = append(actions, "template_report")
			}
		}
		return append(actions, "schedule")
	}
	return append(actions, "trust")
}

// A program's page (T14): its row, its graph with each agent's live state, its runs with their spend, its schedule
// and shares, and the actions its trust allows. ErrProgramNotFound for an id the member has no definition of.
func (self *ProgramList) Show(ctx context.Context, id Id) (*ProgramPage, error) {
	return self.showVersion(ctx, id, nil)
}

// Supply the selected definition to a local reader without adding its
// entry id or instructions to the shared page.
func (self *ProgramList) showVersion(ctx context.Context, id Id, selected **ProgramVersion) (*ProgramPage, error) {
	read, err := self.look(ctx, true)
	if err != nil {
		return nil, err
	}
	version := programVersionIn(read.versions, id)
	unchecked := read.uncheckedIn(id)
	if version == nil && unchecked != nil {
		version = unchecked.Unchecked
	}
	if version == nil {
		return nil, ErrProgramNotFound
	}
	if selected != nil {
		*selected = version
	}
	program := version.Program
	agents := self.liveAgents(read)
	openEnded := program.DeclaredWork != nil && program.DeclaredWork.OpenEnded
	page := &ProgramPage{
		OpenEnded:              &openEnded,
		DeadlineSeconds:        uint64(program.Deadline / time.Second),
		ItemDeadlineSeconds:    uint64(program.ItemDeadline / time.Second),
		QuestionTimeoutSeconds: uint64(program.QuestionTimeout / time.Second),
		Program:                self.row(read, version, agents), Description: program.Description, Entry: program.Entry,
		Nodes: []*ProgramPageNode{}, Edges: []ProgramEdge{}, Inputs: []ProgramInput{},
		Runs: []*ProgramPageRun{}, Schedule: read.schedules[id], Shares: []*ProgramListShare{},
		Actions: programActions(program, self.tagged()), Unavailable: read.unavailable,
	}
	page.Schedule = page.Program.Schedule
	page.Import = programImportName(program)
	page.RunsSchedules = !self.tagged() && self.app != nil && self.app.RunsProgramSchedules()
	if unchecked != nil {
		page.Actions = []string{"stop"}
		if !self.tagged() && program.Kind != ProgramKindImport {
			page.Actions = append(page.Actions, "keep")
			page.Keep = unchecked.texts()
		}
	} else if !self.tagged() {
		page.TemplateUpdate = program.templateUpdate(version.EntryId)
		if schedule := page.Schedule; schedule != nil && schedule.ProgramId == program.Id && !schedule.Paused && schedule.WaitsOn == "" && templateDraftIdle(schedule.LastOutcome) && program.canChangeTemplateDrafts() {
			page.TemplateDrafts = &ProgramTemplateDraftSettings{ProgramId: program.Id, EntryId: version.EntryId, Repository: program.Template.Selection.Repository, Version: program.Template.Version, DraftModel: program.Template.Selection.DraftModel, Library: program.Template.Selection.Library, Practice: program.Template.Selection.Practice}
		}
	}
	if unchecked == nil && self.sources.ValidatePick != nil && self.sources.Put != nil && !self.tagged() {
		page.Pick = programPickOf(version)
		if page.Pick != nil && self.sources.AttemptStore == nil {
			page.Pick.SingleAttempt = nil
		}
	}
	page.Problems = harnessProgramProblems(read.problems, id)
	page.Edges = append(page.Edges, program.Edges...)
	page.Inputs = append(page.Inputs, program.Inputs...)
	if self.sources.refineSetting != nil && !self.tagged() {
		choice, err := self.sources.refineSetting(ctx, id)
		if err != nil {
			read.missing("refinement", err)
			page.Unavailable = read.unavailable
		} else if choice != nil {
			page.Refinement = &ProgramRefineView{Program: id, Enabled: true, Model: choice.Model, Label: choice.Label}
			page.Refinement.describeRefinement()
		}
	}
	for _, share := range read.shares {
		if share != nil && share.ProgramId == id {
			page.Shares = append(page.Shares, share)
		}
	}
	mine := []*programLiveAgent{}
	for _, agent := range agents {
		if agent.program == id {
			mine = append(mine, agent)
		}
	}
	// the running, else the newest, agent of each name stands for that name in the graph
	newest := map[string]*programLiveAgent{}
	for _, agent := range mine {
		if held := newest[agent.name]; held == nil || (!held.running && agent.running) ||
			(held.running == agent.running && held.started.Before(agent.started)) {
			newest[agent.name] = agent
		}
	}
	node := func(name string, role string, model string) *ProgramPageNode {
		node := &ProgramPageNode{Name: name, Role: role, Model: model}
		if agent := newest[name]; agent != nil {
			node.State, node.Running = string(agent.state), agent.running
			if model == "" {
				node.Model = agent.model
			}
			if agent.running {
				place := agent.place
				node.Place = &place
			}
		}
		return node
	}
	named := map[string]bool{}
	for _, agent := range program.Agents {
		named[agent.Spec.Name] = true
		page.Nodes = append(page.Nodes, node(agent.Spec.Name, agent.Role, agent.Spec.Model))
	}
	launched := []string{}
	for name := range newest {
		if !named[name] {
			launched = append(launched, name)
		}
	}
	slices.Sort(launched)
	for _, name := range launched {
		page.Nodes = append(page.Nodes, node(name, "", ""))
	}
	for _, agent := range mine {
		if agent.parent == "" || newest[agent.parent] == nil {
			continue
		}
		edge := ProgramEdge{From: agent.parent, To: agent.name, Kind: ProgramEdgeLaunches}
		if !slices.Contains(page.Edges, edge) {
			page.Edges = append(page.Edges, edge)
		}
	}
	page.Runs = programRunsOf(read, mine, !self.tagged())
	self.pageStatus(read, page, id, agents)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return page, nil
}

// The program's runs from its agents: each entry agent, one whose parent is none of them, with its descendants.
func programRunsOf(read *programListRead, agents []*programLiveAgent, owner bool) []*ProgramPageRun {
	byName := map[string]*programLiveAgent{}
	for _, agent := range agents {
		byName[agent.name] = agent
	}
	children := map[string][]*programLiveAgent{}
	roots := []*programLiveAgent{}
	for _, agent := range agents {
		if agent.parent != "" && agent.parent != agent.name && byName[agent.parent] != nil {
			children[agent.parent] = append(children[agent.parent], agent)
			continue
		}
		roots = append(roots, agent)
	}
	runs := []*ProgramPageRun{}
	charges := map[Id]*programRunCharge{}
	var unknown []*programLiveAgent
	for _, root := range roots {
		run := &ProgramPageRun{RunId: root.runId, Entry: root.name, Started: root.started, Agents: []string{}}
		var charge *programRunCharge
		if owner && root.local != nil && root.local.charge != nil && root.runId != (Id{}) && !root.running {
			total := *root.local.charge
			total.nanoUsd = 0
			charge = &total
		}
		var today, window *int64
		if read.spend != nil && !root.earlier {
			// an agent's day is counted once, on its latest run
			today, window = new(int64), new(int64)
		}
		seen := map[string]bool{}
		queue := []*programLiveAgent{root}
		for 0 < len(queue) {
			agent := queue[0]
			queue = queue[1:]
			if seen[agent.name] || agent.measured != nil && root.measured != nil && agent.measured.ScopeRunId != root.measured.ScopeRunId {
				// listed already, or launched by another run of this entry agent
				continue
			}
			seen[agent.name] = true
			run.Agents = append(run.Agents, agent.name)
			run.Running = run.Running || agent.running
			if charge != nil {
				charge.include(agent)
			}
			if today != nil {
				spend := read.spend[agent.agentId]
				*today += spend.TodayNanoUsd
				*window += spend.WindowNanoUsd
			}
			queue = append(queue, children[agent.name]...)
		}
		run.SpendTodayNanoUsd, run.SpendWindowNanoUsd = today, window
		if !run.Running {
			run.Check = root.check
		}
		if charge != nil && !run.Running {
			charges[root.runId] = charge
		} else if owner && !run.Running {
			unknown = append(unknown, root)
		}
		runs = append(runs, run)
	}
	compareProgramCharges(runs, charges, unknown)
	slices.SortFunc(runs, func(a *ProgramPageRun, b *ProgramPageRun) int {
		return cmp.Or(b.Started.Compare(a.Started), cmp.Compare(a.Entry, b.Entry))
	})
	return runs
}

// Sets the program's star: a new version with Favorite flipped, following the person to every device (§29.12).
// confirmed is the caller's word that the person acts (the daemon's rule, or an app's UI). Nil with no error where the
// star already stood as asked.
func (self *ProgramList) Favorite(ctx context.Context, id Id, favorite bool, confirmed bool) (*RecordEntryRef, error) {
	if self.tagged() {
		return nil, ErrProgramTaggedSidecar
	}
	if !confirmed {
		return nil, ErrProgramConfirmationRequired
	}
	if self.sources.Put == nil {
		return nil, ErrProgramVaultUnavailable
	}
	versions, err := self.sources.Definitions(ctx)
	if err != nil {
		return nil, err
	}
	version := programVersionIn(versions, id)
	if version == nil {
		return nil, ErrProgramNotFound
	}
	if version.Program.Favorite == favorite {
		return nil, nil
	}
	program := *version.Program
	program.Favorite = favorite
	replaces := version.EntryId
	ref, err := self.sources.Put(ctx, &ProgramPutArgs{
		Program: &program, Replaces: &replaces, Source: RecordSourceApprover, Confirmed: true, NoPending: true, save: HarnessSaveProgram,
	})
	if err != nil {
		return nil, err
	}
	if ref != nil {
		self.log.Event(SupportLogCodeProgramsFavoriteWritten, SupportLogFieldEntry(ref.EntryId.Bytes()))
	}
	return ref, nil
}

// The program id among those whose newest text was not checked, nil for none.
func (self *programListRead) uncheckedIn(id Id) *ProgramUncheckedVersion {
	for _, unchecked := range self.unchecked {
		if unchecked.Unchecked.Program.Id == id {
			return unchecked
		}
	}
	return nil
}

// The program's texts to keep one of, its newest first.
func (self *ProgramUncheckedVersion) texts() []*ProgramPageText {
	texts := []*ProgramPageText{}
	for _, version := range []*ProgramVersion{self.Unchecked, self.Checked} {
		if version != nil {
			texts = append(texts, &ProgramPageText{
				Version: version.EntryId, SidecarId: version.WriterSidecarId, Saved: time.UnixMilli(version.PushTimeMillis).UTC(),
				Unchecked: version == self.Unchecked, Name: version.Program.Name, Description: version.Program.Description,
				Plans: ProgramPlanChoices(version.Program),
			})
		}
	}
	return texts
}

// Saves one text of a program whose newest was not checked, the version ProgramPage.Keep names, again as the person's
// own, which the program runs from then on. One that was not checked is kept without the trust it says it has, so what
// runs it is asked for again, and with planModels for each agent on a personal plan (ErrProgramPlanChoice). confirmed as
// for Favorite. ErrProgramNotFound where the program or the version is no longer among them.
func (self *ProgramList) Keep(ctx context.Context, id Id, version Id, planModels map[string]string, confirmed bool) (*RecordEntryRef, error) {
	if self.tagged() {
		return nil, ErrProgramTaggedSidecar
	}
	if !confirmed {
		return nil, ErrProgramConfirmationRequired
	}
	if self.sources.Put == nil || self.sources.Unchecked == nil {
		return nil, ErrProgramVaultUnavailable
	}
	if _, err := self.sources.Definitions(ctx); err != nil {
		return nil, err
	}
	programs, err := self.sources.Unchecked(ctx)
	if err != nil {
		return nil, err
	}
	unchecked := (&programListRead{unchecked: programs}).uncheckedIn(id)
	if unchecked == nil {
		return nil, ErrProgramNotFound
	}
	var program Program
	switch {
	case unchecked.Unchecked.EntryId == version:
		program = *unchecked.Unchecked.Program
		program.Trusted = false
	case unchecked.Checked != nil && unchecked.Checked.EntryId == version:
		program = *unchecked.Checked.Program
	default:
		return nil, ErrProgramNotFound
	}
	return self.sources.Put(ctx, &ProgramPutArgs{
		Program: &program, Replaces: &version, Source: RecordSourceApprover, Confirmed: true, PlanModels: planModels,
		NoPending: true, save: HarnessSaveProgram, keepsUnchecked: true,
	})
}

// Aborts the program's agents this device's Harness runs, and lists those running elsewhere (see the file header).
// confirmed as for Favorite. ErrProgramNotFound where the member has no definition of id and no agent carries it.
func (self *ProgramList) Stop(ctx context.Context, id Id, confirmed bool) (*ProgramStopResult, error) {
	if !confirmed {
		return nil, ErrProgramConfirmationRequired
	}
	if id == (Id{}) {
		return nil, fmt.Errorf("%w: missing program id", ErrProgramInvalid)
	}
	if self.sources.LocalAgents == nil {
		return nil, fmt.Errorf("%w: this device's Harness", ErrComputeComponentUnavailable)
	}
	read, err := self.read(ctx, false)
	if err != nil {
		return nil, err
	}
	if read.localFailed {
		return nil, fmt.Errorf("%w: this device's Harness", ErrComputeComponentUnavailable)
	}
	result := &ProgramStopResult{Stopped: []string{}, Elsewhere: []ProgramStopElsewhere{}, Unavailable: read.unavailable}
	found := programVersionIn(read.versions, id) != nil || read.uncheckedIn(id) != nil
	local := map[Id]bool{}
	for _, agent := range read.local {
		if agent == nil || agent.Program != id {
			continue
		}
		found = true
		local[agent.AgentId] = true
		if agent.Running && agent.Abort != nil {
			agent.Abort()
			result.Stopped = append(result.Stopped, agent.Name)
		}
	}
	for _, agent := range self.liveAgents(read) {
		if agent.program != id {
			continue
		}
		found = true
		if !agent.running || agent.place.Kind == ProgramPlaceThisDevice || local[agent.agentId] {
			continue
		}
		result.Elsewhere = append(result.Elsewhere, ProgramStopElsewhere{Name: agent.name, Place: agent.place})
	}
	if !found {
		return nil, ErrProgramNotFound
	}
	self.log.Event(SupportLogCodeProgramsStopped, SupportLogFieldCount(int64(len(result.Stopped))))
	slices.Sort(result.Stopped)
	slices.SortFunc(result.Elsewhere, func(a ProgramStopElsewhere, b ProgramStopElsewhere) int {
		return cmp.Or(cmp.Compare(a.Place.Name, b.Place.Name), cmp.Compare(a.Name, b.Name))
	})
	return result, nil
}

// The program agent runs for, false for an agent of none or one this Harness did not start.
func harnessAgentProgramOf(agent HarnessAgent) (Id, bool) {
	inner, ok := agent.(*harnessAgent)
	if !ok || inner.spec == nil || inner.spec.Program == nil {
		return Id{}, false
	}
	return *inner.spec.Program, true
}

// This device's program list combines the member's vault and schedules,
// agents repo, Harness and current spend view.
func (self *Sidecar) ProgramList() (*ProgramList, error) {
	store, err := self.ProgramStore()
	if err != nil {
		return nil, err
	}
	identity := self.Identity()
	if identity == nil {
		return nil, ErrProgramVaultUnavailable
	}
	sources := &ProgramListSources{
		AttemptStore: store,
		ValidatePick: self.validateModelPicks,
		Threads: func(ctx context.Context) ([]*ThreadVersion, error) {
			harness, err := self.Harness()
			if err != nil {
				return nil, err
			}
			if harness.threads == nil {
				return nil, ErrHarnessThreadsUnavailable
			}
			return harness.threads.store.List(ctx)
		},
		Definitions: store.List,
		Unchecked:   store.Unchecked,
		Schedules: func(ctx context.Context) ([]*ProgramListSchedule, error) {
			schedules, err := self.ProgramSchedules()
			if err != nil {
				return nil, err
			}
			return schedules.List(ctx)
		},
		// read for a program's page alone, never for the list
		Shares: func(ctx context.Context) ([]*ProgramListShare, error) {
			shares, err := self.ProgramShares()
			if err != nil {
				return nil, err
			}
			return shares.listShares(ctx)
		},
		Agents:        self.programListAgents,
		refineSetting: self.programRefineSetting,
		LocalAgents:   self.programLocalAgents,
		Spend:         self.programListSpend(),
		Put:           store.Put,
		Land:          store.record.Land,
		Tagged:        func() bool { return listenersSidecarTagged(self) },
		SidecarId:     identity.SidecarId,
		Now:           self.settings.ClockOrReal().Now,
		SupportLog:    self.settings.SupportLog,
	}
	list, err := NewProgramList(sources, self.settings.Program)
	if err != nil {
		return nil, err
	}
	list.app = self
	return list, nil
}

// Every card of the member's agents repo with its status, as a person's view reads them.
func (self *Sidecar) programListAgents(ctx context.Context) ([]*ProgramListAgent, error) {
	client, err := self.AgentsClient()
	if err != nil {
		return nil, err
	}
	read, err := client.ReadAgents(ctx, &AgentsReadArgs{IncludeRetired: true})
	if err != nil {
		return nil, err
	}
	state, _, hasState := listenersSidecarState(self)
	agents := []*ProgramListAgent{}
	for _, agent := range read.Agents {
		row := programListAgentOf(agent)
		if row == nil {
			continue
		}
		if hasState {
			row.Enclave = configRowEnclave(state.SidecarRow(row.SidecarId))
		}
		agents = append(agents, row)
	}
	return agents, nil
}

// One agent's card with its status, nil for the person's own and for one with no card.
func programListAgentOf(agent *AgentRead) *ProgramListAgent {
	if agent == nil || agent.Card == nil || agent.Card.AgentCardRead == nil || agent.Card.Card == nil || agent.Card.Card.Person() {
		return nil
	}
	card := agent.Card.Card
	row := &ProgramListAgent{
		Name: string(card.Name), AgentId: card.AgentId, SidecarId: card.SidecarId, Host: agent.Card.Host,
		Harness: card.Harness, Model: card.Model, Parent: string(card.Parent), Program: card.Program, Started: card.Started,
		Retired: card.IsRetired(),
	}
	if status := agent.Status; status != nil && status.Status != nil {
		row.State, row.StatusTime, row.RunId = status.State, status.Time, status.Status.RunId
		row.Activity, row.Work = status.Status.Activity, status.Status.Work
		row.WorkWaits, row.Check = status.Status.WorkWaits.copy(), status.Status.Check
		row.Counts = status.Status.Counts.copy()
	}
	return row
}

// This device's Harness agents with their measures (programLocalAgentsOf), from the component the Sidecar
// constructed, which this read does not start.
func (self *Sidecar) programLocalAgents() ([]*ProgramLocalAgent, error) {
	component, err := sidecarComputeComponent[sidecarHarness](self, harnessComponentName)
	if err != nil {
		return nil, err
	}
	identity := self.Identity()
	if identity == nil {
		return nil, ErrProgramVaultUnavailable
	}
	return programLocalAgentsOf(component.harness, identity.SidecarId), nil
}

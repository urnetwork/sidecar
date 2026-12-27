//go:build !ios_extension && !sidecar_http

// ur.io's programs (DESIGN-COMPUTE §29.6, §29.9, §29.10, §29.11; R-PROG-2; PROG-M13-19): the seam the Harness screen on
// ur.io's pages binds for the person's program list, in the key origin's page Worker, a full member device running the
// apps' Harness (CO-48, HARN-M13-04). The page's screens are the UI's (DESIGN-UI.md T13 to T18), so none is built here:
// this is what they call.
//
//	program_list            {part?, search?, status?}: §29.6's parts with T13's rows (ProgramList.List)
//	program_show            {program}: T14's page (ProgramList.Show)
//	program_run             {program, inputs?}: Run again, in the page's own Harness, from the program's manifest
//	                        (ProgramRun.Start); a refusal before anything started names its agent or input and why
//	program_stop            {program}: aborts the program's agents the page's Harness runs (ProgramList.Stop)
//	program_keep            {program, version, models?}: saves a text of a program whose newest was not checked as the
//	                        person's own (ProgramList.Keep), one the page's keep list names
//	program_favorite        {program, favorite}: the star (ProgramList.Favorite)
//	program_export_review   {program, history?}: T15's sheet (ProgramExport.Review)
//	program_export          {review}: exactly what that sheet showed, written to memory, which the page Worker hands
//	                        the browser as a Blob to download (HandleExportJson alone)
//	program_import_review   {}: T17's sheet of a file the person dropped onto ur.io's Harness, its bytes read in memory
//	                        through every reader check under the same limits as on every leg (HandleImportJson alone)
//	program_import          {review, models?}: that review's program, untrusted (ProgramImport.Import)
//	program_trust_review    {program}: the instructions the person reads before Trust (ProgramList.TrustReview)
//	program_trust           {program, version?}: Trust, refused where the program changed since the version read
//	program_instructions    {program, version, agent?, instructions}: the person's own text for one agent, over the
//	                        version program_trust_review answered (ProgramList.SetInstructions)
//	program_schedule_review {program, schedule}: kind 29's sheet (ProgramStanding.Review), held here by a review id
//	program_schedule        {review}: files kind 29 (ProgramStanding.File); until a person approves it on an
//	                        approval-capable device the answer is pending with the approval's id and the review stays held
//	program_share_review    {program, history?, goal?, audience?}: kind 28's sheet (ProgramShares.Review), the devices that will
//	                        serve it named as the page knows them (below)
//	program_share           {review}: files kind 28 (ProgramShares.Share), pending until a person approves it, then
//	                        the frozen .agentx in the member's vault and the link
//	program_unshare         {share}: revokes one share (ProgramShares.Unshare)
//	program_share_narrow    {share}: shares it with the network's members alone from now on (ProgramShares.Narrow)
//	program_unshare_all     {program}: revokes every share of the program (ProgramShares.UnshareAll)
//	program_status          {program?}: the program's v1 status object (ProgramList.Status), or with no program every
//	                        program's (ProgramList.Statuses): the JSON the sdk's Programs().Status and ur daemon's
//	                        program.status answer, read here as on any of the member's devices
//	program_subscribe       {subscription, program?}: follows the program's status, or every program's, under the id
//	                        the page names it by; each status is posted to the page as it stands, then again when it
//	                        changes, at most once per PageStatusMinInterval (below)
//	program_unsubscribe     {subscription}: ends that subscription
//	program_featured        {category?}: the release's featured skills for Bot's panel, read only (page_featured.go)
//
// The leg's refusals: ur.io runs no schedule and serves no share, since a page does not run in the background (§29.10,
// §29.11). A schedule naming this page Worker, or any browser's read-only page, as its runner is refused before it is
// reviewed (ProgramPageReasonPageRunsNoSchedule), and one naming a device that may not read the member's programs in
// the current store is refused too (ProgramPageReasonRunnerNotReader, ProgramCommunityMayRun's rule). The schedule sheet
// names the devices that will run it as far as this page can tell: the member's agents' enclaves, always on. The
// config's rows do not say which of the member's other devices run `ur daemon`, so those are named as candidates only,
// for the runner to confirm when it arms the schedule; this page is never one. Kind 28 is filed from the page as from
// any device, but the page host has no operation that serves a share and the page leg builds no share server
// (program_share_serve.go stays off js), and the share sheet names as servers only the devices known to run one: the
// review from the page is never ur daemon's (ProgramShareArgs' daemon is unset), so only the member's enclaves.
//
// Every request came through the key origin's frame, which takes a message only from ur.io's page at its exact origin
// (mmm's sidecar.ur.io/v1/loader.js), so each is the person's act in the page, confirmed there as an app's UI confirms
// it (D-CORE-13). A request naming any field its operation does not read is refused unread. Nothing an import or
// export reads or writes is kept in the page's storage: the archive is staged in memory (no disk backend on this leg),
// and the export's bytes leave in the reply.
//
// Replies carry the page Worker's codes (sdk's sidecarworker) and, where it helps the screen, a fixed word saying why:
// a program error's own code, an archive rule's name, a run refusal's code and what it names, or the leg's refusal,
// never an error's text, which could name a path or a value (I-13).
//
// Live status (DESIGN-UI.md "Program progress and activity", UI-27, UI-28; program-progress-page-leg, QD-1854): the
// member's own programs' status alone, the numbers and enums every surface draws. Each status read is preceded and
// followed, and each post preceded, by the page's authorization (ProgramPageHostArgs.Authorized): this page Worker must
// stand as one of the member's own admitted devices reading the member's own vault under its consent, which the page
// checks against its standing config whether it is online or offline. Unset, or failing, it refuses every status
// operation (ProgramPageReasonNotAuthorized) and retires a subscription, whose last message says so, so no status
// reaches the page after it lost them, sign-out included. A subscription follows the sdk's Subscribe's rules: it reads
// at each change the feed reports (a program record, an event of the page's Harness: Sidecar.WatchProgramStatus) and
// every PageStatusCheckInterval for other devices' status files, waits out the rest of PageStatusMinInterval after a
// read before the next, so a burst of changes is one post, posts a program's status only where it differs from the
// last it posted of that program, a working run's last_active moving alone being no change, and posts nothing of a
// read that failed, so an outage never reads as idle. Its messages (ProgramPageStatusMessage) go through the frame's
// port, as the Harness's events do. A share host shows no live progress: a share's page is its frozen declaration
// (program_share_page.go), and nothing a share host serves reads a status. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The page host's operations.
const (
	ProgramPageOpList           = "program_list"
	ProgramPageOpShow           = "program_show"
	ProgramPageOpRun            = "program_run"
	ProgramPageOpStop           = "program_stop"
	ProgramPageOpKeep           = "program_keep"
	ProgramPageOpFavorite       = "program_favorite"
	ProgramPageOpExportReview   = "program_export_review"
	ProgramPageOpExport         = "program_export"
	ProgramPageOpImportReview   = "program_import_review"
	ProgramPageOpImport         = "program_import"
	ProgramPageOpTrustReview    = "program_trust_review"
	ProgramPageOpTrust          = "program_trust"
	ProgramPageOpInstructions   = "program_instructions"
	ProgramPageOpScheduleReview = "program_schedule_review"
	ProgramPageOpSchedule       = "program_schedule"
	ProgramPageOpShareReview    = "program_share_review"
	ProgramPageOpShare          = "program_share"
	ProgramPageOpUnshare        = "program_unshare"
	ProgramPageOpUnshareAll     = "program_unshare_all"
	ProgramPageOpShareNarrow    = "program_share_narrow"
	ProgramPageOpStatus         = "program_status"
	ProgramPageOpSubscribe      = "program_subscribe"
	ProgramPageOpUnsubscribe    = "program_unsubscribe"
	ProgramPageOpFeatured       = "program_featured"
)

// The kind of the messages a status subscription posts to the page.
const ProgramPageStatusMessageKind = "program_status"

// The leg's own refusal words, beside the program errors' codes.
const (
	// The runner named is ur.io's page, this Worker or another browser's read-only page: it runs no schedule.
	ProgramPageReasonPageRunsNoSchedule = "page_runs_no_schedule"
	// The runner named may not read the member's programs in the current store: not one of the member's standing,
	// untagged devices, or on an island neither the island's device nor an enclave it admitted.
	ProgramPageReasonRunnerNotReader = "runner_not_reader"
	// program_export and program_import_review carry an archive, so they come through the binding's archive calls.
	ProgramPageReasonArchiveCall = "archive_call"
	// An archive rule refused the dropped file; the reply's rule names which.
	ProgramPageReasonAgentxRefused = "agentx_refused"
	// This page Worker does not stand as one of the member's own devices reading the member's own vault under its
	// consent (ProgramPageHostArgs.Authorized), so it reads no program's status.
	ProgramPageReasonNotAuthorized = "not_authorized"
	// Another subscription of this page already has the id named.
	ProgramPageReasonSubscriptionExists = "subscription_exists"
	// The page holds PageSubscriptionMaxCount subscriptions: end one first.
	ProgramPageReasonSubscriptionsFull = "subscriptions_full"
	// No subscription of this page has the id named.
	ProgramPageReasonSubscriptionNotFound = "subscription_not_found"
)

// program_schedule's states.
const (
	// The schedule's kind 29 waits for a person on an approval-capable device.
	ProgramPageStatePending = "pending"
	// The schedule's kind-59 version was written, or found already written.
	ProgramPageStateFiled = "filed"
)

// The reply codes, the page Worker's words for them (sdk's sidecarworker views.go).
const (
	programPageCodeInvalid          = "invalid"
	programPageCodeUnknownOperation = "unknown_operation"
	programPageCodeUnavailable      = "unavailable"
	programPageCodeNotFound         = "not_found"
	programPageCodeRefused          = "refused"
	programPageCodeUnsupported      = "unsupported"
	programPageCodeTooLarge         = "too_large"
	programPageCodeCancelled        = "cancelled"
	programPageCodeFailed           = "failed"
)

// The archive rule the reader names for a file past CompressedMaxByteCount, which the page host also names when it
// refuses one before reading it.
const programPageCompressedRule = "compressed archive bytes"

// A request's correlation id's letters: what the page Worker takes, letters, digits, _ and -.
var programPageRequestIdPattern = &lazyRegexp{expression: `^[A-Za-z0-9_-]+$`}

var (
	// The page host has closed with its page.
	ErrProgramPageClosed = errors.New("the programs page host has closed")
	// A schedule review is spent, expired or was never made here: review the schedule again.
	ErrProgramPageScheduleReviewExpired = errors.New("schedule_review_expired: the schedule review expired or was already used")
	// Too many schedule reviews are held: file one or let one expire first.
	errProgramPageScheduleReviewsFull = errors.New("program page schedule reviews full")
	// A request's shape the page host does not take.
	errProgramPageRequest = errors.New("program page request invalid")
	// The page's authorization for its programs' status is unset or failed (see the file header).
	ErrProgramPageNotAuthorized = errors.New("not_authorized: this page does not stand as one of the member's own devices reading the member's vault")
	// Another subscription of the page's has the id named.
	errProgramPageSubscriptionExists = errors.New("program page subscription exists")
	// The page holds PageSubscriptionMaxCount subscriptions.
	errProgramPageSubscriptionsFull = errors.New("program page subscriptions full")
	// No subscription of the page's has the id named.
	errProgramPageSubscriptionNotFound = errors.New("program page subscription not found")
)

// What a page host reviews an import with: ProgramImport's own methods, the reader running over the page's bytes.
type ProgramPageImporter interface {
	Review(ctx context.Context, input io.Reader, confirmed bool) (*ProgramImportReview, error)
	Import(ctx context.Context, reviewId string, choices *ProgramImportChoices, confirmed bool) (*ProgramImportResult, error)
}

// What a page host exports with: ProgramExport's own methods, writing to the page's memory.
type ProgramPageExporter interface {
	Review(ctx context.Context, args *ProgramExportArgs, confirmed bool) (*ProgramExportReview, error)
	Export(ctx context.Context, reviewId string, output io.Writer, confirmed bool) (*ProgramExportResult, error)
}

// What a page host shares with: ProgramShares' own methods.
type ProgramPageSharer interface {
	Review(ctx context.Context, args *ProgramShareArgs, confirmed bool) (*ProgramShareReview, error)
	Share(ctx context.Context, reviewId string, confirmed bool) (*ProgramShareResult, error)
	Unshare(ctx context.Context, shareId string, confirmed bool) (*ProgramUnshareResult, error)
	UnshareAll(ctx context.Context, programId Id, confirmed bool) (*ProgramUnshareResult, error)
	Narrow(ctx context.Context, shareId string, confirmed bool) (*ProgramShareNarrowResult, error)
}

// The member's devices in the current store as the page sees them, and the page Worker's own id.
type ProgramPageDevices struct {
	// The store, the member and the network's rows; its Daemon is the page host's own (see the file header).
	Devices *ProgramCommunityDevices
	// This page Worker's sidecar_id: ur.io, which runs no schedule.
	SidecarId Id
}

// What a page host is made on, the Sidecar's own (Sidecar.ProgramPageHostArgs) or a test's. Each source is read at
// each request that needs it, so a component that comes up later is used from then on; a nil source answers its
// operations unavailable.
type ProgramPageHostArgs struct {
	List   func() (*ProgramList, error)
	Run    func() (*ProgramRun, error)
	Export func() (ProgramPageExporter, error)
	Import func() (ProgramPageImporter, error)
	// The standing approvals' review and filing (ProgramStanding.Review and File).
	ScheduleReview func(ctx context.Context, request *ProgramStandingRequest) (*ProgramStandingReview, error)
	ScheduleFile   func(ctx context.Context, review *ProgramStandingReview) (*ProgramStandingFiled, error)
	Shares         func() (ProgramPageSharer, error)
	// Read at each schedule review.
	Devices func() (*ProgramPageDevices, error)
	// The release's featured skills in a category, empty for all (Sidecar.pageFeaturedCards).
	Featured func(ctx context.Context, category string) ([]ProgramImportCard, error)
	// The page's authorization for its own programs' status (see the file header): nil where this page Worker stands
	// as one of the member's own admitted devices reading the member's own vault under its consent, an error
	// otherwise. The page Worker sets it (sdk's programs_js.go); unset, every status operation is refused.
	Authorized func() error
	// Calls changed at each change a status may follow, as Sidecar.WatchProgramStatus; the returned func ends it. Nil
	// leaves a subscription to its timed reads.
	Watch func(changed func()) (func(), error)
	// The frame's port a subscription posts its messages to the page through. Nil refuses program_subscribe.
	Port HarnessPagePort
	// Nil takes DefaultProgramSettings.
	Settings *ProgramSettings
	// The time a schedule review expires by, and a subscription's reads are spaced by. Nil is the real clock.
	Now func() time.Time
	// A subscription's waits. Nil is the real clock.
	After func(d time.Duration) <-chan time.Time
}

// One schedule review held for its filing.
type programPageScheduleHeld struct {
	review  *ProgramStandingReview
	expires time.Time
}

// ur.io's programs page host. See the file header.
type ProgramPageHost struct {
	args     ProgramPageHostArgs
	settings ProgramSettings

	stateLock sync.Mutex
	closed    bool
	schedules map[string]*programPageScheduleHeld
	// the page's status subscriptions by the ids it named them by
	subscriptions map[string]*programPageSubscription
}

// A page host over args.
func NewProgramPageHost(args *ProgramPageHostArgs) (*ProgramPageHost, error) {
	if args == nil {
		return nil, fmt.Errorf("%w: a programs page host needs its sources", ErrProgramVaultUnavailable)
	}
	settings := DefaultProgramSettings()
	if args.Settings != nil {
		settings = args.Settings
	}
	host := &ProgramPageHost{args: *args, settings: *settings, schedules: map[string]*programPageScheduleHeld{},
		subscriptions: map[string]*programPageSubscription{}}
	if host.args.Now == nil {
		host.args.Now = RealClock{}.Now
	}
	if host.args.After == nil {
		host.args.After = RealClock{}.After
	}
	return host, nil
}

// The page host over this Sidecar's program list, runs, export, import, standing approvals, config and status feed. The
// page's authorization and the frame's port are the page Worker's to set.
func (self *Sidecar) ProgramPageHostArgs() *ProgramPageHostArgs {
	args := &ProgramPageHostArgs{
		List: self.ProgramList,
		Run:  self.ProgramRun,
		Export: func() (ProgramPageExporter, error) {
			exporter, err := self.ProgramExport()
			if err != nil {
				return nil, err
			}
			return exporter, nil
		},
		Import: func() (ProgramPageImporter, error) {
			importer, err := self.ProgramImport()
			if err != nil {
				return nil, err
			}
			return importer, nil
		},
		ScheduleReview: func(ctx context.Context, request *ProgramStandingRequest) (*ProgramStandingReview, error) {
			standing, err := self.ProgramStanding()
			if err != nil {
				return nil, err
			}
			return standing.Review(ctx, request)
		},
		ScheduleFile: func(ctx context.Context, review *ProgramStandingReview) (*ProgramStandingFiled, error) {
			standing, err := self.ProgramStanding()
			if err != nil {
				return nil, err
			}
			return standing.File(ctx, review)
		},
		Shares: func() (ProgramPageSharer, error) {
			shares, err := self.ProgramShares()
			if err != nil {
				return nil, err
			}
			return shares, nil
		},
		Devices:  self.programPageDevices,
		Featured: self.pageFeaturedCards,
		Watch:    self.WatchProgramStatus,
		Now:      self.settings.ClockOrReal().Now,
		After:    self.settings.ClockOrReal().After,
	}
	if self.settings != nil {
		args.Settings = self.settings.Program
	}
	return args
}

// The member's devices in the current store, from this device's standing config, and its own id.
func (self *Sidecar) programPageDevices() (*ProgramPageDevices, error) {
	return self.programDevicesForRunner(Id{})
}

// Only the local daemon supplies its own runner id. The ordinary
// page never asks for access through a tagged admission.
func (self *Sidecar) programDevicesForRunner(runner Id) (*ProgramPageDevices, error) {
	store, err := self.ProgramStore()
	if err != nil {
		return nil, err
	}
	store.scheduleReader = runner
	vault, err := store.readableVaultScope()
	if err != nil {
		return nil, err
	}
	state, sidecarId, ok := listenersSidecarState(self)
	if !ok {
		return nil, ErrProgramVaultUnavailable
	}
	rows := []*bridge.SidecarRow{}
	for _, id := range state.SidecarIds() {
		if row := state.SidecarRow(id); row != nil {
			rows = append(rows, row)
		}
	}
	proof := newConfigRecordAuth(state, self.settings.ClockOrReal().Now())
	return &ProgramPageDevices{
		Devices: &ProgramCommunityDevices{Ref: self.headCheckStoreRef(), MemberId: vault.memberId, Rows: rows,
			EnclaveVault: func(candidate Id, sponsor Id) bool {
				member, id, ok := recordProgramRunnerVault(proof, candidate)
				return ok && sponsor == member && vault.vaultId == id
			}},
		SidecarId: sidecarId,
	}, nil
}

// Whether op is one of the page host's.
func ProgramPageOperation(op string) bool {
	switch op {
	case ProgramPageOpList, ProgramPageOpShow, ProgramPageOpRun, ProgramPageOpStop, ProgramPageOpKeep, ProgramPageOpFavorite,
		ProgramPageOpExportReview, ProgramPageOpExport, ProgramPageOpImportReview, ProgramPageOpImport,
		ProgramPageOpTrustReview, ProgramPageOpTrust, ProgramPageOpInstructions, ProgramPageOpScheduleReview, ProgramPageOpSchedule,
		ProgramPageOpShareReview, ProgramPageOpShare, ProgramPageOpUnshare, ProgramPageOpUnshareAll, ProgramPageOpShareNarrow,
		ProgramPageOpStatus, ProgramPageOpSubscribe, ProgramPageOpUnsubscribe, ProgramPageOpFeatured:
		return true
	}
	return false
}

// The fields each operation reads beside id and op; any other is refused.
var programPageFields = map[string][]string{
	ProgramPageOpList:           {"part", "search", "status"},
	ProgramPageOpShow:           {"program"},
	ProgramPageOpRun:            {"program", "inputs"},
	ProgramPageOpStop:           {"program"},
	ProgramPageOpKeep:           {"program", "version", "models"},
	ProgramPageOpFavorite:       {"program", "favorite"},
	ProgramPageOpExportReview:   {"program", "history"},
	ProgramPageOpExport:         {"review"},
	ProgramPageOpImportReview:   {},
	ProgramPageOpImport:         {"review", "models"},
	ProgramPageOpTrustReview:    {"program"},
	ProgramPageOpTrust:          {"program", "version"},
	ProgramPageOpInstructions:   {"program", "version", "agent", "instructions"},
	ProgramPageOpScheduleReview: {"program", "schedule"},
	ProgramPageOpSchedule:       {"review"},
	ProgramPageOpShareReview:    {"program", "history", "goal", "audience"},
	ProgramPageOpShare:          {"review"},
	ProgramPageOpUnshare:        {"share"},
	ProgramPageOpUnshareAll:     {"program"},
	ProgramPageOpShareNarrow:    {"share"},
	ProgramPageOpStatus:         {"program"},
	ProgramPageOpSubscribe:      {"subscription", "program"},
	ProgramPageOpUnsubscribe:    {"subscription"},
	ProgramPageOpFeatured:       {"category"},
}

// A request from the page. Every field is one an operation reads; any other is refused.
type programPageRequest struct {
	Id        string                      `json:"id"`
	Operation string                      `json:"op"`
	Program   string                      `json:"program,omitempty"`
	Part      string                      `json:"part,omitempty"`
	Search    string                      `json:"search,omitempty"`
	Status    bool                        `json:"status,omitempty"`
	Inputs    map[string]string           `json:"inputs,omitempty"`
	Favorite  *bool                       `json:"favorite,omitempty"`
	History   bool                        `json:"history,omitempty"`
	Review    string                      `json:"review,omitempty"`
	Models    map[string]string           `json:"models,omitempty"`
	Version   string                      `json:"version,omitempty"`
	Schedule  *ProgramPageScheduleRequest `json:"schedule,omitempty"`
	Goal      string                      `json:"goal,omitempty"`
	Audience  string                      `json:"audience,omitempty"`
	Agent     string                      `json:"agent,omitempty"`
	// Required for its operation, "" to leave the agent none.
	Instructions *string `json:"instructions,omitempty"`
	Share        string  `json:"share,omitempty"`
	// The page's own id for a status subscription.
	Subscription string `json:"subscription,omitempty"`
	// One of the featured categories; empty for all.
	Category string `json:"category,omitempty"`
}

// What the person picked on ur.io's schedule sheet (§29.10), which the standing review completes from the program's
// current version.
type ProgramPageScheduleRequest struct {
	// Only native requests can ask for this reviewed timing choice.
	CheapestBy bool `json:"cheapest_by,omitempty"`
	// The schedule this approval is for; empty for a new one.
	ScheduleId string `json:"schedule_id,omitempty"`
	Trigger    string `json:"trigger"`
	// An IANA zone.
	Zone string `json:"zone"`
	// The runner's sidecar_id, and the name the person knows it by.
	Runner     string `json:"runner"`
	RunnerName string `json:"runner_name,omitempty"`
	// Whole minutes; absent takes ProgramSettings' defaults.
	CatchUpMinutes    *uint32               `json:"catch_up_minutes,omitempty"`
	PauseLimitMinutes *uint32               `json:"pause_limit_minutes,omitempty"`
	Tools             []string              `json:"tools,omitempty"`
	Scope             *ProgramStandingScope `json:"scope,omitempty"`
	// Each capped at the person's ceilings.
	RunBudgetNanoUsd   uint64 `json:"run_budget_nano_usd,omitempty"`
	MonthBudgetNanoUsd uint64 `json:"month_budget_nano_usd,omitempty"`
}

// A run refusal as the page sees it: its code and what it names, never its message.
type ProgramPageRunRefusal struct {
	Agent             string `json:"agent,omitempty"`
	Input             string `json:"input,omitempty"`
	DisclosureId      string `json:"disclosure_id,omitempty"`
	DisclosureVersion uint32 `json:"disclosure_version,omitempty"`
}

// A reply to the page.
type programPageReply struct {
	Id   string `json:"id"`
	Ok   bool   `json:"ok"`
	Code string `json:"code,omitempty"`
	// A fixed word saying why (see the file header); empty where the code says enough.
	Reason string `json:"reason,omitempty"`
	// The archive rule that refused a dropped file.
	Rule string `json:"rule,omitempty"`
	// What a run refusal names.
	Refusal  *ProgramPageRunRefusal `json:"refusal,omitempty"`
	Programs any                    `json:"programs,omitempty"`
}

// A device the schedule sheet names.
type ProgramPageRunner struct {
	SidecarId Id `json:"sidecar_id"`
	// The member's agents' enclave, which is always on.
	Enclave bool `json:"enclave"`
}

// program_schedule_review's answer: the approval as kind 29's card shows it, with its review id.
type ProgramPageScheduleReview struct {
	// The person may confirm narrower terms under the existing approval.
	Narrows bool `json:"narrows,omitempty"`
	// With Narrows: the terms are the approval's as they are, which is how a person sets a paused schedule going again.
	Unchanged bool `json:"unchanged,omitempty"`

	ReviewId string                   `json:"review_id"`
	Expires  time.Time                `json:"expires"`
	Approval *ProgramStandingApproval `json:"approval"`
	// The devices that will run it as far as this page can tell: the member's agents' enclaves. ur.io runs none.
	Runners []ProgramPageRunner `json:"runners"`
	// The member's other devices that may run it if they run `ur daemon`, which the config's rows do not say; this
	// page is never one.
	Candidates []ProgramPageRunner `json:"candidates"`
}

// program_schedule's answer.
type ProgramPageScheduleFiled struct {
	// pending or filed.
	State string `json:"state"`
	// The approval a pending kind 29 waits on.
	ApprovalId *Id `json:"approval_id,omitempty"`
	// The schedule and its kind-59 version, once filed.
	ScheduleId      *Id `json:"schedule_id,omitempty"`
	ScheduleEntryId *Id `json:"schedule_entry_id,omitempty"`
}

// program_export's answer: what was written, and the archive's media type for the page's Blob.
type ProgramPageExported struct {
	Result *ProgramExportResult `json:"result"`
}

// The most bytes of an archive a page hands the page host: a dropped file larger than this is refused before a byte of
// it is read, and an export never writes more.
func (self *ProgramPageHost) ArchiveMaxByteCount() int64 {
	return self.settings.CompressedMaxByteCount
}

// Closes the page host with its page: every held review is dropped, every subscription ends with nothing more posted,
// and every request answers unavailable.
func (self *ProgramPageHost) Close() {
	subscriptions := func() []*programPageSubscription {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
		clear(self.schedules)
		subscriptions := []*programPageSubscription{}
		for _, subscription := range self.subscriptions {
			subscriptions = append(subscriptions, subscription)
		}
		clear(self.subscriptions)
		return subscriptions
	}()
	for _, subscription := range subscriptions {
		subscription.cancel()
	}
}

// Whether the page host is open.
func (self *ProgramPageHost) open() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return !self.closed
}

// Answers one request's JSON with its reply's JSON. A request that does not parse, names a field its operation does
// not read, is too large, or names an operation that carries an archive, is refused, never thrown.
func (self *ProgramPageHost) HandleJson(ctx context.Context, requestJson []byte) []byte {
	request, reply := self.parse(requestJson)
	if reply == nil {
		switch request.Operation {
		case ProgramPageOpExport, ProgramPageOpImportReview:
			reply = &programPageReply{Id: request.Id, Code: programPageCodeInvalid, Reason: ProgramPageReasonArchiveCall}
		default:
			view, err := self.operate(ctx, request)
			reply = self.answer(request.Id, view, err)
		}
	}
	return programPageEncode(reply)
}

// Answers program_import_review with the dropped file's bytes from archive, read in memory through every reader check
// and never past ArchiveMaxByteCount and one byte, at which the reader refuses it.
func (self *ProgramPageHost) HandleImportJson(ctx context.Context, requestJson []byte, archive io.Reader) []byte {
	request, reply := self.parse(requestJson)
	if reply == nil {
		if request.Operation != ProgramPageOpImportReview || archive == nil {
			reply = &programPageReply{Id: request.Id, Code: programPageCodeInvalid}
		} else {
			sheet, err := self.importReview(ctx, archive)
			reply = self.answer(request.Id, sheet, err)
		}
	}
	return programPageEncode(reply)
}

// Answers program_export with the archive it wrote, nil unless the reply is ok: the bytes the reviewed sheet showed,
// held in memory, never past ArchiveMaxByteCount, for the page Worker to hand the browser as a Blob.
func (self *ProgramPageHost) HandleExportJson(ctx context.Context, requestJson []byte) ([]byte, []byte) {
	request, reply := self.parse(requestJson)
	if reply != nil {
		return programPageEncode(reply), nil
	}
	if request.Operation != ProgramPageOpExport {
		return programPageEncode(&programPageReply{Id: request.Id, Code: programPageCodeInvalid}), nil
	}
	output := &programPageArchiveBuffer{remaining: self.settings.CompressedMaxByteCount}
	exported, err := self.export(ctx, request, output)
	reply = self.answer(request.Id, exported, err)
	if !reply.Ok {
		return programPageEncode(reply), nil
	}
	return programPageEncode(reply), output.buffer.Bytes()
}

// An export's bytes in memory, refused past remaining.
type programPageArchiveBuffer struct {
	buffer    bytes.Buffer
	remaining int64
}

// Keeps p, or refuses it whole once it would pass the bound.
func (self *programPageArchiveBuffer) Write(p []byte) (int, error) {
	if self.remaining < int64(len(p)) {
		return 0, agentxRefusal(programPageCompressedRule)
	}
	self.remaining -= int64(len(p))
	return self.buffer.Write(p)
}

// The checked request, or the refusal that answers it.
func (self *ProgramPageHost) parse(requestJson []byte) (*programPageRequest, *programPageReply) {
	if self.settings.PageRequestMaxByteCount < len(requestJson) {
		return nil, &programPageReply{Code: programPageCodeTooLarge}
	}
	request := &programPageRequest{}
	decoder := json.NewDecoder(bytes.NewReader(requestJson))
	decoder.DisallowUnknownFields()
	fields := map[string]json.RawMessage{}
	if err := decoder.Decode(request); err != nil || decoder.More() || !self.readableId(request.Id) ||
		json.Unmarshal(requestJson, &fields) != nil {
		id := ""
		if partial := (&struct {
			Id string `json:"id"`
		}{}); json.Unmarshal(requestJson, partial) == nil && self.readableId(partial.Id) {
			id = partial.Id
		}
		return nil, &programPageReply{Id: id, Code: programPageCodeInvalid}
	}
	allowed, ok := programPageFields[request.Operation]
	if !ok {
		return nil, &programPageReply{Id: request.Id, Code: programPageCodeUnknownOperation}
	}
	for field := range fields {
		if field != "id" && field != "op" && !slices.Contains(allowed, field) {
			return nil, &programPageReply{Id: request.Id, Code: programPageCodeInvalid}
		}
	}
	if !self.open() {
		return nil, &programPageReply{Id: request.Id, Code: programPageCodeUnavailable}
	}
	return request, nil
}

// Whether a reply may repeat id: 1 to PageRequestIdMaxByteCount of the page Worker's letters.
func (self *ProgramPageHost) readableId(id string) bool {
	return len(id) <= self.settings.PageRequestIdMaxByteCount && programPageRequestIdPattern.MatchString(id)
}

// A reply's JSON, or a bare failure where it does not encode.
func programPageEncode(reply *programPageReply) []byte {
	encoded, err := json.Marshal(reply)
	if err != nil {
		encoded, _ = json.Marshal(&programPageReply{Id: reply.Id, Code: programPageCodeFailed})
	}
	return encoded
}

// The reply to an operation's outcome.
func (self *ProgramPageHost) answer(id string, view any, err error) *programPageReply {
	if err != nil {
		reply := programPageRefusal(err)
		reply.Id = id
		return reply
	}
	return &programPageReply{Id: id, Ok: true, Programs: view}
}

// The refusal err answers: the page Worker's code and, where one applies, the fixed word saying why.
func programPageRefusal(err error) *programPageReply {
	var runRefused *ProgramRunRefusedError
	var archive agentxRefusal
	var runner *programPageRunnerError
	switch {
	case errors.As(err, &runner):
		return &programPageReply{Code: programPageCodeRefused, Reason: runner.reason}
	case errors.As(err, &runRefused):
		return &programPageReply{Code: programPageCodeRefused, Reason: runRefused.Code, Refusal: &ProgramPageRunRefusal{
			Agent: runRefused.Agent, Input: runRefused.Input, DisclosureId: runRefused.DisclosureId,
			DisclosureVersion: runRefused.DisclosureVersion,
		}}
	case errors.As(err, &archive):
		code := programPageCodeRefused
		if string(archive) == programPageCompressedRule {
			code = programPageCodeTooLarge
		}
		return &programPageReply{Code: code, Reason: ProgramPageReasonAgentxRefused, Rule: string(archive)}
	}
	for _, known := range []struct {
		err    error
		code   string
		reason string
	}{
		{err: ErrProgramPageNotAuthorized, code: programPageCodeRefused, reason: ProgramPageReasonNotAuthorized},
		{err: errProgramPageSubscriptionExists, code: programPageCodeRefused, reason: ProgramPageReasonSubscriptionExists},
		{err: errProgramPageSubscriptionsFull, code: programPageCodeRefused, reason: ProgramPageReasonSubscriptionsFull},
		{err: errProgramPageSubscriptionNotFound, code: programPageCodeNotFound, reason: ProgramPageReasonSubscriptionNotFound},
		{err: errProgramPageRequest, code: programPageCodeInvalid},
		{err: ErrProgramInvalid, code: programPageCodeInvalid},
		{err: ErrProgramNotFound, code: programPageCodeNotFound},
		{err: ErrProgramTaggedSidecar, code: programPageCodeRefused, reason: "tagged_sidecar"},
		{err: ErrProgramExportReviewExpired, code: programPageCodeNotFound, reason: "export_review_expired"},
		{err: ErrProgramImportReviewExpired, code: programPageCodeNotFound, reason: "import_review_expired"},
		{err: ErrProgramPageScheduleReviewExpired, code: programPageCodeNotFound, reason: "schedule_review_expired"},
		{err: ErrProgramImportModelChoice, code: programPageCodeInvalid, reason: "import_model_choice"},
		{err: ErrProgramExportHistoryUnbuilt, code: programPageCodeUnsupported, reason: "not_built"},
		{err: ErrProgramRunNotBuilt, code: programPageCodeUnsupported, reason: "not_built"},
		{err: ErrProgramTrustChanged, code: programPageCodeRefused, reason: "trust_changed"},
		{err: ErrProgramStandingHistoryUnproved, code: programPageCodeRefused, reason: "standing_history_unproved"},
		{err: ErrProgramStandingInvalid, code: programPageCodeInvalid, reason: "standing_invalid"},
		{err: ErrProgramScheduleLimit, code: programPageCodeRefused, reason: "schedule_limit"},
		{err: errProgramPageScheduleReviewsFull, code: programPageCodeRefused, reason: "schedule_reviews_full"},
		{err: ErrProgramShareReviewExpired, code: programPageCodeNotFound, reason: "share_review_expired"},
		{err: ErrProgramShareGoalUnbuilt, code: programPageCodeUnsupported, reason: "not_built"},
		{err: ErrProgramsShareOff, code: programPageCodeRefused, reason: ProgramsShareOffCode},
		{err: ErrProgramShareNotFound, code: programPageCodeNotFound, reason: "share_not_found"},
		{err: ErrProgramShareHistoryUnproved, code: programPageCodeRefused, reason: "share_history_unproved"},
		{err: ErrProgramShareInvalid, code: programPageCodeInvalid, reason: "share_invalid"},
		{err: ErrProgramShareNoLabel, code: programPageCodeUnavailable, reason: "share_no_label"},
		{err: ErrProgramShareScope, code: programPageCodeRefused, reason: "share_scope"},
		{err: errAgentxRefused, code: programPageCodeRefused, reason: ProgramPageReasonAgentxRefused},
		{err: ErrProgramPageClosed, code: programPageCodeUnavailable},
		{err: ErrRecordVaultNotReady, code: programPageCodeUnavailable, reason: RecordVaultWaitingNotReady},
		{err: ErrRecordVaultOtherDevice, code: programPageCodeUnavailable, reason: RecordVaultWaitingOtherDevice},
		{err: ErrRecordVaultKeyWaiting, code: programPageCodeUnavailable, reason: RecordVaultWaitingKey},
		{err: ErrRecordVaultKeyNoDevice, code: programPageCodeUnavailable, reason: RecordVaultWaitingKeyNoDevice},
		{err: ErrProgramVaultUnavailable, code: programPageCodeUnavailable},
		{err: ErrMemberTeamScopeRefused, code: programPageCodeUnavailable},
		{err: ErrComputeComponentUnavailable, code: programPageCodeUnavailable},
		{err: ErrComputePolicyUnread, code: programPageCodeUnavailable},
		{err: ErrComputePolicyNotCurrent, code: programPageCodeUnavailable},
		{err: errProgramImportUnavailable, code: programPageCodeUnavailable},
		{err: context.Canceled, code: programPageCodeCancelled},
		{err: context.DeadlineExceeded, code: programPageCodeCancelled},
	} {
		if errors.Is(err, known.err) {
			return &programPageReply{Code: known.code, Reason: known.reason}
		}
	}
	if StoreUnanswered(err) {
		return &programPageReply{Code: programPageCodeUnavailable}
	}
	return &programPageReply{Code: programPageCodeFailed}
}

// A program's id as the page names it.
func programPageId(text string) (Id, error) {
	id, err := ParseId(text)
	if err != nil || id == (Id{}) {
		return Id{}, fmt.Errorf("%w: not a program's id", errProgramPageRequest)
	}
	return id, nil
}

// One checked request's operation that carries no archive.
func (self *ProgramPageHost) operate(ctx context.Context, request *programPageRequest) (any, error) {
	switch request.Operation {
	case ProgramPageOpList:
		part, err := ParseProgramListPart(request.Part)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errProgramPageRequest, err)
		}
		list, err := self.list()
		if err != nil {
			return nil, err
		}
		return list.List(ctx, &ProgramListArgs{Part: part, Search: request.Search, Status: request.Status})
	case ProgramPageOpShow:
		id, list, err := self.programAndList(request)
		if err != nil {
			return nil, err
		}
		return list.Show(ctx, id)
	case ProgramPageOpRun:
		id, err := programPageId(request.Program)
		if err != nil {
			return nil, err
		}
		if self.args.Run == nil {
			return nil, ErrProgramVaultUnavailable
		}
		run, err := self.args.Run()
		if err != nil {
			return nil, err
		}
		inputs := request.Inputs
		if inputs == nil {
			inputs = map[string]string{}
		}
		// in the page's own Harness, never an enclave: running there is PROG-M14-01's, and needs a daemon
		return run.Start(ctx, &ProgramRunArgs{Program: id, Inputs: inputs, Confirmed: true})
	case ProgramPageOpStop:
		id, list, err := self.programAndList(request)
		if err != nil {
			return nil, err
		}
		return list.Stop(ctx, id, true)
	case ProgramPageOpKeep:
		id, list, err := self.programAndList(request)
		if err != nil {
			return nil, err
		}
		version, err := programPageId(request.Version)
		if err != nil {
			return nil, err
		}
		return list.Keep(ctx, id, version, request.Models, true)
	case ProgramPageOpFavorite:
		if request.Favorite == nil {
			return nil, fmt.Errorf("%w: favorite is required", errProgramPageRequest)
		}
		id, list, err := self.programAndList(request)
		if err != nil {
			return nil, err
		}
		if _, err := list.Favorite(ctx, id, *request.Favorite, true); err != nil {
			return nil, err
		}
		return nil, nil
	case ProgramPageOpExportReview:
		id, err := programPageId(request.Program)
		if err != nil {
			return nil, err
		}
		exporter, err := self.exporter()
		if err != nil {
			return nil, err
		}
		return exporter.Review(ctx, &ProgramExportArgs{ProgramId: id, History: request.History}, true)
	case ProgramPageOpImport:
		if request.Review == "" {
			return nil, fmt.Errorf("%w: review is required", errProgramPageRequest)
		}
		importer, err := self.importer()
		if err != nil {
			return nil, err
		}
		return importer.Import(ctx, request.Review, &ProgramImportChoices{Models: request.Models}, true)
	case ProgramPageOpTrustReview:
		id, list, err := self.programAndList(request)
		if err != nil {
			return nil, err
		}
		return list.TrustReview(ctx, id)
	case ProgramPageOpTrust:
		id, list, err := self.programAndList(request)
		if err != nil {
			return nil, err
		}
		var read *Id
		if request.Version != "" {
			version, err := programPageId(request.Version)
			if err != nil {
				return nil, err
			}
			read = &version
		}
		return list.Trust(ctx, id, read, true)
	case ProgramPageOpInstructions:
		id, list, err := self.programAndList(request)
		if err != nil {
			return nil, err
		}
		version, err := programPageId(request.Version)
		if err != nil || request.Instructions == nil {
			return nil, errProgramPageRequest
		}
		return list.SetInstructions(ctx, id, &ProgramInstructionsChange{Version: version, Agent: request.Agent, Instructions: *request.Instructions}, true)
	case ProgramPageOpScheduleReview:
		return self.scheduleReview(ctx, request)
	case ProgramPageOpSchedule:
		return self.schedule(ctx, request.Review)
	case ProgramPageOpShareReview:
		id, err := programPageId(request.Program)
		if err != nil {
			return nil, err
		}
		shares, err := self.sharer()
		if err != nil {
			return nil, err
		}
		// never ur daemon's review: the sheet's servers are the devices known to run one, never this page
		return shares.Review(ctx, &ProgramShareArgs{ProgramId: id, Goal: request.Goal, History: request.History, Audience: request.Audience}, true)
	case ProgramPageOpShare:
		if request.Review == "" {
			return nil, fmt.Errorf("%w: review is required", errProgramPageRequest)
		}
		shares, err := self.sharer()
		if err != nil {
			return nil, err
		}
		return shares.Share(ctx, request.Review, true)
	case ProgramPageOpUnshare:
		if request.Share == "" {
			return nil, fmt.Errorf("%w: share is required", errProgramPageRequest)
		}
		shares, err := self.sharer()
		if err != nil {
			return nil, err
		}
		return shares.Unshare(ctx, request.Share, true)
	case ProgramPageOpUnshareAll:
		id, err := programPageId(request.Program)
		if err != nil {
			return nil, err
		}
		shares, err := self.sharer()
		if err != nil {
			return nil, err
		}
		return shares.UnshareAll(ctx, id, true)
	case ProgramPageOpShareNarrow:
		if request.Share == "" {
			return nil, fmt.Errorf("%w: share is required", errProgramPageRequest)
		}
		shares, err := self.sharer()
		if err != nil {
			return nil, err
		}
		return shares.Narrow(ctx, request.Share, true)
	case ProgramPageOpStatus:
		return self.status(ctx, request)
	case ProgramPageOpSubscribe:
		return self.subscribe(request)
	case ProgramPageOpUnsubscribe:
		return nil, self.unsubscribe(request.Subscription)
	case ProgramPageOpFeatured:
		return self.featured(ctx, request.Category)
	}
	return nil, errProgramPageRequest
}

// The sharer, unavailable where the page has none.
func (self *ProgramPageHost) sharer() (ProgramPageSharer, error) {
	if self.args.Shares == nil {
		return nil, ErrProgramVaultUnavailable
	}
	return self.args.Shares()
}

// The program list, unavailable where the page has none.
func (self *ProgramPageHost) list() (*ProgramList, error) {
	if self.args.List == nil {
		return nil, ErrProgramVaultUnavailable
	}
	return self.args.List()
}

// The request's program id and the list to act on it in.
func (self *ProgramPageHost) programAndList(request *programPageRequest) (Id, *ProgramList, error) {
	id, err := programPageId(request.Program)
	if err != nil {
		return Id{}, nil, err
	}
	list, err := self.list()
	if err != nil {
		return Id{}, nil, err
	}
	return id, list, nil
}

// The exporter, unavailable where the page has none.
func (self *ProgramPageHost) exporter() (ProgramPageExporter, error) {
	if self.args.Export == nil {
		return nil, ErrProgramVaultUnavailable
	}
	return self.args.Export()
}

// The importer, unavailable where the page has none.
func (self *ProgramPageHost) importer() (ProgramPageImporter, error) {
	if self.args.Import == nil {
		return nil, ErrProgramVaultUnavailable
	}
	return self.args.Import()
}

// program_export: the reviewed sheet's archive, written to output.
func (self *ProgramPageHost) export(ctx context.Context, request *programPageRequest, output io.Writer) (*ProgramPageExported, error) {
	if request.Review == "" {
		return nil, fmt.Errorf("%w: review is required", errProgramPageRequest)
	}
	exporter, err := self.exporter()
	if err != nil {
		return nil, err
	}
	result, err := exporter.Export(ctx, request.Review, output, true)
	if err != nil {
		return nil, err
	}
	return &ProgramPageExported{Result: result}, nil
}

// program_import_review: archive, never read past the bound and one byte, through the importer's reader checks.
func (self *ProgramPageHost) importReview(ctx context.Context, archive io.Reader) (*ProgramImportReview, error) {
	importer, err := self.importer()
	if err != nil {
		return nil, err
	}
	return importer.Review(ctx, io.LimitReader(archive, self.settings.CompressedMaxByteCount+1), true)
}

// Map the shared page and app choices to the standing review. Neither
// caller can supply an earlier approval or the identity of the approver.
func (self *ProgramPageScheduleRequest) standingRequest(programId Id) (*ProgramStandingRequest, error) {
	runnerId, err := ParseId(self.Runner)
	if err != nil || runnerId == (Id{}) {
		return nil, fmt.Errorf("%w: not a runner's id", errProgramPageRequest)
	}
	standing := &ProgramStandingRequest{ProgramId: programId, CheapestBy: self.CheapestBy, Trigger: self.Trigger, Zone: self.Zone,
		RunnerSidecarId: runnerId, RunnerName: self.RunnerName, Tools: self.Tools,
		RunBudgetNanoUsd: self.RunBudgetNanoUsd, MonthBudgetNanoUsd: self.MonthBudgetNanoUsd}
	if self.ScheduleId != "" {
		if standing.ScheduleId, err = programPageId(self.ScheduleId); err != nil {
			return nil, err
		}
	}
	if self.CatchUpMinutes != nil {
		catchUp := time.Duration(*self.CatchUpMinutes) * time.Minute
		standing.CatchUp = &catchUp
	}
	if self.PauseLimitMinutes != nil {
		pauseLimit := time.Duration(*self.PauseLimitMinutes) * time.Minute
		standing.PauseLimit = &pauseLimit
	}
	if self.Scope != nil {
		standing.Scope = *self.Scope
	}
	return standing, nil
}

// program_schedule_review: the leg's runner refusals first, then the standing review, held here by a random id.
func (self *ProgramPageHost) scheduleReview(ctx context.Context, request *programPageRequest) (*ProgramPageScheduleReview, error) {
	picked := request.Schedule
	if picked != nil && picked.CheapestBy {
		return nil, errProgramPageRequest
	}
	if picked == nil {
		return nil, fmt.Errorf("%w: schedule is required", errProgramPageRequest)
	}
	programId, err := programPageId(request.Program)
	if err != nil {
		return nil, err
	}
	standing, err := picked.standingRequest(programId)
	if err != nil {
		return nil, err
	}
	runnerId := standing.RunnerSidecarId
	if self.args.Devices == nil || self.args.ScheduleReview == nil {
		return nil, ErrProgramVaultUnavailable
	}
	devices, err := self.args.Devices()
	if err != nil {
		return nil, err
	}
	if refusal := programPageRunnerRefusal(devices, runnerId); refusal != nil {
		return nil, refusal
	}
	review, err := self.args.ScheduleReview(ctx, standing)
	if err != nil {
		return nil, err
	}
	reviewId := rand.Text()
	testHookSecret("program.page.schedule.review", []byte(reviewId))
	expires := self.args.Now().Add(self.settings.ReviewTtl)
	if err := self.holdSchedule(reviewId, &programPageScheduleHeld{review: review, expires: expires}); err != nil {
		return nil, err
	}
	runners, candidates := programPageRunners(devices)
	return &ProgramPageScheduleReview{ReviewId: reviewId, Expires: expires, Approval: review.Approval, Runners: runners,
		Candidates: candidates}, nil
}

// A leg refusal of a runner, as the page's reply names it.
type programPageRunnerError struct {
	reason string
}

// The leg's word.
func (self *programPageRunnerError) Error() string {
	return self.reason
}

// Why runnerId may not run the member's schedule from the page's view, nil where it may as far as the page can tell:
// ur.io's page, this Worker or another browser's read-only one, runs none; any other runner must be a device that may
// read the member's programs in the current store, as if it ran `ur daemon`, which the runner itself confirms when it
// arms the schedule.
func programPageRunnerRefusal(devices *ProgramPageDevices, runnerId Id) error {
	if devices == nil || devices.Devices == nil {
		return ErrProgramVaultUnavailable
	}
	for _, row := range devices.Devices.Rows {
		sidecarId, err := IdFromBytes(row.GetSidecarId())
		if err != nil || sidecarId != runnerId {
			continue
		}
		if row.GetCapabilities()&uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY) != 0 {
			return &programPageRunnerError{reason: ProgramPageReasonPageRunsNoSchedule}
		}
	}
	if runnerId == devices.SidecarId {
		return &programPageRunnerError{reason: ProgramPageReasonPageRunsNoSchedule}
	}
	view := *devices.Devices
	view.Daemon = func(sidecarId Id) bool { return sidecarId == runnerId && sidecarId != devices.SidecarId }
	if ProgramCommunityMayRun(&view, runnerId) != nil {
		return &programPageRunnerError{reason: ProgramPageReasonRunnerNotReader}
	}
	return nil
}

// The sheet's runners, the member's enclaves, and its candidates, the member's other readers were they to run
// `ur daemon`; never this page.
func programPageRunners(devices *ProgramPageDevices) ([]ProgramPageRunner, []ProgramPageRunner) {
	runners, candidates := []ProgramPageRunner{}, []ProgramPageRunner{}
	view := *devices.Devices
	view.Daemon = func(sidecarId Id) bool { return sidecarId != devices.SidecarId }
	for _, reader := range ProgramCommunityReaders(&view) {
		if reader.SidecarId == devices.SidecarId {
			continue
		}
		runner := ProgramPageRunner{SidecarId: reader.SidecarId, Enclave: reader.Kind == ProgramCommunityReaderEnclave}
		if runner.Enclave {
			runners = append(runners, runner)
		} else {
			candidates = append(candidates, runner)
		}
	}
	return runners, candidates
}

// Holds a schedule review for its filing, after forgetting the expired; refused past PageScheduleReviewMaxCount.
func (self *ProgramPageHost) holdSchedule(reviewId string, held *programPageScheduleHeld) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return ErrProgramPageClosed
	}
	now := self.args.Now()
	for id, other := range self.schedules {
		if !now.Before(other.expires) {
			delete(self.schedules, id)
		}
	}
	if self.settings.PageScheduleReviewMaxCount <= len(self.schedules) {
		return errProgramPageScheduleReviewsFull
	}
	testHookBarrier("program.page.schedule.held.before", "")
	self.schedules[reviewId] = held
	testHookBarrier("program.page.schedule.held.after", "")
	return nil
}

// The held review of reviewId, still held; ErrProgramPageScheduleReviewExpired where none is.
func (self *ProgramPageHost) heldSchedule(reviewId string) (*programPageScheduleHeld, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return nil, ErrProgramPageClosed
	}
	held := self.schedules[reviewId]
	if held == nil || !self.args.Now().Before(held.expires) {
		delete(self.schedules, reviewId)
		return nil, ErrProgramPageScheduleReviewExpired
	}
	return held, nil
}

// Spends reviewId's review.
func (self *ProgramPageHost) spendSchedule(reviewId string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	testHookBarrier("program.page.schedule.spend.before", "")
	delete(self.schedules, reviewId)
	testHookBarrier("program.page.schedule.spend.after", "")
}

// program_schedule: files the held review's kind 29, the person's act. Pending keeps the review held for the retry that
// finds the approval; any other outcome spends it.
func (self *ProgramPageHost) schedule(ctx context.Context, reviewId string) (*ProgramPageScheduleFiled, error) {
	if reviewId == "" {
		return nil, fmt.Errorf("%w: review is required", errProgramPageRequest)
	}
	if self.args.ScheduleFile == nil {
		return nil, ErrProgramVaultUnavailable
	}
	held, err := self.heldSchedule(reviewId)
	if err != nil {
		return nil, err
	}
	filed, err := self.args.ScheduleFile(ctx, held.review)
	var pending *ApprovalPendingError
	if errors.As(err, &pending) {
		approvalId := pending.ApprovalId
		return &ProgramPageScheduleFiled{State: ProgramPageStatePending, ApprovalId: &approvalId}, nil
	}
	self.spendSchedule(reviewId)
	if err != nil {
		return nil, err
	}
	return &ProgramPageScheduleFiled{State: ProgramPageStateFiled, ScheduleId: &filed.ScheduleId,
		ScheduleEntryId: &filed.ScheduleEntryId}, nil
}

// One status subscription of the page's.
type programPageSubscription struct {
	// the id the page named it by
	id string
	// the program it follows, nil for every program
	program *Id
	cancel  context.CancelFunc
}

// program_subscribe's answer.
type ProgramPageSubscribed struct {
	Subscription string `json:"subscription"`
}

// What a status subscription posts to the page through the frame's port.
type ProgramPageStatusMessage struct {
	// ProgramPageStatusMessageKind.
	Kind         string `json:"kind"`
	Subscription string `json:"subscription"`
	// One program's status object as it stands; absent on the subscription's last message.
	Status *ProgramStatus `json:"status,omitempty"`
	// The subscription's last message: it was retired, the page Worker's code and the leg's word saying why.
	Ended  bool   `json:"ended,omitempty"`
	Code   string `json:"code,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// Nil where the page stands authorized for its own programs' status, ErrProgramPageNotAuthorized otherwise (see the
// file header). Whatever the check answered stays here, since its text could name a value.
func (self *ProgramPageHost) authorized() error {
	if self.args.Authorized == nil || self.args.Authorized() != nil {
		return ErrProgramPageNotAuthorized
	}
	return nil
}

// program_status: the program's status, or every program's, read between two of the page's authorizations.
func (self *ProgramPageHost) status(ctx context.Context, request *programPageRequest) (any, error) {
	var program *Id
	if request.Program != "" {
		id, err := programPageId(request.Program)
		if err != nil {
			return nil, err
		}
		program = &id
	}
	if err := self.authorized(); err != nil {
		return nil, err
	}
	list, err := self.list()
	if err != nil {
		return nil, err
	}
	var view any
	if program != nil {
		status, err := list.Status(ctx, *program)
		if err != nil {
			return nil, err
		}
		view = status
	} else {
		statuses, err := list.Statuses(ctx)
		if err != nil {
			return nil, err
		}
		view = statuses
	}
	if err := self.authorized(); err != nil {
		return nil, err
	}
	return view, nil
}

// The statuses a subscription follows: its program's, or every program's.
func (self *ProgramPageHost) statusesOf(ctx context.Context, program *Id) ([]*ProgramStatus, error) {
	list, err := self.list()
	if err != nil {
		return nil, err
	}
	if program != nil {
		status, err := list.Status(ctx, *program)
		if err != nil {
			return nil, err
		}
		return []*ProgramStatus{status}, nil
	}
	view, err := list.Statuses(ctx)
	if err != nil {
		return nil, err
	}
	return view.Programs, nil
}

// program_subscribe: holds the subscription under the page's id for it, then follows its statuses on a goroutine of its
// own, woken by the feed, until it is unsubscribed or retired or the page host closes.
func (self *ProgramPageHost) subscribe(request *programPageRequest) (*ProgramPageSubscribed, error) {
	if !self.readableId(request.Subscription) {
		return nil, fmt.Errorf("%w: name the subscription", errProgramPageRequest)
	}
	var program *Id
	if request.Program != "" {
		id, err := programPageId(request.Program)
		if err != nil {
			return nil, err
		}
		program = &id
	}
	if err := self.authorized(); err != nil {
		return nil, err
	}
	if self.args.Port == nil || self.args.List == nil || self.settings.PageStatusMinInterval <= 0 ||
		self.settings.PageStatusCheckInterval <= 0 {
		return nil, ErrProgramVaultUnavailable
	}
	ctx, cancel := context.WithCancel(context.Background())
	subscription := &programPageSubscription{id: request.Subscription, program: program, cancel: cancel}
	if err := self.holdSubscription(subscription); err != nil {
		cancel()
		return nil, err
	}
	wake := make(chan struct{}, 1)
	stopFeed := func() {}
	if self.args.Watch != nil {
		// a feed that cannot be opened leaves the timed reads
		if stop, err := self.args.Watch(func() {
			select {
			case wake <- struct{}{}:
			default:
			}
		}); err == nil {
			stopFeed = stop
		}
	}
	go func() {
		defer stopFeed()
		self.follow(ctx, subscription, wake)
	}()
	return &ProgramPageSubscribed{Subscription: subscription.id}, nil
}

// Holds subscription; refused where the page host closed, another of the page's has its id, or the page holds
// PageSubscriptionMaxCount.
func (self *ProgramPageHost) holdSubscription(subscription *programPageSubscription) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return ErrProgramPageClosed
	}
	if _, ok := self.subscriptions[subscription.id]; ok {
		return errProgramPageSubscriptionExists
	}
	if self.settings.PageSubscriptionMaxCount <= len(self.subscriptions) {
		return errProgramPageSubscriptionsFull
	}
	testHookBarrier("program.page.subscription.held.before", "")
	self.subscriptions[subscription.id] = subscription
	testHookBarrier("program.page.subscription.held.after", "")
	return nil
}

// program_unsubscribe: ends the page's subscription of that id. It needs no authorization, since it only stops.
func (self *ProgramPageHost) unsubscribe(subscriptionId string) error {
	if !self.readableId(subscriptionId) {
		return fmt.Errorf("%w: name the subscription", errProgramPageRequest)
	}
	subscription, err := func() (*programPageSubscription, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		subscription := self.subscriptions[subscriptionId]
		if subscription == nil {
			return nil, errProgramPageSubscriptionNotFound
		}
		testHookBarrier("program.page.subscription.drop.before", "")
		delete(self.subscriptions, subscriptionId)
		testHookBarrier("program.page.subscription.drop.after", "")
		return subscription, nil
	}()
	if err != nil {
		return err
	}
	subscription.cancel()
	return nil
}

// Reads the statuses at each wake and each PageStatusCheckInterval, no sooner than PageStatusMinInterval after the last
// read, and posts each that differs from what it last posted of that program; a failed read posts nothing. The page's
// authorization is checked before each read and under the post's lock, and its loss retires the subscription.
func (self *ProgramPageHost) follow(ctx context.Context, subscription *programPageSubscription, wake <-chan struct{}) {
	told := map[Id]string{}
	for {
		readAt := self.args.Now()
		if self.authorized() != nil {
			self.retire(subscription)
			return
		}
		if statuses, err := self.statusesOf(ctx, subscription.program); err == nil {
			for _, status := range statuses {
				if status == nil {
					continue
				}
				message, key, err := programPageStatusChange(subscription.id, status)
				if err != nil || told[status.Program] == key {
					continue
				}
				switch self.postStatus(subscription, message) {
				case programPagePostUnauthorized:
					self.retire(subscription)
					return
				case programPagePostEnded:
					return
				}
				told[status.Program] = key
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-wake:
		case <-self.args.After(self.settings.PageStatusCheckInterval):
		}
		// a wake within PageStatusMinInterval of the last read waits out the rest, so its changes coalesce
		if rest := self.settings.PageStatusMinInterval - self.args.Now().Sub(readAt); 0 < rest {
			select {
			case <-ctx.Done():
				return
			case <-self.args.After(rest):
			}
		}
	}
}

// What a status post came to.
type programPagePost int

const (
	// The message was posted.
	programPagePosted programPagePost = iota
	// The subscription ended or the page host closed: nothing was posted.
	programPagePostEnded
	// The page lost its authorization: nothing was posted.
	programPagePostUnauthorized
)

// Posts message for subscription while it is held, the page host is open and the page is authorized, all checked under
// the lock Close and unsubscribe take, so nothing is posted once they return.
func (self *ProgramPageHost) postStatus(subscription *programPageSubscription, message []byte) programPagePost {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || self.subscriptions[subscription.id] != subscription {
		return programPagePostEnded
	}
	if self.authorized() != nil {
		return programPagePostUnauthorized
	}
	self.args.Port.Post(message)
	return programPagePosted
}

// Ends subscription for the page's lost authorization, posting its last message where it was still held and the page
// host is open.
func (self *ProgramPageHost) retire(subscription *programPageSubscription) {
	defer subscription.cancel()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || self.subscriptions[subscription.id] != subscription {
		return
	}
	testHookBarrier("program.page.subscription.drop.before", "")
	delete(self.subscriptions, subscription.id)
	testHookBarrier("program.page.subscription.drop.after", "")
	message, err := json.Marshal(&ProgramPageStatusMessage{Kind: ProgramPageStatusMessageKind, Subscription: subscription.id,
		Ended: true, Code: programPageCodeRefused, Reason: ProgramPageReasonNotAuthorized})
	if err == nil {
		self.args.Port.Post(message)
	}
}

// A status's message for subscriptionId, and the status's JSON without a working run's last active, which moves with
// every read while it works and so is no change (the sdk's Subscribe's rule).
func programPageStatusChange(subscriptionId string, status *ProgramStatus) ([]byte, string, error) {
	message, err := json.Marshal(&ProgramPageStatusMessage{Kind: ProgramPageStatusMessageKind, Subscription: subscriptionId,
		Status: status})
	if err != nil {
		return nil, "", err
	}
	keyed := *status
	if keyed.Busy == AgentStateWorking {
		keyed.LastActive = nil
	}
	key, err := json.Marshal(&keyed)
	if err != nil {
		return nil, "", err
	}
	return message, string(key), nil
}

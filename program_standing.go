//go:build !ios_extension && !sidecar_http

// The standing approval of a program's schedule (PROG-M13-12; DESIGN-COMPUTE §29.10; QD-1511, QD-1514, QD-1520,
// QD-1641, QD-1675). Kind 29 is filed through Sidecar.Authorize from the person's device as their own act, with no
// run or agent, and approved on an approval-capable device as any O call is (DESIGN §16.6); the classifier decides
// only kinds 23 to 27, never 28 or 29. Its body is the scope the person reviewed, ProgramStandingApproval
// (approval_compute_device_action_render.go), which Review builds from the program's current version and the
// person's choices:
//
//	built     the program's id, name and manifest hash and the version reviewed; the trigger, zone and runner; the
//	          catch-up window and pause limit within ProgramSettings' ranges; each agent with its model, the model's
//	          label and, for a none-labeled provider, the disclosure the newest verified policy carries for it, by id
//	          and version, which the approval acknowledges for these runs alone; the tools; the outward scope, its
//	          domains and hosts in punycode; and the budgets, capped at the person's ceilings
//	history   an approval covers the version reviewed and the versions after it that change only what QD-1514's
//	          manifest leaves out (a rename, a star, trust), so it is bound to the program's history, not to the
//	          reviewed bytes alone. Review refuses a version that already has a successor. Check, at a run's start,
//	          proceeds only where every successor of the reviewed version is proved and keeps its manifest hash and
//	          the program's current version is one of them: a successor that changed the manifest voids the approval
//	          though a later version reverts it, and an erased or unverifiable successor, or an erased or unproved
//	          entry whose place in the history cannot be told, leaves the history unproved, which pauses the run
//	          whatever the current hash is (the owner's erasure policy of 2026-12-04 keeps such versions unavailable);
//	          a branch off an earlier version leaves it proved
//	effect    the schedule's kind-59 version naming the approval's id and its manifest hash, its header's action_id
//	          the use's, written to the member's own vault and never spooled. The effect key is ApprovalEffectKey of
//	          the approval's id and that action id, so Lookup, from the spend's approval id and the stored action,
//	          finds the version by its header's action_id, in the vault, erased since or not, and in the writer's
//	          journal, and a retry after a crash writes no second one. The effect checks the history first and writes
//	          nothing, not_done, where the approval no longer covers the program. New versions must also fit
//	          the member's active schedule limit in a complete local catalog (program_schedule.go)
//	changes   a changed manifest pauses the next run at its start (ProgramStandingChanged), and Rereview builds the
//	          new kind 29 naming the new hash; widening a schedule is a new kind 29 whose lines say what widens
//	          (ProgramStandingWidens), and narrowing it needs none: a version with narrower windows in kind 59's own
//	          fields, or narrower tools, scope or budgets in its narrowed_scope_json (QD-1790,
//	          program_standing_narrow.go), which the run's start refuses where it widens anything
//	support   the support log (DESIGN-COMPUTE §28.7) takes the programs component's standing codes, each naming the
//	          approval's request by token alone: a kind 29 waiting for a person, the schedule's version written or
//	          found again, the effect held, a run's start that does not proceed, a failed vault read, and a Lookup
//	          that cannot tell
//
// The schedule store, its triggers and the scheduler (PROG-M13-11) call Review, File and Check; the scheduled run's
// start, channel 5's spend and the pause limit (PROG-M13-13) read the scope a version runs under, Check's Scope or
// Scope's answer, through its Covers methods. Until they land nothing runs a schedule, and a channel-5 decision is
// refused at the spend.
//
// Safe for concurrent use. On the compute legs, as the program store is.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// The program's history since the version a standing approval names cannot be proved, as the file header says:
	// nothing is filed or written on it.
	ErrProgramStandingHistoryUnproved = errors.New("the program's history since its standing approval cannot be proved")
	// A standing approval the daemon cannot build or read: a choice outside its range, a model whose label does not
	// read, an untrusted program, or a kind-29 action that is not one this daemon built.
	ErrProgramStandingInvalid = errors.New("program standing approval invalid")
)

// The standing approvals' settings (QD-702). The component reads its Sidecar's program, budget and inference settings
// beside these, and DefaultProgramActionSettings for the bodies' bounds.
type ProgramStandingSettings struct {
	// How long the effect waits for its kind-59 version to land before it answers: 30 seconds. Past it the version
	// stays in the writer's journal, signed, for its pump to push, and Lookup finds it either way. Non-positive waits
	// not at all.
	LandTimeout time.Duration
}

// The defaults, the only place one is set.
func DefaultProgramStandingSettings() *ProgramStandingSettings {
	return &ProgramStandingSettings{
		LandTimeout: 30 * time.Second,
	}
}

// What a standing approval names of an agent's model on this device: its label, and for a none-labeled provider the
// disclosure the newest verified policy carries for it, by id and version.
type ProgramStandingModel struct {
	Label             ComputeLabel
	DisclosureId      string
	DisclosureVersion uint32
}

// Reads an agent's model for a standing approval; an error refuses the approval, the closed direction.
type ProgramStandingModels interface {
	StandingModel(model string) (*ProgramStandingModel, error)
}

// A Sidecar's models: the model name's provider (InferParseModelName), the label its inference:<provider>
// disclosure carries in the newest verified policy, and that disclosure's id and version where the label is none.
type programStandingRegistryModels struct {
	registry func() (*ComputeDisclosureRegistry, error)
	infer    *InferSettings
}

// The label and disclosure of model's provider, as the newest verified policy carries them.
func (self *programStandingRegistryModels) StandingModel(model string) (*ProgramStandingModel, error) {
	name, err := InferParseModelName(model, self.infer)
	if err != nil {
		return nil, err
	}
	if name.Provider == computeLocalProvider {
		// the device's own engine sends nothing to a provider, so its label comes from no policy (§2.8, §6.6): a
		// device that holds none yet, offline or new, still schedules a program on its local model
		return &ProgramStandingModel{Label: ComputeLabelLocal}, nil
	}
	registry, err := self.registry()
	if err != nil {
		return nil, err
	}
	id := inferDisclosurePrefix + name.Provider
	if ProgramPlanModel(model) {
		id = PlanDisclosureId(name.Provider)
		if programKeyModel(model) {
			id = providerKeyDisclosureIdOfSlug(name.Provider)
		}
	}
	disclosure, err := registry.Disclosure(id)
	if err != nil {
		return nil, err
	}
	if ProgramPlanModel(model) {
		return &ProgramStandingModel{Label: ComputeLabelNone, DisclosureId: id, DisclosureVersion: disclosure.Version()}, nil
	}
	if disclosure.Label == "" {
		return nil, fmt.Errorf("%w: the policy names no label for the model's provider", ErrProgramStandingInvalid)
	}
	standing := &ProgramStandingModel{Label: disclosure.Label}
	if disclosure.Label == ComputeLabelNone {
		standing.DisclosureId = id
		standing.DisclosureVersion = disclosure.Version()
	}
	return standing, nil
}

// The most a standing approval's budgets may be, in nano-USD (§16.4).
type ProgramStandingCeilings struct {
	RunNanoUsd   uint64
	MonthNanoUsd uint64
}

// The person's ceilings for a program of agentCount agents (§16.4's defaults): a month at most each agent's month
// budget times the agents; a run at most each agent's day budget times the agents and the device's ceiling across all
// its agents, since a run spends within one UTC day's budgets, and never more than the month. A policy's budget rows,
// which may lower or raise these for their subjects, are the broker's and the router's to hold every call to.
func ProgramStandingCeilingsFor(budgets *BudgetSettings, agentCount int) *ProgramStandingCeilings {
	if budgets == nil {
		budgets = DefaultBudgetSettings()
	}
	agents := uint64(max(agentCount, 0))
	month := agents * budgets.AgentMonthNanoUsd
	run := min(budgets.DeviceCeilingDayNanoUsd, agents*budgets.AgentDayNanoUsd, month)
	return &ProgramStandingCeilings{RunNanoUsd: run, MonthNanoUsd: month}
}

// What the person picked on the schedule sheet (§29.10), which Review completes from the program's current version.
type ProgramStandingRequest struct {
	// Only for a personally approved, proven scheduling discount.
	CheapestBy bool
	ProgramId  Id
	// The schedule the approval is for; zero for a new one.
	ScheduleId Id
	// With no ScheduleId: the program had a schedule, which its person turned off (build).
	turnsOn bool
	Trigger string
	// An IANA zone, as the person picked it.
	Zone            string
	RunnerSidecarId Id
	RunnerName      string
	// Nil takes ProgramSettings' defaults; each in whole minutes within its range.
	CatchUp    *time.Duration
	PauseLimit *time.Duration
	// The tools the agents may use, the outward scope, in any order and form: Review sorts them and writes domains
	// and hosts in punycode.
	Tools []string
	Scope ProgramStandingScope
	// Each capped at the ceilings (ProgramStandingCeilingsFor).
	RunBudgetNanoUsd   uint64
	MonthBudgetNanoUsd uint64
	// The approval this one replaces, which a widening is measured against; nil for a first approval.
	Previous *ProgramStandingApproval
}

// A standing approval built for the person's review, and the action File files. Never changed once built.
type ProgramStandingReview struct {
	timing programTimingProof
	// A retry may spend only the request previously returned as pending.
	pending Id
	// Filed by the device itself once the approval came, so over no schedule the person took back meanwhile (§41.7).
	unattended bool
	// Eligible for a confirmed narrowing against a verified active head.
	previous *ProgramStandingApproval
	// For a held app review, refuse a changed predecessor even at the
	// last writer check. Unheld callers have no such precondition.
	selection *programScheduleSelection
	// Set only on a checked personal change for this predecessor.
	draftChange *programTemplateDraftChange
	Approval    *ProgramStandingApproval
	Action      *StoredCanonicalAction
	// The program version the approval names.
	Version *ProgramVersion
}

// What File came to: the schedule's kind-59 version the approval's effect wrote, or found already written.
type ProgramStandingFiled struct {
	ScheduleId      Id
	ScheduleEntryId Id
}

// What a run's start decides (§29.10).
type ProgramStandingVerdict int

const (
	// Run Version.
	ProgramStandingProceed ProgramStandingVerdict = 1
	// The program changed since its approval: a due time ends with nothing run, and the schedule is paused until the
	// person approves a kind 29 naming the current manifest (runClaimed).
	ProgramStandingChanged ProgramStandingVerdict = 2
	// The program's history since its approval cannot be proved: the run pauses at its start.
	ProgramStandingUnproved ProgramStandingVerdict = 3
	// The schedule's version is not what the approval covers: paused or off, another approval, another manifest
	// hash, another trigger, zone or runner, a wider window, a narrowed scope that does not read or widens anything,
	// or the program no longer trusted. Nothing runs.
	ProgramStandingNotCovered ProgramStandingVerdict = 4
)

// A run start's verdict.
type ProgramStandingStart struct {
	Verdict ProgramStandingVerdict
	// For Proceed, the version to run, the reviewed one or a successor that keeps its manifest; for Changed, the
	// program's current version, which a new approval names. Nil otherwise.
	Version *ProgramVersion
	// Why it does not proceed, in the daemon's words; empty for Proceed.
	Reason string
	// For Proceed from Check, the scope the run holds to, as ProgramStandingEffective answers it: the approval's, with
	// the version's windows and its narrowed tools, scope and budgets where it has them. Nil otherwise.
	Scope *ProgramStandingApproval
	// for Unproved, the history isn't whole on this device yet: more of it may say otherwise
	partial bool
}

// refusal with why this start does not proceed, for the runner's own report.
func (self *ProgramStandingStart) refused(refusal error) error {
	if self.Reason == "" {
		return refusal
	}
	return fmt.Errorf("%w: %s", refusal, self.Reason)
}

// What a ProgramStanding runs on, which newSidecarProgramStanding fills from its Sidecar and a test from fakes.
type ProgramStandingArgs struct {
	// The member's record, whose vault holds the program and its schedules, read at each use.
	Record func() (*SidecarRecord, error)
	// The gate: Sidecar.Authorize.
	Authorize func(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error
	Models    ProgramStandingModels
	// The process's support log (SidecarSettings.SupportLog), which takes the component's codes; nil writes nothing.
	SupportLog SupportLogWriter
	// Nil takes each one's defaults.
	Settings *ProgramStandingSettings
	Program  *ProgramSettings
	Actions  *ProgramActionSettings
	Budgets  *BudgetSettings
}

// The standing approvals of this device's schedules, as the file header says.
type ProgramStanding struct {
	// Nil until compatible readers and a real seller contract exist.
	timing           programTimingSource
	changes          programScheduleChanges
	notices          CallbackList[func()]
	schedules        *ProgramSchedules
	reviewers        programReviewers
	record           func() (*SidecarRecord, error)
	authorize        func(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error
	models           ProgramStandingModels
	templateReviewer func(context.Context, string) (*HarnessReviewerPreview, error)
	// Makes the person's agents repo where there is none, nil off a Sidecar. See openAgentsRepo.
	agentsRepo func(ctx context.Context) error
	// SupportLogOrNone's, never nil
	supportLog SupportLogWriter
	settings   ProgramStandingSettings
	program    ProgramSettings
	actions    ProgramActionSettings
	budgets    BudgetSettings
	// ProgramStore's
	saver *Sidecar
	// kind 29's Lookup's registration on its Sidecar, nil for none
	unregister func()
	// The product's own template provider, nil where a guest or a test brings its own host.
	templates *programTemplateNative
	// Files each template this device asked for once it is approved, nil off a Sidecar.
	filings *programTemplateFilings
	// The claims of this device's that a run stands behind (program_schedule_settle.go).
	runs programScheduleRuns
}

// A ProgramStanding over args, refusing args missing what every use needs.
func NewProgramStanding(args *ProgramStandingArgs) (*ProgramStanding, error) {
	if args == nil || args.Record == nil || args.Authorize == nil || args.Models == nil {
		return nil, fmt.Errorf("%w: a standing approval needs a record, a gate and the models", errInvalidSettings)
	}
	standing := &ProgramStanding{
		record:     args.Record,
		authorize:  args.Authorize,
		models:     args.Models,
		supportLog: SupportLogOrNone(args.SupportLog),
		settings:   *DefaultProgramStandingSettings(),
		program:    *DefaultProgramSettings(),
		actions:    *DefaultProgramActionSettings(),
		budgets:    *DefaultBudgetSettings(),
	}
	if args.Settings != nil {
		standing.settings = *args.Settings
	}
	if args.Program != nil {
		standing.program = *args.Program
	}
	if args.Actions != nil {
		standing.actions = *args.Actions
	}
	if args.Budgets != nil {
		standing.budgets = *args.Budgets
	}
	return standing, nil
}

// The component every Sidecar on a compute leg constructs, kind 29's Lookup registered with it.
const programStandingComponentName = "program-standing"

// Registers the component, its close removing kind 29's Lookup.
func init() {
	registerComputeComponent(programStandingComponentName, newSidecarProgramStanding, func(component *ProgramStanding) {
		component.filings.close()
		if component.schedules != nil {
			component.schedules.close()
		}
		if component.unregister != nil {
			component.unregister()
		}
		if err := component.templates.Close(); err != nil {
			component.templates.device.log.Warningf("[programs]a template's copy of a repository was not removed: %s", err)
		}
	})
}

// The component over sidecar's record, gate, disclosure registry and settings.
func newSidecarProgramStanding(sidecar *Sidecar) (*ProgramStanding, error) {
	args := &ProgramStandingArgs{
		Record:    sidecar.Record,
		Authorize: sidecar.Authorize,
		Models:    &programStandingRegistryModels{registry: sidecar.ComputeDisclosureRegistry, infer: DefaultInferSettings()},
	}
	if settings := sidecar.settings; settings != nil {
		args.SupportLog = settings.SupportLog
		args.Program = settings.Program
		args.Budgets = settings.Budget
		if settings.Infer != nil {
			args.Models = &programStandingRegistryModels{registry: sidecar.ComputeDisclosureRegistry, infer: settings.Infer}
		}
	}
	standing, err := NewProgramStanding(args)
	if err != nil {
		return nil, err
	}
	standing.schedules = NewProgramSchedules(standing, sidecar.settings.programScheduleClock(), sidecar.programPageDevices, sidecar.programScheduleDecision)
	// Imports have a different isolated guest. An ordinary installation
	// resolves its existing provisioner lazily, including after recovery.
	if standing.program.importWrites == nil && standing.program.TemplateHost == nil {
		standing.templates = newProgramTemplateNative(sidecar, standing)
		standing.program.TemplateHost = &programTemplateHost{device: sidecar, standing: standing, native: standing.templates}
	}
	standing.templateReviewer = sidecar.HarnessReviewerTemplatePreview
	standing.reviewers = func(ctx context.Context, program *Program, entryId Id, store *ProgramStore) (map[string]ProgramStandingReviewer, error) {
		if store != nil {
			return sidecar.programReviewersAt(ctx, program, entryId, store)
		}
		return sidecar.ProgramReviewers(ctx, program, entryId)
	}
	standing.agentsRepo = func(ctx context.Context) error {
		agents, err := sidecar.AgentsClient()
		if err != nil {
			return err
		}
		return agents.OpenRepo(ctx)
	}
	standing.schedules.app = sidecar
	standing.saver = sidecar
	standing.filings = newProgramTemplateFilings(sidecar, standing)
	standing.unregister = sidecar.RegisterEffectLookup(SidecarActionProgramSchedule, standing.Lookup)
	return standing, nil
}

// This Sidecar's standing approvals, or an error wrapping ErrComputeComponentUnavailable that says why there are none.
func (self *Sidecar) ProgramStanding() (*ProgramStanding, error) {
	return sidecarComputeComponent[ProgramStanding](self, programStandingComponentName)
}

// The record and a program view over it.
func (self *ProgramStanding) open() (*SidecarRecord, *ProgramStore, error) {
	record, err := self.record()
	if err != nil {
		return nil, nil, err
	}
	store, err := NewProgramStore(record, &self.program)
	if err != nil {
		return nil, nil, err
	}
	store.saver = self.saver
	return record, store, nil
}

// Records a failed vault read and keeps the error as the caller's answer.
func (self *ProgramStanding) logReadFailure(approvalId Id, err error) error {
	self.supportLog.Event(SupportLogCodeProgramsStandingReadFailed, SupportLogFieldRequest(approvalId.Bytes()))
	return err
}

// Kind 29's action at version 5 (QD-1675): tool program.schedule, its target the program's id, its title and lines
// derived from approval, its body approval as RFC 8785 JSON, which body_sha256 binds. Settings nil takes the defaults.
func NewProgramScheduleAction(approval *ProgramStandingApproval, settings *ProgramActionSettings) (*StoredCanonicalAction, error) {
	if approval == nil {
		return nil, fmt.Errorf("%w: no approval", ErrProgramStandingInvalid)
	}
	body, err := approval.Body(settings)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(body)
	return NewCanonicalAction(&protocol.CanonicalAction{
		Kind:    uint32(SidecarActionProgramSchedule),
		Version: canonicalActionVersionCompute,
		DeviceAction: &protocol.DeviceActionFields{
			Tool:       ProgramScheduleTool,
			Target:     approval.Schedule.ProgramId.String(),
			Title:      programStandingTitle(approval),
			Lines:      approval.Lines(),
			Body:       body,
			BodySha256: digest[:],
		},
	})
}

// Kind 28's action at version 5 (QD-1675), for PROG-M13-15's share: tool program.share, its target the program's id,
// its title and lines derived from share, its body share as RFC 8785 JSON. Settings nil takes the defaults.
func NewProgramShareAction(share *ProgramShareApproval, settings *ProgramActionSettings) (*StoredCanonicalAction, error) {
	if share == nil {
		return nil, fmt.Errorf("%w: no share", ErrProgramActionInvalid)
	}
	body, err := share.Body(settings)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(body)
	return NewCanonicalAction(&protocol.CanonicalAction{
		Kind:    uint32(SidecarActionProgramShare),
		Version: canonicalActionVersionCompute,
		DeviceAction: &protocol.DeviceActionFields{
			Tool:       ProgramShareTool,
			Target:     share.ProgramId.String(),
			Title:      programShareTitle(share),
			Lines:      share.Lines(),
			Body:       body,
			BodySha256: digest[:],
		},
	})
}

// The standing approval a stored kind-29 action holds, which must be exactly the action NewProgramScheduleAction
// builds from it: its tool, target, title and lines included.
func ParseProgramScheduleAction(canonical []byte, settings *ProgramActionSettings) (*ProgramStandingApproval, error) {
	stored, err := ParseStoredCanonicalAction(canonical)
	if err != nil {
		return nil, err
	}
	action := stored.Action
	device := action.GetDeviceAction()
	if SidecarActionKind(action.GetKind()) != SidecarActionProgramSchedule || action.GetVersion() != canonicalActionVersionCompute ||
		device.GetTool() != ProgramScheduleTool {
		return nil, fmt.Errorf("%w: not a kind-29 standing approval", ErrProgramStandingInvalid)
	}
	approval, err := ParseProgramStandingBody(device.GetBody(), settings)
	if err != nil {
		return nil, err
	}
	rebuilt, err := NewProgramScheduleAction(approval, settings)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(rebuilt.Bytes, canonical) {
		return nil, fmt.Errorf("%w: a kind-29 action this daemon did not build from its body", ErrProgramStandingInvalid)
	}
	return approval, nil
}

// A host or domain as a body writes it: punycode, lowercase.
func programStandingDomain(name string, host string, settings *ProgramActionSettings) (string, error) {
	ascii, converted := ApprovalUntrustedHost(host)
	if !converted {
		return "", fmt.Errorf("%w: %s holds a name that does not convert to punycode", ErrProgramActionInvalid, name)
	}
	if err := programActionDomain(name, ascii, settings); err != nil {
		return "", err
	}
	return ascii, nil
}

// values sorted, each once.
func programStandingSortedSet(values []string) []string {
	sorted := slices.Clone(values)
	slices.Sort(sorted)
	return slices.Compact(sorted)
}

// The scope as a body writes it: domains and hosts in punycode, every list sorted and each entry once, methods in
// upper case. A calendar or connection named twice is refused.
func programStandingScopeOf(scope *ProgramStandingScope, settings *ProgramActionSettings) (ProgramStandingScope, error) {
	written := ProgramStandingScope{}
	written.FinishThreads = slices.Clone(scope.FinishThreads)
	slices.SortFunc(written.FinishThreads, programStandingFinishOrder)
	for _, address := range scope.MailRecipients {
		at := strings.LastIndexByte(address, '@')
		if at <= 0 {
			return written, fmt.Errorf("%w: a mail recipient that is not local@domain", ErrProgramActionInvalid)
		}
		domain, err := programStandingDomain("a mail recipient's domain", address[at+1:], settings)
		if err != nil {
			return written, err
		}
		written.MailRecipients = append(written.MailRecipients, address[:at]+"@"+domain)
	}
	for _, domain := range scope.MailDomains {
		ascii, err := programStandingDomain("a mail domain", domain, settings)
		if err != nil {
			return written, err
		}
		written.MailDomains = append(written.MailDomains, ascii)
	}
	for _, host := range scope.FetchHosts {
		ascii, err := programStandingDomain("a fetch host", host, settings)
		if err != nil {
			return written, err
		}
		written.FetchHosts = append(written.FetchHosts, ascii)
	}
	written.MailRecipients = programStandingSortedSet(written.MailRecipients)
	written.MailDomains = programStandingSortedSet(written.MailDomains)
	written.FetchHosts = programStandingSortedSet(written.FetchHosts)
	for _, name := range scope.GitRepositories {
		if err := programActionGitRepository(name); err != nil {
			return written, err
		}
	}
	written.GitRepositories = programStandingSortedSet(scope.GitRepositories)
	for _, calendar := range scope.Calendars {
		if calendar == nil {
			return written, fmt.Errorf("%w: an empty calendar", ErrProgramActionInvalid)
		}
		copied := *calendar
		written.Calendars = append(written.Calendars, &copied)
	}
	slices.SortFunc(written.Calendars, programStandingCalendarCmp)
	for _, connection := range scope.Connections {
		if connection == nil {
			return written, fmt.Errorf("%w: an empty connection", ErrProgramActionInvalid)
		}
		methods := []string{}
		for _, method := range connection.Methods {
			methods = append(methods, strings.ToUpper(method))
		}
		written.Connections = append(written.Connections, &ProgramStandingConnection{
			Label: connection.Label, Methods: programStandingSortedSet(methods),
		})
	}
	slices.SortFunc(written.Connections, func(a *ProgramStandingConnection, b *ProgramStandingConnection) int {
		return strings.Compare(a.Label, b.Label)
	})
	return written, nil
}

// A whole number of minutes within [least, most].
func programStandingMinutes(name string, value time.Duration, least time.Duration, most time.Duration) (uint32, error) {
	if value < least || most < value || value%time.Minute != 0 {
		return 0, fmt.Errorf("%w: %s outside its range or not in whole minutes", ErrProgramStandingInvalid, name)
	}
	return uint32(value / time.Minute), nil
}

// The approval of request over version, as the file header's built row says.
func (self *ProgramStanding) build(version *ProgramVersion, request *ProgramStandingRequest) (*ProgramStandingApproval, error) {
	if _, err := ParseProgramTrigger(request.Trigger, request.Zone, &self.program); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrProgramStandingInvalid, err)
	}
	program := version.Program
	digest, err := ProgramManifestSha256(program)
	if err != nil {
		return nil, err
	}
	catchUp := self.program.CatchUpDefault
	if request.CatchUp != nil {
		catchUp = *request.CatchUp
	}
	catchUpMinutes, err := programStandingMinutes("the catch-up window", catchUp, self.program.CatchUpMin, self.program.CatchUpMax)
	if err != nil {
		return nil, err
	}
	pauseLimit := self.program.PauseLimitDefault
	if request.PauseLimit != nil {
		pauseLimit = *request.PauseLimit
	}
	pauseLimitMinutes, err := programStandingMinutes("the pause limit", pauseLimit, self.program.PauseLimitMin, self.program.PauseLimitMax)
	if err != nil {
		return nil, err
	}
	if err := checkProgramPlans(program); err != nil {
		return nil, err
	}
	// what the card says of one model: its label, and the disclosure a none-labeled one is acknowledged by
	terms := func(name string) (ProgramStandingFallback, error) {
		model, err := self.models.StandingModel(name)
		if err != nil {
			return ProgramStandingFallback{}, fmt.Errorf("%w: an agent's model's label does not read: %w", ErrProgramStandingInvalid, err)
		}
		if model.Label != ComputeLabelNone {
			return ProgramStandingFallback{Model: name, Label: string(model.Label)}, nil
		}
		if model.DisclosureId == "" || model.DisclosureVersion == 0 {
			return ProgramStandingFallback{}, fmt.Errorf("%w: a none-labeled model with no disclosure to acknowledge", ErrProgramStandingInvalid)
		}
		return ProgramStandingFallback{Model: name, Label: string(model.Label), DisclosureId: model.DisclosureId, DisclosureVersion: model.DisclosureVersion}, nil
	}
	agents := []*ProgramStandingAgent{}
	for _, agent := range program.Agents {
		own, err := terms(agent.Spec.Model)
		if err != nil {
			return nil, err
		}
		standing := &ProgramStandingAgent{Name: agent.Spec.Name, Model: own.Model, Label: own.Label, DisclosureId: own.DisclosureId, DisclosureVersion: own.DisclosureVersion}
		if agent.Spec.Fallback != "" {
			if standing.Fallback, err = terms(agent.Spec.Fallback); err != nil {
				return nil, err
			}
		}
		agents = append(agents, standing)
	}
	slices.SortFunc(agents, func(a *ProgramStandingAgent, b *ProgramStandingAgent) int {
		return strings.Compare(a.Name, b.Name)
	})
	scope, err := programStandingScopeOf(&request.Scope, &self.actions)
	if err != nil {
		return nil, err
	}
	ceilings := ProgramStandingCeilingsFor(&self.budgets, len(agents))
	month := min(request.MonthBudgetNanoUsd, ceilings.MonthNanoUsd)
	run := min(request.RunBudgetNanoUsd, ceilings.RunNanoUsd, month)
	scheduleId := request.ScheduleId
	if scheduleId == (Id{}) {
		scheduleId = NewId()
		if template := program.Template; request.turnsOn && template != nil && template.Selection != nil {
			// a template's runs, its receipt and its drafts go by the schedule that it was installed under, and by no other
			scheduleId = template.Selection.ScheduleId
		}
	}
	approval := &ProgramStandingApproval{
		Format: programActionFormat,
		Schedule: ProgramStandingSchedule{
			CheapestBy:        request.CheapestBy,
			ProgramId:         program.Id,
			ProgramEntryId:    version.EntryId,
			Name:              program.Name,
			ManifestSha256:    ProgramSha256(digest),
			Trigger:           request.Trigger,
			Zone:              request.Zone,
			RunnerSidecarId:   request.RunnerSidecarId,
			RunnerName:        request.RunnerName,
			CatchUpMinutes:    catchUpMinutes,
			PauseLimitMinutes: pauseLimitMinutes,
			ScheduleId:        scheduleId,
		},
		Agents:      agents,
		Tools:       programStandingSortedSet(request.Tools),
		Scope:       scope,
		RunBudget:   ProgramStandingBudget{Period: approvalComputeBudgetPeriodRun, Amount: run},
		MonthBudget: ProgramStandingBudget{Period: approvalComputeBudgetPeriodMonth, Amount: month},
	}
	if program.Template != nil {
		approval.Template = program.templateApproval()
		if approval.Template == nil {
			return nil, ErrProgramStandingInvalid
		}
	}
	return approval, nil
}

// The standing approval of request over the program's current version, for the person's review, and its kind-29
// action. Refuses a program whose current version already has a successor, or whose history does not read whole
// (ErrProgramStandingHistoryUnproved), an untrusted program (D-PROG-5), and a choice outside its range.
func (self *ProgramStanding) Review(ctx context.Context, request *ProgramStandingRequest) (*ProgramStandingReview, error) {
	if request == nil || request.ProgramId == (Id{}) {
		return nil, fmt.Errorf("%w: no program", ErrProgramStandingInvalid)
	}
	_, store, err := self.open()
	if err != nil {
		return nil, err
	}
	view, err := store.standingView(ctx, request.ProgramId)
	if err != nil {
		return nil, err
	}
	version := view.current
	if version == nil {
		return nil, ErrProgramNotFound
	}
	if reason := view.unproved(version.EntryId); reason != "" {
		return nil, fmt.Errorf("%w: %s", ErrProgramStandingHistoryUnproved, reason)
	}
	if successors := view.descendants(version.EntryId); len(successors) != 0 {
		return nil, fmt.Errorf("%w: the current version already has a successor, so save the program before scheduling it",
			ErrProgramStandingHistoryUnproved)
	}
	if !version.Program.Trusted {
		return nil, fmt.Errorf("%w: an untrusted program is never scheduled (D-PROG-5)", ErrProgramStandingInvalid)
	}
	approval, err := self.build(version, request)
	if err != nil {
		return nil, err
	}
	if approval.Template != nil {
		approval.Template.Drafts, err = self.currentDrafts(ctx, version.Program)
		if err != nil {
			return nil, err
		}
	}
	approval, err = self.resolvedReviewers(ctx, version, approval, programReviewPreview, nil)
	if err != nil {
		return nil, err
	}
	if request.Previous != nil {
		approval.Widens = ProgramStandingWidens(request.Previous, approval)
	}
	action, err := NewProgramScheduleAction(approval, &self.actions)
	if err != nil {
		return nil, err
	}
	timing, err := self.reviewTiming(ctx, approval)
	if err != nil {
		return nil, err
	}
	return &ProgramStandingReview{Approval: approval, Action: action, Version: version, timing: timing}, nil
}

// The review of the program's current version under the schedule and scope of the approval canonical holds, for a new
// approval once the program changed (§29.10): the same schedule, windows, tools, scope and budgets, the
// models read again, and the lines saying what widens.
func (self *ProgramStanding) Rereview(ctx context.Context, canonical []byte) (*ProgramStandingReview, error) {
	approval, err := ParseProgramScheduleAction(canonical, &self.actions)
	if err != nil {
		return nil, err
	}
	request, err := approval.standingRequest()
	if err != nil {
		return nil, err
	}
	request.Previous = approval
	return self.Review(ctx, request)
}

// The request that asks for this approval's own schedule, windows, tools, scope and budgets again.
func (self *ProgramStandingApproval) standingRequest() (*ProgramStandingRequest, error) {
	schedule := &self.Schedule
	if schedule.CheapestBy {
		// A renewal must never grant or change a timing choice.
		return nil, ErrProgramStandingNotCovered
	}
	catchUp := time.Duration(schedule.CatchUpMinutes) * time.Minute
	pauseLimit := time.Duration(schedule.PauseLimitMinutes) * time.Minute
	return &ProgramStandingRequest{
		ProgramId:          schedule.ProgramId,
		ScheduleId:         schedule.ScheduleId,
		Trigger:            schedule.Trigger,
		Zone:               schedule.Zone,
		RunnerSidecarId:    schedule.RunnerSidecarId,
		RunnerName:         schedule.RunnerName,
		CatchUp:            &catchUp,
		PauseLimit:         &pauseLimit,
		Tools:              self.Tools,
		Scope:              self.Scope,
		RunBudgetNanoUsd:   self.RunBudget.Amount,
		MonthBudgetNanoUsd: self.MonthBudget.Amount,
	}, nil
}

// Files review's kind 29 through the gate as the person's own act on this device: ApprovalPendingError until a person
// approves it on an approval-capable device, then the effect, which writes the schedule's kind-59 version once, and
// what it wrote. A use the effect did not complete answers its error, the gate's outcome kept for a retry.
func (self *ProgramStanding) File(ctx context.Context, review *ProgramStandingReview) (*ProgramStandingFiled, error) {
	if review == nil || review.Approval == nil || review.Action == nil {
		return nil, fmt.Errorf("%w: no review", ErrProgramStandingInvalid)
	}
	// A review may outlive a settings change. Check its exact schedule again and bind what
	// the person saw to both representations of the action before the gate receives it.
	schedule := review.Approval.Schedule
	if _, err := ParseProgramTrigger(schedule.Trigger, schedule.Zone, &self.program); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrProgramStandingInvalid, err)
	}
	checked, err := NewProgramScheduleAction(review.Approval, &self.actions)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(checked.Bytes, review.Action.Bytes) || !proto.Equal(checked.Action, review.Action.Action) {
		return nil, fmt.Errorf("%w: the action differs from the reviewed approval", ErrProgramStandingInvalid)
	}
	if review.Version == nil || review.Version.EntryId != schedule.ProgramEntryId || self.checkDrafts(ctx, review.Version.Program, review.Approval) != nil {
		return nil, ErrProgramStandingNotCovered
	}
	if current, err := self.reviewTiming(ctx, review.Approval); err != nil || current != review.timing {
		return nil, ErrProgramStandingNotCovered
	}
	if _, err := self.resolvedReviewers(ctx, review.Version, review.Approval, programReviewFile, nil); err != nil {
		return nil, err
	}
	if template := review.Approval.Template; template != nil && template.DraftChange {
		covered := review.draftChange != nil && review.draftChange.covers(self, review)
		if review.draftChange == nil {
			if covered, err = self.keepsDraftedSuite(ctx, review); err != nil {
				return nil, err
			}
		}
		if !covered {
			return nil, fmt.Errorf("%w: the settings change differs from the installed definition or scope", ErrProgramStandingNotCovered)
		}
	}
	action, err := NewSidecarAction(checked, SidecarRiskNormal, SidecarRiskNormal, nil, nil)
	if err != nil {
		return nil, err
	}
	// the person's own act, so the request's words are the daemon's title, never an agent's
	action.Summary = programStandingTitle(review.Approval)
	action.Effect = &programStandingEffect{timing: review.timing, draftChange: review.draftChange, pending: review.pending, unattended: review.unattended, selection: review.selection, standing: self, canonical: bytes.Clone(checked.Bytes)}
	if err := self.authorize(ctx, action, nil); err != nil {
		if pending := (*ApprovalPendingError)(nil); errors.As(err, &pending) {
			self.supportLog.Event(SupportLogCodeProgramsStandingPending, SupportLogFieldRequest(pending.ApprovalId.Bytes()))
		}
		return nil, err
	}
	outcome := action.Outcome
	if outcome == nil || outcome.State != ApprovalOutcomeDone {
		if outcome != nil && outcome.Err != nil {
			return nil, outcome.Err
		}
		return nil, fmt.Errorf("%w: the schedule's version was not written", ErrSidecarEffectNotDone)
	}
	entryId, err := IdFromBytes(outcome.EffectRef)
	if err != nil {
		return nil, err
	}
	return &ProgramStandingFiled{ScheduleId: schedule.ScheduleId, ScheduleEntryId: entryId}, nil
}

// Kind 29's effect for one approved action, as the file header's effect row says.
type programStandingEffect struct {
	timing      programTimingProof
	pending     Id
	unattended  bool
	selection   *programScheduleSelection
	standing    *ProgramStanding
	canonical   []byte
	draftChange *programTemplateDraftChange
}

// Writes the schedule's version under the use's spend, which must be of this action, answering its entry id.
func (self *programStandingEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	spend, ok := ApprovalSpendFromContext(ctx)
	if !ok || !bytes.Equal(spend.Action, self.canonical) {
		return nil, fmt.Errorf("%w: the use spends another action than this schedule's approval", ErrSidecarEffectNotDone)
	}
	if self.pending != (Id{}) && spend.ApprovalId != self.pending {
		// The request names another approval than the one the person gave. Not done would be the end of theirs, and it
		// stays there for the request that names it.
		return nil, ErrProgramVersionConflict
	}
	if change := self.draftChange; change != nil {
		request := change.request
		request.Pending = &spend.ApprovalId
		fresh, err := self.standing.reviewTemplateDrafts(ctx, &request)
		if err != nil {
			return nil, programStandingNotDone(ctx, err)
		}
		if !fresh.saved || fresh.selection != change.selection || !bytes.Equal(fresh.canonical, change.canonical) ||
			fresh.preview.PreviewSha256 != change.preview.PreviewSha256 {
			return nil, errors.Join(ErrSidecarEffectNotDone, ErrProgramVersionConflict)
		}
	}
	return self.standing.writeSchedule(ctx, spend.ApprovalId, spend.Action, effectKey, self)
}

// Makes the person's agents repo before an agents' enclave of theirs is given a schedule. Each run registers its agents
// there, and only a device of theirs makes it (§20.4), so the program of a person who never had an agent would stop at
// its first one. A network without agent repos goes on as before.
func (self *ProgramStanding) openAgentsRepo(ctx context.Context, record *SidecarRecord, runner Id) error {
	if self.agentsRepo == nil {
		return nil
	}
	if _, _, enclave := recordProgramRunnerVault(record.writer.auth(), runner); !enclave {
		return nil
	}
	if err := self.agentsRepo(ctx); err != nil && !errors.Is(err, ErrAgentReposOff) {
		return err
	}
	return nil
}

var _ SidecarEffectStanding = (*programStandingEffect)(nil)

// See SidecarEffectStanding: the schedule still runs under this use's approval, as wide as the person approved it. One
// that was approved otherwise since, narrowed, paused or turned off does not.
func (self *programStandingEffect) Stands(ctx context.Context, effectKey []byte, effectRef []byte) (bool, error) {
	approval, err := ParseProgramScheduleAction(self.canonical, &self.standing.actions)
	if err != nil {
		return false, err
	}
	record, err := self.standing.record()
	if err != nil {
		return false, err
	}
	auth, device := record.writer.auth(), record.writer.sidecarId
	vaultId, ok := recordProgramVault(auth, device)
	if !ok {
		return false, recordVaultWaiting(auth, device, ErrProgramVaultUnavailable)
	}
	catalog, err := programScheduleVersions(ctx, record, vaultId)
	if err != nil {
		return false, err
	}
	if !catalog.complete {
		return false, ErrProgramStandingHistoryUnproved
	}
	heads, err := catalog.heads()
	if err != nil {
		return false, err
	}
	head := heads[approval.Schedule.ScheduleId]
	if head == nil || head.body.GetState() != programScheduleStateActive || len(head.body.GetNarrowedScopeJson()) != 0 {
		return false, nil
	}
	approvalId := recordIdOf(head.body.GetApprovalId())
	key := ApprovalEffectKey(approvalId, ApprovalActionId(approvalId, self.canonical))
	return bytes.Equal(key[:], effectKey), nil
}

// err, which kept a use of an approval from writing its schedule. Not done is the approval's end, so it is said only of an
// err that speaks of the schedule. One that says that the use was stopped, that the vault's other writers overtook a read,
// that this device's view of the vault proves nothing yet or that a store gave no answer leaves the approval the person's,
// to be used again.
func programStandingNotDone(ctx context.Context, err error) error {
	if ctx.Err() != nil || evsReadOvertaken(err) || harnessStoreAway(err) || StoreUnanswered(err) ||
		errors.Is(err, ErrProgramStandingHistoryUnproved) {
		return err
	}
	return errors.Join(ErrSidecarEffectNotDone, err)
}

// Writes the schedule's kind-59 version for the approval approvalId names, once per effect key: the version already
// written where its header's action_id is the use's, else, where the history still lets the approval stand, a new one.
// reviewed is what the review held of the schedule.
func (self *ProgramStanding) writeSchedule(ctx context.Context, approvalId Id, canonical []byte, effectKey []byte, reviewed *programStandingEffect) ([]byte, error) {
	approval, err := ParseProgramScheduleAction(canonical, &self.actions)
	if err != nil {
		return nil, errors.Join(ErrSidecarEffectNotDone, err)
	}
	actionId := ApprovalActionId(approvalId, canonical)
	if key := ApprovalEffectKey(approvalId, actionId); !bytes.Equal(key[:], effectKey) {
		return nil, fmt.Errorf("%w: an effect key that is not the approval's own use", ErrSidecarEffectNotDone)
	}
	record, store, err := self.open()
	if err != nil {
		return nil, self.logReadFailure(approvalId, err)
	}
	if err := self.openAgentsRepo(ctx, record, approval.Schedule.RunnerSidecarId); err != nil {
		return nil, programStandingNotDone(ctx, err)
	}
	write := func() ([]*RecordEntryRef, error) {
		record.programWriteLock.Lock()
		defer record.programWriteLock.Unlock()
		auth, device := record.writer.auth(), record.writer.sidecarId
		vaultId, ok := recordProgramVault(auth, device)
		if !ok {
			return nil, self.logReadFailure(approvalId, recordVaultWaiting(auth, device, ErrProgramVaultUnavailable))
		}
		catalog, err := programScheduleVersions(ctx, record, vaultId)
		if err != nil {
			return nil, self.logReadFailure(approvalId, err)
		}
		if found := programScheduleFind(catalog.versions, actionId); found != nil {
			self.supportLog.Event(SupportLogCodeProgramsStandingScheduleFound, SupportLogFieldRequest(approvalId.Bytes()),
				SupportLogFieldEntry(found.entryId.Bytes()))
			return []*RecordEntryRef{{LogId: vaultId, EntryId: found.entryId}}, nil
		}
		if !catalog.complete {
			// We cannot rule out an earlier use. Keep the outcome uncertain for recovery.
			return nil, self.logReadFailure(approvalId, ErrProgramStandingHistoryUnproved)
		}
		start, err := self.check(ctx, store, approvalId, approval)
		if err != nil {
			return nil, err
		}
		if start.partial {
			// another writer's push came between the two reads and does not read here yet, as for the catalog above
			return nil, self.logReadFailure(approvalId, start.refused(ErrProgramStandingHistoryUnproved))
		}
		if start.Verdict != ProgramStandingProceed {
			self.supportLog.Event(SupportLogCodeProgramsStandingEffectHeld, SupportLogFieldRequest(approvalId.Bytes()))
			return nil, fmt.Errorf("%w: %s", ErrSidecarEffectNotDone, start.Reason)
		}
		if _, err := self.resolvedReviewers(ctx, start.Version, approval, programReviewFile, store); err != nil {
			return nil, programStandingNotDone(ctx, err)
		}
		schedule := &approval.Schedule
		previous, err := catalog.admit(ctx, store, vaultId, schedule)
		if err != nil {
			self.supportLog.Event(SupportLogCodeProgramsStandingEffectHeld, SupportLogFieldRequest(approvalId.Bytes()))
			return nil, err
		}
		if reviewed.unattended && previous.withdrawn() {
			// They took it back as this approval was used. Not done would be its end, and it stays theirs to use, by their
			// own press (DESIGN-COMPUTE §41.7).
			return nil, ErrProgramStandingNotCovered
		}
		if reviewed.selection != nil {
			selected, _, err := catalog.selectProgram(schedule.ProgramId, record.writer.sidecarId, vaultId)
			if reviewed.draftChange != nil {
				selected, _, _, err = catalog.selectDrafts(schedule.ProgramId, record.writer.sidecarId, vaultId)
			}
			if err != nil || selected != *reviewed.selection {
				return nil, errors.Join(ErrSidecarEffectNotDone, ErrProgramVersionConflict)
			}
		}
		if current, err := self.reviewTiming(ctx, approval); err != nil || current != reviewed.timing {
			return nil, programStandingNotDone(ctx, ErrProgramStandingNotCovered)
		}
		// no narrowing: a new approval starts from the scope the person approved
		body := &protocol.ProgramScheduleBody{
			ScheduleId:        schedule.ScheduleId.Bytes(),
			ProgramId:         schedule.ProgramId.Bytes(),
			Trigger:           schedule.Trigger,
			Zone:              schedule.Zone,
			RunnerSidecarId:   schedule.RunnerSidecarId.Bytes(),
			CatchUpMinutes:    schedule.CatchUpMinutes,
			PauseLimitMinutes: schedule.PauseLimitMinutes,
			ApprovalId:        approvalId.Bytes(),
			ManifestSha256:    bytes.Clone(schedule.ManifestSha256[:]),
			State:             programScheduleStateActive,
		}
		if previous != nil {
			// the version it replaces, whose last run a restart must not fire again
			body.Replaces = previous.entryId.Bytes()
			body.LastRunId = bytes.Clone(previous.body.GetLastRunId())
			body.LastOutcome = previous.body.GetLastOutcome()
			body.LastResultJson = bytes.Clone(previous.body.GetLastResultJson())
			body.LastTimeMillis = previous.body.GetLastTimeMillis()
		}
		refs, err := record.writer.appendDraft(&RecordDraft{
			Kind: RecordKindProgramSchedule, Source: RecordSourceApprover, NoSession: true, Body: body, LogId: &vaultId,
			ActionId: bytes.Clone(actionId[:]),
		}, &catalog.head, &vaultId)
		if errors.Is(err, errRecordHeadChanged) {
			return nil, errors.Join(errProgramScheduleMoved, err)
		}
		if err != nil {
			return nil, err
		}
		if len(refs) != 1 || refs[0] == nil || refs[0].Spooled || refs[0].LogId != vaultId {
			return nil, ErrProgramVaultUnavailable
		}
		self.supportLog.Event(SupportLogCodeProgramsStandingScheduleWritten, SupportLogFieldRequest(approvalId.Bytes()),
			SupportLogFieldEntry(refs[0].EntryId.Bytes()))
		return refs, nil
	}
	// another entry, such as the enclave's own for a first run that just ended, may come between the read and the write,
	// and other writers may overtake a read. The approval is spent by now, and a write made again finds the version of it
	var refs []*RecordEntryRef
	err = self.settle(ctx, func() (err error) {
		refs, err = write()
		return err
	})
	if err != nil {
		return nil, err
	}
	self.changes.changed()
	if 0 < self.settings.LandTimeout && refs[0].Seq != 0 {
		// written now: the version is signed in the journal whatever the wait comes to, so a failed wait answers done
		landCtx, cancel := context.WithTimeout(ctx, self.settings.LandTimeout)
		_ = record.Land(landCtx, refs)
		cancel()
	}
	return refs[0].EntryId.Bytes(), nil
}

// kind 59's state of a schedule that runs (QD-1516).
const programScheduleStateActive uint32 = 1

// One kind-59 version in the vault or the writer's journal: its signed header's action_id, and its body where the body
// still reads.
type programScheduleVersion struct {
	// Writer identity and authority from the verified header, never the body.
	writer        Id
	enclaveWriter bool
	// The signed entry time anchors the first interval and counts actual
	// starts in their UTC day, independently of delayed due times.
	writtenMillis int64
	entryId       Id
	// When it reached the vault, past every other for one still in the writer's journal.
	pushTimeMillis int64
	// Its writer's right was not judged: it may stop its schedule and never runs it (record_unchecked.go).
	unchecked bool
	// Of a head heads turned off because a version or its approval was not judged, that entry's writer; else zero.
	uncheckedWriter Id
	// nil where the version is erased or expired, or its body does not read: its header alone stands
	body     *protocol.ProgramScheduleBody
	leaf     [sha256.Size]byte
	actionId []byte
	// The log holds its own approval, asked only where versions replace the same one (programScheduleApprovals).
	approved bool
}

// Whether the person took back some of what was approved, by turning the schedule off or narrowing it, or the schedule is
// paused for a reason that an approval doesn't change, such as its budget. Only an act of theirs starts it again (§29.10).
// One that the runner paused because no approval covered its program waits for just that approval (owner decision 1256).
// nil is a schedule that never was.
func (self *programScheduleVersion) withdrawn() bool {
	if self == nil {
		return false
	}
	awaited := self.body.GetState() == programScheduleStatePaused && self.body.GetOffReason() == ProgramScheduleReasonApproval
	return self.body.GetState() != programScheduleStateActive && !awaited || len(self.body.GetNarrowedScopeJson()) != 0
}

// The version's terms as they stand while it runs: a paused schedule keeps those it ran under.
func (self *programScheduleVersion) running() *protocol.ProgramScheduleBody {
	if self.body.GetState() != programScheduleStatePaused {
		return self.body
	}
	body := proto.Clone(self.body).(*protocol.ProgramScheduleBody)
	body.State = programScheduleStateActive
	return body
}

// One session entry in the writer's journal, as far as a scheduled run's root is told by it (scheduledRoot).
type programJournalSession struct {
	entryId Id
	leaf    [sha256.Size]byte
	header  *protocol.RecordHeader
	// The entry's parent, program and schedule alone; nil where the body is erased or does not read here.
	body *protocol.SessionEntryBody
}

// The writer's unpushed kind-59 versions in the vault and the verified journal links to
// their captured head. A link of another kind can precede or follow a schedule entry.
// The unpushed session entries go to journal.sessions, and one that does not read holds up no schedule.
func programSchedulePending(record *SidecarRecord, vaultId Id, journal *programJournal) ([]*programScheduleVersion, error) {
	writer := record.writer
	if err := writer.load(); err != nil {
		return nil, err
	}
	pending, err := func() ([]*RecordSealedEntry, error) {
		writer.sealLock.RLock()
		defer writer.sealLock.RUnlock()
		head, err := writer.chain.Head(vaultId)
		if err != nil {
			return nil, err
		}
		journal.head = head
		return writer.chain.Pending(vaultId)
	}()
	if err != nil {
		return nil, err
	}
	defer func() {
		for _, entry := range pending {
			entry.Clear()
		}
	}()
	versions := []*programScheduleVersion{}
	for _, sealed := range pending {
		header, signed, err := recordSignedHeader(sealed.Signed)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(header.Header.GetWriterSidecarId(), writer.sidecarId[:]) || !bytes.Equal(signed.GetSignerId(), writer.sidecarId[:]) {
			return nil, fmt.Errorf("%w: journal entry %d names another writer", ErrRecordChainCorrupt, sealed.Seq)
		}
		if err := bridge.VerifySigned(signed, RecordEntryPurpose, bridge.SignedType_SIGNED_RECORD_HEADER,
			bridge.SignedKeyAlgSigning, writer.identityPublicKey); err != nil {
			return nil, fmt.Errorf("%w: journal entry %d's signature", ErrRecordChainCorrupt, sealed.Seq)
		}
		journal.entries = append(journal.entries, programJournalEntry{
			head:     RecordChainHead{Seq: sealed.Seq, Leaf: sealed.Leaf},
			previous: [sha256.Size]byte(header.Header.GetPrevSha256()),
		})
		if header.Kind() == RecordKindSessionEntry {
			session := &programJournalSession{entryId: sealed.EntryId, leaf: sealed.Leaf, header: header.Header}
			if node, err := record.pendingSessionWorkNode(header, sealed); err == nil && node != nil {
				session.body = &protocol.SessionEntryBody{
					ParentNodeId: node.GetParentNodeId(), ProgramId: node.GetProgramId(), ScheduleId: node.GetScheduleId(),
				}
			}
			journal.sessions = append(journal.sessions, session)
		}
		if header.Kind() != RecordKindProgramSchedule {
			continue
		}
		opened, err := RecordOpen(header, sealed.SealedBody, sealed.Key, sealed.Salt)
		if err != nil {
			return nil, fmt.Errorf("%w: a schedule journal entry's body", ErrRecordChainCorrupt)
		}
		body := &protocol.ProgramScheduleBody{}
		err = proto.Unmarshal(opened, body)
		clear(opened)
		if err != nil {
			return nil, fmt.Errorf("%w: a schedule journal entry's body", ErrRecordChainCorrupt)
		}
		auth := writer.auth()
		_, ordinary := auth.Member(writer.sidecarId)
		if !ordinary {
			_, runnerVault, ok := recordProgramRunnerVault(auth, writer.sidecarId)
			if !ok || vaultId != runnerVault || !recordProgramRunnerHeader(header) {
				return nil, ErrProgramStandingHistoryUnproved
			}
		}
		versions = append(versions, &programScheduleVersion{
			writer: writer.sidecarId, enclaveWriter: !ordinary,
			entryId: sealed.EntryId, body: body, leaf: sealed.Leaf, writtenMillis: header.Header.GetTimeMillis(),
			pushTimeMillis: math.MaxInt64, actionId: bytes.Clone(header.Header.GetActionId()),
		})
	}
	return versions, nil
}

// The version a use wrote: the one whose signed header's action_id is the use's, erased or not. Nil for none.
func programScheduleFind(versions []*programScheduleVersion, actionId [sha256.Size]byte) *programScheduleVersion {
	for _, version := range versions {
		if bytes.Equal(version.actionId, actionId[:]) {
			return version
		}
	}
	return nil
}

// Kind 29's Lookup (§16.6's spend step 5), from the stored action, its effect key and the spend on ctx alone: done with
// the version's entry id where the vault or this writer's journal holds a kind-59 version whose header names the use's
// action_id, erased since or not; not_done where the vault's view is complete and neither holds one, or the key is not
// the approval's own use, under which the effect writes nothing; and uncertain otherwise, a ctx with no spend
// included, since no action id derives without the approval's id. An answer that cannot tell, uncertain or an error,
// takes its support-log code.
func (self *ProgramStanding) Lookup(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
	outcome, err := self.lookup(ctx, canonical, effectKey)
	if err != nil || outcome.State == ApprovalOutcomeUncertain {
		if spend, ok := ApprovalSpendFromContext(ctx); ok {
			self.supportLog.Event(SupportLogCodeProgramsStandingLookupUncertain, SupportLogFieldRequest(spend.ApprovalId.Bytes()))
		} else {
			self.supportLog.Event(SupportLogCodeProgramsStandingLookupUncertain)
		}
	}
	return outcome, err
}

// Lookup's answer, as its comment says.
func (self *ProgramStanding) lookup(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
	spend, ok := ApprovalSpendFromContext(ctx)
	if !ok {
		return &SidecarOutcome{State: ApprovalOutcomeUncertain}, nil
	}
	actionId := ApprovalActionId(spend.ApprovalId, canonical)
	if key := ApprovalEffectKey(spend.ApprovalId, actionId); !bytes.Equal(key[:], effectKey) {
		return &SidecarOutcome{State: ApprovalOutcomeNotDone}, nil
	}
	record, err := self.record()
	if err != nil {
		return nil, err
	}
	auth, device := record.writer.auth(), record.writer.sidecarId
	vaultId, ok := recordProgramVault(auth, device)
	if !ok {
		return nil, recordVaultWaiting(auth, device, ErrProgramVaultUnavailable)
	}
	catalog, err := programScheduleVersions(ctx, record, vaultId)
	if err != nil {
		return nil, err
	}
	if found := programScheduleFind(catalog.versions, actionId); found != nil {
		return &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: found.entryId.Bytes()}, nil
	}
	if !catalog.complete {
		return &SidecarOutcome{State: ApprovalOutcomeUncertain}, nil
	}
	return &SidecarOutcome{State: ApprovalOutcomeNotDone}, nil
}

// What a run's start decides for the schedule version schedule under the approval approvalId names, its action
// canonical (§29.10): the version to run and the scope the run holds to where the schedule is what the approval covers,
// its narrowed scope (QD-1790) widening nothing, and the program's history since the reviewed version lets it stand,
// else why the run pauses or does not run. The scheduler (PROG-M13-11) calls this at each run's start, and
// PROG-M13-13's start before its first action. A start that does not proceed takes its support-log code.
func (self *ProgramStanding) Check(ctx context.Context, approvalId Id, canonical []byte, schedule *protocol.ProgramScheduleBody) (*ProgramStandingStart, error) {
	start, err := self.checkStart(ctx, approvalId, canonical, schedule)
	if err != nil {
		return nil, err
	}
	switch start.Verdict {
	case ProgramStandingChanged:
		self.supportLog.Event(SupportLogCodeProgramsStandingStartChanged, SupportLogFieldRequest(approvalId.Bytes()))
	case ProgramStandingUnproved:
		self.supportLog.Event(SupportLogCodeProgramsStandingStartUnproved, SupportLogFieldRequest(approvalId.Bytes()))
	case ProgramStandingNotCovered:
		self.supportLog.Event(SupportLogCodeProgramsStandingStartNotCovered, SupportLogFieldRequest(approvalId.Bytes()))
	}
	return start, nil
}

// Check's verdict, as its comment says.
func (self *ProgramStanding) checkStart(ctx context.Context, approvalId Id, canonical []byte, schedule *protocol.ProgramScheduleBody) (*ProgramStandingStart, error) {
	approval, err := ParseProgramScheduleAction(canonical, &self.actions)
	if err != nil {
		return nil, err
	}
	if reason := programStandingCovers(approvalId, approval, schedule); reason != "" {
		return &ProgramStandingStart{Verdict: ProgramStandingNotCovered, Reason: reason}, nil
	}
	// a narrowing the person's device wrote with no approval, never wider than the approval (QD-1790)
	scope, err := programStandingEffective(approval, schedule, &self.actions)
	if err != nil {
		return &ProgramStandingStart{Verdict: ProgramStandingNotCovered, Reason: err.Error()}, nil
	}
	_, store, err := self.open()
	if err != nil {
		return nil, self.logReadFailure(approvalId, err)
	}
	// A matching activation alone may open this read-only program view.
	store.scheduleReader = approval.Schedule.RunnerSidecarId
	start, err := self.check(ctx, store, approvalId, approval)
	if err != nil {
		return nil, err
	}
	if start.Verdict == ProgramStandingProceed {
		resolved, err := self.resolvedReviewers(ctx, start.Version, scope, programReviewRun, store)
		if err != nil && (evsReadOvertaken(err) || harnessStoreAway(err)) {
			// the vault's other writers were in the way, or its store is out of reach, which says nothing of the
			// approval: the caller reads again
			return nil, err
		}
		if err != nil {
			return &ProgramStandingStart{Verdict: ProgramStandingNotCovered, Reason: "the approved reviewers or their two checks are unavailable"}, nil
		}
		start.Scope = resolved
	}
	return start, nil
}

// Why the schedule's version is not what the approval covers, empty where it is.
func programStandingCovers(approvalId Id, approval *ProgramStandingApproval, schedule *protocol.ProgramScheduleBody) string {
	covered := &approval.Schedule
	switch {
	case schedule == nil:
		return "no schedule version"
	case schedule.GetState() != programScheduleStateActive:
		return "the schedule is paused or off"
	case !bytes.Equal(schedule.GetApprovalId(), approvalId[:]):
		return "the schedule names another approval"
	case !bytes.Equal(schedule.GetScheduleId(), covered.ScheduleId[:]) || !bytes.Equal(schedule.GetProgramId(), covered.ProgramId[:]):
		return "the approval is of another schedule or program"
	case !bytes.Equal(schedule.GetManifestSha256(), covered.ManifestSha256[:]):
		// an approval naming another manifest hash never starts a run
		return "the schedule names another manifest hash than its approval"
	case schedule.GetTrigger() != covered.Trigger || schedule.GetZone() != covered.Zone ||
		!bytes.Equal(schedule.GetRunnerSidecarId(), covered.RunnerSidecarId[:]):
		return "the schedule's trigger, zone or runner is not the approved one"
	case covered.CatchUpMinutes < schedule.GetCatchUpMinutes() || covered.PauseLimitMinutes < schedule.GetPauseLimitMinutes():
		// a narrower window is a version the person writes with no approval (§29.10), as ProgramStandingWidens reads it
		return "the schedule's catch-up window or pause limit is wider than its approval's"
	}
	return ""
}

// The history row of the file header for approval, over store.
func (self *ProgramStanding) check(ctx context.Context, store *ProgramStore, approvalId Id, approval *ProgramStandingApproval) (*ProgramStandingStart, error) {
	schedule := &approval.Schedule
	// At start the stored schedule already matches these signed fields. At filing an existing
	// use has already been recovered. Hold a new write or start outside this device's bounds.
	if _, err := ParseProgramTrigger(schedule.Trigger, schedule.Zone, &self.program); err != nil {
		return &ProgramStandingStart{Verdict: ProgramStandingNotCovered, Reason: "the approved trigger or zone is unavailable on this device"}, nil
	}
	view, err := store.standingView(ctx, schedule.ProgramId)
	if err != nil {
		return nil, self.logReadFailure(approvalId, err)
	}
	if reason := view.unproved(schedule.ProgramEntryId); reason != "" {
		return &ProgramStandingStart{Verdict: ProgramStandingUnproved, Reason: reason, partial: !view.complete}, nil
	}
	keeps := func(version *ProgramVersion) bool {
		digest, err := ProgramManifestSha256(version.Program)
		return err == nil && ProgramSha256(digest) == schedule.ManifestSha256
	}
	if !keeps(view.versions[schedule.ProgramEntryId]) {
		return &ProgramStandingStart{Verdict: ProgramStandingNotCovered, Reason: "the approval's manifest hash is not its version's"}, nil
	}
	// unproved answered every successor's version proved, so each reads
	successors := view.descendants(schedule.ProgramEntryId)
	changed := slices.ContainsFunc(successors, func(id Id) bool { return !keeps(view.versions[id]) })
	current := view.current
	if current == nil {
		return &ProgramStandingStart{Verdict: ProgramStandingUnproved, Reason: "the program has no current version"}, nil
	}
	if !keeps(current) || (current.EntryId != schedule.ProgramEntryId && !slices.Contains(successors, current.EntryId)) {
		changed = true
	}
	if changed {
		return &ProgramStandingStart{Verdict: ProgramStandingChanged, Version: current, Reason: "the program changed since its approval"}, nil
	}
	if self.checkDrafts(ctx, current.Program, approval) != nil {
		return &ProgramStandingStart{Verdict: ProgramStandingNotCovered, Reason: "the template scope differs from its approval"}, nil
	}
	if !current.Program.Trusted {
		return &ProgramStandingStart{Verdict: ProgramStandingNotCovered, Reason: "the program is no longer trusted"}, nil
	}
	return &ProgramStandingStart{Verdict: ProgramStandingProceed, Version: current}, nil
}

// One program's history as a standing approval reads it.
type programStandingView struct {
	programId Id
	// the vault's view read whole
	complete bool
	// a program entry whose program and place cannot be told: forked, held twice, or unreadable
	unknown bool
	// every other program entry in the vault, erased ones included, by entry id
	entries map[Id]*programHistoryEntry
	// the program's versions whose lineage is proved, by entry id
	versions map[Id]*ProgramVersion
	// the entries that replace each entry, erased ones included
	successors map[Id][]Id
	// the version ProgramStore.Get selects
	current *ProgramVersion
	// the program's newest version was not checked: no text of it runs (ErrProgramUnchecked)
	unchecked bool
}

// Syncs the vault and reads programId's history, the current version selected as versions() selects it.
func (self *ProgramStore) standingView(ctx context.Context, programId Id) (*programStandingView, error) {
	vaultId, err := self.readableVault()
	if err != nil {
		return nil, err
	}
	history, complete, err := self.syncProgramHistory(ctx, vaultId, nil, nil)
	if err != nil {
		return nil, err
	}
	if current, err := self.readableVault(); err != nil || current != vaultId {
		return nil, ErrProgramVaultUnavailable
	}
	if history.unavailable[programId] {
		return nil, ErrProgramStandingHistoryUnproved
	}
	view := &programStandingView{
		programId: programId, complete: complete, entries: map[Id]*programHistoryEntry{}, versions: map[Id]*ProgramVersion{},
		successors: map[Id][]Id{},
	}
	for id, entry := range history.entries {
		if entry == nil {
			view.unknown = true
			continue
		}
		view.entries[id] = entry
		if entry.replaces != nil {
			view.successors[*entry.replaces] = append(view.successors[*entry.replaces], id)
		}
	}
	byWriter := map[Id]*ProgramVersion{}
	lineage := programVersionLineage(history)
	view.unchecked = history.uncheckedPrograms(lineage)[programId] != nil
	for id, entry := range lineage {
		version := entry.version
		if version.Program.Id != programId {
			continue
		}
		view.versions[id] = version
		if held := byWriter[version.WriterSidecarId]; held == nil || held.Seq < version.Seq {
			byWriter[version.WriterSidecarId] = version
		}
	}
	for _, version := range byWriter {
		held := view.current
		if held == nil || held.PushTimeMillis < version.PushTimeMillis ||
			(held.PushTimeMillis == version.PushTimeMillis && held.WriterSidecarId.Cmp(version.WriterSidecarId) < 0) {
			view.current = version
		}
	}
	return view, nil
}

// Every entry after entryId, through the entries that replace it, erased ones included, in no particular order.
func (self *programStandingView) descendants(entryId Id) []Id {
	seen := map[Id]bool{entryId: true}
	queue := []Id{entryId}
	descendants := []Id{}
	for len(queue) != 0 {
		id := queue[0]
		queue = queue[1:]
		for _, successor := range self.successors[id] {
			if !seen[successor] {
				seen[successor] = true
				descendants = append(descendants, successor)
				queue = append(queue, successor)
			}
		}
	}
	return descendants
}

// Whether every entry from id back to its first definition is known, so whether id comes after a version can be told:
// false where a predecessor is not in the vault's view, an erased approver entry may have named its predecessor in its
// body alone, or the links loop.
func (self *programStandingView) placed(id Id) bool {
	seen := map[Id]bool{}
	for !seen[id] {
		seen[id] = true
		entry := self.entries[id]
		switch {
		case entry == nil:
			return false
		case entry.replaces != nil:
			id = *entry.replaces
		default:
			return entry.version != nil || entry.source == RecordSourceObserved
		}
	}
	return false
}

// Why the history from entryId on cannot be proved, empty where it can: the view not whole; a program entry whose
// program cannot be told; entryId's own version not proved; a successor erased or not proved; or an erased entry or an
// unproved version of the program whose place cannot be told, which may come after entryId. An erased or unproved
// version whose place is known and is not after entryId, a branch off an earlier version, leaves it proved.
func (self *programStandingView) unproved(entryId Id) string {
	switch {
	case !self.complete:
		return "the vault's view of the program's history is not whole"
	case self.unknown:
		return "the vault holds a program entry whose program cannot be told"
	case self.unchecked:
		return "the program's newest version is from a device whose right was not checked"
	case self.versions[entryId] == nil:
		return "the version the approval names is unavailable"
	}
	for _, id := range self.descendants(entryId) {
		if self.versions[id] == nil {
			return "a version after the approved one is erased or cannot be proved"
		}
	}
	for id, entry := range self.entries {
		if self.versions[id] != nil || (entry.version != nil && entry.version.Program.Id != self.programId) {
			continue
		}
		if !self.placed(id) {
			return "an erased or unproved program version's place in the history cannot be told"
		}
	}
	return ""
}

// What proposed covers that approved does not, each a line of the new kind 29's card: widening a schedule is a new
// approval, and one that widens nothing, a narrower scope or the same, needs none (§29.10). A change of trigger, zone
// or runner, or of the program's manifest, counts as widening, since no ordering of them says it narrows.
func ProgramStandingWidens(approved *ProgramStandingApproval, proposed *ProgramStandingApproval) []string {
	widens := []string{}
	was, is := &approved.Schedule, &proposed.Schedule
	if was.ProgramId != is.ProgramId || was.ScheduleId != is.ScheduleId {
		return append(widens, fmt.Sprintf("schedule %s of program %s, which no earlier approval covers", is.ScheduleId, is.ProgramId))
	}
	if was.ManifestSha256 != is.ManifestSha256 {
		widens = append(widens, fmt.Sprintf("the program's manifest SHA-256 %s, from %s", is.ManifestSha256, was.ManifestSha256))
	}
	if was.CheapestBy != is.CheapestBy {
		change := "run On time instead of Cheapest by"
		if is.CheapestBy {
			change = "run Cheapest by the deadline instead of On time"
		}
		widens = append(widens, change)
	}
	if was.Trigger != is.Trigger || was.Zone != is.Zone {
		widens = append(widens, fmt.Sprintf("runs %s in time zone %s, from %s in %s", is.Trigger, is.Zone, was.Trigger, was.Zone))
	}
	if was.RunnerSidecarId != is.RunnerSidecarId {
		widens = append(widens, fmt.Sprintf("runner %s (%s), from %s (%s)", is.RunnerName, is.RunnerSidecarId, was.RunnerName, was.RunnerSidecarId))
	}
	if was.CatchUpMinutes < is.CatchUpMinutes {
		widens = append(widens, fmt.Sprintf("catch-up window %d minutes, from %d", is.CatchUpMinutes, was.CatchUpMinutes))
	}
	if was.PauseLimitMinutes < is.PauseLimitMinutes {
		widens = append(widens, fmt.Sprintf("pause limit %d minutes, from %d", is.PauseLimitMinutes, was.PauseLimitMinutes))
	}
	for _, agent := range proposed.Agents {
		if !slices.ContainsFunc(approved.Agents, func(held *ProgramStandingAgent) bool { return *held == *agent }) {
			widens = append(widens, agent.widening())
		}
	}
	for _, tool := range proposed.Tools {
		if !approved.CoversTool(tool) {
			widens = append(widens, "tool "+tool)
		}
	}
	for _, address := range proposed.Scope.MailRecipients {
		if !approved.CoversMailRecipient(address) {
			widens = append(widens, "mail to "+address)
		}
	}
	for _, domain := range proposed.Scope.MailDomains {
		if !slices.Contains(approved.Scope.MailDomains, domain) {
			widens = append(widens, "mail to any address at "+domain)
		}
	}
	for _, calendar := range proposed.Scope.Calendars {
		if !approved.CoversCalendar(calendar.Link, calendar.Target) {
			widens = append(widens, fmt.Sprintf("calendar %s (link %s, calendar %s)", calendar.Label, calendar.Link, calendar.Target))
		}
	}
	for _, connection := range proposed.Scope.Connections {
		for _, method := range connection.Methods {
			if !approved.CoversConnection(connection.Label, method) {
				widens = append(widens, fmt.Sprintf("connection %s with %s", connection.Label, method))
			}
		}
	}
	for _, grant := range proposed.Scope.FinishThreads {
		if !slices.Contains(approved.Scope.FinishThreads, grant) {
			widens = append(widens, grant.line())
		}
	}
	for _, host := range proposed.Scope.FetchHosts {
		if !approved.CoversFetchHost(host) {
			widens = append(widens, "fetch from "+host)
		}
	}
	for _, name := range proposed.Scope.GitRepositories {
		if !approved.CoversGitRepository(name) {
			widens = append(widens, "git repository "+name)
		}
	}
	if approved.RunBudget.Amount < proposed.RunBudget.Amount {
		widens = append(widens, fmt.Sprintf("budget %s a run, from %s", approvalComputeUsd(proposed.RunBudget.Amount), approvalComputeUsd(approved.RunBudget.Amount)))
	}
	if approved.MonthBudget.Amount < proposed.MonthBudget.Amount {
		widens = append(widens, fmt.Sprintf("budget %s a month, from %s", approvalComputeUsd(proposed.MonthBudget.Amount), approvalComputeUsd(approved.MonthBudget.Amount)))
	}
	return widens
}

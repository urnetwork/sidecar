//go:build !ios_extension && !sidecar_http

// The personal T57 view is rebuilt from a verified enrollment on every
// read. Neither a remembered card nor a digest grants an effect (QD-2209).
package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"maps"
	"math"
	"slices"
)

const DaemonMethodPackControl = "import.control"

// Only an exact currently installed import can expose these fields.
type ProgramImportLive struct {
	RaiseOutcome string                `json:"raise_outcome,omitempty"`
	Talk         bool                  `json:"talk"`
	TalkSession  string                `json:"talk_session,omitempty"`
	TalkReview   *ProgramSha256        `json:"talk_review,omitempty"`
	Commands     map[string]string     `json:"commands,omitempty"`
	PricePerHour uint64                `json:"price_per_hour,omitempty"`
	SetupStep    string                `json:"setup_step,omitempty"`
	Log          string                `json:"log,omitempty"`
	Actions      []ProgramImportAction `json:"actions,omitempty"`
	Budget       *ProgramImportBudget  `json:"budget,omitempty"`
	// Of a Start that the plan's running enclaves refused: the idle import to stop first (§43.7).
	StopFirst *ProgramImportStopFirst `json:"stop_first,omitempty"`
}

// The import that has been idle the longest, and the review its Stop takes as it was read.
type ProgramImportStopFirst struct {
	Input  string        `json:"input"`
	Review ProgramSha256 `json:"review"`
}

// A private review names the exact proposal. It carries no service grant.
type ProgramImportAction struct {
	Action string               `json:"action"`
	Review ProgramSha256        `json:"review"`
	Branch string               `json:"branch,omitempty"`
	Pull   *programPullProposal `json:"pull,omitempty"`
}

// A personal decision never supplies a connection, branch or replacement.
type ProgramPackControl struct {
	AmountNanoUsd uint64        `json:"amount_nano_usd,omitempty"`
	Network       string        `json:"network,omitempty"`
	Input         string        `json:"input"`
	Action        string        `json:"action"`
	Review        ProgramSha256 `json:"review"`
}

// Whether the action's answer comes after a wait with a bound of its own, so neither the daemon nor an app may end the
// call at the bound of an ordinary one: a Start or a Retry starts a machine and restores its snapshot (§43.7: about two
// minutes), Set up again waits for its approval and then runs the four phases, as the Retry of a failed setup does, and a
// pull request waits for its approval, which may be decided on another device.
func (self *ProgramPackControl) Waits() bool {
	return self.Action == "wake" || self.Action == "retry" || self.Action == "setup" || self.Action == "pull"
}

// The person's own message to a stopped import, or Start on its page. A refusal for the plan's running enclaves comes
// with the name of the import that has been idle the longest, empty for none.
type programImportWakeHost interface {
	wakeImport(ctx context.Context, b programImportBinding) (string, error)
}

// The private decision takes a proposed total, never a subject from the
// caller. The ordinary kind 21 approval is still required to increase it.
type programImportRaiseHost interface {
	raiseImport(context.Context, programImportBinding, ProgramImportBudget, uint64) (string, error)
}

// The enrolled owner reads the active signed incarnation independently
// of the vault. Revision changes at every state transition. Stop and
// Retry consume that revision exactly once under the owner's lock and
// compare the current enrollment and version before the first effect.
// Retry repeats all setup and start checks, including any fresh gate.
// ConfirmPull files the full joint review. No completed grant means no push.
type programImportLiveHost interface {
	ProgramImportMeter
	importClock() Clock
	importState(context.Context, Id) (*programImportState, error)
	stopImport(context.Context, programImportBinding) error
	retryImport(context.Context, programImportBinding) error
	confirmImportPull(context.Context, programImportBinding, programPullProposal) error
}

// No caller-supplied fields become authority. A changed holder, bill,
// version, snapshot or live incarnation invalidates an earlier review.
type programImportBinding struct {
	MemberId       Id
	ProgramId      Id
	EntryId        Id
	EnclaveId      Id
	AgentId        Id
	BillingAgentId Id
	Incarnation    uint64
	Revision       Id
	Snapshot       ProgramSha256
	Seal           ProgramSha256
	Phase          string
}

// Private observations and capabilities stay in the enrolled process.
type programImportState struct {
	binding programImportBinding
	// What the enclave said of the import, to name what changed between two reads.
	report       []string
	session      Id
	runId        Id
	agentName    string
	enclave      ProgramImportEnclave
	pricePerHour uint64
	commands     map[string]string
	canStop      bool
	// Its machine can start again: a failed import's page offers Retry then, a stopped one's Start.
	canRetry  bool
	canWake   bool
	failure   string
	uncertain bool
	pull      *programPullReview
	service   programPullHost
	// Nothing can leave the enclave now, as far as its live facts prove it (programImportFacts.contained).
	contained bool
	// No device answers its enclave, so no turn starts (programImportObservation.unlinked).
	unlinked bool
	// Whether view found its unchanged install's session live, whatever its month still pays for: a conversation that is
	// open goes on with it, and the Harness asks the month before each turn (§43.11). A card offers Talk where both hold.
	talks bool
}

// Show only a classified failure. No process stderr, arguments, signed
// locations, repository text or credentials are echoed in setup logs.
func importFailure(code string) (string, string) {
	switch code {
	case "source":
		return "source", "The source could not be verified."
	case "setup":
		return "setup", "The approved setup did not finish."
	case "install":
		return "install", "The installation could not be verified."
	case "snapshot":
		return "snapshot", "The snapshot could not be verified."
	case "start":
		return "start", "The enclave did not start."
	case "cut":
		return "start", "The import's start was cut off before its files were back."
	case "run":
		return "run", "The import's harness ended by itself."
	case "silent":
		return "run", "The import's enclave can't be reached. It still runs and is charged until you stop it."
	}
	return "", ""
}

// Bind one visible action, its exact revision and any associated proposal.
func (self *programImportState) digest(action string, proposal ProgramSha256) (ProgramSha256, error) {
	data, err := programCanonicalJson(struct {
		Action   string
		Binding  programImportBinding
		Session  Id
		Failure  string
		Proposal ProgramSha256
		Price    uint64
	}{Action: "import." + action, Binding: self.binding, Session: self.session, Failure: self.failure, Proposal: proposal, Price: self.pricePerHour})
	if err != nil {
		return ProgramSha256{}, err
	}
	return sha256.Sum256(data), nil
}

// Do not expose stale permits or treat setup's remembered success as
// proof of a live session. Restore and seal checks precede a Talk offer.
func (self *programImportState) view(ctx context.Context, record *ProgramImportProgress, budget *ProgramImportBudget, available bool) (*ProgramImportLive, error) {
	limits := DefaultProgramImportSettings()
	self.talks = false
	if self.uncertain || self.pricePerHour == 0 || self.pricePerHour > math.MaxInt64 || len(self.commands) > limits.CommandMaxCount {
		return nil, ErrProgramImportUnavailable
	}
	for name, desc := range self.commands {
		if !featuredPlain(name) || !featuredPlain(desc) || len(name) > limits.CommandNameMaxByteCount || len(desc) > limits.CommandDescriptionMaxByteCount {
			return nil, ErrProgramImportChanged
		}
	}
	visible := *budget
	visible.BillingAgentId = ""
	live := &ProgramImportLive{Commands: maps.Clone(self.commands), PricePerHour: self.pricePerHour, Budget: &visible}
	// what a silent import's calls hold is not known, so only its stop is offered
	silent := self.binding.Phase == "failed" && self.failure == "silent"
	if !silent && budget.BillingAgentId != "" && budget.BillingAgentId == self.binding.BillingAgentId.String() &&
		self.binding.BillingAgentId != (Id{}) && budget.LimitNanoUsd < math.MaxInt64 && budget.SpentNanoUsd >= budget.LimitNanoUsd {
		raw, err := programCanonicalJson(visible)
		if err != nil {
			return nil, err
		}
		review, err := self.digest("raise", sha256.Sum256(raw))
		if err != nil {
			return nil, err
		}
		live.Actions = append(live.Actions, ProgramImportAction{Action: "raise", Review: review})
	}
	var operations []string
	switch self.binding.Phase {
	case "ready", "running":
		if self.canStop {
			operations = append(operations, "stop")
		}
		self.talks = !self.unlinked && self.session != (Id{}) && self.agentName == record.Reference.Name && self.binding.AgentId != (Id{}) &&
			record.CheckInstall(ctx, self.enclave) == nil
		if self.talks && available {
			review, err := self.digest("talk", ProgramSha256{})
			if err != nil {
				return nil, err
			}
			live.Talk, live.TalkSession, live.TalkReview = true, self.session.String(), &review
		}
	case "failed":
		live.SetupStep, live.Log = importFailure(self.failure)
		if silent && self.canStop {
			operations = append(operations, "stop")
		}
		if self.canRetry && live.SetupStep != "" && available {
			operations = append(operations, "retry")
			if self.canWake && (live.SetupStep == "snapshot" || live.SetupStep == "install") {
				// what the Get set up is not there any more, so the same start fails again until it is
				operations = append(operations, "setup")
			}
		}
	case "stopped":
		if self.canWake && available {
			operations = append(operations, "wake")
		}
	case "waking", "stopping":
	default:
		return nil, ErrProgramImportChanged
	}
	for _, operation := range operations {
		review, err := self.digest(operation, ProgramSha256{})
		if err != nil {
			return nil, err
		}
		live.Actions = append(live.Actions, ProgramImportAction{Action: operation, Review: review})
	}
	if self.pull != nil && self.service != nil {
		p := self.pull.proposal.clone()
		if p.Program != self.binding.ProgramId || p.ImportEntry != self.binding.EntryId.String() || p.ImportName != record.Reference.Name {
			return nil, ErrProgramImportChanged
		}
		checked, err := p.review(ctx, self.service, self.pull.secrets)
		if err == nil && checked.digest == self.pull.digest {
			review, err := self.digest("pull", checked.digest)
			if err != nil {
				return nil, err
			}
			live.Actions = append(live.Actions, ProgramImportAction{Action: "pull", Review: review, Branch: p.Branch, Pull: &p})
		}
	}
	return live, ctx.Err()
}

// An import that changed between two looks of one read of its page, with what changed.
type programImportMovedError struct {
	what string
	err  error
}

// err is why the second look failed, nil where it only read something else.
func importMoved(what string, err error) error {
	var moved *programImportMovedError
	if errors.As(err, &moved) {
		return err
	}
	return &programImportMovedError{what: what, err: err}
}

// What the person reads: what changed, and to read the page again.
func (self *programImportMovedError) Error() string {
	text := "The import changed while its page was read (" + self.what + "). Read it again."
	if self.err != nil && !errors.Is(self.err, ErrProgramImportChanged) {
		text += " " + self.err.Error()
	}
	return text
}

// Reads as a changed import, and as its cause where one is known.
func (self *programImportMovedError) Unwrap() []error {
	if self.err == nil {
		return []error{ErrProgramImportChanged}
	}
	return []error{ErrProgramImportChanged, self.err}
}

// What moved between two looks of one import, nil where they agree.
func (self *programImportState) moved(after *programImportState) error {
	if after.binding != self.binding || after.runId != self.runId || after.session != self.session {
		return importMoved(importReportMoved(self.report, after.report), nil)
	}
	return nil
}

// What two reads of an import's enclave say of it that differs, each a list of the same statements in the same order.
func importReportMoved(before, after []string) string {
	for i, statement := range before {
		if i < len(after) && after[i] != statement {
			return statement + ", then " + after[i]
		}
	}
	return "its record or its enclave"
}

// A card is never a write-back channel for old controls. The owner and
// installation must agree on both sides of the live and accounting reads.
func (self *ProgramSettings) livePack(ctx context.Context, host programImportLiveHost, item *ProgramImportProgress) (*ProgramImportProgress, *programImportState, error) {
	if self == nil || self.importStore == nil || item == nil || item.Reference == nil || item.Seal == (ProgramSha256{}) || host == nil {
		return nil, nil, ErrProgramImportUnavailable
	}
	clock := host.importClock()
	if clock == nil {
		return nil, nil, ErrProgramImportUnavailable
	}
	copy := *item
	copy.Reference = item.Reference.clone()
	copy.Usage = slices.Clone(item.Usage)
	copy.Live = nil
	v, err := self.importVersion(ctx, copy.Reference)
	if err != nil || v == nil || v.EntryId == (Id{}) || v.Program.Id == (Id{}) {
		return nil, nil, importMoved("its record", err)
	}
	active, err := host.importState(ctx, v.EntryId)
	if errors.As(err, new(*programImportMovedError)) {
		return nil, nil, err
	}
	if err != nil || active == nil {
		return nil, nil, ErrProgramImportUnavailable
	}
	state := *active
	s := &state
	b := s.binding
	if b.ProgramId != v.Program.Id || b.EntryId != v.EntryId || b.EnclaveId.String() != copy.Reference.Enclave ||
		b.Snapshot.String() != copy.Reference.Snapshot || b.Seal != copy.Seal ||
		b.Revision == (Id{}) || b.Incarnation == 0 || b.MemberId == (Id{}) {
		return nil, nil, importMoved("its record", nil)
	}
	charges, err := host.ImportCharges(ctx, b.EnclaveId, b.Snapshot)
	if errors.As(err, new(*programImportMovedError)) {
		return nil, nil, err
	}
	if err != nil || charges == nil || charges.MemberId != b.MemberId || charges.ProgramId != b.ProgramId ||
		b.BillingAgentId != (Id{}) && charges.BillingAgentId != b.BillingAgentId {
		return nil, nil, ErrProgramImportChanged
	}
	budget, err := charges.budget(clock.Now(), b.EnclaveId, b.Snapshot, copy.Reference.Fields.BudgetMonth)
	if err != nil || budget.SpentNanoUsd > math.MaxInt64 {
		return nil, nil, ErrProgramImportChanged
	}
	copy.Live, err = s.view(ctx, &copy, budget, charges.admits(budget) == nil)
	if err != nil {
		return nil, nil, err
	}
	copy.Phase, copy.MonthSpentNanoUsd = b.Phase, budget.SpentNanoUsd
	current, err := host.importState(ctx, b.EntryId)
	if err != nil || current == nil {
		return nil, nil, importMoved("its last look", err)
	}
	if current.uncertain || current.binding != b || current.session != s.session {
		return nil, nil, importMoved(importReportMoved(s.report, current.report), nil)
	}
	entry, err := self.packCopyEntry(ctx, copy.Reference)
	if err != nil || entry != b.EntryId {
		return nil, nil, importMoved("its record", err)
	}
	return &copy, s, ctx.Err()
}

// Resolve one exact name. Do not reuse a previous view from the host's
// saved list. An ambiguous installation cannot be selected by order.
func (self *ProgramSettings) currentImport(ctx context.Context, name string) (*ProgramImportProgress, *programImportState, programImportLiveHost, error) {
	if self == nil || name == "" {
		return nil, nil, nil, ErrProgramImportUnavailable
	}
	host, ok := self.ImportHost.(programImportLiveHost)
	if !ok {
		return nil, nil, nil, ErrProgramImportUnavailable
	}
	items, err := self.savedPacks(ctx, name)
	if err != nil {
		return nil, nil, nil, err
	}
	item, state, err := self.livePack(ctx, host, items[0])
	return item, state, host, err
}

// The page an act answers with once it is done. Nobody is held to it, so it is read again as any page is where the import
// moved under it (InstalledPacks): refused, it would tell the person that what they did had failed.
func (self *ProgramSettings) actedImport(ctx context.Context, name string) (item *ProgramImportProgress, state *programImportState, err error) {
	var clock Clock
	if host, ok := self.ImportHost.(programImportLiveHost); ok {
		clock = host.importClock()
	}
	err = self.readImport(ctx, clock, func() error {
		_, err := self.importPage(ctx, func(ctx context.Context) (items []*ProgramImportProgress, err error) {
			item, state, _, err = self.currentImport(ctx, name)
			return []*ProgramImportProgress{item}, err
		})
		return err
	})
	return item, state, err
}

// Consume an exact personal decision. A stale, unanswered or uncertain
// action does not become a second attempt on the next invocation.
func (self *ProgramSettings) ControlPack(ctx context.Context, request *ProgramPackControl, confirmed bool) (*ProgramImportProgress, error) {
	if !confirmed {
		return nil, ErrProgramConfirmationRequired
	}
	if request == nil || request.Input == "" || request.Review == (ProgramSha256{}) {
		return nil, ErrProgramImportChanged
	}
	name, action, review, amount := request.Input, request.Action, request.Review, request.AmountNanoUsd
	if (action == "raise") != (amount > 0) || amount > math.MaxInt64 {
		return nil, ErrProgramImportChanged
	}
	if action == "retry" {
		failed, err := self.failedImportSetup(ctx, name)
		if err != nil {
			return nil, err
		}
		if failed != nil {
			return self.retryImportSetup(ctx, failed, review)
		}
	}
	item, state, host, err := self.currentImport(ctx, name)
	if err != nil {
		return nil, err
	}
	allowed := false
	for _, candidate := range item.Live.Actions {
		if candidate.Action == action && candidate.Review == review {
			allowed = true
			break
		}
	}
	if !allowed {
		return nil, ErrProgramImportChanged
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	b := state.binding
	var outcome string
	switch action {
	case "raise":
		raiser, ok := host.(programImportRaiseHost)
		if !ok || amount <= item.Live.Budget.LimitNanoUsd {
			return nil, ErrProgramImportChanged
		}
		outcome, err = raiser.raiseImport(ctx, b, *item.Live.Budget, amount)
	case "stop":
		err = host.stopImport(ctx, b)
	case "wake", "retry":
		ref := item.Reference
		if err = self.ImportHost.AllowProgram(ctx, ref.Name, ref.Fields.Repo, item.Live.Budget.LimitNanoUsd); err != nil {
			break
		}
		if action == "retry" {
			err = host.retryImport(ctx, b)
			break
		}
		waker, ok := host.(programImportWakeHost)
		if !ok {
			return nil, ErrProgramImportChanged
		}
		var idle string
		if idle, err = waker.wakeImport(ctx, b); err != nil && idle != "" && idle != name {
			return self.stopFirst(ctx, name, idle, err)
		}
	case "setup":
		return self.setupPackAgain(ctx, item)
	case "pull":
		if state.pull == nil || state.service == nil {
			return nil, ErrProgramImportChanged
		}
		if err = host.confirmImportPull(ctx, b, state.pull.proposal.clone()); err == nil {
			err = state.pull.deliver(ctx, state.service)
		}
	default:
		return nil, ErrProgramImportChanged
	}
	if err != nil {
		return nil, err
	}
	latest, after, err := self.actedImport(ctx, name)
	if action == "stop" && errors.Is(err, ErrProgramImportChanged) {
		// the stop is made, and its machine goes from stopping to stopped once by itself: read again what that step passed
		latest, after, err = self.actedImport(ctx, name)
	}
	if err != nil {
		return nil, err
	}
	a := after.binding
	if a.Revision == b.Revision || a.ProgramId != b.ProgramId || a.EntryId != b.EntryId || a.MemberId != b.MemberId ||
		a.EnclaveId != b.EnclaveId || a.Snapshot != b.Snapshot || a.Seal != b.Seal || a.BillingAgentId != b.BillingAgentId {
		return nil, ErrProgramImportChanged
	}
	if action == "stop" && a.Phase != "stopped" && a.Phase != "stopping" || (action == "retry" || action == "wake") && a.Phase != "ready" && a.Phase != "waking" && a.Phase != "running" {
		return nil, ErrProgramImportChanged
	}
	if action == "raise" {
		if a.Incarnation != b.Incarnation || latest.Live.Budget.Period != item.Live.Budget.Period ||
			outcome != "done" && outcome != "approval_pending" ||
			outcome == "done" && latest.Live.Budget.LimitNanoUsd != amount ||
			outcome == "approval_pending" && latest.Live.Budget.LimitNanoUsd != item.Live.Budget.LimitNanoUsd {
			return nil, ErrProgramImportChanged
		}
		latest.Live.RaiseOutcome = outcome
	}
	return latest, nil
}

// The page of a stopped import whose Start its plan's running enclaves refused: why, and the idle import to stop first.
// Without one to stop, or where either no longer reads, the refusal is the answer. The refused start has just moved one of
// them, and the other runs, so each is read as an act's page is, again where it moved under the read.
func (self *ProgramSettings) stopFirst(ctx context.Context, name, idle string, refusal error) (*ProgramImportProgress, error) {
	other, _, err := self.actedImport(ctx, idle)
	if err != nil {
		return nil, refusal
	}
	latest, _, err := self.actedImport(ctx, name)
	if err != nil {
		return nil, refusal
	}
	for _, action := range other.Live.Actions {
		if action.Action == "stop" {
			latest.Live.Log = refusal.Error()
			latest.Live.StopFirst = &ProgramImportStopFirst{Input: idle, Review: action.Review}
			return latest, nil
		}
	}
	return nil, refusal
}

// Set up again (§43.7): the four phases at the installed commit with the installed choices, under an approval of their
// own, in a new enclave whose snapshot replaces the one that no longer reads. The month and its spend go on.
func (self *ProgramSettings) setupPackAgain(ctx context.Context, item *ProgramImportProgress) (*ProgramImportProgress, error) {
	host, ok := self.ImportHost.(ProgramImportUpdateHost)
	if !ok {
		return nil, ErrProgramImportUnavailable
	}
	version, err := self.importVersion(ctx, item.Reference)
	if err != nil {
		return nil, err
	}
	before := &ProgramImportReference{
		Name: item.Reference.Name, Task: item.Reference.Task, Fields: item.Reference.detail().Import, Enclave: item.Reference.Enclave, Snapshot: item.Reference.Snapshot,
	}
	after := &ProgramPackReview{Reference: &ProgramImportReference{Name: before.Name, Task: before.Task, Fields: item.Reference.detail().Import}}
	after.Reference.Fields.UpdateOf = before.Fields.Commit
	if err := after.quote(ctx, host); err != nil {
		return nil, err
	}
	entryId := ""
	if version != nil {
		entryId = version.EntryId.String()
	}
	if _, err := self.replacePack(ctx, host, before, after, entryId); err != nil {
		return nil, err
	}
	latest, _, err := self.actedImport(ctx, before.Name)
	return latest, err
}

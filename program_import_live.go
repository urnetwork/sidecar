//go:build !ios_extension && !sidecar_http

// The personal T57 view is rebuilt from a verified enrollment on every
// read. Neither a remembered card nor a digest grants an effect (QD-2209).
package sidecar

import (
	"context"
	"crypto/sha256"
	"maps"
	"math"
	"slices"
)

const DaemonMethodPackControl = "import.control"

// Only an exact currently installed import can expose these fields.
type ProgramImportLive struct {
	Talk         bool                  `json:"talk"`
	TalkSession  string                `json:"talk_session,omitempty"`
	TalkReview   *ProgramSha256        `json:"talk_review,omitempty"`
	Commands     map[string]string     `json:"commands,omitempty"`
	PricePerHour uint64                `json:"price_per_hour,omitempty"`
	SetupStep    string                `json:"setup_step,omitempty"`
	Log          string                `json:"log,omitempty"`
	Actions      []ProgramImportAction `json:"actions,omitempty"`
	Budget       *ProgramImportBudget  `json:"budget,omitempty"`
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
	Network string        `json:"network,omitempty"`
	Input   string        `json:"input"`
	Action  string        `json:"action"`
	Review  ProgramSha256 `json:"review"`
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
	MemberId    Id
	ProgramId   Id
	EntryId     Id
	EnclaveId   Id
	AgentId     Id
	Incarnation uint64
	Revision    Id
	Snapshot    ProgramSha256
	Seal        ProgramSha256
	Phase       string
}

// Private observations and capabilities stay in the enrolled process.
type programImportState struct {
	binding      programImportBinding
	session      Id
	agentName    string
	enclave      ProgramImportEnclave
	pricePerHour uint64
	commands     map[string]string
	canStop      bool
	canRetry     bool
	failure      string
	uncertain    bool
	pull         *programPullReview
	service      programPullHost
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
	if self.uncertain || self.pricePerHour == 0 || self.pricePerHour > math.MaxInt64 || len(self.commands) > 256 {
		return nil, ErrProgramImportUnavailable
	}
	for name, desc := range self.commands {
		if !featuredPlain(name) || !featuredPlain(desc) || len(name) > 128 || len(desc) > 1024 {
			return nil, ErrProgramImportChanged
		}
	}
	live := &ProgramImportLive{Commands: maps.Clone(self.commands), PricePerHour: self.pricePerHour, Budget: budget}
	var operation string
	switch self.binding.Phase {
	case "ready", "running":
		if self.canStop {
			operation = "stop"
		}
		if self.session != (Id{}) && self.agentName == record.Reference.Name && self.binding.AgentId != (Id{}) &&
			available && record.CheckInstall(ctx, self.enclave) == nil {
			review, err := self.digest("talk", ProgramSha256{})
			if err != nil {
				return nil, err
			}
			live.Talk, live.TalkSession, live.TalkReview = true, self.session.String(), &review
		}
	case "failed":
		live.SetupStep, live.Log = importFailure(self.failure)
		if self.canRetry && live.SetupStep != "" && available {
			operation = "retry"
		}
	case "stopped", "waking", "stopping":
	default:
		return nil, ErrProgramImportChanged
	}
	if operation != "" {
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
		return nil, nil, ErrProgramImportChanged
	}
	active, err := host.importState(ctx, v.EntryId)
	if err != nil || active == nil {
		return nil, nil, ErrProgramImportUnavailable
	}
	state := *active
	s := &state
	b := s.binding
	if b.ProgramId != v.Program.Id || b.EntryId != v.EntryId || b.EnclaveId.String() != copy.Reference.Enclave ||
		b.Snapshot.String() != copy.Reference.Snapshot || b.Seal != copy.Seal ||
		b.Revision == (Id{}) || b.Incarnation == 0 || b.MemberId == (Id{}) {
		return nil, nil, ErrProgramImportChanged
	}
	charges, err := host.ImportCharges(ctx, b.EnclaveId, b.Snapshot)
	if err != nil || charges == nil || charges.MemberId != b.MemberId || charges.ProgramId != b.ProgramId {
		return nil, nil, ErrProgramImportChanged
	}
	budget, err := charges.budget(clock.Now(), b.EnclaveId, b.Snapshot, copy.Reference.Fields.BudgetMonth)
	if err != nil || budget.SpentNanoUsd > math.MaxInt64 {
		return nil, nil, ErrProgramImportChanged
	}
	copy.Live, err = s.view(ctx, &copy, budget, budget.SpentNanoUsd < budget.LimitNanoUsd && charges.HeldNanoUsd < budget.LimitNanoUsd-budget.SpentNanoUsd)
	if err != nil {
		return nil, nil, err
	}
	copy.Phase, copy.MonthSpentNanoUsd = b.Phase, budget.SpentNanoUsd
	current, err := host.importState(ctx, b.EntryId)
	if err != nil || current == nil || current.uncertain || current.binding != b || current.session != s.session {
		return nil, nil, ErrProgramImportChanged
	}
	entry, err := self.packCopyEntry(ctx, copy.Reference)
	if err != nil || entry != b.EntryId {
		return nil, nil, ErrProgramImportChanged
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

// Consume an exact personal decision. A stale, unanswered or uncertain
// action does not become a second attempt on the next invocation.
func (self *ProgramSettings) ControlPack(ctx context.Context, request *ProgramPackControl, confirmed bool) (*ProgramImportProgress, error) {
	if !confirmed {
		return nil, ErrProgramConfirmationRequired
	}
	if request == nil || request.Input == "" || request.Review == (ProgramSha256{}) {
		return nil, ErrProgramImportChanged
	}
	name, action, review := request.Input, request.Action, request.Review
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
	switch action {
	case "stop":
		err = host.stopImport(ctx, b)
	case "retry":
		ref := item.Reference
		if err = self.ImportHost.AllowProgram(ctx, ref.Name, ref.Fields.Repo, item.Live.Budget.LimitNanoUsd); err == nil {
			err = host.retryImport(ctx, b)
		}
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
	latest, after, _, err := self.currentImport(ctx, name)
	if err != nil {
		return nil, err
	}
	a := after.binding
	if a.Revision == b.Revision || a.ProgramId != b.ProgramId || a.EntryId != b.EntryId || a.MemberId != b.MemberId ||
		a.EnclaveId != b.EnclaveId || a.Snapshot != b.Snapshot || a.Seal != b.Seal {
		return nil, ErrProgramImportChanged
	}
	if action == "stop" && a.Phase != "stopped" && a.Phase != "stopping" || action == "retry" && a.Phase != "ready" && a.Phase != "waking" && a.Phase != "running" {
		return nil, ErrProgramImportChanged
	}
	return latest, nil
}

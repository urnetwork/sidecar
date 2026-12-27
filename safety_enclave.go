//go:build !ios_extension && !sidecar_http && !js

// The local safety classifier can read the sponsor's current switch
// for an admitted agents' daemon. No setting or acknowledgment is
// written on this path.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A mode read is scoped to one actor at the verified daemon head.
// Ordinary personal reads and every settings edit keep store.place.
func (self safetyApprovalScope) enclaveModePlace(store *MemberHarnessConfig, actor *approvalEnclaveActor) *memberHarnessConfigPlace {
	if actor == nil || self.replica != nil || self.follower == nil || self.identity == nil || self.identity.SidecarId != actor.daemon ||
		self.state != actor.state || self.evs == nil || store == nil || store.args.Vault == nil {
		return nil
	}
	daemon, err := store.args.Self()
	if err != nil || daemon != actor.daemon {
		return nil
	}
	source, err := store.args.Authority()
	auth, ok := source.(*memberHarnessConfigStateAuthority)
	if err != nil || !ok || auth == nil || auth.state != actor.state {
		return nil
	}
	vault, ok := auth.Vault(actor.member)
	if !ok || vault != actor.vault {
		return nil
	}
	repo, ok := store.args.Vault(vault).(*EvsRepo)
	if !ok || repo == nil || repo.Client() != self.evs || repo.RepoId() != vault {
		return nil
	}
	return &memberHarnessConfigPlace{authority: auth, sidecarId: daemon, memberId: actor.member, vaultId: vault, vault: repo}
}

// Every check starts with the real gate's retained request and this
// daemon's native tool invocation, then checks the current authority
// again after reading the setting, the model and the destination.
func (self *SafetyAutoApprover) checkEnclaveAuto(ctx context.Context, args *ApprovalAutoArgs, verdict []byte, decision *StoredApprovalDecision) bool {
	daemon, ok := self.args.Signer.(*Sidecar)
	if !ok || daemon == nil || args == nil || args.enclave == nil || args.Action == nil || self.checkRequest(args) != nil ||
		!args.enclave.witnesses(ctx, daemon, args) {
		return false
	}
	actor := args.enclave
	scope, err := daemon.daemonSafetyApprovalScope()
	if err != nil || scope.state != actor.state || scope.identity.SidecarId != actor.daemon || !proto.Equal(scope.state.Pin(), args.Pin) {
		return false
	}
	safety, err := daemon.Safety()
	if err != nil || safety == nil {
		return false
	}
	readCtx, cancel := context.WithTimeout(ctx, safety.settings.ModeReadTimeout)
	defer cancel()
	action := args.Request.Action.Action
	if SidecarActionKind(action.GetKind()) == SidecarActionTaintedSend && !actor.sameDestination(readCtx, daemon, scope, action) {
		return false
	}
	if len(verdict) != 0 {
		entry, err := ParseSafetyVerdictEntry(verdict, self.settings)
		if err != nil || !safety.enclaveVerdict(readCtx, args, entry) {
			return false
		}
		if decision != nil {
			body, err := SafetyAutoDecisionBody(args.Request, actor.member, args.Pin, entry)
			if err != nil || !bytes.Equal(body, decision.Bytes) {
				return false
			}
		}
	}
	states, err := NewConfigApprovalStates(scope.state, false, nil)
	if err != nil || daemon.checkDaemonSafetyApprovalScope(scope) != nil || readCtx.Err() != nil {
		return false
	}
	current := approvalEnclaveFor(states, actor.daemon, args.Request, safety.clock.Now())
	return current != nil && *current == *actor && actor.witnesses(readCtx, daemon, args)
}

// A witnessed turn belongs to this daemon, run and agent. The durable
// origin disallows a restored schedule even without its live context.
func (self *approvalEnclaveActor) witnesses(ctx context.Context, daemon *Sidecar, args *ApprovalAutoArgs) bool {
	call, ok := HarnessCallFromContext(ctx)
	if !ok || call == nil || call.run == nil || call.run.scheduleRestricted || call.run.schedule != nil ||
		ctx.Value(approvalScheduleContextKey{}) != nil || ctx.Err() != nil {
		return false
	}
	local, ok := call.run.runs.(*harnessSidecarRuns)
	if !ok || local == nil || local.sidecar != daemon || args.MemberId != self.member {
		return false
	}
	body := args.Request.Request
	run, agent := recordIdOf(body.GetRunId()), recordIdOf(body.GetAgentId())
	if call.run.Id() != run || call.run.AgentId() != agent || call.AgentId() != agent || args.Action.RunId == nil || *args.Action.RunId != run ||
		args.Action.AgentId == nil || *args.Action.AgentId != agent || !bytes.Equal(args.Action.Canonical, args.Request.Action.Bytes) {
		return false
	}
	runs, err := daemon.Runs()
	if err != nil {
		return false
	}
	file, err := runs.Get(run)
	if err != nil || !safetyNativeEnclaveRun(file, run) {
		return false
	}
	action := args.Request.Action.Action
	if action.GetVersion() != canonicalActionVersionCompute || action.GetAuto().GetBasis() != safetyAutoBasisTaint ||
		len(safetyAutoRules(action.GetAuto())) != 0 || SidecarActionKind(action.GetKind()) != args.Action.Kind {
		return false
	}
	switch args.Action.Kind {
	case SidecarActionFetchUnlistedUrl:
		return call.toolName == WebFetchToolName
	case SidecarActionTaintedSend:
		return call.toolName == AgentToolSend && action.GetTool() == AgentToolSend
	case SidecarActionCalendarWrite:
		return call.toolName == CalendarToolAdd || call.toolName == CalendarToolUpdate || call.toolName == CalendarToolDelete
	case SidecarActionServiceWrite:
		return call.toolName == ServiceToolCall
	case SidecarActionSupportSend:
		return call.toolName == HarnessToolSupportSend
	}
	return false
}

// A missing or partial record is never positive evidence of origin.
func safetyNativeEnclaveRun(file *RunFile, run Id) bool {
	return file != nil && file.RunId == run && file.Harness == HarnessRunHarnessName && file.NativeHarness &&
		file.Tainted && !file.Scheduled && !file.AutoFlagged && len(file.Gaps) == 0 && HarnessMarkOf(file.Marks)&HarnessMarkPrivate == 0
}

// Only a text message to a same-sponsor agent with a current card,
// sponsor-written incarnation and active signed admission is eligible.
func (self *approvalEnclaveActor) sameDestination(ctx context.Context, daemon *Sidecar, scope safetyApprovalScope, action *protocol.CanonicalAction) bool {
	models, err := daemon.models()
	if err != nil || models.enclaves == nil {
		return false
	}
	// Use the vault and verified writer set that own this decision.
	// A replacement client cannot supply a destination for the old run.
	place := scope.enclaveModePlace(models.store, self)
	if place == nil || daemon.observeDaemonApprovalEvs(scope) != nil {
		return false
	}
	enclave := recordIdOf(action.GetEnclave().GetEnclaveId())
	if enclave == (Id{}) {
		return false
	}
	read, err := models.enclaves.readAt(ctx, &enclaveSettingsPlace{
		authority: place.authority, sidecarId: place.sidecarId, memberId: place.memberId, vaultId: place.vaultId, vault: place.vault,
	}, enclave)
	if err != nil || read == nil || read.File == nil {
		return false
	}
	agents, err := daemon.AgentsClient()
	if err != nil {
		return false
	}
	card, err := agents.Card(ctx, AgentName(action.GetSend().GetTargetAgent()))
	if err != nil || card == nil || card.AgentCardRead == nil {
		return false
	}
	return self.destinationCurrent(action, read.File, card.Card, clockOrReal(daemon.clock).Now())
}

// The tag's first claimant establishes ownership. Its first device is
// historical. Use the current sponsor-written incarnation and the live
// admission together, including after a replacement.
func (self *approvalEnclaveActor) destinationCurrent(action *protocol.CanonicalAction, file *EnclaveSettingsFile, card *AgentCard, now time.Time) bool {
	fields, send := action.GetEnclave(), action.GetSend()
	if self == nil || self.state == nil || file == nil || card == nil || card.Person() || card.IsRetired() || card.SidecarId == (Id{}) || card.AgentId == (Id{}) ||
		action.GetTool() != AgentToolSend || action.GetContext() != nil || send.GetTargetAgent() != string(card.Name) ||
		len(send.GetTargetMemberId()) != 0 || !bytes.Equal(send.GetTargetAgentId(), card.AgentId.Bytes()) ||
		len(send.GetRefs()) != 0 || send.GetMode() != 0 || send.GetStdin() != "" || send.GetCwd() != "" ||
		send.GetBudget() != nil || send.GetModel() != "" || len(send.GetTools()) != 0 || send.GetText() == "" ||
		file.Role != "agents" || file.EnclaveId == (Id{}) || !bytes.Equal(fields.GetEnclaveId(), file.EnclaveId.Bytes()) ||
		!bytes.Equal(action.GetSubject(), card.SidecarId.Bytes()) || len(file.Incarnations) == 0 {
		return false
	}
	active := file.Incarnations[len(file.Incarnations)-1]
	if active == nil || active.Step != EnclaveStepRunning || active.Incarnation == 0 || active.Incarnation != fields.GetIncarnation() ||
		active.SidecarId == nil || *active.SidecarId != card.SidecarId {
		return false
	}
	tag := EnclaveIdTagAtom(file.EnclaveId)
	claim := self.state.EnclaveTagClaim(tag)
	admission, ok := ConfigRowEnclaveAdmission(self.state.SidecarRow(card.SidecarId))
	if !ok || !admission.Agents || admission.MemberId != self.member || admission.EnclaveTagId != tag ||
		claim == nil || claim.GetAdmins() || !bytes.Equal(claim.GetMemberId(), self.member.Bytes()) {
		return false
	}
	acl, err := self.state.Acl()
	return err == nil && acl.EvsMember(card.SidecarId, self.member, now)
}

// Reuse only the allowed verdict of this exact request. A changed
// switch, disclosure, policy, model, payload or taint history asks.
func (self *SafetyComponent) enclaveVerdict(ctx context.Context, args *ApprovalAutoArgs, entry *SafetyVerdictEntry) bool {
	request := args.Request
	action := request.Action.Action
	body := entry.Body
	if !bytes.Equal(body.GetActionId(), request.Request.GetActionId()) || !bytes.Equal(body.GetApprovalId(), request.Request.GetApprovalId()) ||
		SafetyVerdictKind(body.GetVerdict()) != SafetyVerdictAllow || SafetyReason(body.GetReason()) != SafetyReasonClean || len(body.GetRules()) != 0 ||
		body.GetScore() >= body.GetThreshold() {
		return false
	}
	payload := sha256.Sum256([]byte(SafetyActionPayload(action)))
	if !bytes.Equal(payload[:], body.GetPayload().GetSha256()) {
		return false
	}
	sources := self.AutoSources()
	kind := SidecarActionKind(action.GetKind())
	if sources.Mode == nil || sources.Policy == nil || sources.Classifier == nil || sources.Inputs == nil || !sources.Policy.ApprovalAutoAllowed(kind) {
		return false
	}
	if admits, err := sources.Policy.EvidenceAdmitsAuto(action); err != nil || !admits {
		return false
	}
	readCtx := context.WithValue(ctx, approvalEnclaveContextKey{}, args.enclave)
	if enabled, ack, err := sources.Mode.Mode(readCtx, args.MemberId, kind); err != nil || !enabled || !ack {
		return false
	}
	if sources.Marks == nil {
		return false
	}
	if run, place, err := sources.Marks.Marked(readCtx, args.MemberId, recordIdOf(request.Request.GetRunId()), kind, SafetyPlaceOf(action)); err != nil || run || place {
		return false
	}
	scoring, err := sources.Classifier.Scoring(ctx)
	if err != nil || !safetyEnclaveModel(scoring, body) {
		return false
	}
	inputs := sources.Inputs.RunInputs(recordIdOf(request.Request.GetRunId()))
	if !inputs.nativeHarness || len(inputs.Unknown) != 0 || len(body.GetInputs()) != len(inputs.Inputs) {
		return false
	}
	for i, input := range inputs.Inputs {
		if input == nil || input.Score == nil || input.Err != nil || !proto.Equal(safetyAutoInput(input), body.GetInputs()[i]) {
			return false
		}
	}
	return ctx.Err() == nil
}

// Check the signed release and model digest again at use. No other
// model or disabled entry can substitute for the admitted classifier.
func safetyEnclaveModel(scoring *SafetyScoring, body *protocol.AutoVerdictBody) bool {
	if scoring == nil || scoring.Set == nil || scoring.Set.Model == nil || !scoring.Set.Model.Auto ||
		scoring.Set.Model.Name != SafetyModelPromptGuard86M || body.GetModel() != SafetyModelPromptGuard86M ||
		len(body.GetModelSha256()) != sha256.Size || body.GetThreshold() == 0 || body.GetRelease() == "" {
		return false
	}
	return scoring.Set.Release == body.GetRelease() && scoring.Set.ModelSha256 == hex.EncodeToString(body.GetModelSha256()) &&
		int(body.GetThreshold()) == scoring.Set.Model.ThresholdBasisPoints
}

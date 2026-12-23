//go:build !ios_extension && !sidecar_http && !js

// Reconcile only the branch observed on the trusted git pipe. Staging
// needs no credentials. All external effects stay inside kind 26.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// The request and review become immutable before the live registry
// publishes the pointer. Completed grants allow only read-back.
type programImportDraft struct {
	runtime *programImportRuntime
	repo    programImportRepository
	repoId  Id
	// The repository in the person's store, as the branch's thread names it.
	store     string
	execution ProgramImportExecution
	branch    string
	tip       EvsGitOid
	request   *StoredApprovalRequest
	review    *programPullReview
	completed atomic.Pointer[programPullPermit]
}

// Only the active gate effect receives this private context.
type programImportGrant struct {
	draft   *programImportDraft
	permit  programPullPermit
	expires time.Time
	pushed  atomic.Bool
	sent    atomic.Bool
	result  []byte
}

// A key distinct from the approval gate's own context.
type programImportGrantKey struct{}

var _ programImportPullHost = (*programImportDraft)(nil)

// See ProgramImportBranchHost. A push has already committed locally. Absent a request, connection or
// signed endpoint, return only the independently reconstructed fetch line.
func (self *programImportRuntime) ImportBranchPushed(ctx context.Context, execution ProgramImportExecution, repoId Id, name string, tip EvsGitOid) string {
	state, err := self.verified(ctx)
	if err != nil {
		return ""
	}
	current, err := state.execution(self.owner.networkId, true)
	if err != nil || *current != execution || !strings.HasPrefix(name, "ur/"+self.ref.Name+"/") {
		return ""
	}
	repo, err := self.repository(ctx, repoId)
	if err != nil {
		return ""
	}
	source, connection, models, err := repo.branch(ctx, execution, name, tip)
	if err != nil || source == nil {
		return ""
	}
	defer source.close()
	if source.Run != execution.RunId || source.Branch != name || source.Tip != tip {
		return ""
	}
	branch := *source
	branch.Commits = slices.Clone(source.Commits)
	branch.Version, err = self.owner.settings.importVersion(ctx, self.ref)
	if err != nil || branch.Version == nil || branch.Version.EntryId != execution.EntryId {
		return ""
	}
	fetch, err := branch.fetch()
	if err != nil {
		return ""
	}
	// Open work from this push on, whatever its person decides. The tip is the staged one once a proposal rewrote it.
	left := tip
	defer func() { self.fileBranch(ctx, execution, &branch, left) }()
	if connection == (Id{}) || branch.Title == "" || branch.Body == "" {
		return fetch
	}
	secrets, err := self.owner.member.SecretMatcher()
	if err != nil || secrets == nil {
		return fetch
	}
	host := &programImportDraft{runtime: self, repo: repo, repoId: repoId, store: branch.Repository, execution: execution, branch: name, tip: tip}
	// Bind the staged text and objects before filing. The gate chooses
	// the real request id used to derive the action and effect key.
	review, _, err := branch.review(ctx, host, NewId(), connection, branch.Title, branch.Body, models, secrets)
	if err != nil {
		return fetch
	}
	proposal := review.proposal.clone()
	if staged, err := evsGitOidDecodeHex([]byte(proposal.NewHead)); err == nil {
		left = staged
	}
	proposal.Request, proposal.Action = Id{}, ProgramSha256{}
	summary, err := programCanonicalJson(proposal)
	if err != nil || SafetySecretHolds(string(summary), secrets) {
		return fetch
	}
	stored, err := ParseStoredCanonicalAction(review.action)
	if err != nil {
		return fetch
	}
	action, err := importPersonalAction(stored, execution, string(summary))
	if err != nil {
		return fetch
	}
	host.request, err = self.file(ctx, action)
	if err != nil {
		return fetch
	}
	proposal.Request = host.request.ApprovalId()
	host.review, err = proposal.review(ctx, host, secrets)
	if err != nil || !bytes.Equal(host.review.action, review.action) || !bytes.Equal(host.review.proposal.Action[:], host.request.Request.GetActionId()) {
		return fetch
	}
	if self.owner.stageImportPull(ctx, state.binding, host.review, host) != nil {
		return fetch
	}
	// the push ends here; the request outlasts it, and the device's end alone cuts it short
	go host.awaitTap(self.owner.member.ctx, self.owner.deliverImportPull)
	return ""
}

// Delivers this proposal once its person approved its card, on whichever device they did: that is the one tap of
// §43.12, with nothing left to press on the import's page. A proposal refused, left past its not_after or not delivered
// gives its place to the import's next one, and its branch stays open work (fileBranch).
func (self *programImportDraft) awaitTap(ctx context.Context, deliver func(ctx context.Context, draft *programImportDraft) error) {
	owner := self.runtime.owner
	defer owner.live.dropPull(self.execution.ProgramId, self)
	gate, err := owner.member.ApprovalGate()
	if err != nil {
		return
	}
	if _, err := self.runtime.approved(ctx, gate, self.request, true); err != nil {
		return
	}
	if err := deliver(ctx, self); err != nil && ctx.Err() == nil && self.completed.Load() == nil {
		owner.member.log.Warningf("[programs]an import's approved pull request was not opened; its branch stays in the store")
	}
}

// Reject an old run or newly protected destination before every effect. The run may be at rest: its person decides when
// they come to the card.
func (self *programImportDraft) current(ctx context.Context) error {
	protection, err := self.repo.protection(ctx, self.branch)
	if err != nil || protection.blocked(self.execution.NetworkId, self.repoId, self.branch) {
		return errProgramPullParked
	}
	state, err := self.runtime.verified(ctx)
	if err != nil {
		return errProgramPullParked
	}
	active, err := state.execution(self.runtime.owner.networkId, false)
	if err != nil || *active != self.execution {
		return errProgramPullParked
	}
	return ctx.Err()
}

// Stage exactly the verified unpublished range. No historical or imported
// credentials are used by this local operation.
func (self *programImportDraft) StageImportPull(ctx context.Context, oldTip EvsGitOid, proposal programPullProposal, commits [][]byte) error {
	if oldTip != self.tip || proposal.Run != self.execution.RunId || proposal.Branch != self.branch ||
		proposal.Program != self.execution.ProgramId || proposal.ImportEntry != self.execution.EntryId.String() ||
		len(commits) != len(proposal.Commits) || self.current(ctx) != nil {
		return errProgramPullParked
	}
	for i, raw := range commits {
		if evsGitObjectOid(evsGitCommitKind, raw).String() != proposal.Commits[i] {
			return errProgramPullParked
		}
	}
	return self.repo.stage(ctx, self.execution, oldTip, proposal, commits)
}

// Resolve the actual service policy and exact serializer on every read
// and again before delivery. Never take a guest-supplied url or token.
func (self *programImportDraft) service(ctx context.Context, call ServiceCall) (*serviceWriteEffect, error) {
	component, err := self.runtime.owner.member.ServiceComponent()
	if err != nil || component == nil || !call.Ruled || call.OwnDefinition || call.Class != ServiceRuleSend || call.Method != "POST" {
		return nil, errProgramPullParked
	}
	raw, err := json.Marshal(serviceCallJson{Connection: call.Label, Method: call.Method, Path: call.Path, Body: json.RawMessage(call.Body)})
	if err != nil {
		return nil, errProgramPullParked
	}
	args, err := serviceCallArgumentsOf(raw, component.settings)
	if err != nil || args.human {
		return nil, errProgramPullParked
	}
	judgment, err := component.judge(ctx, args)
	if err != nil || judgment == nil || judgment.call == nil || *judgment.call != call {
		return nil, errProgramPullParked
	}
	env := &ServiceToolEnv{AgentId: self.execution.AgentId, RunId: self.execution.RunId, Tainted: func() bool { return true }, CountsTainted: true}
	if err := component.admit(env, judgment.call, false); err != nil {
		return nil, errProgramPullParked
	}
	return &serviceWriteEffect{component: component, env: env, judgment: judgment, arguments: args}, nil
}

// Reconcile the remote head, unpublished history and connection against
// the local signed installation and the reviewed service call.
func (self *programImportDraft) Read(ctx context.Context, p programPullProposal) (*programPullView, error) {
	if p.Branch != self.branch || p.Run != self.execution.RunId || p.Program != self.execution.ProgramId ||
		p.ImportEntry != self.execution.EntryId.String() || p.ImportName != self.runtime.ref.Name || self.current(ctx) != nil {
		return nil, errProgramPullParked
	}
	view, err := self.repo.read(ctx, p.clone())
	if err != nil || !p.covers(view) || !p.matchesDraft(view.Draft) {
		return nil, errProgramPullParked
	}
	copy := *view
	if _, err := self.service(ctx, copy.Draft); err != nil {
		return nil, errProgramPullParked
	}
	return &copy, nil
}

// The returned value never grants permission to send outside Run.
func (self *programImportDraft) Permit(ctx context.Context, id Id) (*programPullPermit, error) {
	if self.request == nil || id != self.request.ApprovalId() || self.current(ctx) != nil {
		return nil, errProgramPullParked
	}
	if finished := self.completed.Load(); finished != nil {
		copy := *finished
		return &copy, nil
	}
	grant, _ := ctx.Value(programImportGrantKey{}).(*programImportGrant)
	if grant == nil || grant.draft != self || !self.runtime.owner.importClock().Now().Before(grant.expires) {
		return nil, errProgramPullParked
	}
	permit := grant.permit
	return &permit, nil
}

// Compare-and-swap exactly once, never force and never retry on uncertainty.
func (self *programImportDraft) Push(ctx context.Context, p programPullProposal, permit programPullPermit) error {
	grant, _ := ctx.Value(programImportGrantKey{}).(*programImportGrant)
	if grant == nil || grant.draft != self || grant.permit != permit || p.Request != permit.Request ||
		p.NewHead != self.review.proposal.NewHead || p.Branch != self.branch || p.OldHead != "" || self.current(ctx) != nil ||
		!self.runtime.owner.importClock().Now().Before(grant.expires) || !grant.pushed.CompareAndSwap(false, true) {
		return errProgramPullParked
	}
	return self.repo.push(ctx, self.review.proposal.clone(), permit)
}

// The member's ordinary dispatcher owns the durable effect key, token
// lifetime, policy recheck and exactly one draft request.
func (self *programImportDraft) Send(ctx context.Context, call ServiceCall, permit programPullPermit) error {
	grant, _ := ctx.Value(programImportGrantKey{}).(*programImportGrant)
	if grant == nil || grant.draft != self || grant.permit != permit || !grant.pushed.Load() || call != self.review.call {
		return errProgramPullParked
	}
	effect, err := self.service(ctx, call)
	if err != nil || self.current(ctx) != nil || !self.runtime.owner.importClock().Now().Before(grant.expires) ||
		!grant.sent.CompareAndSwap(false, true) {
		return errProgramPullParked
	}
	grant.result, err = effect.Run(ctx, permit.EffectKey[:])
	return err
}

// Only the exact live card may spend this signed service decision. Both
// effects run before the gate records success, and a second invocation
// can only reconcile a previously completed service result.
func (self *programImportOwner) authorizeImportPull(ctx context.Context, binding programImportBinding, review *programPullReview, host programPullHost) error {
	draft, ok := host.(*programImportDraft)
	if !ok || draft == nil || draft.request == nil || review == nil || draft.review == nil || draft.review.digest != review.digest ||
		self.current(ctx) != nil || self.member != draft.runtime.owner.member || self.scope != draft.runtime.owner.scope ||
		self.provider == nil || draft.runtime.owner.provider == nil || self.deviceId != draft.runtime.owner.deviceId ||
		self.provider.launcher != draft.runtime.owner.provider.launcher || self.provider.host != draft.runtime.owner.provider.host {
		return errProgramPullParked
	}
	current := func(ctx context.Context) error {
		state, err := self.importState(ctx, binding.EntryId)
		if err != nil || state == nil || !state.binding.sameStart(binding) || state.service != host || draft.current(ctx) != nil {
			return errProgramPullParked
		}
		return ctx.Err()
	}
	if current(ctx) != nil {
		return errProgramPullParked
	}
	action, err := importPersonalAction(draft.request.Action, draft.execution, draft.request.Request.GetSummary())
	if err != nil {
		return err
	}
	effect := &programImportRuntimeEffect{request: draft.request, current: current, joint: draft.review.digest}
	effect.deliver = func(ctx context.Context, permit programPullPermit) ([]byte, error) {
		grant := &programImportGrant{draft: draft, permit: permit, expires: effect.expires}
		if err := draft.review.deliver(context.WithValue(ctx, programImportGrantKey{}, grant), draft); err != nil || !grant.sent.Load() {
			return nil, errProgramPullParked
		}
		draft.completed.Store(&permit)
		draft.filePull(ctx)
		return grant.result, nil
	}
	return draft.runtime.spend(ctx, action, effect)
}

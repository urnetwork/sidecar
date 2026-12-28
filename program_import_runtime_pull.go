//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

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
	// The branch's tip once this device rewrote it, nil before.
	staged    *EvsGitOid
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
	// The pull request the host had open from the branch at the last read, "" for none.
	opened string
}

// A key distinct from the approval gate's own context.
type programImportGrantKey struct{}

var _ programImportPullHost = (*programImportDraft)(nil)

// See ProgramImportBranchHost. The push has already reached the person's store: what comes of it here refuses nothing.
func (self *programImportRuntime) ImportBranchPushed(ctx context.Context, execution ProgramImportExecution, repoId Id, name string, tip EvsGitOid) string {
	if !strings.HasPrefix(name, "ur/"+self.ref.Name+"/") {
		return ""
	}
	state, err := self.verified(ctx)
	if err != nil {
		return ""
	}
	current, err := state.execution(self.owner.networkId)
	if err != nil || *current != execution {
		return ""
	}
	repo, err := self.repository(ctx, repoId)
	if err != nil {
		return ""
	}
	return self.propose(ctx, repo, &programImportPushed{execution: execution, repoId: repoId, branch: name, tip: tip})
}

// What the import pushed, as this device reads it from the person's store. Its caller closes it.
func (self *programImportRuntime) pushedBranch(ctx context.Context, repo programImportRepository, pushed *programImportPushed) (*programImportBranch, Id, []string, error) {
	source, connection, models, err := repo.branch(ctx, pushed.execution, pushed.branch, pushed.tip)
	if err != nil {
		return nil, Id{}, nil, err
	}
	if source == nil {
		return nil, Id{}, nil, errProgramPullParked
	}
	branch := *source
	branch.Commits = slices.Clone(source.Commits)
	branch.Version, err = self.owner.settings.importVersion(ctx, self.ref)
	if err == nil && (source.Run != pushed.execution.RunId || source.Branch != pushed.branch || source.Tip != pushed.tip ||
		branch.Version == nil || branch.Version.EntryId != pushed.execution.EntryId) {
		err = ErrProgramImportChanged
	}
	if err != nil {
		source.close()
		return nil, Id{}, nil, err
	}
	return &branch, connection, models, nil
}

// Files a pushed branch as open work and puts its pull request to the person. Answers the fetch that brings the branch
// to their own clone where there is no request of it for them to decide, and "" where there is one.
func (self *programImportRuntime) propose(ctx context.Context, repo programImportRepository, pushed *programImportPushed) string {
	branch, connection, models, err := self.pushedBranch(ctx, repo, pushed)
	if err != nil {
		return ""
	}
	defer branch.close()
	fetch, err := branch.fetch()
	if err != nil {
		return ""
	}
	draft := &programImportDraft{runtime: self, repo: repo, repoId: pushed.repoId, store: branch.Repository, execution: pushed.execution, branch: pushed.branch, tip: pushed.tip}
	// Open work from this push on, whatever its person decides, at the commits the store has: this device's own once it
	// rewrote them.
	defer func() { self.fileBranch(ctx, pushed.execution, branch, draft.head()) }()
	gate, err := self.owner.member.ApprovalGate()
	if err != nil || gate == nil || connection == (Id{}) || branch.Title == "" || branch.Body == "" ||
		self.owner.askedPull(gate, pushed.execution.EntryId, branch.Repository, pushed.branch, pushed.tip) {
		return fetch
	}
	// the import's one place is taken before anything is asked, so nobody is asked about what can't be delivered
	if self.owner.live.pushedAgain(pushed) || !self.owner.live.takePull(draft) {
		return fetch
	}
	if err := self.ask(ctx, draft, branch, connection, models); err != nil {
		self.owner.live.dropPull(draft)
		return fetch
	}
	// the push ends here; the request outlasts it, and the device's end alone cuts it short
	go draft.awaitTap(self.owner.member.ctx, self.owner.deliverImportPull)
	return ""
}

// Stages draft's branch and asks the person for its pull request.
func (self *programImportRuntime) ask(ctx context.Context, draft *programImportDraft, branch *programImportBranch, connection Id, models []string) error {
	secrets, err := self.owner.member.SecretMatcher()
	if err != nil || secrets == nil {
		return errProgramPullParked
	}
	// Bind the staged text and objects before filing. The gate chooses
	// the real request id used to derive the action and effect key.
	review, _, err := branch.review(ctx, draft, NewId(), connection, branch.Title, branch.Body, models, secrets)
	if err != nil {
		return err
	}
	summary, err := importPullSummary(review.proposal)
	if err != nil || SafetySecretHolds(summary, secrets) {
		return errProgramPullParked
	}
	stored, err := ParseStoredCanonicalAction(review.action)
	if err != nil {
		return err
	}
	action, err := importPersonalAction(stored, draft.execution, summary)
	if err != nil {
		return err
	}
	draft.request, err = self.file(ctx, action)
	if err != nil {
		return err
	}
	proposal := review.proposal.clone()
	proposal.Request, proposal.Action = draft.request.ApprovalId(), ProgramSha256{}
	asked, err := proposal.review(ctx, draft, secrets)
	if err != nil {
		return err
	}
	if !bytes.Equal(asked.action, review.action) || !bytes.Equal(asked.proposal.Action[:], draft.request.Request.GetActionId()) ||
		!self.owner.live.offerPull(draft, asked) {
		return errProgramPullParked
	}
	return nil
}

// Delivers this proposal once its person approved its card, on whichever device they did: that is the one tap of
// §43.12, with nothing left to press on the import's page. A proposal refused, left past its not_after or not delivered
// gives its place to the import's next one, and its branch stays open work (fileBranch). A yes to work the import has
// pushed past since opens nothing: the branch as it is now is put to its person.
func (self *programImportDraft) awaitTap(ctx context.Context, deliver func(ctx context.Context, draft *programImportDraft) error) {
	owner := self.runtime.owner
	defer owner.live.dropPull(self)
	gate, err := owner.member.ApprovalGate()
	if err != nil {
		return
	}
	if _, err := self.runtime.approved(ctx, gate, self.request, true); err != nil {
		return
	}
	if newer := owner.live.pushedSince(self); newer != nil && newer.tip != self.tip && newer.tip != self.head() {
		owner.live.dropPull(self)
		if self.runtime.installed(ctx) == nil {
			self.runtime.propose(ctx, self.repo, newer)
		}
		return
	}
	if err := deliver(ctx, self); err != nil && ctx.Err() == nil && self.completed.Load() == nil {
		owner.member.log.Warningf("[programs]an import's approved pull request was not opened; its branch stays in the store")
	}
}

// The branch's tip as the store has it, as far as this draft moved it.
func (self *programImportDraft) head() EvsGitOid {
	if self.staged != nil {
		return *self.staged
	}
	return self.tip
}

// Reject a version that is not installed any more, or a newly protected destination, before every effect. The import may
// be at rest or stopped: its person decides when they come to the card. The proof reads the person's record from the
// store, so a delivery takes one right before each thing it does, the yes it spends, the push, the draft and the
// branch's row, and asks standing between them (§43.12).
func (self *programImportDraft) current(ctx context.Context) error {
	if self.standing(ctx) != nil || self.runtime.installed(ctx) != nil {
		return errProgramPullParked
	}
	return ctx.Err()
}

// What of current asks the store nothing.
func (self *programImportDraft) standing(ctx context.Context) error {
	protection, err := self.repo.protection(ctx, self.branch)
	if err != nil || protection.blocked(self.execution.NetworkId, self.repoId, self.branch) || self.runtime.standing(ctx) != nil {
		return errProgramPullParked
	}
	return ctx.Err()
}

// The delivery of this draft that ctx is in, nil outside one.
func (self *programImportDraft) delivery(ctx context.Context) *programImportGrant {
	if grant, _ := ctx.Value(programImportGrantKey{}).(*programImportGrant); grant != nil && grant.draft == self {
		return grant
	}
	return nil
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
	if err := self.repo.stage(ctx, self.execution, oldTip, proposal, commits); err != nil {
		return err
	}
	head, err := evsGitOidDecodeHex([]byte(proposal.NewHead))
	if err != nil {
		return errProgramPullParked
	}
	self.staged = &head
	return nil
}

// Resolve the actual service policy and exact serializer on every read
// and again before delivery. Never take a guest-supplied url or token.
func (self *programImportDraft) service(ctx context.Context, call ServiceCall) (SidecarEffect, error) {
	if self.runtime.sends != nil {
		return self.runtime.sends(ctx, call)
	}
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
	if _, err := component.hold(env, judgment.call, false); err != nil {
		return nil, errProgramPullParked
	}
	return &serviceWriteEffect{component: component, env: env, judgment: judgment, arguments: args}, nil
}

// Reconcile the remote head, unpublished history and connection against
// the local signed installation and the reviewed service call. A delivery's
// own reads change nothing, and the installation is proved before each of its acts.
func (self *programImportDraft) Read(ctx context.Context, p programPullProposal) (*programPullView, error) {
	current, grant := self.current, self.delivery(ctx)
	if grant != nil {
		current = self.standing
	}
	if p.Branch != self.branch || p.Run != self.execution.RunId || p.Program != self.execution.ProgramId ||
		p.ImportEntry != self.execution.EntryId.String() || p.ImportName != self.runtime.ref.Name || current(ctx) != nil {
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
	if grant != nil {
		grant.opened = copy.OpenPull
	}
	return &copy, nil
}

// The returned value never grants permission to send outside Run. It does nothing itself:
// Push and Send prove the installation again, each right before what it does.
func (self *programImportDraft) Permit(ctx context.Context, id Id) (*programPullPermit, error) {
	if self.request == nil || id != self.request.ApprovalId() || self.standing(ctx) != nil {
		return nil, errProgramPullParked
	}
	if finished := self.completed.Load(); finished != nil {
		copy := *finished
		return &copy, nil
	}
	grant := self.delivery(ctx)
	if grant == nil || !self.runtime.owner.importClock().Now().Before(grant.expires) {
		return nil, errProgramPullParked
	}
	permit := grant.permit
	return &permit, nil
}

// Compare-and-swap exactly once, never force and never retry on uncertainty.
func (self *programImportDraft) Push(ctx context.Context, p programPullProposal, permit programPullPermit) error {
	grant := self.delivery(ctx)
	if grant == nil || grant.permit != permit || p.Request != permit.Request ||
		p.NewHead != self.review.proposal.NewHead || p.Branch != self.branch || p.OldHead != "" || self.current(ctx) != nil ||
		!self.runtime.owner.importClock().Now().Before(grant.expires) || !grant.pushed.CompareAndSwap(false, true) {
		return errProgramPullParked
	}
	return self.repo.push(ctx, self.review.proposal.clone(), permit)
}

// The member's ordinary dispatcher owns the durable effect key, token
// lifetime, policy recheck and exactly one draft request.
func (self *programImportDraft) Send(ctx context.Context, call ServiceCall, permit programPullPermit) error {
	grant := self.delivery(ctx)
	if grant == nil || grant.permit != permit || call != self.review.call {
		return errProgramPullParked
	}
	if !grant.pushed.Load() {
		// a delivery that began before pushed the branch, or nobody did: only the host says which
		if view, err := self.Read(ctx, self.review.proposal.clone()); err != nil || !view.Pushed || view.Sent {
			return errProgramPullParked
		}
	}
	effect, err := self.service(ctx, call)
	if err != nil || self.current(ctx) != nil || !self.runtime.owner.importClock().Now().Before(grant.expires) ||
		!grant.sent.CompareAndSwap(false, true) {
		return errProgramPullParked
	}
	grant.result, err = effect.Run(ctx, permit.EffectKey[:])
	return err
}

// Whether other is this owner as an earlier service of the device made it.
func (self *programImportOwner) sameDevice(ctx context.Context, other *programImportOwner) bool {
	return self.current(ctx) == nil && self.member == other.member && self.scope == other.scope && self.deviceId == other.deviceId &&
		self.provider != nil && other.provider != nil && self.provider.launcher == other.provider.launcher && self.provider.host == other.provider.host
}

// Only the exact waiting card may spend this signed service decision. Both
// effects run before the gate records success, and a second invocation
// can only reconcile a previously completed service result.
func (self *programImportOwner) authorizeImportPull(ctx context.Context, draft *programImportDraft, review *programPullReview) error {
	if draft == nil || draft.request == nil || review == nil || draft.review == nil || draft.review.digest != review.digest ||
		self != draft.runtime.owner && !self.sameDevice(ctx, draft.runtime.owner) {
		return errProgramPullParked
	}
	waiting := func(check func(ctx context.Context) error) func(ctx context.Context) error {
		return func(ctx context.Context) error {
			if !self.live.pullWaits(draft) || check(ctx) != nil {
				return errProgramPullParked
			}
			return ctx.Err()
		}
	}
	standing := waiting(draft.standing)
	if standing(ctx) != nil {
		return errProgramPullParked
	}
	action, err := importPersonalAction(draft.request.Action, draft.execution, draft.request.Request.GetSummary())
	if err != nil {
		return err
	}
	// the last proof before the yes is spent is spend's own, and the delivery begins with standing
	effect := &programImportRuntimeEffect{request: draft.request, current: waiting(draft.current), standing: standing, joint: draft.review.digest}
	effect.deliver = func(ctx context.Context, permit programPullPermit) ([]byte, error) {
		grant := &programImportGrant{draft: draft, permit: permit, expires: effect.expires}
		if err := draft.review.deliver(context.WithValue(ctx, programImportGrantKey{}, grant), draft); err != nil {
			return nil, errProgramPullParked
		}
		if !grant.sent.Load() {
			// a delivery that began before had opened it, which its host says and no answer kept here does
			grant.result = []byte("{}")
		}
		draft.completed.Store(&permit)
		draft.filePull(ctx, grant.opened)
		return grant.result, nil
	}
	return draft.runtime.spend(ctx, action, effect)
}

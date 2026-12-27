//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The pull requests of imports that wait for their person (DESIGN-COMPUTE §43.12's tap row; IMP-9). The person comes to a
// card when they come to it, long after the turn that made it:
//
//	whose     a proposal is of the version installed, not of one start of it: it waits through a turn's end, an idle stop,
//	          a stop and the next start, since nothing of the enclave takes part in a delivery. An update or a removal
//	          ends it, whatever its person answers then
//	one       one of an import waits at a time. A push to its branch meanwhile makes the card one of older work: a yes to
//	          it opens nothing, and the branch as it stands by then is put to the person, also where the process that
//	          saw the push is over
//	lost      the request is in this device's approval ledger, so one whose wait ended with the process, or whose delivery
//	          met a host, a store or a connection out of reach, is taken up again by the keeper's pass until its
//	          not_after. What was sent before is read back from the host and never sent again
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

// A proposal that waits. Its review is nil until its request is filed, while its place is taken already.
type programImportWaitingPull struct {
	draft *programImportDraft
	// What the import pushed to the same branch since, nil for nothing.
	newer *programImportPushed
}

// A branch of the import's as one of its runs pushed it.
type programImportPushed struct {
	execution ProgramImportExecution
	repoId    Id
	branch    string
	tip       EvsGitOid
}

// A branch whose every push is the import's own and that stands at tip now, not where it was looked for.
type programImportBranchMovedError struct {
	tip EvsGitOid
}

// See error.
func (self *programImportBranchMovedError) Error() string {
	return "the import's branch stands at " + self.tip.String() + " now"
}

// Nothing is done with work the branch has moved past.
func (self *programImportBranchMovedError) Unwrap() error { return errProgramPullParked }

// When a request that was taken up before is tried again.
type programImportPullTry struct {
	count uint
	next  time.Time
}

// The proposal that waits for the person of this installation, nil for none. The caller holds stateLock.
func (self *programImportLiveRegistry) pullWithLock(programId Id, entryId Id) *programImportWaitingPull {
	if pull := self.programIdPulls[programId]; pull != nil && pull.draft.execution.EntryId == entryId {
		return pull
	}
	return nil
}

// Takes the import's one place for draft, false where another proposal of the same installation has it.
func (self *programImportLiveRegistry) takePull(draft *programImportDraft) bool {
	return self.takeOlderPull(draft, nil)
}

// takePull for a draft whose branch the import pushed to since, newer, which is nil for nothing.
func (self *programImportLiveRegistry) takeOlderPull(draft *programImportDraft, newer *programImportPushed) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.pullWithLock(draft.execution.ProgramId, draft.execution.EntryId) != nil {
		return false
	}
	if self.programIdPulls == nil {
		self.programIdPulls = map[Id]*programImportWaitingPull{}
	}
	self.programIdPulls[draft.execution.ProgramId] = &programImportWaitingPull{draft: draft, newer: newer}
	return true
}

// Shows draft, whose request is filed and whose review is whole, on the import's page. False where it lost its place.
func (self *programImportLiveRegistry) offerPull(draft *programImportDraft, review *programPullReview) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	pull := self.pullWithLock(draft.execution.ProgramId, draft.execution.EntryId)
	if pull == nil || pull.draft != draft {
		return false
	}
	draft.review = review
	if control := self.programIdControls[draft.execution.ProgramId]; control != nil {
		control.revision, control.raise = NewId(), nil
	}
	return true
}

// Whether draft is still what waits.
func (self *programImportLiveRegistry) pullWaits(draft *programImportDraft) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	pull := self.pullWithLock(draft.execution.ProgramId, draft.execution.EntryId)
	return pull != nil && pull.draft == draft && draft.review != nil
}

// Notes a push to the branch of the proposal that waits, for its person's yes. False where it is another branch's.
func (self *programImportLiveRegistry) pushedAgain(pushed *programImportPushed) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	pull := self.pullWithLock(pushed.execution.ProgramId, pushed.execution.EntryId)
	if pull == nil || pull.draft.repoId != pushed.repoId || pull.draft.branch != pushed.branch {
		return false
	}
	pull.newer = pushed
	return true
}

// What the import pushed to draft's branch since it was proposed, nil for nothing.
func (self *programImportLiveRegistry) pushedSince(draft *programImportDraft) *programImportPushed {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if pull := self.pullWithLock(draft.execution.ProgramId, draft.execution.EntryId); pull != nil && pull.draft == draft {
		return pull.newer
	}
	return nil
}

// Takes draft's proposal back where it is still the one that waits, so the import's next one can.
func (self *programImportLiveRegistry) dropPull(draft *programImportDraft) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if pull := self.programIdPulls[draft.execution.ProgramId]; pull != nil && pull.draft == draft {
		delete(self.programIdPulls, draft.execution.ProgramId)
		if control := self.programIdControls[draft.execution.ProgramId]; control != nil {
			control.revision = NewId()
		}
	}
}

// Whether the request may be taken up now, which counts as a try: the pause before the next one doubles, up to the
// longest of settings.
func (self *programImportLiveRegistry) tryPull(approvalId Id, now time.Time, settings *ProgramImportKeeperSettings) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	try := self.approvalIdPullTries[approvalId]
	if try == nil {
		if self.approvalIdPullTries == nil {
			self.approvalIdPullTries = map[Id]*programImportPullTry{}
		}
		try = &programImportPullTry{}
		self.approvalIdPullTries[approvalId] = try
	}
	if now.Before(try.next) {
		return false
	}
	pause := settings.CheckInterval
	for range try.count {
		if settings.PullRetryMaxWait <= pause {
			break
		}
		pause *= 2
	}
	try.count += 1
	try.next = now.Add(min(pause, settings.PullRetryMaxWait))
	return true
}

// Forgets the tries of the requests that are over.
func (self *programImportLiveRegistry) keepPullTries(open []Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for approvalId := range self.approvalIdPullTries {
		if !slices.Contains(open, approvalId) {
			delete(self.approvalIdPullTries, approvalId)
		}
	}
}

// The proposal as its request has it: what the card shows its person, and what this device takes the delivery up from.
func importPullSummary(proposal programPullProposal) (string, error) {
	proposal = proposal.clone()
	proposal.Request, proposal.Action = Id{}, ProgramSha256{}
	raw, err := programCanonicalJson(proposal)
	return string(raw), err
}

// The import's pull request that request asks for, nil for any other request.
func importPullAsked(request *StoredApprovalRequest) *programPullProposal {
	if !request.Request.GetTainted() || request.Request.GetUses() != 1 {
		return nil
	}
	proposal := &programPullProposal{}
	decoder := json.NewDecoder(strings.NewReader(request.Request.GetSummary()))
	decoder.DisallowUnknownFields()
	if decoder.Decode(proposal) != nil || proposal.ImportName == "" || proposal.ImportEntry == "" || proposal.Store == "" ||
		!bytes.Equal(request.Request.GetRunId(), proposal.Run.Bytes()) {
		return nil
	}
	return proposal
}

// Whether this device ever put the branch to its person as it is at tip, whatever they answered: a push that moves
// nothing doesn't ask them again.
func (self *programImportOwner) askedPull(gate *ApprovalGate, entryId Id, store string, branch string, tip EvsGitOid) bool {
	return slices.ContainsFunc(gate.Inbox().requestsOf(SidecarActionServiceWrite), func(request *StoredApprovalRequest) bool {
		proposal := importPullAsked(request)
		return proposal != nil && proposal.ImportEntry == entryId.String() && proposal.Store == store && proposal.Branch == branch &&
			proposal.NewHead == tip.String()
	})
}

// Whether request is the last this device put to its person of the branch it proposes: an older one has nothing left to
// say of what the import pushed since.
func (self *programImportOwner) newestPull(gate *ApprovalGate, request *StoredApprovalRequest) bool {
	proposal := importPullAsked(request)
	if proposal == nil {
		return false
	}
	// newest first
	requests := gate.Inbox().requestsOf(SidecarActionServiceWrite)
	at := slices.IndexFunc(requests, func(other *StoredApprovalRequest) bool {
		asked := importPullAsked(other)
		return asked != nil && asked.ImportEntry == proposal.ImportEntry && asked.Store == proposal.Store && asked.Branch == proposal.Branch
	})
	return 0 <= at && requests[at].ApprovalId() == request.ApprovalId()
}

// Takes up again each pull request that was asked for by an import installed here, that its person may still approve or
// has approved, and that this process does not see to: the one before it ended, or a delivery failed on its way. One
// that can't be taken up now waits longer each time. resume takes up one, as resumePull does.
func (self *programImportOwner) resumePulls(ctx context.Context, items []*ProgramImportProgress, settings *ProgramImportKeeperSettings,
	resume func(ctx context.Context, item *ProgramImportProgress, request *StoredApprovalRequest, proposal *programPullProposal) error) error {
	gate, err := self.member.ApprovalGate()
	if err != nil || gate == nil {
		// without its approvals this device asked for nothing
		return nil
	}
	now := gate.args.Clock.Now()
	open, failures := []Id{}, []error{}
	for _, request := range gate.Inbox().requestsOf(SidecarActionServiceWrite) {
		proposal := importPullAsked(request)
		if proposal == nil || !bytes.Equal(request.Request.GetRequesterSidecarId(), self.deviceId.Bytes()) {
			continue
		}
		at := slices.IndexFunc(items, func(item *ProgramImportProgress) bool {
			return item.installedEntryId != (Id{}) && item.programId == proposal.Program && item.installedEntryId.String() == proposal.ImportEntry
		})
		if at < 0 {
			continue
		}
		approvalId := request.ApprovalId()
		status, err := gate.Inbox().Status(approvalId)
		if err != nil || !now.Before(status.NotAfter) ||
			status.State != ApprovalStatusPending && status.State != ApprovalStatusApproved && status.State != ApprovalStatusUncertain {
			continue
		}
		open = append(open, approvalId)
		if self.live.pullTaken(items[at]) || !self.live.tryPull(approvalId, now, settings) {
			continue
		}
		checkCtx, cancel := context.WithTimeout(ctx, settings.CheckTimeout)
		if err := resume(checkCtx, items[at], request, proposal); err != nil {
			failures = append(failures, err)
		}
		cancel()
	}
	self.live.keepPullTries(open)
	return errors.Join(failures...)
}

// Whether a proposal of the installed import has its one place.
func (self *programImportLiveRegistry) pullTaken(item *ProgramImportProgress) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.pullWithLock(item.programId, item.installedEntryId) != nil
}

// Waits for the person's yes to request again. The proposal is read anew from the branch in their store, and has to come
// out as their card shows it, byte for byte.
func (self *programImportOwner) resumePull(ctx context.Context, item *ProgramImportProgress, request *StoredApprovalRequest, proposal *programPullProposal) error {
	enclaveId, err := ParseId(item.Reference.Enclave)
	if err != nil {
		return ErrProgramImportChanged
	}
	remote, err := ParseGitRemoteUrl(gitRemoteScheme + proposal.Store)
	if err != nil {
		return ErrProgramImportChanged
	}
	head, err := evsGitOidDecodeHex([]byte(proposal.NewHead))
	if err != nil {
		return ErrProgramImportChanged
	}
	// which start of its enclave the run was in says nothing any more, and nothing asks for it
	execution := ProgramImportExecution{NetworkId: self.networkId, MemberId: self.scope.memberId, ProgramId: item.programId, EntryId: item.installedEntryId,
		EnclaveId: enclaveId, AgentId: recordIdOf(request.Request.GetAgentId()), RunId: proposal.Run, Tainted: true}
	runtime := &programImportRuntime{owner: self, ref: item.Reference.clone(), binding: programImportBinding{MemberId: self.scope.memberId,
		ProgramId: item.programId, EntryId: item.installedEntryId, EnclaveId: enclaveId, AgentId: execution.AgentId, Seal: item.Seal}}
	repo, err := runtime.repository(ctx, remote.RepoId)
	if err != nil {
		return err
	}
	return runtime.resume(ctx, repo, &programImportPushed{execution: execution, repoId: remote.RepoId, branch: proposal.Branch, tip: head}, request)
}

// See programImportOwner.resumePull.
func (self *programImportRuntime) resume(ctx context.Context, repo programImportRepository, pushed *programImportPushed, request *StoredApprovalRequest) error {
	if err := self.installed(ctx); err != nil {
		return err
	}
	branch, connection, models, err := self.pushedBranch(ctx, repo, pushed)
	if moved := (*programImportBranchMovedError)(nil); errors.As(err, &moved) {
		return self.resumeOlder(ctx, repo, pushed, request, moved.tip)
	}
	if err != nil {
		return err
	}
	defer branch.close()
	if connection == (Id{}) {
		return errProgramPullParked
	}
	secrets, err := self.owner.member.SecretMatcher()
	if err != nil || secrets == nil {
		return errProgramPullParked
	}
	proposal, _, err := branch.prepare(ctx, request.ApprovalId(), connection, branch.Title, branch.Body, models)
	if err != nil {
		return err
	}
	if summary, err := importPullSummary(*proposal); err != nil || summary != request.Request.GetSummary() {
		return errProgramPullParked
	}
	draft := &programImportDraft{runtime: self, repo: repo, repoId: pushed.repoId, store: branch.Repository, execution: pushed.execution,
		branch: pushed.branch, tip: pushed.tip, request: request}
	review, err := proposal.resume(ctx, draft, secrets)
	if err != nil {
		return err
	}
	if !bytes.Equal(review.action, request.Action.Bytes) || !bytes.Equal(review.proposal.Action[:], request.Request.GetActionId()) {
		return errProgramPullParked
	}
	if !self.owner.live.takePull(draft) || !self.owner.live.offerPull(draft, review) {
		// one of the import's newer pushes has the place
		return nil
	}
	go draft.awaitTap(self.owner.member.ctx, self.owner.deliverImportPull)
	return nil
}

// resume for a request whose branch the import has pushed past, to tip: the yes to it is waited for as awaitTap waits
// where this process saw that push, and puts the branch as it stands then to the person. The run that pushed tip is not
// known any more, so what they are asked names the run of this request.
func (self *programImportRuntime) resumeOlder(ctx context.Context, repo programImportRepository, pushed *programImportPushed, request *StoredApprovalRequest, tip EvsGitOid) error {
	gate, err := self.owner.member.ApprovalGate()
	if err != nil {
		return err
	}
	if gate == nil {
		return errProgramPullParked
	}
	if status, err := gate.Inbox().Status(request.ApprovalId()); err != nil || status.State == ApprovalStatusUncertain {
		// a delivery of the older work began, and what became of it is its host's to say
		return errProgramPullParked
	}
	if !self.owner.newestPull(gate, request) {
		// the person was asked about the branch since
		return nil
	}
	newer := *pushed
	newer.tip = tip
	branch, connection, _, err := self.pushedBranch(ctx, repo, &newer)
	if err != nil {
		return err
	}
	defer branch.close()
	if self.owner.askedPull(gate, pushed.execution.EntryId, branch.Repository, pushed.branch, tip) {
		// a head they were asked about before
		return nil
	}
	if connection == (Id{}) || branch.Title == "" || branch.Body == "" {
		// no pull request can be asked for now
		return errProgramPullParked
	}
	draft := &programImportDraft{runtime: self, repo: repo, repoId: pushed.repoId, store: branch.Repository, execution: pushed.execution,
		branch: pushed.branch, tip: pushed.tip, request: request}
	if self.owner.live.takeOlderPull(draft, &newer) {
		go draft.awaitTap(self.owner.member.ctx, self.owner.deliverImportPull)
	}
	return nil
}

// Proves that the version which pushed the branch is the one installed now, neither updated nor removed since, and what
// its receipt sealed. Whether its enclave runs is not asked: nothing of it takes part in what its person decides.
func (self *programImportRuntime) installed(ctx context.Context) error {
	owner := self.owner
	return self.lookOnce(ctx, func(ctx context.Context) error {
		if self.stands != nil {
			return self.stands(ctx)
		}
		if err := owner.current(ctx); err != nil {
			return err
		}
		version, err := owner.settings.importVersion(ctx, self.ref)
		if err != nil {
			return err
		}
		b := self.binding
		if version == nil || version.EntryId != b.EntryId || version.Program.Id != b.ProgramId || version.Program.Trusted || b.MemberId != owner.scope.memberId {
			return ErrProgramImportChanged
		}
		receipt, err := owner.importReceipt(ctx, version)
		if err != nil {
			return err
		}
		if receipt == nil || b.Seal == (ProgramSha256{}) || receipt.Seal != b.Seal {
			return ErrProgramImportChanged
		}
		return ctx.Err()
	})
}

// What of installed asks the store nothing: this device's enrollment, its member's vault and its import provider.
func (self *programImportRuntime) standing(ctx context.Context) error {
	if self.stands != nil {
		return ctx.Err()
	}
	return self.owner.current(ctx)
}

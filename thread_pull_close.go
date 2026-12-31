//go:build !ios_extension && !sidecar_http

// §36.13 leaves a pull request open by default. Closing one is a separate §25.10 outward action.
// Neither the checkout's remote nor a URL supplied by a caller can select an account or host.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
)

// The archived thread on one verified member device. This scope originates in the authenticated record.
type ThreadPullScope struct {
	Member      Id
	Holder      Id
	Thread      Id
	Revision    Id
	Repository  string
	Branch      string
	PullRequest string
}

// A trusted host may offer an exact conditional close using its already connected account. The host must
// check its own current grant, connection, repository mapping, pull identity and revision on every call.
// It must return an existing idempotent service effect, never a URL or a command from the agent.
type ThreadPullCloser interface {
	ResolveThreadClose(ctx context.Context, scope ThreadPullScope) (*ThreadPullWrite, error)
}

// Only a close of this revision, through the service connection's own current policy and write effect.
// No bearer credentials belong here. The effect must recheck policy and the condition before the write.
type ThreadPullWrite struct {
	Scope    ThreadPullScope
	Revision string
	Call     ServiceCall
	Effect   SidecarEffect
	Secrets  SafetySecretMatcher
}

// Commit to the exact reviewed operation while keeping all connection detail out of the thread and its log.
func (self *threadWorkHost) resolvePullClose(ctx context.Context, scope ThreadPullScope) (*SidecarAction, string, error) {
	connection, ok := self.runner.(ThreadPullCloser)
	if !ok || self.approve == nil || self.drops == nil || scope.PullRequest == "" || scope.Repository == "" ||
		scope.Thread == (Id{}) || scope.Revision == (Id{}) || scope.Member == (Id{}) || scope.Holder == (Id{}) {
		return nil, "", ErrThreadNeedsOwner
	}
	place, _, err := self.drops.resolve()
	if err != nil || place.Member != scope.Member || place.Holder != scope.Holder {
		return nil, "", ErrSidecarApprovalAuthority
	}
	write, err := connection.ResolveThreadClose(ctx, scope)
	if err != nil || write == nil || write.Scope != scope || write.Revision == "" || write.Effect == nil {
		return nil, "", ErrThreadReviewChanged
	}
	call := write.Call
	if call.RepoId == (Id{}) || call.Account == "" || call.Service == "" || call.Host == "" || call.Path == "" ||
		call.Query != "" || call.Method != "PATCH" && call.Method != "POST" && call.Method != "PUT" ||
		call.Class != ServiceRuleSend && call.Class != ServiceRuleWrite {
		return nil, "", ErrSidecarApprovalAuthority
	}
	stored, err := ServiceWriteAction(&ServiceWriteActionArgs{Call: &call, Secrets: write.Secrets})
	if err != nil {
		return nil, "", err
	}
	action, err := NewSidecarAction(stored, SidecarRiskHigh, SidecarRiskHigh, nil, nil)
	if err != nil {
		return nil, "", err
	}
	action.Summary = "Close pull request " + scope.PullRequest + " in " + scope.Repository
	action.Effect = write.Effect
	raw, err := json.Marshal([]any{scope, write.Revision, call, action.Canonical})
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(raw)
	return action, hex.EncodeToString(sum[:]), nil
}

// The drop leaves t's pull request as it is. One that its host has closed already is not said to stay open: the thread
// says that it was closed.
func (self *threadDecision) notePullOpen(t *Thread) {
	if !threadPullClosed(t) {
		self.preview.note(ThreadNote{Id: ThreadNotePullOpen}, "The pull request will stay open. Close it on its host.")
	}
}

// Only individual local drops can opt in. A missing grant or an offline host never prevents keeping
// the pull request open. A selected close instead refuses if the reviewed connection has gone away.
func (self *threadWorkHost) previewPullClose(ctx context.Context, d *threadDecision, choice *ThreadChoice, place threadArchivePlace) error {
	v := d.version
	t := v.Thread
	if t.Where.PullRequest == "" || choice.Verb != ThreadDrop {
		return nil
	}
	scope := ThreadPullScope{Member: place.Member, Holder: place.Holder, Thread: t.Id, Revision: v.EntryId,
		Repository: t.Where.Repository, Branch: t.Where.Branch, PullRequest: t.Where.PullRequest}
	proof := ""
	if v.Pending && !v.Forked {
		// with no vault to take it the sheet offers no close
		if landed, err := d.store.land(ctx, t.Id, v.EntryId); err == nil {
			v = landed
		}
	}
	if !v.Flagged && !v.Pending && !v.Forked {
		_, proof, _ = self.resolvePullClose(ctx, scope)
	}
	if proof == "" {
		if choice.ClosePull {
			return ErrSidecarApprovalAuthority
		}
		d.notePullOpen(t)
		return nil
	}
	d.preview.ClosePullAvailable = true
	d.preview.PullProof = proof
	if choice.ClosePull {
		d.pull = &threadPullEffect{host: self, scope: scope, store: d.store, proof: proof}
		d.preview.note(ThreadNote{Id: ThreadNotePullCloses, Text: scope.PullRequest}, "After Drop, ask separately to close pull request "+scope.PullRequest+". Restore cannot reopen it.")
	} else {
		d.preview.note(ThreadNote{Id: ThreadNotePullLeft, Text: scope.PullRequest}, "Leave pull request "+scope.PullRequest+" open.")
	}
	return nil
}

// The service grant cannot be spent for another drop or after a Restore.
type threadPullEffect struct {
	host      *threadWorkHost
	scope     ThreadPullScope
	store     *ThreadStore
	proof     string
	dropped   Id
	canonical []byte
}

// Re-read the current holder, connection, operation and reviewed pull revision at each boundary.
func (self *threadPullEffect) current(ctx context.Context) (*SidecarAction, error) {
	v, err := self.store.Get(ctx, self.scope.Thread)
	if err != nil || v == nil || v.Pending || v.Flagged || v.Forked || v.EntryId != self.dropped || v.Thread.State != ThreadStateDropped {
		return nil, ErrThreadReviewChanged
	}
	action, proof, err := self.host.resolvePullClose(ctx, self.scope)
	if err != nil || proof != self.proof {
		return nil, ErrThreadReviewChanged
	}
	return action, nil
}

// A separate approval for the exact connection write. No standing Finish permit or Drop confirmation
// authorizes this effect. A refusal leaves the successfully archived thread dropped and its pull open.
func (self *threadPullEffect) request(ctx context.Context, dropped Id) error {
	self.dropped = dropped
	if _, err := self.store.land(ctx, self.scope.Thread, dropped); err != nil {
		return err
	}
	action, err := self.current(ctx)
	if err != nil {
		return err
	}
	self.canonical = bytes.Clone(action.Canonical)
	action.Effect = self
	if err := self.host.approve(ctx, action); err != nil {
		return err
	}
	if action.Outcome == nil || action.Outcome.State != ApprovalOutcomeDone {
		return ErrSidecarEffectNotDone
	}
	return nil
}

// The actual service effect retains its own once-only ledger. Require a fresh signed spend for its key.
func (self *threadPullEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	spend, ok := ApprovalSpendFromContext(ctx)
	if !ok || !bytes.Equal(spend.Action, self.canonical) {
		return nil, ErrSidecarEffectNotDone
	}
	key := ApprovalEffectKey(spend.ApprovalId, ApprovalActionId(spend.ApprovalId, self.canonical))
	if !bytes.Equal(key[:], effectKey) {
		return nil, ErrSidecarEffectNotDone
	}
	action, err := self.current(ctx)
	if err != nil || !bytes.Equal(action.Canonical, self.canonical) {
		return nil, errors.Join(ErrSidecarEffectNotDone, err)
	}
	return action.Effect.Run(ctx, effectKey)
}

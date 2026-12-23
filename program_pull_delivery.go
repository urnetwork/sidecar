//go:build !ios_extension && !sidecar_http

// The person's trusted review covers an exact local branch and one exact
// connected-service draft action. The service approval alone grants no push.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// The bounded, immutable proposal displayed in the private review. The
// branch is staged in EVS before a review can begin. No credentials enter it.
// Ready says that a template's draft is marked ready once CI passes on NewHead
// (§41.12), and an import's never is.
type programPullProposal struct {
	CommitMessages []string `json:"commit_messages,omitempty"`
	ImportEntry    string   `json:"import_entry,omitempty"`
	ImportName     string   `json:"import_name,omitempty"`
	Request        Id       `json:"request"`
	Program        Id       `json:"program"`
	Run            Id       `json:"run"`
	Connection     Id       `json:"connection"`
	Repository     string   `json:"repository"`
	// An import's repository in the person's store, <network>/id:<repo_id>, "" for a template's.
	Store   string        `json:"store,omitempty"`
	Target  string        `json:"target"`
	Base    string        `json:"base"`
	Branch  string        `json:"branch"`
	OldHead string        `json:"old_head,omitempty"`
	NewHead string        `json:"new_head"`
	Pull    string        `json:"pull,omitempty"`
	Commits []string      `json:"commits"`
	Files   []string      `json:"files"`
	Title   string        `json:"title"`
	Body    string        `json:"body"`
	Ready   bool          `json:"ready,omitempty"`
	Action  ProgramSha256 `json:"action"`
}

// The signed host reader supplies the current admission, private ownership of
// the branch, git-write grant and exact draft request. It authenticates
// program, runner, run, connection, file tree and schedule on each read.
type programPullView struct {
	// Read verifies that this exact installed generation remains current
	// and the personal request is still inside its approval deadline.
	ImportCurrent   bool
	ImportEntry     string
	ImportName      string
	ReadyGranted    bool
	Prefix          string
	Target          string
	Base            string
	Head            string
	OpenPull        string
	Program         Id
	BranchGranted   bool
	PolicyAllowsGit bool
	Protected       bool
	FastForward     bool
	Draft           ServiceCall
	Uncertain       bool
	Sent            bool
	Pushed          bool
}

// The trusted surface verifies both grants. Joint is the local decision on
// the full proposal. Action and EffectKey belong to one exact kind 26 send.
type programPullPermit struct {
	Request   Id
	Joint     ProgramSha256
	Action    ProgramSha256
	EffectKey [sha256.Size]byte
}

// All methods run outside the agent. Push must compare the approved old head
// atomically without force. Send consumes the service's durable effect key.
// Read must refuse ambiguous ownership and multiple open fixes. A lost
// response remains uncertain until the specific effect is proved by read-back.
type programPullHost interface {
	Read(context.Context, programPullProposal) (*programPullView, error)
	Permit(context.Context, Id) (*programPullPermit, error)
	Push(context.Context, programPullProposal, programPullPermit) error
	Send(context.Context, ServiceCall, programPullPermit) error
}

// Nothing else in this path can merge, close, change protection or mark ready.
type programPullReview struct {
	proposal programPullProposal
	digest   ProgramSha256
	call     ServiceCall
	action   []byte
	secrets  SafetySecretMatcher
}

var errProgramPullParked = errors.New("branch kept in EVS pending a verified personal review")

// Copy all repeated fields at every trust boundary.
func (self programPullProposal) clone() programPullProposal {
	self.Commits = slices.Clone(self.Commits)
	self.CommitMessages = slices.Clone(self.CommitMessages)
	self.Files = slices.Clone(self.Files)
	return self
}

// Enforce the private branch and target independently of the service's
// request rules. A different pull, policy, base or old head needs a new review.
func (self programPullProposal) covers(view *programPullView) bool {
	if view == nil || self.ImportName != view.ImportName || self.ImportEntry != view.ImportEntry || view.Uncertain || !view.PolicyAllowsGit || !view.BranchGranted || view.Protected || view.Program != self.Program ||
		view.Target != self.Target || view.Base != self.Base || view.Prefix == "" || !strings.HasPrefix(view.Prefix, "ur/") ||
		!strings.HasSuffix(view.Prefix, "/") || !strings.HasPrefix(self.Branch, view.Prefix) || self.Branch == self.Target ||
		!templatePath(self.Branch) || !templatePath(self.Target) || !templatePath(self.Repository) || strings.ContainsAny(self.Branch, " ~^?*[") ||
		strings.Contains(self.Branch, "..") || strings.Contains(self.Branch, "@{") || strings.HasSuffix(self.Branch, ".lock") {
		return false
	}
	if self.ImportName != "" {
		entry, err := ParseId(self.ImportEntry)
		if self.Ready || err != nil || entry == (Id{}) || entry.String() != self.ImportEntry || !view.ImportCurrent || len(self.Commits) != len(self.CommitMessages) || self.Pull != "" ||
			!isDnsLowerLdhLabel(self.ImportName) || view.Prefix != "ur/"+self.ImportName+"/" {
			return false
		}
	} else if self.ImportEntry != "" || view.ImportCurrent || self.Ready && !view.ReadyGranted {
		return false
	}
	if view.Sent {
		return view.Pushed && view.Head == self.NewHead && view.OpenPull != "" && (self.Pull == "" || self.Pull == view.OpenPull)
	}
	if view.OpenPull != self.Pull {
		return false
	}
	if view.Pushed {
		return view.Head == self.NewHead
	}
	return view.Head == self.OldHead && view.FastForward
}

// A signed service rule classifies calls. The reviewed branch and text
// also have to match the actual request. Unknown host dialects wait for
// their own typed reader rather than accepting an arbitrary send.
func (self programPullProposal) matchesDraft(call ServiceCall) bool {
	if call.Query != "" || call.Feature == "" || !call.HasBody || !templatePath(self.Repository) || strings.Count(self.Repository, "/") != 1 ||
		strings.ContainsAny(self.Repository, " ?#%") {
		return false
	}
	endpoint := "/" + self.Repository + "/pulls"
	payload := map[string]any{"title": self.Title, "body": self.Body}
	if self.Pull == "" {
		if call.Method != "POST" {
			return false
		}
		payload["draft"] = true
		payload["head"] = self.Branch
		payload["base"] = self.Target
	} else {
		if call.Method != "PATCH" || !templatePath(self.Pull) || strings.ContainsAny(self.Pull, " /?#%") {
			return false
		}
		endpoint += "/" + self.Pull
	}
	if call.Path != endpoint && call.Path != "/repos"+endpoint {
		return false
	}
	expected, err := programCanonicalJson(payload)
	if err != nil {
		return false
	}
	actual, err := CanonicalJson([]byte(call.Body))
	return err == nil && bytes.Equal(actual, expected)
}

// Construct the canonical send from a request already resolved and judged
// against the trusted host's signed definition. Unruled writes stay local.
func (self programPullProposal) canonical(view *programPullView, secrets SafetySecretMatcher) (*StoredCanonicalAction, error) {
	if !self.covers(view) || secrets == nil {
		return nil, errProgramPullParked
	}
	call := view.Draft
	if call.RepoId != self.Connection || call.Class != ServiceRuleSend || !call.Ruled || call.OwnDefinition || !self.matchesDraft(call) {
		return nil, errProgramPullParked
	}
	return ServiceWriteAction(&ServiceWriteActionArgs{Call: &call, TaintReasons: []RunTaintReason{RunTaintUntrustedData}, Secrets: secrets})
}

// Freeze both effects for a trusted review. A bare service action can never
// substitute for the separate local digest of the entire branch proposal.
func (self programPullProposal) review(ctx context.Context, host programPullHost, secrets SafetySecretMatcher) (*programPullReview, error) {
	return self.examine(ctx, host, secrets, false)
}

// The review of a proposal whose delivery may have begun: its host may have the branch by now, or the pull request too.
func (self programPullProposal) resume(ctx context.Context, host programPullHost, secrets SafetySecretMatcher) (*programPullReview, error) {
	return self.examine(ctx, host, secrets, true)
}

// Checks the whole proposal against the host's repository. With begun, a delivery of it may have started there.
func (self programPullProposal) examine(ctx context.Context, host programPullHost, secrets SafetySecretMatcher, begun bool) (*programPullReview, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if host == nil || self.Request == (Id{}) || self.Program == (Id{}) || self.Run == (Id{}) || self.Connection == (Id{}) ||
		self.Title == "" || self.Body == "" || self.Base == "" || self.NewHead == "" || self.NewHead == self.OldHead || len(self.Commits) == 0 ||
		self.Commits[len(self.Commits)-1] != self.NewHead || len(self.Files) == 0 || !slices.IsSorted(self.Files) ||
		(self.Pull == "") != (self.OldHead == "") || !programPlainText(self.Title, false) {
		return nil, errProgramPullParked
	}
	for i, file := range self.Files {
		if !templatePath(file) || i > 0 && self.Files[i-1] == file {
			return nil, errProgramPullParked
		}
	}
	self = self.clone()
	view, err := host.Read(ctx, self.clone())
	if err != nil {
		return nil, err
	}
	if view == nil || !begun && (view.Pushed || view.Sent) {
		return nil, errProgramPullParked
	}
	return self.freeze(view, secrets)
}

// Binds the proposal to its request's action and to the exact send the view allows. The proposal's own form was checked,
// by a review or by whoever built it.
func (self programPullProposal) freeze(view *programPullView, secrets SafetySecretMatcher) (*programPullReview, error) {
	self = self.clone()
	stored, err := self.canonical(view, secrets)
	if err != nil {
		return nil, err
	}
	self.Action = ApprovalActionId(self.Request, stored.Bytes)
	data, err := programCanonicalJson(self)
	if err != nil {
		return nil, err
	}
	return &programPullReview{proposal: self, digest: sha256.Sum256(data), call: view.Draft, action: slices.Clone(stored.Bytes), secrets: secrets}, nil
}

// Revalidate the exact joint tap before both the push and the one send.
func (self *programPullReview) authorized(ctx context.Context, host programPullHost) (*programPullView, *programPullPermit, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if self == nil || host == nil {
		return nil, nil, errProgramPullParked
	}
	data, err := programCanonicalJson(self.proposal)
	if err != nil || sha256.Sum256(data) != self.digest {
		return nil, nil, errProgramPullParked
	}
	view, err := host.Read(ctx, self.proposal.clone())
	if err != nil {
		return nil, nil, err
	}
	action, err := self.proposal.canonical(view, self.secrets)
	if err != nil || view.Draft != self.call || !bytes.Equal(action.Bytes, self.action) {
		return nil, nil, errProgramPullParked
	}
	grant, err := host.Permit(ctx, self.proposal.Request)
	if err != nil {
		return nil, nil, err
	}
	if grant == nil || grant.Request != self.proposal.Request || grant.Joint != self.digest || grant.Action != self.proposal.Action || grant.EffectKey != ApprovalEffectKey(grant.Request, grant.Action) {
		return nil, nil, errProgramPullParked
	}
	permit := *grant
	return view, &permit, ctx.Err()
}

// Deliver only from an unambiguous read-back. A lost response never causes
// a blind second push or service request.
func (self *programPullReview) deliver(ctx context.Context, host programPullHost) error {
	view, permit, err := self.authorized(ctx, host)
	if err != nil {
		return err
	}
	if view.Sent {
		return nil
	}
	key := permit.EffectKey
	if !view.Pushed {
		if err := host.Push(ctx, self.proposal.clone(), *permit); err != nil {
			return err
		}
		view, permit, err = self.authorized(ctx, host)
		if err != nil {
			return err
		}
	}
	if !view.Pushed || key != permit.EffectKey {
		return errProgramPullParked
	}
	if !view.Sent {
		if err := host.Send(ctx, self.call, *permit); err != nil {
			return err
		}
	}
	current, err := host.Read(ctx, self.proposal.clone())
	if err != nil {
		return err
	}
	if !self.proposal.covers(current) || !current.Sent {
		return fmt.Errorf("%w: draft status uncertain", errProgramPullParked)
	}
	return nil
}

// A ready transition has its own host permission and CI read, bound to the
// very same approved head. A draft never becomes ready merely by being pushed.
type programPullReadyHost interface {
	programPullHost
	PassingCi(context.Context, programPullProposal) (head string, passing bool, err error)
	Ready(context.Context, programPullProposal, string) error
}

// The signed policy reader and host must enforce a head comparison at Ready.
func (self *programPullReview) ready(ctx context.Context, host programPullReadyHost) error {
	view, _, err := self.authorized(ctx, host)
	if err != nil {
		return err
	}
	if self.proposal.ImportName != "" || !view.Sent || view.OpenPull == "" {
		return errProgramPullParked
	}
	proposal := self.proposal.clone()
	proposal.Pull = view.OpenPull
	head, passing, err := host.PassingCi(ctx, proposal.clone())
	if err != nil {
		return err
	}
	if !passing || head != proposal.NewHead {
		return errProgramPullParked
	}
	view, _, err = self.authorized(ctx, host)
	if err != nil {
		return err
	}
	if !view.Sent || view.OpenPull != proposal.Pull || !view.ReadyGranted {
		return errProgramPullParked
	}
	return host.Ready(ctx, proposal, head)
}

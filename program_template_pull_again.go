//go:build !ios_extension && !sidecar_http && !js

// An install's delivery taken up again after its runner stopped (DESIGN-COMPUTE §41.7, §41.12). A claim keeps its run
// id and its commit through a restart, so the next start finds what the last one did instead of doing it again:
//
//	request  the claim's own question with the very same words. A no stays a no, an unanswered one stays unanswered,
//	         and a yes is spent once
//	pull     the claim's own pull request by its words and its commit, also once the person merged or closed it,
//	         deleted its branch or added a commit of theirs while the runner waited for CI
package sidecar

import (
	"bytes"
	"context"
	"strconv"
	"strings"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What the runner's own device decides a delivery by.
type templatePullApprovals struct {
	gate    *ApprovalGate
	secrets SafetySecretMatcher
	// The device's gate, for the one action a person answered.
	authorize func(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error
}

// The runner's own, refused on another device and where its policy sends nothing.
func (self *templatePullHost) approvals() (*templatePullApprovals, error) {
	if self.host == nil || self.remote == nil {
		return nil, errTemplateNoHost
	}
	member := self.args.member
	secrets, err := member.SecretMatcher()
	if err != nil {
		return nil, err
	}
	gate, err := member.ApprovalGate()
	if err != nil {
		return nil, err
	}
	if gate == nil || gate.args.SidecarId != self.args.owner.DeviceId || member.authorizePolicy(SidecarActionServiceWrite) != nil {
		return nil, errTemplateNoHost
	}
	return &templatePullApprovals{gate: gate, secrets: secrets, authorize: member.Authorize}, nil
}

// What an earlier try of this same run already asked with these words: its request where the person's yes is still to be
// spent, or was being spent as the runner stopped, and what a spent one delivered. All nil where nothing was asked or
// the answer is still to come. A no is an error here as it was there.
func (self *templatePullHost) asked(ctx context.Context, gate *ApprovalGate, pull *templatePull, summary string) (*templateDelivered, *StoredApprovalRequest, error) {
	for _, request := range gate.Inbox().filedRequests(SidecarActionServiceWrite, &self.args.run, nil) {
		if request.Request.GetSummary() != summary || !request.Request.GetTainted() || request.Request.GetUses() != 1 ||
			!bytes.Equal(request.Request.GetRequesterSidecarId(), self.args.owner.DeviceId.Bytes()) {
			continue
		}
		id := request.ApprovalId()
		status, err := gate.Inbox().Status(id)
		if err != nil {
			return nil, nil, err
		}
		switch status.State {
		case ApprovalStatusPending:
			return nil, nil, nil
		case ApprovalStatusApproved:
			return nil, request, nil
		case ApprovalStatusDenied, ApprovalStatusCancelled:
			return nil, nil, errTemplateDeclined
		case ApprovalStatusExpired:
			return nil, nil, errTemplateUnanswered
		}
		// it was being spent or is spent, so its push may be at the host
		answered := &templateDelivered{Request: id}
		number, open, err := pull.standing(ctx)
		switch {
		case err != nil:
			return answered, nil, err
		case number != "" && (!open || status.State == ApprovalStatusSpent):
			return &templateDelivered{Pull: number, Request: id}, nil, nil
		case status.State != ApprovalStatusUncertain:
			return answered, nil, errProgramPullParked
		}
		return nil, request, nil
	}
	return nil, nil, nil
}

// The review of p. begun says that an earlier try under the same approval may have pushed the branch, so that only its
// draft is missing.
func (self *templatePull) review(ctx context.Context, p programPullProposal, secrets SafetySecretMatcher, begun bool) (*programPullReview, error) {
	if begun {
		view, err := self.Read(ctx, p.clone())
		if err != nil {
			return nil, err
		}
		if view.Pushed {
			return p.freeze(view, secrets)
		}
	}
	return p.review(ctx, self, secrets)
}

// See templateInstallPublishHost.
func (self *templatePullHost) Standing(ctx context.Context, args *templateDeliverArgs) (string, error) {
	if self.host == nil {
		return "", errTemplateNoHost
	}
	number, _, err := (&templatePull{host: self, args: args, proposal: args.proposal.clone()}).standing(ctx)
	return number, err
}

// This proposal's own pull request, whatever became of it, and whether it is open: one from its branch, in its very
// words, whose commits hold the one it was opened at. "" for none.
func (self *templatePull) standing(ctx context.Context) (string, bool, error) {
	host, p := self.host.host, &self.proposal
	commit, err := evsGitOidDecodeHex([]byte(p.NewHead))
	if err != nil {
		return "", false, err
	}
	owner, _, _ := strings.Cut(host.Name, "/")
	query := threadHostPage(1, self.host.args.settings.HostPageCount)
	query.Set("state", "all")
	query.Set("head", owner+":"+p.Branch)
	pulls := []*templateHostPullPage{}
	if _, err := host.Get(ctx, "/pulls", query, &pulls); err != nil {
		return "", false, err
	}
	for _, pull := range pulls {
		if pull == nil || pull.Number <= 0 || pull.Head.Ref != p.Branch || pull.Head.Repo == nil || !strings.EqualFold(pull.Head.Repo.FullName, host.Name) || pull.Base.Ref != p.Target ||
			pull.Title != p.Title || strings.ReplaceAll(pull.Body, "\r\n", "\n") != p.Body {
			continue
		}
		ours := pull.Head.Sha == p.NewHead
		if _, err := evsGitOidDecodeHex([]byte(pull.Head.Sha)); err == nil && !ours {
			if ours, err = importPublished(ctx, host, pull.Head.Sha, commit); err != nil {
				return "", false, err
			}
		}
		if ours {
			return strconv.Itoa(pull.Number), pull.State == "open" && pull.MergedAt == nil, nil
		}
	}
	return "", false, ctx.Err()
}

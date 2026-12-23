//go:build !ios_extension && !sidecar_http && !js

// An install's pull request under the install's own approval (DESIGN-COMPUTE §41.7's covered row, §41.12, §41.29). It
// goes the way a run's does, the same proposal, the same reads of the host before each step and the same signed rules.
// Only the permit differs: it is the kind 29 approval the runner claimed, for one branch, one draft and one ready mark
// under keys made from that approval, so a restart never sends any of them twice.
package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"time"
)

var _ templateInstallPublishHost = (*templatePullHost)(nil)

// See templateInstallPublishHost.
func (self *templatePullHost) Covered(ctx context.Context, args *templateDeliverArgs, approval Id, until time.Time) (*templateDelivered, error) {
	if self.host == nil || self.remote == nil || approval == (Id{}) {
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
	pull := &templatePull{host: self, args: args, proposal: args.proposal.clone(), clock: gate.args.Clock, expires: until}
	summary, err := templatePullSummary(args.line, args.difference, pull.proposal)
	if err != nil {
		return nil, err
	}
	if SafetySecretHolds(summary, secrets) {
		return nil, errProgramPullParked
	}
	bound := pull.proposal.clone()
	bound.Request = approval
	view, err := pull.Read(ctx, bound)
	if err != nil {
		return nil, err
	}
	if !view.Sent {
		// a branch an earlier try of this claim pushed is the same commit, and only its draft is missing
		var review *programPullReview
		if view.Pushed {
			review, err = bound.freeze(view, secrets)
		} else {
			review, err = bound.review(ctx, pull, secrets)
		}
		if err != nil {
			return nil, err
		}
		permit := &programPullPermit{Request: approval, Joint: review.digest, Action: review.proposal.Action,
			EffectKey: ApprovalEffectKey(approval, review.proposal.Action)}
		pull.granted.Store(permit)
		if err := review.deliver(ctx, pull); err != nil {
			return nil, err
		}
		if view, err = pull.Read(ctx, review.proposal.clone()); err != nil {
			return nil, err
		}
	}
	if !bound.covers(view) || !view.Sent || view.OpenPull == "" {
		return nil, errProgramPullParked
	}
	return &templateDelivered{Pull: view.OpenPull, Request: approval}, nil
}

// See templateInstallPublishHost.
func (self *templatePullHost) CoveredReady(ctx context.Context, delivery *ProgramTemplateRunDelivery) error {
	if self.host == nil || delivery == nil || delivery.Request == nil || self.args.member.authorizePolicy(SidecarActionServiceWrite) != nil {
		return errors.Join(errTemplateNoHost, ctx.Err())
	}
	if err := self.args.current(ctx); err != nil {
		return err
	}
	return self.mark(ctx, delivery, sha256.Sum256(slices.Concat([]byte("ur template install ready\x00"), delivery.Request.Bytes(), []byte(delivery.Head))))
}

//go:build !ios_extension && !sidecar_http

// The effects of the person's two answers about outside git hosts (DESIGN-THIRD-PASS.md entry 6, §57; CO-191; DESIGN.md
// §16.6), and how a use whose end nobody saw is settled:
//
//	git_push            sends the approved push, once. One that didn't arrive for a known reason is over, and so is its
//	                    answer: the agent's next push is a new card. After a cut, or a kill of the app, the host is
//	                    asked where the refs stand: at the new commits it's done, and at the old ones nobody can say
//	                    yet. Either way nothing goes out again without a new answer
//	git_repository_use  puts the repository on the person's list, or lets the session open it: the same act again
//	                    changes nothing

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// What a done push leaves with its approval: the commit each ref stands at.
func (self *GitHostPush) effectRef() []byte {
	refs := &bytes.Buffer{}
	for _, update := range self.Updates {
		fmt.Fprintf(refs, "%s %s\n", update.New, update.Ref)
	}
	return refs.Bytes()
}

// The one push an approval releases, for one call.
type gitHostPushEffect struct {
	args     *gitHostOpenArgs
	push     *GitHostPush
	makePack gitHostPackMaker
	// Whether the call ran it, rather than hearing how an earlier one ended.
	ran bool
	// Whether an earlier call sent it, or began to, and the host doesn't have it.
	cut bool
}

// Sends the approved push once; asked again, it only reports how the earlier send stands.
func (self *gitHostPushEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	self.ran = true
	if spend, ok := ApprovalSpendFromContext(ctx); ok && spend.Retry {
		// one answer sends once, whatever became of it
		state, err := gitHostPushStands(ctx, self.args, self.push)
		if err != nil {
			return nil, err
		}
		if state != GitHostPushDone {
			self.cut = true
			return nil, ErrGitHostPushUncertain
		}
		return self.push.effectRef(), nil
	}
	err := gitHostSendPush(ctx, self.args, self.push, self.makePack)
	switch {
	case err == nil:
		return self.push.effectRef(), nil
	case errors.Is(err, ErrGitHostPushUncertain):
		return nil, err
	}
	return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err)
}

// Where a reserved push stands on its host, by the stored action alone. open gives what a session with one approved
// repository opens with. Refs at the old commits prove nothing until the use's time is over: a host may still be taking
// the push.
func gitHostPushLookup(open func(ctx context.Context, repository string) (*gitHostOpenArgs, error)) SidecarEffectLookup {
	return func(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
		stored, err := ParseStoredCanonicalAction(canonical)
		if err != nil {
			return nil, err
		}
		push, err := parseGitPush(stored.Action.GetDeviceAction())
		if err != nil {
			return nil, err
		}
		args, err := open(ctx, push.Repository)
		if err != nil {
			return nil, err
		}
		state, err := gitHostPushStands(ctx, args, push)
		if err != nil {
			return nil, err
		}
		spend, ok := ApprovalSpendFromContext(ctx)
		switch {
		case state == GitHostPushDone:
			return &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: push.effectRef()}, nil
		case state == GitHostPushWaiting && ok && spend.Last:
			return &SidecarOutcome{State: ApprovalOutcomeNotDone}, nil
		}
		return &SidecarOutcome{State: ApprovalOutcomeUncertain}, nil
	}
}

// Where a reserved yes to a repository stands, by the stored action and the person's list alone. One given for a session
// leaves no trace outside that session: the person is asked again.
func gitRepositoryUseLookup(read func(ctx context.Context, address *GitHostAddress) (*GitHostAccess, error)) SidecarEffectLookup {
	return func(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
		stored, err := ParseStoredCanonicalAction(canonical)
		if err != nil {
			return nil, err
		}
		use, err := parseGitRepositoryUse(stored.Action.GetDeviceAction())
		if err != nil {
			return nil, err
		}
		if use.Reason.session() {
			return &SidecarOutcome{State: ApprovalOutcomeNotDone}, nil
		}
		address := gitHostNameAddress(use.Repository, DefaultGitHostSettings())
		if address == nil {
			return nil, ErrGitHostAddressInvalid
		}
		access, err := read(ctx, address)
		if err != nil {
			return nil, err
		}
		if held := access.Repository(use.Repository); held == nil || use.Reason == GitHostAskCloud && !held.CloudComputers {
			return &SidecarOutcome{State: ApprovalOutcomeNotDone}, nil
		}
		return &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: []byte(use.Repository)}, nil
	}
}

// The run a lookup opens a repository for: the person approved this repository, and no agent reads what the host says.
type gitHostApprovedRun struct {
	repository string
}

// The repository is opened as for a tainted run.
func (self *gitHostApprovedRun) Tainted() bool {
	return true
}

// A lookup is no scheduled run.
func (self *gitHostApprovedRun) Scheduled() bool {
	return false
}

// Only the approved repository counts as opened.
func (self *gitHostApprovedRun) GitHostOpened(name string) (bool, error) {
	return name == self.repository, nil
}

// Refuses to open any repository but the approved one.
func (self *gitHostApprovedRun) OpenGitHost(ctx context.Context, name string) error {
	if name != self.repository {
		return ErrGitHostAsk
	}
	return nil
}

// What a session has read of outside repositories besides one, as a card names it.
func gitHostAlsoRead(read []string, repository string) []string {
	others := slices.DeleteFunc(slices.Clone(read), func(name string) bool { return name == repository || strings.TrimSpace(name) == "" })
	slices.Sort(others)
	return slices.Compact(others)
}

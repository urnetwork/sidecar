//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The git tool on outside hosts (DESIGN-THIRD-PASS.md entry 6, §57; CO-191, owner decisions 1146 and 1147): the person
// is asked about a repository and about each push, by the gate, and nothing here decides for them.
//
//	repository  gitHostPermitted says whether the run may open it. Where the person is to be asked, their yes to a
//	            git_repository_use puts it on their list or gives it to the session, and the same question is put again:
//	            only its own answer opens anything
//	push        the push is written down whole, approved as it stands, and sent by the gate's effect under that
//	            approval alone. A call that is made again, as after a wait, writes it down anew: a host that moved
//	            meanwhile makes another push, and another question
//	key         never here: the source answers a signer to gitHostOpen (gitHostAuthority)

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"fmt"
)

// What the tool's description says besides, where the person's outside hosts can be used.
const gitHostToolDescription = " It also takes a repository on another git host by its SSH address, git@<host>:<path>: " +
	"clone it and the person is asked whether you may. Commits there carry the person's name. Each push there, with " +
	"--force, --delete and tags too, waits for the person's yes, so push once the work is ready, not after every commit."

// A person's outside hosts, as one device's Harness uses them.
type gitHostSource interface {
	// What a session opens with, for a run: its address, program and push are the caller's to set.
	Open(run gitHostRun) (*gitHostOpenArgs, error)
	// Where a repository's store is on this device, nil for nowhere, as on a page, whose worktrees keep their own.
	Place(address *GitHostAddress) gitStorePlace
	// Whether a yes to a repository would open it: there is a key for it, and its host is known. Nobody is asked
	// before.
	Ready(ctx context.Context, address *GitHostAddress) error
	// Puts a repository on the person's list, or opens it to their cloud computers: what a git_repository_use the
	// person approved does. The same again changes nothing.
	Allow(ctx context.Context, address *GitHostAddress, reason GitHostAskReason) error
	// Hears that a commit waits for the person's name and email.
	WantPerson()
}

// A gitHostSource whose list and keys are on the person's other devices.
type gitHostWaker interface {
	// Waits a while for one of them to answer, once the person said yes to that.
	Wake(ctx context.Context, address *GitHostAddress)
}

// A session as the git tool acts for it on outside hosts: a run of this device's Harness, or a connected harness's
// (git_container_host.go).
type gitHostAgentRun interface {
	gitHostRun
	Taint(ctx context.Context, reason RunTaintReason) error
	// Presents an action to the gate, and answers how it ended.
	Authorize(ctx context.Context, request *HarnessAuthorizeRequest) (*SidecarOutcome, error)
	// The outside repositories that it has opened.
	gitHostsRead() ([]string, error)
	// Gives it a repository that the person said yes to.
	allowGitHost(ctx context.Context, name string) error
}

var _ gitHostAgentRun = (*HarnessRun)(nil)

// What an agent is told beside ErrGitCommitNoPerson.
const gitHostPersonWantedText = "The person is asked for them now, and can also set them in Settings, Agents, Git and sign-ins. Commit again after that.\n"

// The effect of a person's yes to a repository.
type gitRepositoryUseEffect struct {
	source  gitHostSource
	run     gitHostAgentRun
	address *GitHostAddress
	use     *GitRepositoryUse
	// Whether the run may read the repository now, as the call that asks finds it.
	permitted func(ctx context.Context) error
}

var _ SidecarEffectStanding = (*gitRepositoryUseEffect)(nil)

// See SidecarEffectStanding: the run is no longer asked for what the person said yes to.
func (self *gitRepositoryUseEffect) Stands(ctx context.Context, effectKey []byte, effectRef []byte) (bool, error) {
	err := self.permitted(ctx)
	ask := (*GitHostAskError)(nil)
	if errors.As(err, &ask) {
		return ask.Reason != self.use.Reason, nil
	}
	return err == nil, err
}

// Adds the approved repository to the list unless it was asked for one session, and lets that session read it.
func (self *gitRepositoryUseEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	if self.address.Name() != self.use.Repository {
		return nil, ErrGitHostAsk
	}
	if self.use.Reason == GitHostAskAway {
		// nothing is allowed by it: a device that the person has at hand now gets the time to answer
		if waker, ok := self.source.(gitHostWaker); ok {
			waker.Wake(ctx, self.address)
		}
		return []byte(self.use.Repository), nil
	}
	if !self.use.Reason.session() {
		if err := self.source.Allow(ctx, self.address, self.use.Reason); err != nil {
			return nil, err
		}
	}
	// the session it was asked in may read it, whatever that session has read
	if err := self.run.allowGitHost(ctx, self.use.Repository); err != nil {
		return nil, err
	}
	return []byte(self.use.Repository), nil
}

// What one call did on an outside host, for the session's record, which no agent writes. It names no key.
type GitToolOutside struct {
	// The repository, by its name (GitHostAddress.Name).
	Repository string `json:"repository"`
	// The push the host took, whole.
	Pushed *GitHostPush `json:"pushed,omitempty"`
}

// One call of the tool, as it may use outside hosts. One command's, so not safe for concurrent use.
type gitHostCall struct {
	gitHostAgentRun
	source gitHostSource
	// The store that the worktree keeps itself, nil for one of the source's.
	place gitStorePlace
	// Where a repository's store is for this worktree, nil for where the source says.
	placeOf func(address *GitHostAddress) gitStorePlace
	// The worktree's main directory on this host, and what marks the worktree as holding what outsiders wrote.
	directory string
	mark      func() error
	// Whether the command may reach no host and ask nobody: what a child's run saves by itself at its end.
	away bool
	// Nil until the host was opened.
	outside *GitToolOutside
}

// Notes the repository in the session's record too.
func (self *gitHostCall) OpenGitHost(ctx context.Context, name string) error {
	if err := self.gitHostAgentRun.OpenGitHost(ctx, name); err != nil {
		return err
	}
	if self.outside == nil {
		self.outside = &GitToolOutside{Repository: name}
	}
	return nil
}

// What a command reaches an outside remote by, nothing asked yet.
func (self *gitHostCall) connect(address string) (*GitHostRemoteArgs, error) {
	open, err := self.source.Open(self)
	if err != nil {
		return nil, err
	}
	parsed, err := ParseGitHostAddress(address, open.Hosts, open.Settings)
	if err != nil {
		return nil, err
	}
	place := self.place
	if place == nil && self.placeOf != nil {
		place = self.placeOf(parsed)
	} else if place == nil {
		place = self.source.Place(parsed)
	}
	args := &GitHostRemoteArgs{
		open: *open, name: parsed.Name(), read: self.gitHostsRead, place: place,
		directory: self.directory, temporary: true, mark: self.mark,
		taint: func(ctx context.Context) error {
			if err := self.Taint(ctx, RunTaintUntrustedData); err != nil {
				return err
			}
			return self.mark()
		},
	}
	args.open.Address = parsed.Url()
	args.permit = func(ctx context.Context) error { return self.permit(ctx, &args.open) }
	return args, nil
}

// Asks the person until the run may open the repository, or they refuse. Each reason is asked once: a list that doesn't
// take their yes ends the call rather than asking on. A request that ended without a yes is held to the list once more:
// the person may have added the repository themselves, which withdraws it (Sidecar.withdrawRepositoryUses).
func (self *gitHostCall) permit(ctx context.Context, open *gitHostOpenArgs) error {
	if self.away {
		return ErrGitHostNone
	}
	asked := map[GitHostAskReason]bool{}
	var refused error
	for {
		_, _, err := gitHostPermitted(ctx, open)
		ask := (*GitHostAskError)(nil)
		if !errors.As(err, &ask) {
			return err
		}
		if asked[ask.Reason] {
			return cmp.Or(refused, err)
		}
		asked[ask.Reason] = true
		if ask.Reason != GitHostAskAway {
			if err := self.source.Ready(ctx, ask.Address); err != nil {
				return err
			}
		}
		read, err := self.gitHostsRead()
		if err != nil {
			return err
		}
		name := ask.Address.Name()
		use := &GitRepositoryUse{Repository: name, Reason: ask.Reason, AlsoRead: gitHostAlsoRead(read, name)}
		if named := gitHostNameAddress(name, open.Settings); ask.Reason == GitHostAskFirst && gitHostNamed(open.Hosts, ask.Address.Host) == nil &&
			named != nil && named.Path != ask.Address.Path {
			// "x", "/x" and "x.git" are one repository on a host of the table, and may be three on another
			use.Path = ask.Address.Path
		}
		action, err := NewGitRepositoryUseAction(use)
		if err != nil {
			return err
		}
		if _, err := self.Authorize(ctx, &HarnessAuthorizeRequest{
			Kind: SidecarActionGitRepositoryUse, Action: action, PolicyRisk: SidecarRiskHigh, AgentAskedRisk: SidecarRiskHigh, Uses: 1,
			Effect: &gitRepositoryUseEffect{source: self.source, run: self.gitHostAgentRun, address: ask.Address, use: use, permitted: func(ctx context.Context) error {
				_, _, err := gitHostPermitted(ctx, open)
				return err
			}},
		}); errors.Is(err, ErrHarnessApprovalRefused) || errors.Is(err, ErrApprovalDenied) || errors.Is(err, ErrApprovalCancelled) {
			// the gate says it by itself where the answer came before this call asked
			refused = err
		} else if err != nil {
			return err
		}
	}
}

// Sends the push asked for once the person approved it. Each push is a card of its own. One that is word for word an earlier
// one of the session, which has had its answer, says so, unless the host has it by now.
func (self *gitHostCall) push(ctx context.Context, repository *GitRepository, made *GitHostPush, ask *gitHostPushAsk) error {
	if self.away {
		return ErrGitHostNone
	}
	push := *made
	for push.Attempt < repository.host.open.Settings.PushAttemptCount {
		if 0 < push.Attempt {
			state, err := gitHostPushStands(ctx, &repository.host.open, &push)
			if err != nil {
				return err
			}
			if state == GitHostPushDone {
				return self.pushed(&push)
			}
			if state == GitHostPushMoved {
				return ErrGitHostRefMoved
			}
		}
		answered, err := self.pushOnce(ctx, repository, &push, ask)
		if !answered {
			return err
		}
		push.Attempt += 1
	}
	return fmt.Errorf("%w: the session asked for it too often", ErrGitHostPushInvalid)
}

// Keeps a push the host has for the session's record.
func (self *gitHostCall) pushed(push *GitHostPush) error {
	if self.outside != nil {
		self.outside.Pushed = push
	}
	return nil
}

// Asks for one push and sends it. True where the answer to exactly this one was used by an earlier call.
func (self *gitHostCall) pushOnce(ctx context.Context, repository *GitRepository, push *GitHostPush, ask *gitHostPushAsk) (bool, error) {
	action, err := NewGitPushAction(push)
	if err != nil {
		return false, err
	}
	effect := &gitHostPushEffect{args: &repository.host.open, push: push, makePack: func(ctx context.Context, listed *gitHostRefs) (gitHostPackWriter, error) {
		return repository.prepareHostPush(ctx, push, ask, listed)
	}}
	outcome, err := self.Authorize(ctx, &HarnessAuthorizeRequest{
		Kind: SidecarActionGitPush, Action: action, PolicyRisk: SidecarRiskHigh, AgentAskedRisk: SidecarRiskHigh, Uses: 1, Effect: effect,
	})
	switch {
	case err != nil:
		return false, err
	case outcome == nil:
		return false, ErrGitHostPushUncertain
	case !effect.ran && outcome.State != ApprovalOutcomeUncertain, effect.cut:
		return true, nil
	case outcome.State == ApprovalOutcomeDone:
		return false, self.pushed(push)
	case outcome.State == ApprovalOutcomeNotDone && outcome.Err != nil:
		return false, outcome.Err
	case outcome.Err != nil:
		return false, fmt.Errorf("%w: %w", ErrGitHostPushUncertain, outcome.Err)
	}
	return false, ErrGitHostPushUncertain
}

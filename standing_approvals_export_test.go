//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What stands in, in a test, for the components that a host with a record and a gate alone doesn't run.
type StandingApprovalStoresForTest struct {
	Shares *ProgramShares
	Setup  *GitHostSetup
	Finish *StandingFinishForTest
	Names  map[Id]string
	// the network's policy, which this device's own list reads from its verified state
	States func() (ApprovalStates, error)
	// reads the log in the place of the device's own record, nil for that one; needs States
	Reader *SidecarRecord
}

// StandingApprovalsForTest is host's own list, over its own record, approver and gate, with stores in the place of the
// components it doesn't run.
func StandingApprovalsForTest(t *testing.T, host *Sidecar, stores *StandingApprovalStoresForTest) *StandingApprovals {
	t.Helper()
	approvals, err := host.StandingApprovals()
	if err != nil {
		t.Fatal(err)
	}
	put := func(source *standingApprovalSource) {
		index := slices.IndexFunc(approvals.sources, func(held *standingApprovalSource) bool { return slices.Equal(held.kinds, source.kinds) })
		if index < 0 {
			t.Fatalf("the list has no source of %v", source.kinds)
		}
		approvals.sources[index] = source
	}
	if stores.Shares != nil {
		put(standingShares(stores.Shares))
	}
	if stores.Setup != nil {
		put(standingRepositories(stores.Setup))
	}
	if stores.Finish != nil {
		put(standingFinishes(host.Identity().SidecarId, stores.Finish.harness))
	}
	approvals.names = func() map[Id]string { return stores.Names }
	if stores.States != nil {
		record, err := host.Record()
		if err != nil {
			t.Fatal(err)
		}
		if stores.Reader != nil {
			record = stores.Reader
		}
		approvals.facts = func(ctx context.Context) ([]*standingApprovalFact, error) {
			states, err := stores.States()
			if err != nil {
				return nil, err
			}
			return record.Approvals().standingFacts(ctx, states)
		}
	}
	return approvals
}

// SidecarProgramCallForTest marks ctx as the call of a program that acts as itself.
func SidecarProgramCallForTest(ctx context.Context) context.Context {
	return withSidecarProgramCaller(ctx)
}

// StandingFinishForTest is a device's Finish on one synthetic repository, whose requests and decisions go through its
// Sidecar's own gate, log and ledger.
type StandingFinishForTest struct {
	t       *testing.T
	harness *Harness
	store   *ThreadStore
	runner  *threadRecordedRunner
}

func NewStandingFinishForTest(t *testing.T, host *Sidecar, clock Clock) *StandingFinishForTest {
	t.Helper()
	store, _ := newThreadTestStore(clock)
	runner := &threadRecordedRunner{calls: map[string][]string{}}
	harness := &Harness{clock: clock, threads: &harnessThreads{store: store, work: threadWorkHost{
		runner: runner,
		policy: threadFinishPolicies{holds: host.standingFinishHolds, tell: host.tellStandingFinishEnded, clock: clock},
		approve: func(ctx context.Context, action *SidecarAction) error {
			return host.Authorize(ctx, action, nil)
		},
	}}}
	t.Cleanup(host.RegisterEffectLookup(SidecarActionThreadsFinish, harness.threadFinishLookup))
	return &StandingFinishForTest{t: t, harness: harness, store: store, runner: runner}
}

// File leaves a branch of the repository to finish, and answers the person's choice to finish it.
func (self *StandingFinishForTest) File(branch string, always bool) *ThreadChoice {
	self.t.Helper()
	version := threadActionFixture(self.t, self.store, &Thread{Kind: ThreadKindWork, What: ThreadWhatUnmerged, Title: branch,
		Where: ThreadWhere{Repository: "web", Branch: branch}})
	return &ThreadChoice{Verb: ThreadFinish, Id: threadReviewId(version.Thread.Id), Always: always}
}

// Apply finishes the work of a choice as the person's page does. An *ApprovalPendingError where they are asked.
func (self *StandingFinishForTest) Apply(ctx context.Context, choice *ThreadChoice) error {
	self.t.Helper()
	preview, err := self.harness.PreviewThread(ctx, choice)
	if err != nil {
		return err
	}
	return self.harness.ApplyThread(ctx, choice, preview.Digest, SidecarActConfirmed)
}

// Policies is what the threads page shows of the repositories, once it settled them.
func (self *StandingFinishForTest) Policies(ctx context.Context) []ThreadFinishPolicy {
	self.t.Helper()
	if err := self.harness.SettleThreadFinishes(ctx); err != nil {
		self.t.Fatal(err)
	}
	policies, err := self.harness.ThreadFinishPolicies()
	if err != nil {
		self.t.Fatal(err)
	}
	return policies
}

// Revoke ends a repository's standing Finish on the threads page.
func (self *StandingFinishForTest) Revoke(policy ThreadFinishPolicy) error {
	return self.harness.RevokeThreadFinish(policy, SidecarActConfirmed)
}

// GitHostSetupsForTest is what two devices of one person's set up for git hosts, with a key, on clock.
func GitHostSetupsForTest(t *testing.T, clock Clock) (*GitHostSetup, *GitHostSetup) {
	t.Helper()
	_, _, phone, laptop := newTestGitHostSetup(t)
	phone.setup.clock, laptop.setup.clock = clock, clock
	phone.makeKey(t, "")
	return laptop.setup, phone.setup
}

// GitRepositoryUseLookupForTest says where a yes to a repository stands on setup's list.
func GitRepositoryUseLookupForTest(setup *GitHostSetup) SidecarEffectLookup {
	return gitRepositoryUseLookup(setup.Access)
}

// GitHostAddressForTest is the repository that RepositoryRunForTest uses.
func GitHostAddressForTest() *GitHostAddress {
	return testGitHostAppAddress()
}

// RepositoryRunForTest is a run on a device that wants a git repository, as the git tool permits it.
type RepositoryRunForTest struct {
	host    *Sidecar
	setup   *GitHostSetup
	runId   Id
	agentId Id
}

func NewRepositoryRunForTest(t *testing.T, host *Sidecar, setup *GitHostSetup) *RepositoryRunForTest {
	t.Helper()
	runId, agentId, err := standingRunForTest(t.Context(), host)
	if err != nil {
		t.Fatal(err)
	}
	return &RepositoryRunForTest{host: host, setup: setup, runId: runId, agentId: agentId}
}

// Use is nil where the person's list has the repository, and an *ApprovalPendingError where they are asked. One for the
// run alone is always asked about.
func (self *RepositoryRunForTest) Use(ctx context.Context, reason GitHostAskReason) error {
	address := testGitHostAppAddress()
	access, err := self.setup.Access(ctx, address)
	if err != nil {
		return err
	}
	if access.Repository(address.Name()) != nil && !reason.session() {
		return nil
	}
	stored, err := NewGitRepositoryUseAction(&GitRepositoryUse{Repository: address.Name(), Reason: reason})
	if err != nil {
		return err
	}
	action, err := NewSidecarAction(stored, SidecarRiskHigh, SidecarRiskHigh, &self.runId, &self.agentId)
	if err != nil {
		return err
	}
	action.Effect = &testRepositoryUseEffect{setup: self.setup, address: address, reason: reason}
	if err := self.host.Authorize(ctx, action, nil); err != nil {
		return err
	}
	return action.Outcome.Err
}

// A new run on host, and an agent of it.
func standingRunForTest(ctx context.Context, host *Sidecar) (Id, Id, error) {
	runs, err := host.Runs()
	if err != nil {
		return Id{}, Id{}, err
	}
	runId := NewId()
	return runId, NewId(), runs.Create(ctx, &RunFile{RunId: runId, Harness: "claude"})
}

// The effect of a yes to a repository without the run that asked (gitRepositoryUseEffect).
type testRepositoryUseEffect struct {
	setup   *GitHostSetup
	address *GitHostAddress
	reason  GitHostAskReason
}

func (self *testRepositoryUseEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	if self.reason.session() {
		return []byte(self.address.Name()), nil
	}
	return []byte(self.address.Name()), self.setup.Allow(ctx, self.address, self.reason)
}

// MailForTest is a run that sends mail on host, each to one of the recipients a template may cover.
type MailForTest struct {
	host    *Sidecar
	effect  *testGateEffect
	runId   Id
	agentId Id
}

func NewMailForTest(t *testing.T, host *Sidecar) *MailForTest {
	t.Helper()
	effect := newTestGateEffect()
	t.Cleanup(host.RegisterEffectLookup(SidecarActionMail, effect.lookup))
	runId, agentId, err := standingRunForTest(t.Context(), host)
	if err != nil {
		t.Fatal(err)
	}
	return &MailForTest{host: host, effect: effect, runId: runId, agentId: agentId}
}

// Send sends one mail, or has the stored template asked for in its place where there is one. An *ApprovalPendingError
// where the person is asked.
func (self *MailForTest) Send(ctx context.Context, mail *StoredCanonicalAction, template *StoredCanonicalAction, uses uint32) error {
	action, err := NewSidecarAction(mail, SidecarRiskNormal, SidecarRiskNormal, &self.runId, &self.agentId)
	if err != nil {
		return err
	}
	action.Effect = self.effect
	if template != nil {
		action.Template, action.Uses = template.Bytes, uses
	}
	if err := self.host.Authorize(ctx, action, nil); err != nil {
		return err
	}
	return action.Outcome.Err
}

// Run is the run and the agent that send.
func (self *MailForTest) Run() (Id, Id) {
	return self.runId, self.agentId
}

// Sent counts the mails that went out.
func (self *MailForTest) Sent() int {
	_, count := self.effect.counts()
	return count
}

// GateAuthorizeForTest asks host's gate without the policies that read a team's settings.
func GateAuthorizeForTest(host *Sidecar) func(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	return func(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
		gate, err := host.ApprovalGate()
		if err != nil {
			return errors.Join(ErrApprovalNoState, err)
		}
		return gate.Authorize(ctx, action, decision)
	}
}

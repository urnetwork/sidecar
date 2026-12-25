//go:build !ios_extension && !sidecar_http && !js

package sidecar

// One parked install over its person's git host, for the tests outside the package.

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// One parked install over a person's own connection to a git host, on a runner whose ledger outlives its daemon. The
// host, the question, the answer's spend and the ledger are the product's (DESIGN-COMPUTE §41.7, §41.12).
type TemplateInstallPullForTest struct {
	t     *testing.T
	runs  *TemplatePullForTest
	world *testApprovalWorld
	args  templatePullHostArgs
	sends templateDeliverArgs
}

// The clock of a runner that starts once: asked runs as its wait for the person begins.
type templateInstallPullClock struct {
	*templateTestClock
	asked func()
}

// The person is asked at once; the wait never ends by itself.
func (self *templateInstallPullClock) AfterFunc(timeout time.Duration, function func()) (stop func() bool) {
	self.asked()
	return func() bool { return true }
}

// The install of files, changed by change, at base.
func NewTemplateInstallPullForTest(t *testing.T, args *TemplatePullArgsForTest, base string, files, change map[string]string) *TemplateInstallPullForTest {
	t.Helper()
	world := newTestApprovalWorld(t)
	// the host's connection knows nothing of an effect's key, so only reading back proves one
	world.lookups[SidecarActionServiceWrite] = func(context.Context, []byte, []byte) (*SidecarOutcome, error) {
		return &SidecarOutcome{State: ApprovalOutcomeUncertain}, nil
	}
	self := &TemplateInstallPullForTest{t: t, runs: NewTemplatePullForTest(t, args), world: world}
	self.args = templatePullHostArgs{owner: ProgramTemplateOwner{MemberId: world.spend.member, DeviceId: world.spend.laptop}, program: NewId(), run: world.runId,
		connection: args.Connection, repository: args.Repository, prefix: "ur/guardrails/", base: base, pauseLimit: time.Hour, settings: DefaultThreadSettings(),
		current: func(ctx context.Context) error { return ctx.Err() }}
	candidate := maps.Clone(files)
	maps.Copy(candidate, change)
	built, err := (&templateObjects{guest: self.runs, settings: DefaultProgramTemplateDeliverySettings()}).build(t.Context(), &templateCommit{branch: "ur/guardrails/install", base: base,
		files: files, candidate: candidate, message: "Install Guardrails 1.0", name: "Guardrails", clientId: NewId(), now: world.clock.Now()})
	if err != nil {
		t.Fatal(err)
	}
	self.sends = templateDeliverArgs{line: "Open pull request: Install Guardrails 1.0 in " + args.Repository, branch: built.branch, pack: built.pack,
		proposal: programPullProposal{Program: self.args.program, Run: self.args.run, Connection: args.Connection, Repository: args.Repository, Target: "main", Base: base,
			Branch: "ur/guardrails/install", NewHead: built.branch.Head, Commits: built.commits, Files: built.files, Title: "Install Guardrails 1.0", Body: "Findings shrink."}}
	return self
}

// The requests filed so far, newest first.
func (self *TemplateInstallPullForTest) requests() []*StoredApprovalRequest {
	return self.world.inbox.filedRequests(SidecarActionServiceWrite, &self.args.run, nil)
}

// How many there are.
func (self *TemplateInstallPullForTest) Asked() int {
	return len(self.requests())
}

// The commit the install pushes.
func (self *TemplateInstallPullForTest) Head() string {
	return self.sends.proposal.NewHead
}

// The person's answer on their phone, which this runner has heard.
func (self *TemplateInstallPullForTest) Answer(yes bool) {
	self.t.Helper()
	request := self.requests()[0]
	verdict, uses := protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY, uint32(0)
	if yes {
		verdict, uses = protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE, 1
	}
	self.world.log.putDecision(request.ApprovalId(), self.world.decision(request, self.world.spend.phone, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, verdict, uses))
	if err := self.world.inbox.Poll(self.t.Context()); err != nil {
		self.t.Fatal(err)
	}
}

// The delivery of a daemon that just started: its pull request and the request it went out under. waits runs as it
// begins to wait for the person, with what stops this daemon. An error with a request says that its push may be at the
// host.
func (self *TemplateInstallPullForTest) Start(waits func(stop func())) (string, Id, error) {
	self.t.Helper()
	ctx, stop := context.WithCancel(self.t.Context())
	defer stop()
	self.world.open()
	host := self.host(ctx, func() { waits(stop) })
	sends := self.sends
	sends.proposal = sends.proposal.clone()
	delivered, err := host.deliver(ctx, &sends, &templatePullApprovals{gate: self.world.gate, secrets: testServiceSecrets{}, authorize: self.world.gate.Authorize})
	if err != nil {
		if delivered != nil {
			// what it may have sent all the same
			return "", delivered.Request, err
		}
		return "", Id{}, err
	}
	return delivered.Pull, delivered.Request, nil
}

// An install's host whose deliveries go by the test's own ledger.
type templateInstallPullHost struct {
	*templatePullHost
	approvals *templatePullApprovals
}

// See templatePublishHost.
func (self *templateInstallPullHost) Deliver(ctx context.Context, args *templateDeliverArgs) (*templateDelivered, error) {
	return self.deliver(ctx, args, self.approvals)
}

// What the scheduler of a daemon that keeps running does with the install once its checkout is closed, within the tries
// its settings give it. waits runs each time it is about to wait for the person. It answers the pull request.
func (self *TemplateInstallPullForTest) Finish(waits func()) (string, error) {
	self.t.Helper()
	ctx := self.t.Context()
	self.world.open()
	sends, settings := self.sends, DefaultProgramTemplateDeliverySettings()
	sends.proposal = sends.proposal.clone()
	// the repository has no CI to wait for
	settings.CiWaitTimeout = 0
	install := &programTemplateHostedInstall{settings: settings, args: &sends,
		claim:  &programTemplateInstallClaim{entry: NewId(), approval: NewId(), current: self.args.current},
		record: ProgramTemplateInstallRecord{Entry: NewId(), Branch: sends.proposal.Branch, Parked: true},
		host: &templateInstallPullHost{templatePullHost: self.host(ctx, waits),
			approvals: &templatePullApprovals{gate: self.world.gate, secrets: testServiceSecrets{}, authorize: self.world.gate.Authorize}}}
	scheduler := &ProgramScheduler{Clock: &templateTestClock{now: self.world.clock.Now()}, Standing: &ProgramStanding{program: *DefaultProgramSettings()}}
	pull := ""
	err := scheduler.tryInstall(ctx, func() error {
		record, err := install.finish(ctx, scheduler.Clock)
		if err == nil {
			pull = record.Pull
		}
		return err
	})
	return pull, err
}

// The outcome of each use of the person's answers in the vault's record, oldest first.
func (self *TemplateInstallPullForTest) Uses() []ApprovalOutcomeState {
	self.t.Helper()
	states := []ApprovalOutcomeState{}
	for _, use := range self.world.log.useBodies() {
		index := slices.IndexFunc(templateInstallPullOutcomes, func(state ApprovalOutcomeState) bool { return approvalUseState(state) == use.GetState() })
		if index < 0 || use.GetUseIndex() != 0 {
			self.t.Fatalf("a use of the person's one yes reads as %v", use)
		}
		states = append(states, templateInstallPullOutcomes[index])
	}
	return states
}

var templateInstallPullOutcomes = []ApprovalOutcomeState{ApprovalOutcomeDone, ApprovalOutcomeNotDone, ApprovalOutcomeUncertain}

// Has the vault answer nothing for the next count reads of whether the run still stands, once its person was asked, and
// then has them answer. It answers how many reads of it the runner took.
func (self *TemplateInstallPullForTest) VaultAway(count int) *atomic.Int64 {
	reads := &atomic.Int64{}
	scheduler := &ProgramScheduler{Clock: &templateTestClock{now: self.world.clock.Now()}, Standing: &ProgramStanding{program: *DefaultProgramSettings()}}
	self.args.current = func(ctx context.Context) error {
		return scheduler.currentOnceRead(ctx, func() error {
			if self.Asked() == 0 {
				return ctx.Err()
			}
			if reads.Add(1) > int64(count) {
				return ctx.Err()
			}
			return &EvsError{Status: http.StatusServiceUnavailable, Code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE}
		})
	}
	return reads
}

// The install's pull request as the start of its commit looks for it.
func (self *TemplateInstallPullForTest) Standing() string {
	self.t.Helper()
	sends := self.sends
	standing, err := self.host(self.t.Context(), func() {}).Standing(self.t.Context(), &sends)
	if err != nil {
		self.t.Fatal(err)
	}
	return standing
}

// The repository's host as one daemon opens it.
func (self *TemplateInstallPullForTest) host(ctx context.Context, asked func()) *templatePullHost {
	self.t.Helper()
	args := self.args
	args.clock = &templateInstallPullClock{templateTestClock: &templateTestClock{now: self.world.clock.Now()}, asked: asked}
	host := &templatePullHost{args: args}
	if _, err := host.open(ctx, self.runs.args.Services); err != nil {
		self.t.Fatal(err)
	}
	return host
}

// Whether err says that the person said no, and not that anything failed.
func TemplateDeclinedByPersonForTest(err error) bool {
	return errors.Is(err, errTemplateDeclined)
}

// Whether the request's one use is over.
func (self *TemplateInstallPullForTest) Spent(id Id) bool {
	return slices.Contains([]ApprovalStatusState{ApprovalStatusSpent}, self.world.status(id))
}

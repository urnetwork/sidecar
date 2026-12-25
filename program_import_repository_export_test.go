//go:build !ios_extension && !sidecar_http && !js

package sidecar

// An import's repository without its room, for the tests outside the package.

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// An import whose branches a test's own store and host answer for, without its room: what its person's device does with
// one, step by step.
type ImportRepositoryForTest struct {
	t          *testing.T
	repository *programImportStoreRepository
	run        ProgramImportExecution
	version    *ProgramVersion
	review     *programPullReview
	permit     *programPullPermit
	// The room's own log.
	log testApprovalLogger
}

// Whose device, store and connection it is.
type ImportRepositoryArgsForTest struct {
	// The person's device's.
	Client   *EvsClient
	Services *ServiceComponent
	RepoId   Id
	// The device the import's enclave runs as, and its agent.
	EnclaveDeviceId Id
	AgentId         Id
	// The person's own checkout, and the owner/name the import was got with.
	Folder string
	Got    string
}

// A branch as the person's device reads it.
type ImportBranchForTest struct {
	Repository string
	Host       string
	Target     string
	Title      string
	Body       string
	Fetch      string
	Base       EvsGitOid
	Commits    []EvsGitOid
	Connection Id
}

// The repository's threads and git of an import, for tests outside the package.
func NewImportRepositoryForTest(t *testing.T, args *ImportRepositoryArgsForTest) *ImportRepositoryForTest {
	t.Helper()
	program, _ := testProgramImportDefinition(t)
	version := &ProgramVersion{Source: RecordSourceApprover, EntryId: NewId(), Program: program}
	remote := &GitRemoteUrl{Network: args.Client.NetworkId().String(), RepoId: args.RepoId}
	return &ImportRepositoryForTest{
		t: t, version: version,
		run: ProgramImportExecution{NetworkId: args.Client.NetworkId(), MemberId: NewId(), ProgramId: program.Id, EntryId: version.EntryId,
			EnclaveId: NewId(), AgentId: args.AgentId, Incarnation: 1, RunId: NewId(), Tainted: true},
		repository: &programImportStoreRepository{
			client: args.Client, repoId: args.RepoId, name: remote.String()[len(gitRemoteScheme):], programId: program.Id, entryId: version.EntryId,
			network: args.Client.NetworkId(), agentName: program.Name, got: args.Got, models: []string{"a-model"}, settings: DefaultProgramImportSettings(),
			services: args.Services, hosts: newThreadHosts(nil), folder: args.Folder, threads: DefaultThreadSettings(),
			devices: func(ctx context.Context, run ProgramImportExecution) ([]Id, error) {
				return []Id{args.EnclaveDeviceId}, nil
			},
		},
	}
}

// The import's name.
func (self *ImportRepositoryForTest) Name() string {
	return self.version.Program.Name
}

// Whether the store or the host's rules close branch to the import.
func (self *ImportRepositoryForTest) Protected(ctx context.Context, branch string) bool {
	protection, err := self.repository.protection(ctx, branch)
	return err != nil || protection.blocked(self.run.NetworkId, self.repository.repoId, branch)
}

// Whether the import's room may run a Git command on the repository now, its enclave reaching the internet, having run as
// devices and being owner's to reach.
func (self *ImportRepositoryForTest) OpensInRoom(ctx context.Context, owner Id, devices ...Id) error {
	_, err := self.room(ctx, owner, devices...)
	return err
}

// Whether its Git may push branch from work now, whose clone's states change edits first where it is set.
func (self *ImportRepositoryForTest) PushesInRoom(ctx context.Context, work *GitRepository, branch string, change func(name string, state *EvsGitReplayState), owner Id, devices ...Id) error {
	guard, err := self.room(ctx, owner, devices...)
	if err != nil {
		return err
	}
	states, err := work.readReplayStates()
	if err != nil {
		return err
	}
	for _, state := range states {
		if change != nil {
			change(string(state.Name), state)
		}
	}
	refId, err := guard.repo.RefIdOf(ctx, []byte(branch))
	if err != nil {
		return err
	}
	return guard.checkPush(ctx, refId, states)
}

// The pipe's guard of one Git command in the import's room.
func (self *ImportRepositoryForTest) room(ctx context.Context, owner Id, devices ...Id) (*gitContainerGuard, error) {
	scope, host := testImportWrites()
	host.active = self.run
	scope.entryId, scope.programId, scope.networkId, scope.enclaveId = self.run.EntryId, self.run.ProgramId, self.run.NetworkId, self.run.EnclaveId
	scope.owner = func(_ context.Context, deviceId Id) bool { return deviceId == owner }
	file := &EnclaveSettingsFile{EnclaveId: self.run.EnclaveId, Role: "agents", Name: self.Name()}
	for i := range devices {
		file.Incarnations = append(file.Incarnations, &EnclaveProvisionState{Incarnation: uint64(i + 1), Step: EnclaveStepRunning, SidecarId: &devices[i]})
	}
	host.active.Incarnation = uint64(len(devices))
	view := &HarnessHoldView{SponsorId: self.run.MemberId, EnclaveId: self.run.EnclaveId, DeviceId: devices[len(devices)-1],
		Incarnation: uint64(len(devices)), Egress: "auto", Settings: &EnclaveSettingsRead{EnclaveId: self.run.EnclaveId, Version: 1, WriterSidecarId: NewId(), File: file}}
	guard := &gitContainerGuard{repo: self.repository.client.Repo(self.repository.repoId), importWrites: scope, execution: host.active,
		hold:      &HarnessHold{Observe: func(context.Context) (*HarnessHoldView, error) { return view, nil }, Repo: func(Id) HarnessHoldRepo { return nil }},
		authorize: func(context.Context, bool) error { return nil }, log: &self.log}
	return guard, guard.prepare(ctx)
}

// Whether the room's own log says a Git command was refused for why, and nothing of branch.
func (self *ImportRepositoryForTest) RoomLogged(why string, branch string) bool {
	return slices.ContainsFunc(self.log.lines, func(line string) bool { return strings.Contains(line, why) }) &&
		!slices.ContainsFunc(self.log.lines, func(line string) bool { return strings.Contains(line, branch) })
}

// Reads branch at tip.
func (self *ImportRepositoryForTest) Branch(ctx context.Context, name string, tip EvsGitOid) (*ImportBranchForTest, error) {
	branch, connection, _, err := self.repository.branch(ctx, self.run, name, tip)
	if err != nil {
		return nil, err
	}
	defer branch.close()
	branch.Version = self.version
	fetch, err := branch.fetch()
	return &ImportBranchForTest{Repository: branch.Repository, Host: branch.Host, Target: branch.Target, Title: branch.Title, Body: branch.Body,
		Fetch: fetch, Base: branch.Base, Commits: slices.Clone(branch.Commits), Connection: connection}, err
}

// Reads branch at tip, stages it and puts it to its person, answering the proposal's head and commit messages.
func (self *ImportRepositoryForTest) Review(ctx context.Context, name string, tip EvsGitOid) (string, []string, error) {
	branch, connection, models, err := self.repository.branch(ctx, self.run, name, tip)
	if err != nil {
		return "", nil, err
	}
	defer branch.close()
	branch.Version = self.version
	self.review, _, err = branch.review(ctx, self, NewId(), connection, branch.Title, branch.Body, models, testServiceSecrets{})
	if err != nil {
		return "", nil, err
	}
	return self.review.proposal.NewHead, slices.Clone(self.review.proposal.CommitMessages), nil
}

// The person's tap on the reviewed proposal.
func (self *ImportRepositoryForTest) Approve() {
	proposal := self.review.proposal
	self.permit = &programPullPermit{Request: proposal.Request, Joint: self.review.digest, Action: proposal.Action, EffectKey: ApprovalEffectKey(proposal.Request, proposal.Action)}
}

// Pushes and sends what the person approved.
func (self *ImportRepositoryForTest) Deliver(ctx context.Context) error {
	return self.review.deliver(ctx, self)
}

// See programImportPullHost.
func (self *ImportRepositoryForTest) StageImportPull(ctx context.Context, oldTip EvsGitOid, proposal programPullProposal, commits [][]byte) error {
	return self.repository.stage(ctx, self.run, oldTip, proposal, commits)
}

// See programPullHost.
func (self *ImportRepositoryForTest) Read(ctx context.Context, proposal programPullProposal) (*programPullView, error) {
	return self.repository.read(ctx, proposal)
}

// See programPullHost.
func (self *ImportRepositoryForTest) Permit(ctx context.Context, id Id) (*programPullPermit, error) {
	if self.permit == nil || self.permit.Request != id {
		return nil, errProgramPullParked
	}
	return self.permit, nil
}

// See programPullHost.
func (self *ImportRepositoryForTest) Push(ctx context.Context, proposal programPullProposal, permit programPullPermit) error {
	return self.repository.push(ctx, proposal, permit)
}

// See programPullHost: the request as the service's own dispatcher sends it.
func (self *ImportRepositoryForTest) Send(ctx context.Context, call ServiceCall, permit programPullPermit) error {
	component := self.repository.services
	arguments := &serviceCallArguments{connection: call.Label, method: call.Method, path: call.Path, body: call.Body, hasBody: true}
	judgment, err := component.judge(ctx, arguments)
	if err != nil {
		return err
	}
	access, err := component.token(ctx, judgment, arguments, nil)
	if err != nil {
		return err
	}
	defer access.Clear()
	_, _, _, err = component.exchange(ctx, judgment, access, arguments)
	return err
}

//go:build !ios_extension && !sidecar_http

// LSTN-M13-05: the listeners repo on the test network (DESIGN-COMPUTE §26.6; listeners_repo_file.go), whose log
// judges each RepoCreate at its position as api and every reader do: refused before the listeners feature's base alike
// by a reader that implements the feature and one that predates it, two filers landing one repo, a config writer that
// finds none filing it, a non-writer filing nothing, a creation a kill cut short resuming, and the kind's rights at the
// real state.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One device's FileListenersRepo over the test network: its poster signs and sequences at the tip, its state is the
// reader's unless the test holds a stale one, and each CreateRepo it asks is recorded.
type testListenersRepoFiler struct {
	net    *testConfigNet
	device testConfigDevice
	// the state the device last read, until a catch-up; nil reads the reader's newest
	stale        *ConfigState
	posted       []ConfigVerdict
	createdRepos []*EvsCreateRepoArgs
	createError  error
}

func (self *testListenersRepoFiler) args() *ListenersRepoArgs {
	return &ListenersRepoArgs{
		SidecarId: self.device.sidecarId,
		State: func() *ConfigState {
			if self.stale != nil {
				return self.stale
			}
			return self.net.log.State()
		},
		CatchUp: func(ctx context.Context) error {
			self.stale = nil
			return nil
		},
		FileStatement: func(ctx context.Context, signedType bridge.SignedType, body proto.Message) error {
			create := body.(*protocol.RepoCreate)
			create.Header = self.net.header()
			verdict := self.net.post(self.device, signedType, create)
			self.posted = append(self.posted, verdict)
			return verdict.Refusal
		},
		CreateRepo: func(ctx context.Context, args *EvsCreateRepoArgs) (*EvsRepo, error) {
			self.createdRepos = append(self.createdRepos, args)
			return nil, self.createError
		},
	}
}

// Turns the listeners feature on at a base at the net's tip, which its reader implements beside what it did.
func testListenersFeatureOn(t *testing.T, net *testConfigNet) {
	t.Helper()
	net.log.authFeatures |= AuthFeatureListeners
	features := net.log.State().AuthFeatures() | AuthFeatureListeners
	base := testFeatureBase(t, net, features)
	verdict, err := net.log.Apply(base, net.source)
	if err != nil || !verdict.Accepted() {
		t.Fatalf("the base turning listeners on: %v %v", verdict.Refusal, err)
	}
	net.statesAt[net.n] = net.log.State()
	net.verdicts[net.n] = ConfigVerdict{Kind: bridge.AuthEntryKindBase}
	if !net.log.State().AuthFeatureOn(AuthFeatureListeners) {
		t.Fatal("the listeners feature is not on")
	}
}

// The state's listeners repo rows.
func testListenersRepos(state *ConfigState) []*protocol.AclRepo {
	acl, err := state.Acl()
	if err != nil {
		return nil
	}
	repos := []*protocol.AclRepo{}
	for _, repo := range acl.Rows().GetRepos() {
		if repo.GetKind() == protocol.RepoKind_REPO_KIND_LISTENERS {
			repos = append(repos, repo)
		}
	}
	return repos
}

// §16.6's before row on the kind: a config writer's RepoCreate before the base that turns listeners on is refused by a
// reader that implements the feature and one that predates it alike, with the same verdicts and rows; FileListenersRepo
// files nothing before it; and past the base the same RepoCreate lands, the repo one a network with no owner.
func TestListenersRepoRefusedBeforeFeature(t *testing.T) {
	net := newTestConfigNet(t)
	implements := net.log
	implements.authFeatures |= AuthFeatureListeners
	predates := net.newReader()
	predates.authFeatures = 0

	filer := &testListenersRepoFiler{net: net, device: net.owner}
	if ListenersRepoDue(net.log.State(), net.owner.sidecarId) {
		t.Error("the repo is due before the feature")
	}
	if _, err := FileListenersRepo(context.Background(), filer.args()); !errors.Is(err, ErrListenersRepoNoState) || !errors.Is(err, ErrAuthFeatureOff) {
		t.Fatalf("filing before the feature: %v", err)
	}
	if len(filer.posted) != 0 || len(filer.createdRepos) != 0 {
		t.Fatal("a filer posted before the feature")
	}

	create := func(label string) []byte {
		return net.makeEntry(bridge.AuthEntryKindStatement, net.sign(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
			Header: net.header(), RepoId: testConfigId(label).Bytes(), Kind: protocol.RepoKind_REPO_KIND_LISTENERS,
		}))
	}
	entry := create("listeners before")
	testFeatureSequence(t, net, entry)
	verdicts := []ConfigVerdict{}
	for _, reader := range []*ConfigLog{implements, predates} {
		verdict, err := reader.Apply(entry, net.source)
		if err != nil {
			t.Fatal(err)
		}
		verdicts = append(verdicts, verdict)
	}
	if verdicts[0].Accepted() || verdicts[1].Accepted() || verdicts[0].tailBits() != verdicts[1].tailBits() ||
		!errors.Is(verdicts[0].Refusal, ErrAuthFeatureOff) {
		t.Fatalf("before the base: %v, %v", verdicts[0].Refusal, verdicts[1].Refusal)
	}
	if !bytes.Equal(testConfigRowsBytes(t, implements.State()), testConfigRowsBytes(t, predates.State())) {
		t.Fatal("the readers' rows differ")
	}
	net.statesAt[net.n] = implements.State()
	net.verdicts[net.n] = verdicts[0]

	testListenersFeatureOn(t, net)
	if _, err := predates.Apply(net.entries[net.n-1], net.source); !errors.Is(err, ErrConfigUpgradeRequired) {
		t.Fatalf("the predating reader at the base: %v", err)
	}
	if verdict := net.push(create("listeners after")); !verdict.Accepted() {
		t.Fatalf("past the base: %v", verdict.Refusal)
	}
	repos := testListenersRepos(net.log.State())
	if len(repos) != 1 || Id(repos[0].GetRepoId()) != testConfigId("listeners after") || len(repos[0].GetOwnerMemberId()) != 0 {
		t.Fatalf("the listeners repos: %v", repos)
	}
	if row := net.log.State().ListenersRepo(); row == nil || Id(row.GetRepoId()) != testConfigId("listeners after") {
		t.Fatalf("ListenersRepo: %v", row)
	}
}

// Two config writers who each found none: the first's RepoCreate lands and it creates the repo; the second's is refused
// at its position, and it answers with the first's repo, filing nothing more and creating nothing. Both administer it,
// by being config writers, and every admitted sidecar reads it.
func TestTwoListenersFilersMakeOneRepo(t *testing.T) {
	team := newTestConfigTeam(t)
	testListenersFeatureOn(t, team.testConfigNet)
	before := team.log.State()
	first := &testListenersRepoFiler{net: team.testConfigNet, device: team.owner}
	second := &testListenersRepoFiler{net: team.testConfigNet, device: team.adminB, stale: before}
	if !ListenersRepoDue(before, team.owner.sidecarId) || !ListenersRepoDue(before, team.adminB.sidecarId) {
		t.Fatal("neither filer finds the repo due")
	}

	filed, err := FileListenersRepo(context.Background(), first.args())
	if err != nil || !filed.Filed {
		t.Fatalf("the first filer: %+v %v", filed, err)
	}
	if len(first.createdRepos) != 1 || *first.createdRepos[0].ResumeRepoId != filed.RepoId ||
		first.createdRepos[0].Kind != protocol.RepoKind_REPO_KIND_LISTENERS {
		t.Fatalf("the first filer's repo: %+v", first.createdRepos)
	}

	lost, err := FileListenersRepo(context.Background(), second.args())
	if err != nil || lost.Filed || lost.RepoId != filed.RepoId {
		t.Fatalf("the second filer: %+v %v", lost, err)
	}
	if len(second.posted) != 1 || second.posted[0].Accepted() || !errors.Is(second.posted[0].Refusal, ErrConfigRule) {
		t.Fatalf("the second RepoCreate: %+v", second.posted)
	}
	if len(second.createdRepos) != 0 {
		t.Error("the second filer created a repo")
	}
	repos := testListenersRepos(team.log.State())
	if len(repos) != 1 || Id(repos[0].GetRepoId()) != filed.RepoId {
		t.Fatalf("listeners repos %v", repos)
	}
	if ListenersRepoDue(team.log.State(), team.adminB.sidecarId) {
		t.Error("the repo is still due once one stands")
	}
	acl, err := team.log.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	now := time.UnixMilli(team.timeMs)
	for _, device := range []testConfigDevice{team.owner, team.adminB, team.adminC} {
		access := acl.EvsAccess(AclSidecarSubject(device.sidecarId), filed.RepoId, AclTokenAudienceEvs, now)
		if access.Rights != AclEvsRead|AclEvsWrite|AclEvsAdmin {
			t.Errorf("config writer %s: %+v", device.sidecarId, access)
		}
	}
}

// A plain member's device finds nothing due and files nothing; a config writer that finds the network without a repo
// files it; nothing is filed on a state before base 1 or with nothing wired.
func TestAConfigWriterThatFindsNoListenersRepoFilesIt(t *testing.T) {
	team := newTestConfigTeam(t)
	member := team.admitMemberDevice("plain")
	testListenersFeatureOn(t, team.testConfigNet)
	if ListenersRepoDue(team.log.State(), member.sidecarId) {
		t.Error("a plain member's device finds the repo due")
	}
	plain := &testListenersRepoFiler{net: team.testConfigNet, device: member}
	if _, err := FileListenersRepo(context.Background(), plain.args()); !errors.Is(err, ErrListenersRepoNotWriter) {
		t.Fatalf("a plain member's device: %v", err)
	}
	if len(plain.posted) != 0 || len(plain.createdRepos) != 0 {
		t.Fatal("a plain member's device filed")
	}
	genesisOnly := &testListenersRepoFiler{net: team.testConfigNet, device: team.owner, stale: team.statesAt[0]}
	if _, err := FileListenersRepo(context.Background(), genesisOnly.args()); !errors.Is(err, ErrListenersRepoNoState) {
		t.Fatalf("before base 1: %v", err)
	}
	if _, err := FileListenersRepo(context.Background(), &ListenersRepoArgs{SidecarId: team.owner.sidecarId}); !errors.Is(err, ErrListenersRepoUnwired) {
		t.Fatalf("with nothing wired: %v", err)
	}

	admin := &testListenersRepoFiler{net: team.testConfigNet, device: team.adminC}
	filed, err := FileListenersRepo(context.Background(), admin.args())
	if err != nil || !filed.Filed {
		t.Fatalf("the admin device: %+v %v", filed, err)
	}
	repos := testListenersRepos(team.log.State())
	if len(repos) != 1 || !listenersRepoCreatedBy(repos[0], team.adminC.sidecarId) {
		t.Fatalf("the admin's repo: %v", repos)
	}
	// the plain member's device reads and writes it, its own file, and administers nothing
	acl, err := team.log.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	if access := acl.EvsAccess(AclSidecarSubject(member.sidecarId), filed.RepoId, AclTokenAudienceEvs, time.UnixMilli(team.timeMs)); access.Rights != AclEvsRead|AclEvsWrite {
		t.Errorf("the member's device: %+v", access)
	}
}

// A creation a kill cut short after its RepoCreate, between placement and activation, is resumed through CreateRepo at
// its id by the device that filed it, filing nothing again; another device's call finds it and leaves it to its
// creator; and a deleted one is left as it is.
func TestAListenersRepoThisDeviceFiledResumes(t *testing.T) {
	team := newTestConfigTeam(t)
	testListenersFeatureOn(t, team.testConfigNet)
	cut := &testListenersRepoFiler{net: team.testConfigNet, device: team.owner, createError: ErrEvsRepoKeying}
	filed, err := FileListenersRepo(context.Background(), cut.args())
	if !errors.Is(err, ErrEvsRepoKeying) || filed == nil || !filed.Filed {
		t.Fatalf("a create cut short: %+v %v", filed, err)
	}

	again := &testListenersRepoFiler{net: team.testConfigNet, device: team.owner}
	resumed, err := FileListenersRepo(context.Background(), again.args())
	if err != nil || resumed.Filed || resumed.RepoId != filed.RepoId {
		t.Fatalf("the resume: %+v %v", resumed, err)
	}
	if len(again.posted) != 0 || len(again.createdRepos) != 1 || *again.createdRepos[0].ResumeRepoId != filed.RepoId ||
		again.createdRepos[0].Kind != protocol.RepoKind_REPO_KIND_LISTENERS {
		t.Fatalf("the resume filed %d and created %+v", len(again.posted), again.createdRepos)
	}

	other := &testListenersRepoFiler{net: team.testConfigNet, device: team.adminB}
	found, err := FileListenersRepo(context.Background(), other.args())
	if err != nil || found.Filed || found.RepoId != filed.RepoId || len(other.createdRepos) != 0 {
		t.Fatalf("another device: %+v %v %+v", found, err, other.createdRepos)
	}

	// the singleton is never deleted (§26.6's admins delete only removed sidecars' files): a config writer's RepoDelete
	// is refused, the repo stands, and no second is due
	verdict := team.post(team.adminB, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{
		Header: team.header(), RepoId: filed.RepoId.Bytes(), DeletionId: testConfigId("listeners deletion").Bytes(),
	})
	if verdict.Accepted() || !errors.Is(verdict.Refusal, ErrConfigRule) {
		t.Fatalf("a config writer's RepoDelete of the listeners repo: %v", verdict.Refusal)
	}
	if repo := team.log.State().ListenersRepo(); repo == nil || !bytes.Equal(repo.GetRepoId(), filed.RepoId.Bytes()) {
		t.Fatalf("the listeners repo after the refused delete: %v", repo)
	}
	if ListenersRepoDue(team.log.State(), team.owner.sidecarId) {
		t.Error("a standing repo leaves a second due")
	}
}

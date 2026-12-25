//go:build !sidecar_http && !ios_extension && !js

package sidecar

// The directory and the record a Team's first device files (team_repos.go).

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One device of a team that files its directory and team record (team_repos.go) over the test network, as its evs component
// runs it: what it posted, by kind, and what it placed, keyed and activated.
type testTeamRepoDevice struct {
	filer *teamRepoFiler
	clock *testEnvelopeClock
	// the kinds whose RepoCreate landed, and those of the repos created, in order
	filed   []protocol.RepoKind
	created []protocol.RepoKind
	asked   int
	// what the next RepoCreate of a kind, and the next create of its repo, meets instead
	fileErrors   map[protocol.RepoKind]error
	createErrors map[protocol.RepoKind]error
	// api's answer to an ask of the tier, and what the ask meets instead
	tier    string
	tierErr error
}

func newTestTeamRepoDevice(t *testing.T, net *testConfigNet, device testConfigDevice, store SidecarStore) *testTeamRepoDevice {
	self := &testTeamRepoDevice{
		clock:        newTestEnvelopeClock(),
		fileErrors:   map[protocol.RepoKind]error{},
		createErrors: map[protocol.RepoKind]error{},
		tier:         quotaTierTeam,
	}
	self.filer = &teamRepoFiler{
		settings:  DefaultEvsSettings(),
		clock:     self.clock,
		log:       loggerOrDefault(nil),
		store:     store,
		sidecarId: func() (Id, bool) { return device.sidecarId, true },
		state:     net.log.State,
		catchUp:   func(ctx context.Context) error { return ctx.Err() },
		askTier: func(ctx context.Context) (string, error) {
			self.asked += 1
			return self.tier, self.tierErr
		},
		fileStatement: func(ctx context.Context, signedType bridge.SignedType, body proto.Message) error {
			create := proto.Clone(body).(*protocol.RepoCreate)
			if err := self.fileErrors[create.GetKind()]; err != nil {
				return err
			}
			create.Header = net.header()
			if verdict := net.post(device, signedType, create); !verdict.Accepted() {
				return verdict.Refusal
			}
			self.filed = append(self.filed, create.GetKind())
			return nil
		},
		createRepo: func(ctx context.Context, args *EvsCreateRepoArgs) (*EvsRepo, error) {
			if err := self.createErrors[args.Kind]; err != nil {
				return nil, err
			}
			self.created = append(self.created, args.Kind)
			return nil, nil
		},
		lock: func(ctx context.Context) (func(), error) { return func() {}, ctx.Err() },
	}
	return self
}

// Runs a pass at tier and fails unless the device has filed and created exactly these since it started, and waits so long.
func (self *testTeamRepoDevice) requirePass(t *testing.T, step string, tier string, wait time.Duration, filed []protocol.RepoKind, created []protocol.RepoKind) {
	t.Helper()
	if got := self.filer.pass(t.Context(), tier); got != wait {
		t.Fatalf("%s: waits %s, want %s", step, got, wait)
	}
	if !equalRepoKinds(self.filed, filed) || !equalRepoKinds(self.created, created) {
		t.Fatalf("%s: filed %v and created %v, want %v and %v", step, self.filed, self.created, filed, created)
	}
}

func equalRepoKinds(got []protocol.RepoKind, want []protocol.RepoKind) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

var testTeamRepoKinds = []protocol.RepoKind{protocol.RepoKind_REPO_KIND_DIRECTORY, protocol.RepoKind_REPO_KIND_TEAM_RECORD}

// team-create's first Owner device files the directory and right after it the team record, each once: a later look, a
// restart and another admin's device file nothing more.
func TestTeamsFirstDeviceFilesItsDirectoryAndRecordOnce(t *testing.T) {
	team := newTestConfigTeam(t)
	store := newEvsTestStore(t)
	owner := newTestTeamRepoDevice(t, team.testConfigNet, team.owner, store)
	owner.requirePass(t, "the first look", quotaTierTeam, 0, testTeamRepoKinds, testTeamRepoKinds)
	owner.requirePass(t, "a later look", quotaTierTeam, 0, testTeamRepoKinds, testTeamRepoKinds)

	restarted := newTestTeamRepoDevice(t, team.testConfigNet, team.owner, store)
	restarted.requirePass(t, "a restart", quotaTierTeam, 0, nil, nil)
	other := newTestTeamRepoDevice(t, team.testConfigNet, team.adminB, newEvsTestStore(t))
	other.requirePass(t, "another admin's device", quotaTierTeam, 0, nil, nil)
	team.everyReaderAgrees()
}

// A stop between the two, or before a repo filed is active, leaves the rest to the next run, which files no kind twice.
func TestTeamRepoFilingGoesOnAfterAStop(t *testing.T) {
	team := newTestConfigTeam(t)
	store := newEvsTestStore(t)
	directory, record := testTeamRepoKinds[:1], testTeamRepoKinds[1:]
	stopped := errors.New("the device stopped")

	first := newTestTeamRepoDevice(t, team.testConfigNet, team.owner, store)
	first.createErrors[protocol.RepoKind_REPO_KIND_DIRECTORY] = stopped
	first.requirePass(t, "a stop before the directory is active", quotaTierTeam, 10*time.Second, directory, nil)
	first.requirePass(t, "within the retry's wait", quotaTierTeam, 10*time.Second, directory, nil)
	first.clock.Advance(10 * time.Second)
	first.requirePass(t, "a second failure", quotaTierTeam, 20*time.Second, directory, nil)

	second := newTestTeamRepoDevice(t, team.testConfigNet, team.owner, store)
	second.fileErrors[protocol.RepoKind_REPO_KIND_TEAM_RECORD] = stopped
	second.requirePass(t, "a stop between the two", quotaTierTeam, 10*time.Second, nil, directory)

	third := newTestTeamRepoDevice(t, team.testConfigNet, team.owner, store)
	third.requirePass(t, "the next start", quotaTierTeam, 0, record, record)
	team.everyReaderAgrees()
}

// A team made before devices filed the two gets what it lacks from its next config writer's device that is on: one that
// is not the first waits, and a directory another device filed is left to it.
func TestATeamWithoutThemGetsThemFromTheNextAdminsDevice(t *testing.T) {
	team := newTestConfigTeam(t)
	if _, err := FileTeamDirectory(t.Context(), (&testTeamDirectoryFiler{net: team.testConfigNet, device: team.owner}).args()); err != nil {
		t.Fatal(err)
	}
	record := testTeamRepoKinds[1:]
	admin := newTestTeamRepoDevice(t, team.testConfigNet, team.adminB, newEvsTestStore(t))
	admin.requirePass(t, "the first look", quotaTierTeam, time.Minute, nil, nil)
	admin.clock.Advance(59 * time.Second)
	admin.requirePass(t, "a second before", quotaTierTeam, time.Second, nil, nil)
	admin.clock.Advance(time.Second)
	admin.requirePass(t, "a minute on", quotaTierTeam, 0, record, record)
	team.everyReaderAgrees()
}

// A team record the Team deleted is never filed again unasked, by the device that filed it, after its restart, or by
// another admin's; a person's own next one stands, and leaves the deleted one no way back.
func TestADeletedTeamRecordStaysDeleted(t *testing.T) {
	team := newTestConfigTeam(t)
	store := newEvsTestStore(t)
	owner := newTestTeamRepoDevice(t, team.testConfigNet, team.owner, store)
	owner.requirePass(t, "the first look", quotaTierTeam, 0, testTeamRepoKinds, testTeamRepoKinds)
	recordId := team.log.State().teamRepo(protocol.RepoKind_REPO_KIND_TEAM_RECORD).GetRepoId()
	create := func() *protocol.RepoCreate {
		return &protocol.RepoCreate{Header: team.header(), RepoId: NewId().Bytes(), Kind: protocol.RepoKind_REPO_KIND_TEAM_RECORD}
	}
	team.mustRefuse(team.adminB, bridge.SignedType_SIGNED_REPO_CREATE, create(), ErrConfigRule)

	deletionId := NewId().Bytes()
	team.mustPost(team.owner, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{Header: team.header(), RepoId: recordId, DeletionId: deletionId})
	owner.requirePass(t, "after the deletion", quotaTierTeam, 0, testTeamRepoKinds, testTeamRepoKinds)
	newTestTeamRepoDevice(t, team.testConfigNet, team.owner, store).requirePass(t, "after a restart", quotaTierTeam, 0, nil, nil)
	other := newTestTeamRepoDevice(t, team.testConfigNet, team.adminB, newEvsTestStore(t))
	other.requirePass(t, "another admin's device", quotaTierTeam, 0, nil, nil)
	if TeamRecordDue(team.log.State(), team.owner.sidecarId) {
		t.Error("a deleted team record is due")
	}
	found, err := FileTeamRecord(t.Context(), (&testTeamDirectoryFiler{net: team.testConfigNet, device: team.owner}).args())
	if err != nil || found.Filed || Id(recordId) != found.RepoId {
		t.Fatalf("a filing after the deletion: %+v %v", found, err)
	}

	next := create()
	team.mustPost(team.owner, bridge.SignedType_SIGNED_REPO_CREATE, next)
	if live := team.log.State().teamRepo(protocol.RepoKind_REPO_KIND_TEAM_RECORD); Id(live.GetRepoId()) != Id(next.GetRepoId()) {
		t.Errorf("the team record is %x, want the live one", live.GetRepoId())
	}
	team.mustRefuse(team.owner, bridge.SignedType_SIGNED_REPO_RESTORE,
		&protocol.RepoRestore{Header: team.header(), RepoId: recordId, DeletionId: deletionId}, ErrConfigRule)
	team.everyReaderAgrees()
}

// Two admins' devices that file at once leave one directory and one team record: the one whose statement the log refuses
// takes the other's for its own, whichever of the two it was about to file, with no failure and no second try.
func TestTwoDevicesThatFileAtOnceLeaveOneOfEach(t *testing.T) {
	for count, kind := range testTeamRepoKinds {
		team := newTestConfigTeam(t)
		first := newTestTeamRepoDevice(t, team.testConfigNet, team.owner, newEvsTestStore(t))
		second := newTestTeamRepoDevice(t, team.testConfigNet, team.adminB, newEvsTestStore(t))
		second.requirePass(t, "the second's first look", quotaTierTeam, time.Minute, nil, nil)
		second.clock.Advance(time.Minute)

		// the second reads the log only as it catches up, and the first files as the second's statement is on its way
		read := team.log.State()
		second.filer.state = func() *ConfigState { return read }
		second.filer.catchUp = func(ctx context.Context) error {
			read = team.log.State()
			return ctx.Err()
		}
		post, refused := second.filer.fileStatement, 0
		second.filer.fileStatement = func(ctx context.Context, signedType bridge.SignedType, body proto.Message) error {
			if body.(*protocol.RepoCreate).GetKind() == kind {
				first.requirePass(t, "the first, meanwhile", quotaTierTeam, 0, testTeamRepoKinds[count:], testTeamRepoKinds[count:])
			}
			err := post(ctx, signedType, body)
			if err != nil {
				refused += 1
				return err
			}
			read = team.log.State()
			return nil
		}
		second.requirePass(t, "both at once", quotaTierTeam, 0, testTeamRepoKinds[:count], testTeamRepoKinds[:count])
		if refused != 1 {
			t.Fatalf("the log refused %d of the second's statements, want its %s alone", refused, kind)
		}
		for _, device := range []*testTeamRepoDevice{first, second} {
			filed, created := device.filed, device.created
			device.requirePass(t, "a later look", quotaTierTeam, 0, filed, created)
		}
		rows, err := team.log.State().Acl()
		if err != nil {
			t.Fatal(err)
		}
		filed := []protocol.RepoKind{}
		for _, repo := range rows.Rows().GetRepos() {
			if slices.Contains(testTeamRepoKinds, repo.GetKind()) {
				filed = append(filed, repo.GetKind())
			}
		}
		slices.Sort(filed)
		if want := slices.Sorted(slices.Values(testTeamRepoKinds)); !slices.Equal(filed, want) {
			t.Fatalf("the log holds %v, want %v", filed, want)
		}
		team.everyReaderAgrees()
	}
}

// A team that leaves the team tier and comes back files nothing twice, nor what it deleted meanwhile. One that left before
// anything was filed gets both once it is back: at once from its first device, also when that was off as the tier changed,
// and from another's only a whole minute later.
func TestTeamReposThroughAChangeOfTier(t *testing.T) {
	team := newTestConfigTeam(t)
	store := newEvsTestStore(t)
	other := newTestTeamRepoDevice(t, team.testConfigNet, team.adminB, newEvsTestStore(t))
	other.tier = storageTierPro
	other.requirePass(t, "another's first look", quotaTierTeam, time.Minute, nil, nil)
	other.clock.Advance(59 * time.Second)
	other.requirePass(t, "another's, as the tier goes", storageTierPro, 0, nil, nil)
	other.clock.Advance(time.Hour)
	other.requirePass(t, "another's, as it comes back", quotaTierTeam, time.Minute, nil, nil)

	owner := newTestTeamRepoDevice(t, team.testConfigNet, team.owner, store)
	owner.tier = storageTierPro
	owner.requirePass(t, "below the team tier", storageTierPro, 0, nil, nil)
	restarted := newTestTeamRepoDevice(t, team.testConfigNet, team.owner, store)
	restarted.requirePass(t, "a start after the tier came back", quotaTierTeam, 0, testTeamRepoKinds, testTeamRepoKinds)
	for _, tier := range []string{storageTierPro, quotaTierTeam} {
		restarted.tier = tier
		restarted.requirePass(t, "filed, on "+tier, tier, 0, testTeamRepoKinds, testTeamRepoKinds)
	}
	recordId := team.log.State().teamRepo(protocol.RepoKind_REPO_KIND_TEAM_RECORD).GetRepoId()
	team.mustPost(team.owner, bridge.SignedType_SIGNED_REPO_DELETE,
		&protocol.RepoDelete{Header: team.header(), RepoId: recordId, DeletionId: NewId().Bytes()})
	for _, tier := range []string{storageTierPro, quotaTierTeam} {
		restarted.tier = tier
		restarted.clock.Advance(time.Hour)
		restarted.requirePass(t, "the record deleted, on "+tier, tier, 0, testTeamRepoKinds, testTeamRepoKinds)
		other.tier = tier
		other.clock.Advance(time.Hour)
		other.requirePass(t, "another's, the record deleted, on "+tier, tier, 0, nil, nil)
	}
	team.everyReaderAgrees()
}

// An ask of the tier that fails goes again a minute later with no move of the log.
func TestTeamReposAskTheTierAgainAfterAFailure(t *testing.T) {
	team := newTestConfigTeam(t)
	owner := newTestTeamRepoDevice(t, team.testConfigNet, team.owner, newEvsTestStore(t))
	owner.tierErr = errors.New("api did not answer")
	owner.requirePass(t, "an ask that fails", storageTierPro, time.Minute, nil, nil)
	owner.tierErr = nil
	owner.clock.Advance(59 * time.Second)
	owner.requirePass(t, "a second before", storageTierPro, time.Second, nil, nil)
	owner.clock.Advance(time.Second)
	owner.requirePass(t, "a minute on", storageTierPro, 0, testTeamRepoKinds, testTeamRepoKinds)
	if owner.asked != 2 {
		t.Errorf("asked the tier %d times, want twice", owner.asked)
	}
}

// A device that starts files once its config follower stands, and not between the authority it installs and that, where a
// statement has no client to go through.
func TestTeamReposWaitForTheFollowerToStand(t *testing.T) {
	fixture := newTestConnectionServiceWorld(t)
	core, follower := fixture.core, fixture.replica.follower
	if client, _, _ := core.watchStandingConfig(); client != fixture.admission {
		t.Fatal("a standing follower's authority has no client")
	}
	follower.moveTo(SidecarConfigFollowerCatchingUp, "it starts")
	if core.followedConfigClient() != nil {
		t.Fatal("a follower that does not stand answers its client")
	}
	client, authorityChanged, standingChanged := core.watchStandingConfig()
	if client != nil || standingChanged == nil {
		t.Fatal("the authority installed before the follower stands is filed under")
	}
	follower.moveTo(SidecarConfigFollowerStanding, "")
	select {
	case <-standingChanged:
	default:
		t.Fatal("the follower stands, and nothing wakes the filing")
	}
	select {
	case <-authorityChanged:
		t.Fatal("the authority did not change")
	default:
	}
	if client, _, _ := core.watchStandingConfig(); client != fixture.admission {
		t.Fatal("the follower stands, and its client is not filed through")
	}
}

// Outside the team tier nothing is filed. A personal network's device asks api nothing; one whose log shows members asks
// once as the log moves, a minute apart, and files once api says it is a Team.
func TestTeamReposWaitForTheTeamTier(t *testing.T) {
	personal := newTestConfigNet(t)
	alone := newTestTeamRepoDevice(t, personal, personal.owner, newEvsTestStore(t))
	alone.requirePass(t, "a personal network", storageTierPro, 0, nil, nil)
	if alone.asked != 0 {
		t.Errorf("a personal network's device asked the tier %d times", alone.asked)
	}

	team := newTestConfigTeam(t)
	owner := newTestTeamRepoDevice(t, team.testConfigNet, team.owner, newEvsTestStore(t))
	owner.tier = storageTierPro
	owner.requirePass(t, "before the plan", storageTierPro, 0, nil, nil)
	owner.requirePass(t, "with no move of the log", storageTierPro, 0, nil, nil)
	if owner.asked != 1 {
		t.Fatalf("asked the tier %d times, want once", owner.asked)
	}
	team.admitMember(team.owner, testConfigId("one more"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	owner.tier = quotaTierTeam
	owner.requirePass(t, "a move at once", storageTierPro, time.Minute, nil, nil)
	owner.clock.Advance(time.Minute)
	owner.requirePass(t, "a minute on", storageTierPro, 0, testTeamRepoKinds, testTeamRepoKinds)
	if owner.asked != 2 {
		t.Errorf("asked the tier %d times, want twice", owner.asked)
	}

	member := team.admitMemberDevice("a member")
	newTestTeamRepoDevice(t, team.testConfigNet, member, newEvsTestStore(t)).requirePass(t, "a member's device", quotaTierTeam, 0, nil, nil)
	team.everyReaderAgrees()
}

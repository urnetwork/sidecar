//go:build !sidecar_http && !ios_extension && !js

package sidecar

// The directory and the record a Team's first device files (team_repos.go).

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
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
	// evs's answer for another device's repo, which every test but those of an unfinished one leaves standing
	unfinished bool
	standsErr  error
	looked     int
}

// The filer of one device's team repos over net, whose filings and creations the test makes fail.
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
		stands: func(ctx context.Context, repoId Id) (bool, error) {
			self.looked += 1
			return !self.unfinished, self.standsErr
		},
		lock:  func(ctx context.Context) (func(), error) { return func() {}, ctx.Err() },
		await: func(ctx context.Context) error { return ctx.Err() },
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

// Whether got holds the kinds of want in their order.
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
	other.requirePass(t, "another admin's device", quotaTierTeam, time.Minute, nil, nil)
	other.clock.Advance(time.Minute)
	other.requirePass(t, "once the first device had its time", quotaTierTeam, 0, nil, nil)
	if other.looked != 2 {
		t.Errorf("the other device asked evs %d times whether the two repos stand", other.looked)
	}
	other.requirePass(t, "a later look", quotaTierTeam, 0, nil, nil)
	again := newTestTeamRepoDevice(t, team.testConfigNet, team.adminB, other.filer.store)
	again.requirePass(t, "the other device's restart", quotaTierTeam, 0, nil, nil)
	if other.looked != 2 || again.looked != 0 {
		t.Errorf("the other device asked evs %d times more", other.looked-2+again.looked)
	}
	team.everyReaderAgrees()
}

// With the directory's switch off its device files the team record alone, and finishes a directory that stands filed (owner
// decision 1490); with it on again the next look files the directory.
func TestTeamsDeviceFilesNoDirectoryWithTheSwitchOff(t *testing.T) {
	directory, record := []protocol.RepoKind{protocol.RepoKind_REPO_KIND_DIRECTORY}, []protocol.RepoKind{protocol.RepoKind_REPO_KIND_TEAM_RECORD}
	team := newTestConfigTeam(t)
	owner := newTestTeamRepoDevice(t, team.testConfigNet, team.owner, newEvsTestStore(t))
	owner.filer.noDirectory = true
	owner.requirePass(t, "switched off", quotaTierTeam, 0, record, record)
	owner.requirePass(t, "a later look", quotaTierTeam, 0, record, record)
	owner.filer.noDirectory = false
	owner.requirePass(t, "switched on", quotaTierTeam, 0, slices.Concat(record, directory), slices.Concat(record, directory))

	team = newTestConfigTeam(t)
	store := newEvsTestStore(t)
	owner = newTestTeamRepoDevice(t, team.testConfigNet, team.owner, store)
	owner.createErrors[protocol.RepoKind_REPO_KIND_DIRECTORY] = errors.New("evs does not answer")
	owner.requirePass(t, "a directory filed and not made", quotaTierTeam, owner.filer.settings.TeamRepoRetryWait, directory, nil)
	restarted := newTestTeamRepoDevice(t, team.testConfigNet, team.owner, store)
	restarted.filer.noDirectory = true
	restarted.requirePass(t, "switched off since", quotaTierTeam, 0, record, testTeamRepoKinds)
	team.everyReaderAgrees()
}

// On a phone whose app may not file now, a look files nothing and holds nothing that a person's own command asks for. It
// goes on once the app may.
func TestTeamReposWaitUntilTheAppMayFile(t *testing.T) {
	team := newTestConfigTeam(t)
	owner := newTestTeamRepoDevice(t, team.testConfigNet, team.owner, newEvsTestStore(t))
	waiting, may := make(chan struct{}), make(chan struct{})
	locked := false
	owner.filer.lock = func(ctx context.Context) (func(), error) { locked = true; return func() {}, ctx.Err() }
	owner.filer.await = func(ctx context.Context) error {
		close(waiting)
		<-may
		return ctx.Err()
	}
	looked := make(chan time.Duration, 1)
	go func() { looked <- owner.filer.pass(t.Context(), quotaTierTeam) }()
	<-waiting
	if locked || len(owner.filed) != 0 {
		t.Errorf("before the app may file: the filing is held %t, and %v is filed", locked, owner.filed)
	}
	close(may)
	if wait := <-looked; wait != 0 || !equalRepoKinds(owner.filed, testTeamRepoKinds) {
		t.Fatalf("once the app may file: %v is filed, and the next look is in %s", owner.filed, wait)
	}
}

// A team of an Owner's device, an Admin's and a network admin's, each consented.
func newTestTeamRepoAdmins(t *testing.T) (net *testConfigNet, admin testConfigDevice, networkAdmin testConfigDevice) {
	net = newTestConfigNetOf(t, "a team's repos")
	adminId, admin := net.consentedMember("an admin")
	networkAdminId, networkAdmin := net.consentedMember("a network admin")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
		Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, Admins: [][]byte{adminId.Bytes()}, NetworkAdmins: [][]byte{networkAdminId.Bytes()},
	})
	return net, admin, networkAdmin
}

// A repo whose creator's device never came back after its RepoCreate, or before it was active, is finished by the next
// device that administers it, a minute after that one first saw it: another config writer's the directory, and an Owner's
// or Admin's the team record too, which a network admin's leaves alone (§8.8). Its own failure goes again after the wait
// every filing has, and it files nothing.
func TestAnotherAdminsDeviceFinishesWhatTheCreatorLeft(t *testing.T) {
	team, adminDevice, networkAdmin := newTestTeamRepoAdmins(t)
	stopped := errors.New("the device stopped")
	owner := newTestTeamRepoDevice(t, team, team.owner, newEvsTestStore(t))
	owner.createErrors[protocol.RepoKind_REPO_KIND_TEAM_RECORD] = stopped
	owner.requirePass(t, "the creator, which stops", quotaTierTeam, 10*time.Second, testTeamRepoKinds, testTeamRepoKinds[:1])

	admin := newTestTeamRepoDevice(t, team, adminDevice, newEvsTestStore(t))
	admin.unfinished = true
	admin.requirePass(t, "the first look", quotaTierTeam, time.Minute, nil, nil)
	admin.clock.Advance(59 * time.Second)
	admin.requirePass(t, "a second before", quotaTierTeam, time.Second, nil, nil)
	admin.clock.Advance(time.Second)
	admin.createErrors[protocol.RepoKind_REPO_KIND_TEAM_RECORD] = stopped
	admin.requirePass(t, "a failure of its own", quotaTierTeam, 10*time.Second, nil, testTeamRepoKinds[:1])
	delete(admin.createErrors, protocol.RepoKind_REPO_KIND_TEAM_RECORD)
	admin.clock.Advance(10 * time.Second)
	admin.requirePass(t, "the next try", quotaTierTeam, 0, nil, testTeamRepoKinds)
	looked := admin.looked
	admin.requirePass(t, "a later look", quotaTierTeam, 0, nil, testTeamRepoKinds)
	if admin.looked != looked {
		t.Error("evs is asked again for a repo this device finished")
	}

	other := newTestTeamRepoDevice(t, team, networkAdmin, newEvsTestStore(t))
	other.unfinished = true
	other.requirePass(t, "the network admin's first look", quotaTierTeam, time.Minute, nil, nil)
	other.clock.Advance(time.Minute)
	other.requirePass(t, "the network admin's device", quotaTierTeam, 0, nil, testTeamRepoKinds[:1])
	if other.looked != 1 {
		t.Errorf("the network admin's device asked for %d repos", other.looked)
	}
	team.everyReaderAgrees()
}

// A device whose member is no Admin any more goes on with nothing of the team record it filed: the log says as much of
// its row, and an Owner's device finishes the record in its place.
func TestAnAdminNoMoreLeavesItsUnfinishedTeamRecordToTheOwners(t *testing.T) {
	team, adminDevice, _ := newTestTeamRepoAdmins(t)
	admin := newTestTeamRepoDevice(t, team, adminDevice, newEvsTestStore(t))
	admin.requirePass(t, "the first look", quotaTierTeam, time.Minute, nil, nil)
	admin.clock.Advance(time.Minute)
	admin.createErrors[protocol.RepoKind_REPO_KIND_TEAM_RECORD] = errors.New("evs did not answer")
	admin.requirePass(t, "while an Admin", quotaTierTeam, 10*time.Second, testTeamRepoKinds, testTeamRepoKinds[:1])
	delete(admin.createErrors, protocol.RepoKind_REPO_KIND_TEAM_RECORD)
	team.mustPost(team.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{Header: team.header(), Owners: [][]byte{team.ownerMemberId.Bytes()}})
	admin.clock.Advance(10 * time.Second)
	admin.requirePass(t, "an Admin no more", quotaTierTeam, 0, testTeamRepoKinds, testTeamRepoKinds[:1])

	owner := newTestTeamRepoDevice(t, team, team.owner, newEvsTestStore(t))
	owner.unfinished = true
	owner.requirePass(t, "the Owner's first look", quotaTierTeam, time.Minute, nil, nil)
	owner.clock.Advance(time.Minute)
	owner.requirePass(t, "the Owner's device", quotaTierTeam, 0, nil, testTeamRepoKinds)
}

// A directory of another device's that this one cannot finish, its creator having formed the group and passed the key on
// to nobody, or that evs does not answer for, holds up no team record, which is filed and finished all the same. The
// directory is asked for again after the wait every failure has.
func TestAnothersUnfinishedDirectoryHoldsUpNoTeamRecord(t *testing.T) {
	record := testTeamRepoKinds[1:]
	for name, fail := range map[string]func(admin *testTeamRepoDevice){
		"a group without a key": func(admin *testTeamRepoDevice) {
			admin.unfinished = true
			admin.createErrors[protocol.RepoKind_REPO_KIND_DIRECTORY] = ErrGkmGroupFormed
		},
		"evs does not answer": func(admin *testTeamRepoDevice) { admin.standsErr = errors.New("evs did not answer") },
	} {
		team := newTestConfigTeam(t)
		if _, err := FileTeamDirectory(t.Context(), (&testTeamDirectoryFiler{net: team.testConfigNet, device: team.owner}).args()); err != nil {
			t.Fatal(err)
		}
		admin := newTestTeamRepoDevice(t, team.testConfigNet, team.adminB, newEvsTestStore(t))
		fail(admin)
		admin.requirePass(t, name+", the first look", quotaTierTeam, time.Minute, nil, nil)
		admin.clock.Advance(time.Minute)
		admin.requirePass(t, name+", a minute on", quotaTierTeam, 10*time.Second, record, record)
		admin.clock.Advance(10 * time.Second)
		admin.requirePass(t, name+", the next try", quotaTierTeam, 20*time.Second, record, record)
		if admin.looked != 2 {
			t.Errorf("%s: the device asked evs %d times for the directory", name, admin.looked)
		}
		team.everyReaderAgrees()
	}
}

// A team record deleted as another admin's device is about to finish it is not finished, nor taken for it: once the Team
// restores it, that device goes on with it.
func TestARecordDeletedBeforeItIsFinishedIsFinishedOnceRestored(t *testing.T) {
	team := newTestConfigTeam(t)
	newTestTeamRepoDevice(t, team.testConfigNet, team.owner, newEvsTestStore(t)).filer.pass(t.Context(), quotaTierTeam)
	recordId := team.log.State().teamRepo(protocol.RepoKind_REPO_KIND_TEAM_RECORD).GetRepoId()
	admin := newTestTeamRepoDevice(t, team.testConfigNet, team.adminB, newEvsTestStore(t))
	admin.unfinished = true
	admin.requirePass(t, "the first look", quotaTierTeam, time.Minute, nil, nil)
	admin.clock.Advance(time.Minute)
	stands, deletionId := admin.filer.stands, NewId().Bytes()
	admin.filer.stands = func(ctx context.Context, repoId Id) (bool, error) {
		if repoId == Id(recordId) {
			team.mustPost(team.owner, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{Header: team.header(), RepoId: recordId, DeletionId: deletionId})
		}
		return stands(ctx, repoId)
	}
	admin.requirePass(t, "the record deleted meanwhile", quotaTierTeam, 0, nil, testTeamRepoKinds[:1])
	admin.filer.stands = stands
	admin.requirePass(t, "the record deleted", quotaTierTeam, 0, nil, testTeamRepoKinds[:1])
	team.mustPost(team.owner, bridge.SignedType_SIGNED_REPO_RESTORE, &protocol.RepoRestore{Header: team.header(), RepoId: recordId, DeletionId: deletionId})
	admin.requirePass(t, "the record restored", quotaTierTeam, 0, nil, testTeamRepoKinds)
	team.everyReaderAgrees()
}

// evs not answering is no word that a repo was left: the look goes again after the wait, and creates nothing.
func TestALookThatFailsFinishesNothing(t *testing.T) {
	team := newTestConfigTeam(t)
	newTestTeamRepoDevice(t, team.testConfigNet, team.owner, newEvsTestStore(t)).filer.pass(t.Context(), quotaTierTeam)
	admin := newTestTeamRepoDevice(t, team.testConfigNet, team.adminB, newEvsTestStore(t))
	admin.requirePass(t, "the first look", quotaTierTeam, time.Minute, nil, nil)
	admin.clock.Advance(time.Minute)
	admin.standsErr = errors.New("evs did not answer")
	admin.requirePass(t, "no answer", quotaTierTeam, 10*time.Second, nil, nil)
	admin.standsErr = nil
	admin.clock.Advance(10 * time.Second)
	admin.requirePass(t, "an answer", quotaTierTeam, 0, nil, nil)
}

// An enrolled device that holds no repo's key.
func newTestTeamRepoSidecar(t *testing.T) *Sidecar {
	instance, _, _ := enrolledInstance(t)
	return newTestStorageSidecar(t, instance, NewId())
}

// The filer of a device whose evs answers each request by answer, as its evs component builds it, for a look at another's
// repo.
func newTestTeamRepoLook(t *testing.T, core *Sidecar, team *testConfigNet, answer http.HandlerFunc) *teamRepoFiler {
	filer := core.newTeamRepoFiler(newEvsTestClient(t, answer, newEvsTestStore(t)).client)
	filer.state = team.log.State
	return filer
}

// evs lists the refs of a repo its creator left keying as it lists an active one's, so a look goes by repo/, which says
// that nobody finished the repo.
func TestARepoLeftKeyingIsNotTakenForFinished(t *testing.T) {
	team := newTestConfigTeam(t)
	repoId := NewId()
	for state, want := range map[protocol.EvsRepoState]bool{
		protocol.EvsRepoState_EVS_REPO_KEYING: false,
		protocol.EvsRepoState_EVS_REPO_ACTIVE: true,
		protocol.EvsRepoState_EVS_REPO_MOVING: true,
	} {
		filer := newTestTeamRepoLook(t, newTestTeamRepoSidecar(t), team.testConfigNet, func(writer http.ResponseWriter, request *http.Request) {
			var reply proto.Message = &protocol.EvsRefsReply{}
			if request.URL.Path == "/evs/v1/repos/"+evsUrlId(repoId) {
				reply = &protocol.EvsRepoObject{RepoId: repoId.Bytes(), State: state}
			}
			body, err := proto.Marshal(reply)
			if err != nil {
				t.Error(err)
			}
			writer.Write(body)
		})
		if stands, err := filer.stands(t.Context(), repoId); err != nil || stands != want {
			t.Errorf("a repo that is %s stands %t, want %t: %v", state, stands, want, err)
		}
	}
}

// A directory that evs lost with its store reads there as one its creator never finished. Another admin's device tells
// them apart, by the group's key it holds or by evs taking re-seeds, and sets no lost one up anew: that would take it off
// the close report, by which the admins learn that nothing brought its contents back (§19.10).
func TestADirectoryLostWithTheStoreIsNotSetUpAnew(t *testing.T) {
	directory := testTeamRepoKinds[:1]
	unplaced := protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND
	for name, c := range map[string]struct {
		// evs's refusal of the directory, none for one that is keying
		refusal   protocol.EvsRefusalCode
		keyHeld   bool
		reseeding bool
		created   []protocol.RepoKind
	}{
		"lost, and this device held its key":         {refusal: unplaced, keyHeld: true},
		"lost, held, while evs takes re-seeds":       {refusal: unplaced, keyHeld: true, reseeding: true},
		"unplaced while evs takes re-seeds":          {refusal: unplaced, reseeding: true},
		"keying while evs takes re-seeds":            {reseeding: true},
		"left unplaced by its creator":               {refusal: unplaced, created: directory},
		"left keying by its creator":                 {created: directory},
		"left keying, its key passed on before that": {keyHeld: true, created: directory},
	} {
		team := newTestConfigTeam(t)
		newTestTeamRepoDevice(t, team.testConfigNet, team.owner, newEvsTestStore(t)).filer.pass(t.Context(), quotaTierTeam)
		directoryId := Id(team.log.State().teamRepo(protocol.RepoKind_REPO_KIND_DIRECTORY).GetRepoId())
		core := newTestTeamRepoSidecar(t)
		if c.keyHeld {
			keys, generations := gkmTestLadder(t, newGkmTestSigner("the directory's creator"))
			held, err := (&gkmHeldGeneration{generation: generations[0], key: keys[0]}).encode()
			if err != nil {
				t.Fatal(err)
			}
			if err := core.instance.secrets(testNetworkId, gkmUpkeepSecretsNamespace).Put(gkmGenerationRecordName(directoryId, 1), held); err != nil {
				t.Fatal(err)
			}
		}
		reseeding, looked := c.reseeding, 0
		look := newTestTeamRepoLook(t, core, team.testConfigNet, func(writer http.ResponseWriter, request *http.Request) {
			status, reply := http.StatusOK, proto.Message(&protocol.EvsRepoObject{State: protocol.EvsRepoState_EVS_REPO_ACTIVE})
			switch {
			case strings.HasSuffix(request.URL.Path, "/refs"):
				if reseeding {
					writer.Header().Set(EvsRefsReseedHeader, EvsRefsReseedOn)
				}
				reply = &protocol.EvsRefsReply{}
			case strings.HasSuffix(request.URL.Path, "/"+evsUrlId(directoryId)):
				looked += 1
				reply = &protocol.EvsRepoObject{State: protocol.EvsRepoState_EVS_REPO_KEYING}
				if c.refusal != protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED {
					status, reply = http.StatusNotFound, &protocol.EvsRefusalReply{Code: c.refusal}
				}
			}
			body, err := proto.Marshal(reply)
			if err != nil {
				t.Error(err)
			}
			writer.WriteHeader(status)
			writer.Write(body)
		})
		admin := newTestTeamRepoDevice(t, team.testConfigNet, team.adminB, newEvsTestStore(t))
		admin.filer.stands = look.stands
		admin.requirePass(t, name+", the first look", quotaTierTeam, time.Minute, nil, nil)
		admin.clock.Advance(time.Minute)
		admin.requirePass(t, name+", a minute on", quotaTierTeam, 0, nil, c.created)
		// the re-seeding ends before the report is written
		reseeding = false
		admin.clock.Advance(admin.filer.settings.TeamRepoMaxRetryWait)
		admin.requirePass(t, name+", once evs takes no more re-seeds", quotaTierTeam, 0, nil, c.created)
		if looked != 1 {
			t.Errorf("%s: the device asked evs %d times for the directory", name, looked)
		}
	}
}

// A person's own new team record: none beside a live one, none from a device whose member is no Owner or Admin, one
// once the Team's is deleted, which the device then finishes as any it files.
func TestAPersonFilesTheNextTeamRecord(t *testing.T) {
	team, adminDevice, networkAdmin := newTestTeamRepoAdmins(t)
	newTestTeamRepoDevice(t, team, team.owner, newEvsTestStore(t)).filer.pass(t.Context(), quotaTierTeam)
	recordId := team.log.State().teamRepo(protocol.RepoKind_REPO_KIND_TEAM_RECORD).GetRepoId()
	admin := &testTeamDirectoryFiler{net: team, device: adminDevice}
	if repoId, err := fileNewTeamRepo(t.Context(), protocol.RepoKind_REPO_KIND_TEAM_RECORD, admin.args()); !errors.Is(err, ErrTeamRecordStands) || strings.Contains(err.Error(), "this device filed") || len(admin.posted) != 0 {
		t.Fatalf("beside a live one of another device's: %s, %v", repoId, err)
	}
	team.mustPost(adminDevice, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{Header: team.header(), RepoId: recordId, DeletionId: NewId().Bytes()})
	other := &testTeamDirectoryFiler{net: team, device: networkAdmin}
	if repoId, err := fileNewTeamRepo(t.Context(), protocol.RepoKind_REPO_KIND_TEAM_RECORD, other.args()); !errors.Is(err, ErrTeamDirectoryNotWriter) || len(other.posted) != 0 {
		t.Fatalf("a network admin's device: %s, %v", repoId, err)
	}
	repoId, err := fileNewTeamRepo(t.Context(), protocol.RepoKind_REPO_KIND_TEAM_RECORD, admin.args())
	live := team.log.State().teamRepo(protocol.RepoKind_REPO_KIND_TEAM_RECORD)
	if err != nil || repoId == Id(recordId) || Id(live.GetRepoId()) != repoId || teamRepoDeleted(live) || !teamRepoCreatedBy(live, adminDevice.sidecarId) {
		t.Fatalf("the next record: %s, %v, %v", repoId, live, err)
	}
	if len(admin.createdRepos) != 1 || *admin.createdRepos[0].ResumeRepoId != repoId {
		t.Fatalf("the device created %v", admin.createdRepos)
	}
	// asked again, after an answer that was lost say, it names the one that stands as this device's own
	if again, err := fileNewTeamRepo(t.Context(), protocol.RepoKind_REPO_KIND_TEAM_RECORD, admin.args()); !errors.Is(err, ErrTeamRecordStands) || !strings.Contains(err.Error(), repoId.String()+", which this device filed") {
		t.Fatalf("a second one: %s, %v", again, err)
	}
	team.everyReaderAgrees()
}

// A directory whose maker's device died before it was active keeps a Team without one until a person acts: once it is
// deleted no device files another unasked, a person's own word files the next from any config writer's device, a Network
// admin's too, and the deleted one comes back no more beside it.
func TestAPersonFilesTheNextTeamDirectory(t *testing.T) {
	team, adminDevice, networkAdmin := newTestTeamRepoAdmins(t)
	_, member := team.consentedMember("a member")
	kind := protocol.RepoKind_REPO_KIND_DIRECTORY
	died := &testTeamDirectoryFiler{net: team, device: team.owner, createError: ErrEvsRepoKeying}
	stalled, err := FileTeamDirectory(t.Context(), died.args())
	if !errors.Is(err, ErrEvsRepoKeying) || !stalled.Filed {
		t.Fatalf("the directory its maker left: %+v, %v", stalled, err)
	}
	next := &testTeamDirectoryFiler{net: team, device: networkAdmin}
	if repoId, err := fileNewTeamRepo(t.Context(), kind, next.args()); !errors.Is(err, ErrTeamDirectoryStands) || len(next.posted) != 0 {
		t.Fatalf("beside a live one: %s, %v", repoId, err)
	}

	deletionId := NewId().Bytes()
	team.mustPost(adminDevice, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{Header: team.header(), RepoId: stalled.RepoId.Bytes(), DeletionId: deletionId})
	for _, device := range []testConfigDevice{team.owner, adminDevice, networkAdmin} {
		if TeamDirectoryDue(team.log.State(), device.sidecarId) {
			t.Errorf("%s finds a deleted directory due", device.sidecarId)
		}
		unasked := &testTeamDirectoryFiler{net: team, device: device}
		if found, err := FileTeamDirectory(t.Context(), unasked.args()); err != nil || found.Filed || found.RepoId != stalled.RepoId || len(unasked.posted) != 0 {
			t.Errorf("%s unasked: %+v, %v", device.sidecarId, found, err)
		}
	}
	plain := &testTeamDirectoryFiler{net: team, device: member}
	if repoId, err := fileNewTeamRepo(t.Context(), kind, plain.args()); !errors.Is(err, ErrTeamDirectoryNotWriter) || len(plain.posted) != 0 {
		t.Fatalf("a member's device: %s, %v", repoId, err)
	}

	repoId, err := fileNewTeamRepo(t.Context(), kind, next.args())
	live := team.log.State().teamRepo(kind)
	if err != nil || repoId == stalled.RepoId || Id(live.GetRepoId()) != repoId || teamRepoDeleted(live) || !teamRepoCreatedBy(live, networkAdmin.sidecarId) {
		t.Fatalf("the next directory: %s, %v, %v", repoId, live, err)
	}
	if len(next.createdRepos) != 1 || next.createdRepos[0].Kind != kind || *next.createdRepos[0].ResumeRepoId != repoId {
		t.Fatalf("the device created %v", next.createdRepos)
	}
	if directory, ok := NewDirectoryAuthView(team.log.State()).Directory(); !ok || directory != repoId {
		t.Errorf("a reader's directory is %s, %t", directory, ok)
	}
	if again, err := fileNewTeamRepo(t.Context(), kind, next.args()); !errors.Is(err, ErrTeamDirectoryStands) {
		t.Fatalf("a second one: %s, %v", again, err)
	}
	team.mustRefuse(adminDevice, bridge.SignedType_SIGNED_REPO_RESTORE,
		&protocol.RepoRestore{Header: team.header(), RepoId: stalled.RepoId.Bytes(), DeletionId: deletionId}, ErrConfigRule)
	team.everyReaderAgrees()
}

// A new team record or directory that landed is told as filed whatever became of the rest: one whose RepoCreate's answer
// was lost is this device's own, not another's, and one that could not be placed yet is named with what happened.
func TestAPersonsNewTeamRecordIsTheirsOnceItLanded(t *testing.T) {
	lost := errors.New("no answer")
	for _, one := range []struct {
		name string
		kind protocol.RepoKind
		// what the poster answers though the statement landed, and what the repo's creation answers
		postErr   error
		createErr error
		want      error
	}{
		{name: "a lost answer", kind: protocol.RepoKind_REPO_KIND_TEAM_RECORD, postErr: lost},
		{name: "a repo not placed", kind: protocol.RepoKind_REPO_KIND_TEAM_RECORD, createErr: lost, want: ErrTeamRecordUnfinished},
		{name: "both", kind: protocol.RepoKind_REPO_KIND_TEAM_RECORD, postErr: lost, createErr: lost, want: ErrTeamRecordUnfinished},
		{name: "a directory's lost answer", kind: protocol.RepoKind_REPO_KIND_DIRECTORY, postErr: lost},
		{name: "a directory not placed", kind: protocol.RepoKind_REPO_KIND_DIRECTORY, createErr: lost, want: ErrTeamDirectoryUnfinished},
	} {
		team, adminDevice, _ := newTestTeamRepoAdmins(t)
		args := (&testTeamDirectoryFiler{net: team, device: adminDevice}).args()
		file := args.FileStatement
		args.FileStatement = func(ctx context.Context, signedType bridge.SignedType, body proto.Message) error {
			if err := file(ctx, signedType, body); err != nil {
				return err
			}
			return one.postErr
		}
		args.CreateRepo = func(ctx context.Context, args *EvsCreateRepoArgs) (*EvsRepo, error) { return nil, one.createErr }
		repoId, err := fileNewTeamRepo(t.Context(), one.kind, args)
		live := team.log.State().teamRepo(one.kind)
		if live == nil || repoId != Id(live.GetRepoId()) || !errors.Is(err, one.want) || errors.Is(err, ErrTeamRecordStands) || errors.Is(err, ErrTeamDirectoryStands) {
			t.Errorf("%s: %s of %v, %v", one.name, repoId, live, err)
		}
	}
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
	if admin.looked != 1 {
		t.Errorf("the admin's device asked evs %d times for the directory another filed", admin.looked)
	}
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
	// the directory that stands is all it asks evs for
	other.requirePass(t, "another admin's device", quotaTierTeam, time.Minute, nil, nil)
	other.clock.Advance(time.Minute)
	other.requirePass(t, "another admin's device, a minute on", quotaTierTeam, 0, nil, nil)
	if other.looked != 1 {
		t.Errorf("another admin's device asked evs for %d repos", other.looked)
	}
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
				// the directory the second filed is its own to finish for a minute
				first.requirePass(t, "the first, meanwhile", quotaTierTeam, time.Duration(count)*time.Minute, testTeamRepoKinds[count:], testTeamRepoKinds[count:])
				if first.looked != 0 {
					t.Errorf("the first asks evs after a repo the second filed a moment ago")
				}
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
			device.filer.pass(t.Context(), quotaTierTeam)
			device.clock.Advance(time.Minute)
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
		// the directory the owner's device filed is that device's to finish for a minute from this one's first sight of it
		wait := time.Minute
		if tier == quotaTierTeam {
			wait = 0
		}
		other.requirePass(t, "another's, the record deleted, on "+tier, tier, wait, nil, nil)
	}
	if other.looked != 1 {
		t.Errorf("another's asked evs %d times whether the directory stands", other.looked)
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

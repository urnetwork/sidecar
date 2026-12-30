//go:build !sidecar_http && !js && !ios_extension

package sidecar

// Repos that our servers deleted after a plan's end leave the log, and new ones take their place (evs_repo_ended.go), on a
// log built by §8's own rules and evs's answers.

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A network as mail's tests have it, and whether its plan is paid, as the device heard last.
type evsEndedRepoTestWorld struct {
	*mailReposTestWorld
	paid bool
	// what api says when it is asked anew, nil for the same
	answer func() (paid bool, err error)
	// how often it was
	asked int
}

func newEvsEndedRepoTestWorld(t *testing.T) *evsEndedRepoTestWorld {
	return &evsEndedRepoTestWorld{mailReposTestWorld: newMailReposTestWorld(t), paid: true}
}

// What one device does about repoId.
func (self *evsEndedRepoTestWorld) take(sidecarId Id, repoId Id) error {
	self.handles.args.FileStatement = func(ctx context.Context, signedType bridge.SignedType, body proto.Message) error {
		return self.file(sidecarId, signedType, body)
	}
	taker := &evsEndedRepoTaker{
		state:  func() (*AclState, error) { return self.state(), nil },
		client: func() *EvsClient { return self.handles },
		stands: func() error {
			if !self.paid {
				return errEvsEndedRepoWaits
			}
			return nil
		},
		ask: func() error {
			self.asked += 1
			if self.answer == nil {
				return nil
			}
			paid, err := self.answer()
			if err == nil {
				self.paid = paid
			}
			return err
		},
	}
	return taker.take(self.t.Context(), sidecarId, repoId)
}

func (self *evsEndedRepoTestWorld) requireFiled(count int, what string) {
	self.t.Helper()
	if filed := self.filedTypes(); len(filed) != count {
		self.t.Fatalf("%s: the log took %v, want %d", what, filed, count)
	}
}

// A person pays again after the deletion: the log lets go of what our servers deleted and keeps the settings' repo, and
// the network gets a new repo of each kind, under a new id.
func TestEvsEndedReposAfterPayingAgain(t *testing.T) {
	world := newEvsEndedRepoTestWorld(t)
	memberId, device := world.fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_OWNER)
	world.rebuild()
	repos := world.repos(device)
	config, err := repos.EnsureMailConfig(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	mailbox, err := repos.EnsureMailbox(t.Context(), memberId)
	if err != nil {
		t.Fatal(err)
	}
	kinds := []protocol.RepoKind{
		protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoKind_REPO_KIND_RECORD, protocol.RepoKind_REPO_KIND_VAULT, protocol.RepoKind_REPO_KIND_SECRET,
	}
	ended := []Id{mailbox.RepoId()}
	for _, kind := range kinds {
		ended = append(ended, world.begin(device, kind))
	}
	for _, repoId := range ended {
		world.setEvsState(repoId, protocol.EvsRepoState_EVS_REPO_SHREDDED)
	}
	filed := len(world.filedTypes())

	world.paid = false
	for _, repoId := range ended {
		if err := world.take(device, repoId); !errors.Is(err, errEvsEndedRepoWaits) {
			t.Fatalf("while nobody pays: %v", err)
		}
	}
	world.requireFiled(filed, "while nobody pays")

	world.paid = true
	for range 2 {
		// the second time there is nothing left to do
		for _, repoId := range append(slices.Clone(ended), config.RepoId(), NewEvsRepoId()) {
			if err := world.take(device, repoId); err != nil {
				t.Fatal(err)
			}
		}
		world.requireFiled(filed+len(ended), "once somebody pays")
	}
	for _, repoId := range ended {
		if row := world.state().Repo(repoId); aclRepoRowStands(row) || !row.GetDeletion().GetNow() {
			t.Fatalf("a %s repo that is gone stands in the log", row.GetKind())
		}
	}
	if !aclRepoRowStands(world.state().Repo(config.RepoId())) {
		t.Fatal("the mail's settings left the log")
	}

	again, err := repos.EnsureMailbox(t.Context(), memberId)
	if err != nil || again.RepoId() == mailbox.RepoId() {
		t.Fatalf("the member's new mailbox: %v", err)
	}
	if standing, found := repos.Mailbox(memberId); !found || standing != again.RepoId() {
		t.Fatalf("the member's mailbox is %s", standing)
	}
	for _, kind := range kinds {
		if repoId := world.begin(device, kind); !aclRepoRowStands(world.state().Repo(repoId)) {
			t.Fatalf("no new %s repo stands", kind)
		}
	}
}

// A device that heard nothing since the plan ended still has the answer of the time when it was paid. It asks api before it
// files anything, and files nothing where nobody pays, or where api doesn't answer.
func TestEvsEndedRepoAsksWhoPaysNow(t *testing.T) {
	world := newEvsEndedRepoTestWorld(t)
	_, device := world.fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_OWNER)
	world.rebuild()
	repoId := world.begin(device, protocol.RepoKind_REPO_KIND_GENERAL)
	world.setEvsState(repoId, protocol.EvsRepoState_EVS_REPO_SHREDDED)
	filed := len(world.filedTypes())

	unanswered := errors.New("synthetic")
	world.answer = func() (bool, error) { return false, unanswered }
	if err := world.take(device, repoId); !errors.Is(err, errEvsEndedRepoWaits) || !errors.Is(err, unanswered) {
		t.Fatalf("while api doesn't answer: %v", err)
	}
	world.answer = func() (bool, error) { return false, nil }
	if err := world.take(device, repoId); !errors.Is(err, errEvsEndedRepoWaits) {
		t.Fatalf("by an answer from before the plan's end: %v", err)
	}
	world.requireFiled(filed, "while nobody pays")

	// told that nobody pays, it asks no more: the next answer begins the next look
	asked := world.asked
	if err := world.take(device, repoId); !errors.Is(err, errEvsEndedRepoWaits) || world.asked != asked {
		t.Fatalf("while nobody pays, by the newest answer: %v, asked %d times", err, world.asked-asked)
	}
	world.paid, world.answer = true, func() (bool, error) { return true, nil }
	if err := world.take(device, NewEvsRepoId()); err != nil || world.asked != asked {
		t.Fatalf("a repo that the log doesn't name: %v, asked %d times", err, world.asked-asked)
	}
	if err := world.take(device, repoId); err != nil {
		t.Fatal(err)
	}
	world.requireFiled(filed+1, "once somebody pays again")
}

// Nothing but evs's word that the repo is gone for good takes it out of the log, given again right before the statement.
func TestEvsEndedRepoIsProvenByEvsAlone(t *testing.T) {
	world := newEvsEndedRepoTestWorld(t)
	_, device := world.fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_OWNER)
	world.rebuild()
	repoId := world.begin(device, protocol.RepoKind_REPO_KIND_GENERAL)
	for _, state := range []protocol.EvsRepoState{
		protocol.EvsRepoState_EVS_REPO_STATE_UNSPECIFIED, protocol.EvsRepoState_EVS_REPO_KEYING, protocol.EvsRepoState_EVS_REPO_ACTIVE,
		protocol.EvsRepoState_EVS_REPO_DELETED, protocol.EvsRepoState_EVS_REPO_ARRIVING, protocol.EvsRepoState_EVS_REPO_MOVING,
		protocol.EvsRepoState_EVS_REPO_MOVED,
	} {
		world.setEvsState(repoId, state)
		if err := world.take(device, repoId); !errors.Is(err, errEvsRepoNotEnded) {
			t.Fatalf("%s: %v", state, err)
		}
	}
	handles := world.handles
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusConflict, http.StatusInternalServerError} {
		world.handles = newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			writer.WriteHeader(status)
		}), newEvsTestStore(t)).client
		if err := world.take(device, repoId); !errors.Is(err, errEvsRepoNotEnded) {
			t.Fatalf("an answer %d of no code: %v", status, err)
		}
	}
	world.handles = handles
	world.requireFiled(1, "without evs's word")
}

// A member's own repo whose admins are gone is taken by another consented device of theirs, asked for once more after it
// made itself the admin; nobody else's device takes it, and no device takes a repository that it doesn't administer.
func TestEvsEndedRepoIsTakenByWhoMay(t *testing.T) {
	world := newEvsEndedRepoTestWorld(t)
	memberId, first := world.fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_MEMBER)
	second := world.fixture.device(memberId, first.Bytes())
	_, owner := world.fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_OWNER)
	world.rebuild()
	vault := world.begin(first, protocol.RepoKind_REPO_KIND_VAULT)
	repository := world.begin(first, protocol.RepoKind_REPO_KIND_GENERAL)
	world.setEvsState(vault, protocol.EvsRepoState_EVS_REPO_SHREDDING)
	world.setEvsState(repository, protocol.EvsRepoState_EVS_REPO_SHREDDING)

	for _, repoId := range []Id{vault, repository} {
		if err := world.take(owner, repoId); err != nil {
			t.Fatal(err)
		}
	}
	if err := world.take(second, repository); err != nil {
		t.Fatal(err)
	}
	world.requireFiled(2, "devices that may not")

	// evs takes its word back between the two statements
	world.landed = func(signedType bridge.SignedType) {
		if signedType == bridge.SignedType_SIGNED_REPO_ADMIN {
			world.setEvsState(vault, protocol.EvsRepoState_EVS_REPO_ACTIVE)
		}
	}
	if err := world.take(second, vault); !errors.Is(err, errEvsRepoNotEnded) {
		t.Fatalf("a vault that stands again: %v", err)
	}
	world.requireFiled(3, "a vault that stands again")
	world.landed = nil

	world.setEvsState(vault, protocol.EvsRepoState_EVS_REPO_SHREDDING)
	if err := world.take(second, vault); err != nil {
		t.Fatal(err)
	}
	if err := world.take(first, repository); err != nil {
		t.Fatal(err)
	}
	for _, repoId := range []Id{vault, repository} {
		if aclRepoRowStands(world.state().Repo(repoId)) {
			t.Fatal("a repo that is gone stands in the log")
		}
	}
	world.requireFiled(5, "devices that may")
}

// Another device's statement may land first, and then this one's refusal is no error.
func TestEvsEndedRepoTakenByAnotherDeviceMeanwhile(t *testing.T) {
	world := newEvsEndedRepoTestWorld(t)
	_, device := world.fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_OWNER)
	world.rebuild()
	repoId := world.begin(device, protocol.RepoKind_REPO_KIND_GENERAL)
	world.setEvsState(repoId, protocol.EvsRepoState_EVS_REPO_SHREDDED)
	refused := errors.New("synthetic")
	taker := &evsEndedRepoTaker{
		state: func() (*AclState, error) { return world.state(), nil }, client: func() *EvsClient { return world.handles },
		stands: func() error { return nil }, ask: func() error { return nil },
	}
	world.handles.args.FileStatement = func(ctx context.Context, signedType bridge.SignedType, body proto.Message) error { return refused }
	if err := taker.take(t.Context(), device, repoId); !errors.Is(err, refused) {
		t.Fatalf("a refusal while the repo stands: %v", err)
	}
	world.handles.args.FileStatement = func(ctx context.Context, signedType bridge.SignedType, body proto.Message) error {
		if err := world.file(device, signedType, body); err != nil {
			t.Fatal(err)
		}
		return refused
	}
	if err := taker.take(t.Context(), device, repoId); err != nil {
		t.Fatalf("a refusal after another device's: %v", err)
	}
}

// The storage that a deletion is believed of: with us, paid for now, and nowhere on its way.
func TestEvsEndedRepoStorage(t *testing.T) {
	hosted, local := true, false
	for _, c := range []struct {
		limits *QuotaLimits
		want   bool
	}{
		{limits: nil},
		{limits: &QuotaLimits{}},
		{limits: &QuotaLimits{StorageHosted: &local}},
		{limits: &QuotaLimits{StorageHosted: &local, StorageRule: QuotaStorageRuleReleased}},
		{limits: &QuotaLimits{StorageHosted: &hosted, StorageRule: QuotaStorageRuleStays}},
		{limits: &QuotaLimits{StorageHosted: &hosted, PlanEnd: &QuotaPlanEnd{State: QuotaPlanEndStateDeleted}}},
		{limits: &QuotaLimits{StorageHosted: &hosted}, want: true},
	} {
		if got := evsEndedRepoStoragePaid(c.limits); got != c.want {
			t.Errorf("%+v: %t", c.limits, got)
		}
	}
	holderId := NewId()
	for _, c := range []struct {
		record *StorageStateRecord
		want   bool
	}{
		{record: nil},
		{record: &StorageStateRecord{}},
		{record: &StorageStateRecord{StoreInUse: &storageStateStoreRef{Mode: StorageModeIsland, HolderId: &holderId}}},
		{record: &StorageStateRecord{StoreInUse: &storageStateStoreRef{Mode: StorageModeHosted}, StoreMoveOpen: true}},
		{record: &StorageStateRecord{StoreInUse: &storageStateStoreRef{Mode: StorageModeHosted}, StoreArriving: &storageStateStoreRef{Mode: StorageModeNetwork, HolderId: &holderId}}},
		{record: &StorageStateRecord{StoreInUse: &storageStateStoreRef{Mode: StorageModeHosted}, StoreHome: &storageStateStoreRef{Mode: StorageModeNetwork, HolderId: &holderId}}},
		{record: &StorageStateRecord{StoreInUse: &storageStateStoreRef{Mode: StorageModeHosted}, StoreRestored: &storageStateRestored{}}},
		{record: &StorageStateRecord{StoreInUse: &storageStateStoreRef{Mode: StorageModeHosted}}, want: true},
	} {
		if got := evsEndedRepoStoreStands(c.record); got != c.want {
			t.Errorf("%+v: %t", c.record, got)
		}
	}
	for _, state := range []SidecarMigrationState{
		SidecarMigrationPending, SidecarMigrationClashed, SidecarMigrationRunning, SidecarMigrationPaused, SidecarMigrationDone, SidecarMigrationFailed,
	} {
		open := state != SidecarMigrationDone
		for _, c := range []struct {
			migration *SidecarMigration
			want      bool
		}{
			{migration: &SidecarMigration{State: state}},
			{migration: &SidecarMigration{State: state, Whole: true}, want: open},
			{migration: &SidecarMigration{State: state, Home: &SidecarMigrationHome{}}, want: open},
			{migration: &SidecarMigration{State: state, Upgrade: &SidecarMigrationToHosted{}}, want: open},
		} {
			if got := evsEndedRepoMoveOpen(c.migration); got != c.want {
				t.Errorf("%s, %+v: %t", state, c.migration, got)
			}
		}
	}
}

// Every kind is either one that goes after a plan's end, as server's model.PlanEndContentKind says too, or stays.
func TestEvsEndedRepoKinds(t *testing.T) {
	goes := map[protocol.RepoKind]bool{
		protocol.RepoKind_REPO_KIND_UNSPECIFIED: false,
		protocol.RepoKind_REPO_KIND_GENERAL:     true,
		protocol.RepoKind_REPO_KIND_RECORD:      true,
		protocol.RepoKind_REPO_KIND_CONFIG:      false,
		protocol.RepoKind_REPO_KIND_DIRECTORY:   false,
		protocol.RepoKind_REPO_KIND_TEAM_RECORD: true,
		protocol.RepoKind_REPO_KIND_MAILCFG:     false,
		protocol.RepoKind_REPO_KIND_VAULT:       true,
		protocol.RepoKind_REPO_KIND_MAILBOX:     true,
		protocol.RepoKind_REPO_KIND_SECRET:      true,
		protocol.RepoKind_REPO_KIND_AGENTS:      false,
		protocol.RepoKind_REPO_KIND_AGENT:       true,
		protocol.RepoKind_REPO_KIND_LISTENERS:   false,
	}
	values := protocol.RepoKind(0).Descriptor().Values()
	for index := range values.Len() {
		kind := protocol.RepoKind(values.Get(index).Number())
		if want, known := goes[kind]; !known || evsEndedRepoKind(kind) != want {
			t.Errorf("%s: known %t, goes %t", kind, known, evsEndedRepoKind(kind))
		}
	}
}

// The client tells of each repo that evs says is gone, and of no other answer; one is looked at again after a while, or
// once api answered, and there is one run at a time.
func TestEvsEndedRepoIsHeardOf(t *testing.T) {
	world := newEvsEndedRepoTestWorld(t)
	var heard []Id
	world.handles.http.repoEnded = func(repoId Id) { heard = append(heard, repoId) }
	repoId := NewEvsRepoId()
	for state, want := range map[protocol.EvsRepoState]int{
		protocol.EvsRepoState_EVS_REPO_ACTIVE: 0, protocol.EvsRepoState_EVS_REPO_DELETED: 0, protocol.EvsRepoState_EVS_REPO_MOVED: 0,
		protocol.EvsRepoState_EVS_REPO_SHREDDING: 1, protocol.EvsRepoState_EVS_REPO_SHREDDED: 1,
	} {
		heard = nil
		world.setEvsState(repoId, state)
		world.handles.Repo(repoId).object(t.Context())
		if len(heard) != want || want == 1 && heard[0] != repoId {
			t.Errorf("%s: heard %v", state, heard)
		}
	}

	ended := &evsEndedRepos{}
	now := time.UnixMilli(1_800_000_000_000)
	other := NewEvsRepoId()
	if ended.wake() || !ended.note(repoId, now) || ended.note(repoId, now) || ended.note(other, now) {
		t.Fatal("a run begins with the first repo, and once")
	}
	if repoIds, more := ended.next(now); !more || len(repoIds) != 2 {
		t.Fatalf("the first look: %v", repoIds)
	}
	if ended.wake() {
		t.Fatal("a second run beside the first")
	}
	if repoIds, more := ended.next(now); !more || len(repoIds) != 2 {
		t.Fatalf("after api answered: %v", repoIds)
	}
	if _, more := ended.next(now); more {
		t.Fatal("the run doesn't end")
	}
	if ended.note(repoId, now.Add(evsEndedRepoLookInterval-time.Second)) || !ended.note(repoId, now.Add(evsEndedRepoLookInterval)) {
		t.Fatal("a repo is looked at again after its interval alone")
	}
}

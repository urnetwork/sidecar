//go:build !ios_extension && !sidecar_http

// The inventory's room and repos as a Sidecar's own engine reads them (storage_migrate_inventory.go's header): the
// hosted room from api's limits answer (QD-1581), a held store's from its cap and disk, and the repos from the
// verified config's rows with the admin check naming a member device that can.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestStorageMigrateHostedRoomIsTheLimitLessTheStoredBytes(t *testing.T) {
	gib := int64(1024 * 1024 * 1024)
	pro := func(storage int64, stored int64, enforced bool) *QuotaLimits {
		return &QuotaLimits{Tier: "pro", Limits: map[string]int64{"storage": storage}, Enforced: enforced, StoredByteCount: stored}
	}
	for _, test := range []struct {
		name   string
		limits *QuotaLimits
		room   int64
	}{
		{name: "no answer", room: -1},
		{name: "pro with room", limits: pro(100*gib, 30*gib, true), room: 70 * gib},
		{name: "pro past its limit", limits: pro(100*gib, 120*gib, true), room: 0},
		{name: "a limit of none", limits: pro(-1, 30*gib, true), room: -1},
		{name: "enforce_sidecar_limits off", limits: pro(100*gib, 30*gib, false), room: -1},
		{name: "a key the answer lacks", limits: &QuotaLimits{Tier: "pro", Limits: map[string]int64{}, Enforced: true, StoredByteCount: 5}, room: 0},
		{name: "team, whose overage the answer does not carry", limits: &QuotaLimits{Tier: "team", Limits: map[string]int64{"storage": 300 * gib}, Enforced: true}, room: -1},
	} {
		if room := storageMigrateHostedRoom(test.limits); room != test.room {
			t.Errorf("%s: room %d, want %d", test.name, room, test.room)
		}
	}
}

func TestStorageMigrateHeldRoomIsTheLesserOfTheCapAndTheDisk(t *testing.T) {
	for _, test := range []struct {
		name                                                 string
		storeBytes, capBytes, diskBytes, freeBytes, reserved int64
		room                                                 int64
	}{
		{name: "no cap, no disk sample", storeBytes: 10, reserved: 100, room: -1},
		{name: "no cap: the disk less the reserve", storeBytes: 10, diskBytes: 10000, freeBytes: 3000, reserved: 1000, room: 2000},
		{name: "the disk under the reserve", storeBytes: 10, diskBytes: 10000, freeBytes: 500, reserved: 1000, room: 0},
		{name: "a cap below the disk's room", storeBytes: 400, capBytes: 1000, diskBytes: 10000, freeBytes: 5000, reserved: 1000, room: 600},
		{name: "the disk below the cap's room", storeBytes: 400, capBytes: 100000, diskBytes: 10000, freeBytes: 5000, reserved: 1000, room: 4000},
		{name: "at the cap", storeBytes: 1200, capBytes: 1000, diskBytes: 10000, freeBytes: 5000, reserved: 1000, room: 0},
		{name: "a cap with no disk sample", storeBytes: 400, capBytes: 1000, reserved: 1000, room: 600},
	} {
		if room := storageMigrateHeldRoom(test.storeBytes, test.capBytes, test.diskBytes, test.freeBytes, test.reserved); room != test.room {
			t.Errorf("%s: room %d, want %d", test.name, room, test.room)
		}
	}
}

func TestStorageMigrateConfigReposNameTheirAdmins(t *testing.T) {
	this, other, agent, removed := NewId(), NewId(), NewId(), NewId()
	configRepo, files, vault, mailbox, groupInbox, othersRepo, agentsOnly := NewId(), NewId(), NewId(), NewId(), NewId(), NewId(), NewId()
	admin := func(sidecarId Id, removedAt uint64) *protocol.AclRepoAdminRow {
		return &protocol.AclRepoAdminRow{SidecarId: sidecarId.Bytes(), At: 1, RemovedAt: removedAt}
	}
	rows := map[Id]*protocol.AclRepo{
		configRepo: {RepoId: configRepo.Bytes(), Kind: protocol.RepoKind_REPO_KIND_CONFIG, Admins: []*protocol.AclRepoAdminRow{admin(this, 0)}},
		files:      {RepoId: files.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL, Admins: []*protocol.AclRepoAdminRow{admin(other, 0), admin(this, 0)}},
		vault:      {RepoId: vault.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT, Admins: []*protocol.AclRepoAdminRow{admin(this, 0)}},
		mailbox:    {RepoId: mailbox.Bytes(), Kind: protocol.RepoKind_REPO_KIND_MAILBOX, Admins: []*protocol.AclRepoAdminRow{admin(this, 0)}},
		groupInbox: {RepoId: groupInbox.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL, Inbox: protocol.RepoInbox_REPO_INBOX_GROUP, Admins: []*protocol.AclRepoAdminRow{admin(this, 0)}},
		// this device's admin row removed: another member device can
		othersRepo: {RepoId: othersRepo.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL, Admins: []*protocol.AclRepoAdminRow{admin(this, 7), admin(agent, 0), admin(removed, 3), admin(other, 0)}},
		// only an agent administers it: no device can
		agentsOnly: {RepoId: agentsOnly.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL, Admins: []*protocol.AclRepoAdminRow{admin(agent, 0)}},
	}
	devices := map[Id]*bridge.SidecarRow{
		this:    {SidecarId: this.Bytes(), MemberId: NewId().Bytes()},
		other:   {SidecarId: other.Bytes(), MemberId: NewId().Bytes()},
		agent:   {SidecarId: agent.Bytes(), TagIds: [][]byte{make([]byte, 16)}},
		removed: {SidecarId: removed.Bytes(), MemberId: NewId().Bytes(), RevokedAt: 9},
	}
	repoIds := []Id{configRepo, files, vault, mailbox, groupInbox, othersRepo, agentsOnly, NewId()}
	repos := storageMigrateConfigRepos(repoIds, configRepo, func(repoId Id) *protocol.AclRepo { return rows[repoId] }, this, func(sidecarId Id) bool {
		return storageMigrateMemberDevice(devices[sidecarId])
	})
	byId := map[Id]*SidecarMigrationRepo{}
	for _, repo := range repos {
		byId[repo.RepoId] = repo
	}
	if len(repos) != 6 || byId[configRepo] != nil {
		t.Fatalf("%d repos, the config repo among them: %v", len(repos), byId[configRepo] != nil)
	}
	for _, repoId := range []Id{files, vault, mailbox, groupInbox} {
		if repo := byId[repoId]; !repo.Admin || repo.AdminDeviceId != nil {
			t.Fatalf("an admin's repo: %+v", repo)
		}
	}
	if !byId[vault].Vault || byId[files].Vault {
		t.Fatal("the vault's history apart")
	}
	if !byId[mailbox].Mail || !byId[groupInbox].Mail || byId[files].Mail || byId[vault].Mail {
		t.Fatal("the mail repos")
	}
	if repo := byId[othersRepo]; repo.Admin || repo.AdminDeviceId == nil || *repo.AdminDeviceId != other {
		t.Fatalf("a repo another device administers: %+v", repo)
	}
	if repo := byId[agentsOnly]; repo.Admin || repo.AdminDeviceId != nil {
		t.Fatalf("a repo no device administers: %+v", repo)
	}
}

// A destination short of room stops the move at its review: a repo left out makes the rest fit, and one that would not
// fit goes along once there is room.
func TestStorageMigrateLeavesOutWhatDoesNotFit(t *testing.T) {
	test := newStorageClashTest(t)
	notes := test.sourceRepo("notes", protocol.RepoKind_REPO_KIND_GENERAL, "notes", 10)
	films := test.sourceRepo("films", protocol.RepoKind_REPO_KIND_GENERAL, "films", 100)
	engine := test.engine()
	room := int64(50)
	engine.args.Room = func(ctx context.Context, ref StorageStoreRef) (int64, error) { return room, nil }
	test.propose(engine)
	migration, err := engine.Start(t.Context(), test.migrationId, Id{}, SidecarActConfirmed)
	if err != nil || !migration.awaitsReview() || migration.ByteCount != 110 || migration.RoomByteCount != 50 {
		t.Fatalf("a move of 110 bytes into 50 started as %+v, %v", migration, err)
	}
	pick := func(repoId Id, choice SidecarMigrationResolution, byteCount int64) {
		t.Helper()
		picked, err := engine.Resolve(t.Context(), test.migrationId, repoId, choice, SidecarActConfirmed)
		if err != nil || !picked.awaitsReview() || picked.ByteCount != byteCount {
			t.Fatalf("%s of a repo before the start: %+v, %v", choice, picked, err)
		}
	}
	if _, err := engine.ApproveReview(t.Context(), test.migrationId, SidecarActConfirmed); !errors.Is(err, ErrStorageMigrationState) {
		t.Errorf("a move that does not fit was approved: %v", err)
	}
	if _, err := engine.Resolve(t.Context(), test.migrationId, films.RepoId, SidecarMigrationMerge, SidecarActConfirmed); !errors.Is(err, ErrStorageClashChoice) {
		t.Errorf("a repo that clashes with nothing was merged: %v", err)
	}
	pick(films.RepoId, SidecarMigrationSkip, 10)
	pick(films.RepoId, SidecarMigrationSkip, 10)
	pick(films.RepoId, SidecarMigrationRetry, 110)
	room = 200
	if listed, err := engine.List(); err != nil || listed[0].RoomByteCount != 200 {
		t.Errorf("the room made meanwhile is not read: %+v, %v", listed, err)
	}
	pick(notes.RepoId, SidecarMigrationSkip, 100)
	if _, err := engine.ApproveReview(t.Context(), test.migrationId, SidecarActConfirmed); errors.Is(err, ErrStorageMigrationState) {
		t.Errorf("a move that fits is not approved: %v", err)
	}
	if calls := test.source.callsOf(notes.RepoId); len(calls) != 0 {
		t.Errorf("a repo left out was moved: %v", calls)
	}
	if calls := test.destination.callsOf(films.RepoId); len(calls) == 0 {
		t.Error("the repo that goes along was not placed")
	}
}

// A move an error ended waits for the person, whose next Move or Resume runs it from its record; where another repo of
// that run asks a question, the answer comes first and runs it.
func TestStorageMigrateGoesOnAfterAnError(t *testing.T) {
	test := newStorageClashTest(t)
	photos := test.sourceRepo("photos", protocol.RepoKind_REPO_KIND_GENERAL, "photos", 10)
	films := test.sourceRepo("films", protocol.RepoKind_REPO_KIND_GENERAL, "films", 100)
	broken := errors.New("the disk takes no more")
	groups := map[Id]error{photos.RepoId: broken}
	reached := map[Id]int{}
	test.groups = func(repoId Id) error {
		reached[repoId] += 1
		return groups[repoId]
	}
	engine := test.engine()
	test.propose(engine)
	migration, err := engine.Start(t.Context(), test.migrationId, Id{}, SidecarActConfirmed)
	if !errors.Is(err, broken) || migration.State != SidecarMigrationFailed || !strings.Contains(migration.Error, broken.Error()) {
		t.Fatalf("an error left the move as %+v, %v", migration, err)
	}
	groups[photos.RepoId] = &EvsError{Status: http.StatusForbidden, Code: protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT}
	groups[films.RepoId] = broken
	if _, err = engine.Resume(t.Context(), test.migrationId, SidecarActMcp); !errors.Is(err, ErrStorageRefused) || reached[photos.RepoId] != 1 {
		t.Fatalf("a tool's resume: %v after %v tries", err, reached)
	}
	migration, err = engine.Resume(t.Context(), test.migrationId, SidecarActConfirmed)
	if !errors.Is(err, broken) || migration.State != SidecarMigrationFailed || len(migration.Clashes) != 1 || reached[photos.RepoId] != 2 || reached[films.RepoId] != 1 {
		t.Fatalf("the resumed move is %+v after %v tries: %v", migration, reached, err)
	}
	migration, err = engine.Resume(t.Context(), test.migrationId, SidecarActConfirmed)
	if !errors.Is(err, ErrStorageClashOpen) || migration.State != SidecarMigrationClashed || reached[photos.RepoId] != 2 || reached[films.RepoId] != 1 {
		t.Fatalf("a failed move with a question open is %+v after %v tries: %v", migration, reached, err)
	}
}

// A move that stops at a damaged file says of the repo's own row which one it is, for as long as that is so.
func TestAMoveNamesTheRepoWithTheDamagedFile(t *testing.T) {
	test := newStorageClashTest(t)
	photos := test.sourceRepo("photos", protocol.RepoKind_REPO_KIND_GENERAL, "photos", 10)
	test.sourceRepo("films", protocol.RepoKind_REPO_KIND_GENERAL, "films", 100)
	groups := map[Id]error{photos.RepoId: fmt.Errorf("%w: a synthetic one", ErrStorageDamaged)}
	test.groups = func(repoId Id) error { return groups[repoId] }
	engine := test.engine()
	test.propose(engine)
	requireSays := func(migration *SidecarMigration, want string) {
		t.Helper()
		for _, repo := range migration.Repos {
			if says := map[bool]string{true: want}[repo.RepoId == photos.RepoId]; repo.Error != says {
				t.Fatalf("%s says %q, want %q", repo.Name, repo.Error, says)
			}
		}
	}
	migration, err := engine.Start(t.Context(), test.migrationId, Id{}, SidecarActConfirmed)
	if !errors.Is(err, ErrStorageDamaged) || migration.State != SidecarMigrationFailed {
		t.Fatalf("a damaged file left the move as %+v, %v", migration, err)
	}
	requireSays(migration, StorageRepoDamagedWords)
	// the file reads again, and the repo stops at something else
	groups[photos.RepoId] = errors.New("the disk takes no more")
	if migration, err = engine.Resume(t.Context(), test.migrationId, SidecarActConfirmed); !errors.Is(err, groups[photos.RepoId]) {
		t.Fatalf("the resumed move is %+v: %v", migration, err)
	}
	requireSays(migration, "")
}

// Nothing takes an answer for a repo no question stands on, one already moved among them.
func TestStorageMigrateTakesNoAnswerWithoutAQuestion(t *testing.T) {
	test := newStorageClashTest(t)
	photos := test.sourceRepo("photos", protocol.RepoKind_REPO_KIND_GENERAL, "photos", 10)
	films := test.sourceRepo("films", protocol.RepoKind_REPO_KIND_GENERAL, "films", 100)
	engine := test.engine()
	test.propose(engine)
	migration, err := engine.Get(test.migrationId)
	if err != nil {
		t.Fatal(err)
	}
	migration.State, migration.Repos[0].Step = SidecarMigrationClashed, SidecarMigrationStepFreed
	migration.Clashes = []*SidecarMigrationClash{{RepoId: films.RepoId, Reason: SidecarMigrationClashNoRoom}}
	if err := engine.save(migration); err != nil {
		t.Fatal(err)
	}
	for _, resolution := range []SidecarMigrationResolution{SidecarMigrationRetry, SidecarMigrationSkip, SidecarMigrationTake} {
		if _, err := engine.Resolve(t.Context(), test.migrationId, photos.RepoId, resolution, SidecarActConfirmed); !errors.Is(err, ErrStorageClashChoice) {
			t.Errorf("%s of a repo that moved: %v", resolution, err)
		}
	}
	if held, err := engine.Get(test.migrationId); err != nil || held.Repos[0].Step != SidecarMigrationStepFreed {
		t.Fatalf("the moved repo is %+v, %v", held, err)
	}
}

// A network of thousands of repos has its move recorded and read again; a record past the setting's bound is refused as
// it is proposed.
func TestStorageMigrateRecordsAMoveOfManyRepos(t *testing.T) {
	test := newStorageClashTest(t)
	for i := range 6000 {
		test.sourceRepo(fmt.Sprintf("repo %d", i), protocol.RepoKind_REPO_KIND_GENERAL, fmt.Sprintf("a repo of the network's with a long name %d", i), 1)
	}
	engine := test.engine()
	test.propose(engine)
	if held, err := test.engine().Get(test.migrationId); err != nil || len(held.Repos) != 6000 {
		t.Fatalf("the record of 6,000 repos: %v", err)
	}
	small := *engine.settings
	small.RecordMaxByteCount = 1024
	engine.settings = &small
	migration, err := engine.Get(test.migrationId)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.save(migration); !errors.Is(err, errInvalidSettings) {
		t.Fatalf("a record past its bound: %v", err)
	}
}

// A destination that refuses one repo for want of room keeps the move going: that repo waits as a clash of its own,
// which a retry copies again and a skip leaves where it is.
func TestStorageMigrateWaitsWhereTheDestinationRunsOutOfRoom(t *testing.T) {
	for _, code := range []protocol.EvsRefusalCode{protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT} {
		test := newStorageClashTest(t)
		films := test.sourceRepo("films", protocol.RepoKind_REPO_KIND_GENERAL, "films", 100)
		full := true
		test.groups = func(repoId Id) error {
			if full {
				return &EvsError{Status: http.StatusForbidden, Code: code}
			}
			return nil
		}
		engine := test.engine()
		test.propose(engine)
		migration, err := engine.Start(t.Context(), test.migrationId, Id{}, SidecarActConfirmed)
		if err != nil || migration.State != SidecarMigrationClashed || len(migration.Clashes) != 1 ||
			migration.Clashes[0].Reason != SidecarMigrationClashNoRoom || migration.Clashes[0].RepoId != films.RepoId {
			t.Fatalf("%s left the move as %+v, %v", code, migration, err)
		}
		// the wizard names what does not fit
		if clash := migration.Clashes[0]; clash.Name != "films" || clash.Kind != protocol.RepoKind_REPO_KIND_GENERAL {
			t.Errorf("%s names the repo that does not fit %q, %s", code, clash.Name, clash.Kind)
		}
		// still full, and then with room again
		migration, err = engine.Resolve(t.Context(), test.migrationId, films.RepoId, SidecarMigrationRetry, SidecarActConfirmed)
		if err != nil || migration.State != SidecarMigrationClashed || len(migration.Clashes) != 1 {
			t.Fatalf("%s again left the move as %+v, %v", code, migration, err)
		}
		full = false
		migration, _ = engine.Resolve(t.Context(), test.migrationId, films.RepoId, SidecarMigrationRetry, SidecarActConfirmed)
		if migration != nil && slices.ContainsFunc(migration.Clashes, func(clash *SidecarMigrationClash) bool { return clash.Reason == SidecarMigrationClashNoRoom }) {
			t.Errorf("with room again the move still waits for it: %+v", migration)
		}
	}
}

//go:build !ios_extension && !sidecar_http

// The inventory's room and repos as a Sidecar's own engine reads them (storage_migrate_inventory.go's header): the
// hosted room from api's limits answer (QD-1581), a held store's from its cap and disk, and the repos from the
// verified config's rows with the admin check naming a member device that can.

package sidecar

import (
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

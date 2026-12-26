//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// A read is judged at its own time (evs_read_access.go; §8.19's v0 row, R-ACL-11, D-MCP-18): the file a member read
// from a repo shared with them, which this device's cache still answers and whose receipt of the day still stands,
// opens until the share ends and not after, whichever way it ends, while the repo's own device and a member with a
// right of their own read on. The cache is the one a Community device reads from while its store's holder is away.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The world's verified config with an acl part, which a test replaces as a follow of the authorization log does.
type evsAccessTestView struct {
	*evsTestConfig
	acl *AclState
}

func (self *evsAccessTestView) Acl() (*AclState, error) { return self.acl, nil }

// A repo of the world's as the log's rows hold it: its own device, and two members' devices it is shared with.
type evsAccessTestRepo struct {
	config  *evsTestConfig
	fixture *aclTestFixture
	row     *protocol.AclRepo
	owner   Id
	friend  Id
	lasting Id
	view    atomic.Pointer[evsAccessTestView]
}

func newEvsAccessTestRepo(world *evsTestWorld, kind protocol.RepoKind) *evsAccessTestRepo {
	fixture := newAclTestFixture()
	ownerMember := fixture.member(bridge.MemberRole_MEMBER_ROLE_MEMBER)
	self := &evsAccessTestRepo{
		config: world.config, fixture: fixture, owner: world.signer.sidecarId,
		friend:  fixture.invitedDevice(fixture.member(bridge.MemberRole_MEMBER_ROLE_MEMBER)),
		lasting: fixture.invitedDevice(fixture.member(bridge.MemberRole_MEMBER_ROLE_MEMBER)),
	}
	fixture.view.sidecars[self.owner] = &AclSidecar{
		Row: &bridge.SidecarRow{
			SidecarId: self.owner.Bytes(), AdmittedAt: fixture.next(), AdmissionSigners: [][]byte{NewId().Bytes()},
			Capabilities: uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED),
		},
		MemberId: ownerMember,
	}
	admin := &protocol.AclRepoAdminRow{SidecarId: self.owner.Bytes(), Signer: self.owner.Bytes(), At: fixture.next()}
	if aclRepoKindOwnerBound(kind) {
		_, self.row = fixture.repo(kind, ownerMember)
		self.row.ConsentedSidecarIds = [][]byte{self.owner.Bytes()}
	} else {
		_, self.row = fixture.repo(kind, Id{})
	}
	self.row.RepoId = world.repoId.Bytes()
	self.row.Admins = []*protocol.AclRepoAdminRow{admin}
	world.config.repo.Kind = kind
	return self
}

// Shares the repo with the friend until expires, zero for no end, and with the other member for good; a nil expires
// takes the friend's share back.
func (self *evsAccessTestRepo) share(t *testing.T, expires *time.Time) {
	t.Helper()
	subjects := map[Id]int64{self.lasting: 0}
	if expires != nil {
		subjects[self.friend] = 0
		if !expires.IsZero() {
			subjects[self.friend] = expires.UnixMilli()
		}
	}
	self.row.Shares, self.row.Grants = nil, nil
	for subject, expiresMs := range subjects {
		if aclRepoKindOwnerBound(self.row.GetKind()) {
			self.row.Shares = append(self.row.Shares, &protocol.AclRepoShareRow{
				Subject: subject.Bytes(), Expires: expiresMs, Signer: self.owner.Bytes(), At: self.fixture.next(),
			})
		} else {
			self.row.Grants = append(self.row.Grants, &protocol.AclRepoGrantRow{
				Subject: subject.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER, Expires: expiresMs,
				Signer: self.owner.Bytes(), At: self.fixture.next(),
			})
		}
	}
	self.view.Store(&evsAccessTestView{evsTestConfig: self.config, acl: self.fixture.state(t)})
}

// Has test's client judge by the repo's rows as they stand.
func (self *evsAccessTestRepo) judge(test *evsTestClient) {
	test.client.args.Config = func() GkmAuthView { return self.view.Load() }
}

// The day's receipts of one device as RecordReceipts keeps them: an object is deposited for once, which only the store's
// holder can take, and its receipt covers each later read of it that day.
type evsAccessTestReceipts struct {
	stateLock sync.Mutex
	away      bool
	covered   map[string]bool
}

func (self *evsAccessTestReceipts) deposit(ctx context.Context, repoId Id, refId Id, objectIds [][]byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, objectId := range objectIds {
		if self.covered[string(objectId)] {
			continue
		}
		if self.away {
			return errors.New("the store's holder is away")
		}
		self.covered[string(objectId)] = true
	}
	return nil
}

func TestEvsCachedReadEndsWithItsShare(t *testing.T) {
	content := evsTestContent("a shared file", 4096)
	for _, kind := range []protocol.RepoKind{protocol.RepoKind_REPO_KIND_VAULT, protocol.RepoKind_REPO_KIND_GENERAL} {
		for _, end := range []string{"by its time", "by being taken back"} {
			t.Run(kind.String()+" "+end, func(t *testing.T) {
				world := newEvsTestWorld(t)
				repo := newEvsAccessTestRepo(world, kind)
				world.push(&evsTestChange{path: "a.txt", content: content, segment: true})
				holder := newStorageCurrentRemoteTestHolder(t, world)
				type device struct {
					name     string
					test     *evsTestClient
					handle   *StorageStoreHandle
					receipts *evsAccessTestReceipts
				}
				devices := []*device{}
				for _, reader := range []struct {
					name string
					id   Id
				}{{"the member it is shared with", repo.friend}, {"the repo's own device", repo.owner}, {"a member with a right of their own", repo.lasting}} {
					test := world.reader(t, reader.id)
					repo.judge(test)
					receipts := &evsAccessTestReceipts{covered: map[string]bool{}}
					test.client.SetReceiptDepositor(receipts.deposit)
					devices = append(devices, &device{name: reader.name, test: test, receipts: receipts,
						handle: storageCurrentRemoteTestUse(t, test, newStorageCurrentRemoteTestDevice(t, holder, nil))})
				}
				var expires time.Time
				if end == "by its time" {
					expires = devices[0].test.clock.Now().Add(10 * time.Minute)
				}
				repo.share(t, &expires)
				ctx := t.Context()
				read := func(device *device) ([]byte, *EvsFileInfo, error) {
					return evsReadOfflineTestRead(ctx, device.test, world.repoId, &EvsReadArgs{Path: "a.txt", NoWait: true})
				}
				for _, device := range devices {
					if got, info, err := read(device); err != nil || !bytes.Equal(got, content) || info.Offline != nil {
						t.Fatalf("%s, the holder there: %d bytes, %+v, %v", device.name, len(got), info, err)
					}
				}
				holder.goAway()
				for _, device := range devices {
					storageCurrentRemoteTestCloseIdle(device.handle)
					device.receipts.stateLock.Lock()
					device.receipts.away = true
					device.receipts.stateLock.Unlock()
					if got, info, err := read(device); err != nil || !bytes.Equal(got, content) || info.Offline == nil {
						t.Fatalf("%s, from the cache: %d bytes, %+v, %v", device.name, len(got), info, err)
					}
				}

				if end == "by its time" {
					// the same day still, so each object's receipt stands
					for _, device := range devices {
						device.test.clock.advance(10*time.Minute + 2*aclClockSkew)
					}
				} else {
					repo.share(t, nil)
				}
				if got, info, err := read(devices[0]); !errors.Is(err, ErrAclShareReadRefused) || len(got) != 0 || info != nil {
					t.Fatalf("the share over: %d bytes, %+v, %v", len(got), info, err)
				}
				for _, device := range devices[1:] {
					if got, _, err := read(device); err != nil || !bytes.Equal(got, content) {
						t.Fatalf("%s, once another's share is over: %d bytes, %v", device.name, len(got), err)
					}
				}
			})
		}
	}
}

// A directory's listing from the cache ends with the right to read too.
func TestEvsCachedListingEndsWithItsShare(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	writer.commit(t, "notes/a.txt", []byte("a"))
	repo := newEvsAccessTestRepo(writer.world, protocol.RepoKind_REPO_KIND_GENERAL)
	repo.share(t, &time.Time{})
	repo.judge(writer.test)
	list := func() (*EvsListing, error) { return writer.repo.List(t.Context(), &EvsReadArgs{Path: "notes"}) }
	if listing, err := list(); err != nil || evsTestListedNames(listing) != "a.txt" || listing.Offline != nil {
		t.Fatalf("the holder there: %+v %v", listing, err)
	}
	writer.holder.goAway()
	if listing, err := list(); err != nil || evsTestListedNames(listing) != "a.txt" || listing.Offline == nil {
		t.Fatalf("from the cache: %+v %v", listing, err)
	}
	// this device administers the repo no more, and nobody shares it with it
	repo.row.Admins = nil
	repo.share(t, nil)
	if listing, err := list(); !errors.Is(err, ErrAclShareReadRefused) || listing != nil {
		t.Fatalf("the right to read over: %+v %v", listing, err)
	}
}

// A clock behind the config state's own time brings no ended right back, and a right that state's newest entry gave
// stands at once.
func TestEvsReadIsNeverJudgedBeforeItsState(t *testing.T) {
	world := NewDirectoryAuthTestNetwork(t)
	state := world.net.log.State()
	behind := newEvsTestClock()
	behind.now = time.UnixMilli(state.TimeMs()).Add(-24 * time.Hour)
	client := &EvsClient{clock: behind, args: &EvsClientArgs{
		NetworkId: state.NetworkId(), Config: func() GkmAuthView { return state },
		Identity: func() *SidecarIdentity { return &SidecarIdentity{SidecarId: world.Confirmed} },
	}}
	client.verifier = newEvsVerifier(client)
	if needs, err := client.needsReceipt(world.VaultId); err != nil || needs {
		t.Fatalf("the owner's confirmed device: %t %v", needs, err)
	}
	for name, sidecarId := range map[string]Id{"suspended": world.Suspended, "revoked": world.Revoked, "of a member who left": world.LeftDevice} {
		client.args.Identity = func() *SidecarIdentity { return &SidecarIdentity{SidecarId: sidecarId} }
		if _, err := client.needsReceipt(world.VaultId); !errors.Is(err, ErrAclShareReadRefused) || !errors.Is(err, ErrEvsReceiptGate) {
			t.Errorf("a device %s: %v", name, err)
		}
	}
}

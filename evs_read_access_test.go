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
	// the member whose repo it is, and the device of theirs that made it
	member  Id
	owner   Id
	friend  Id
	lasting Id
	view    atomic.Pointer[evsAccessTestView]
}

func newEvsAccessTestRepo(world *evsTestWorld, kind protocol.RepoKind) *evsAccessTestRepo {
	fixture := newAclTestFixture()
	ownerMember := fixture.member(bridge.MemberRole_MEMBER_ROLE_MEMBER)
	self := &evsAccessTestRepo{
		config: world.config, fixture: fixture, member: ownerMember, owner: world.signer.sidecarId,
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

// The receipts of one device as RecordReceipts keeps them: an object is deposited for once a UTC day, which only the
// store's holder can take, and that receipt covers each later read of it that day.
type evsAccessTestReceipts struct {
	clock     Clock
	stateLock sync.Mutex
	away      bool
	covered   map[string]bool
}

func (self *evsAccessTestReceipts) deposit(ctx context.Context, repoId Id, refId Id, objectIds [][]byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	day := self.clock.Now().UTC().Format(time.DateOnly)
	for _, objectId := range objectIds {
		name := day + string(objectId)
		if self.covered[name] {
			continue
		}
		if self.away {
			return ErrEvsHolderOffline
		}
		self.covered[name] = true
	}
	return nil
}

// One device of the repo's, with its own cache and receipts, whose store is the holder's.
type evsAccessTestDevice struct {
	name     string
	repoId   Id
	test     *evsTestClient
	handle   *StorageStoreHandle
	receipts *evsAccessTestReceipts
}

func (self *evsAccessTestRepo) device(t *testing.T, world *evsTestWorld, holder *storageCurrentRemoteTestHolder, name string, sidecarId Id) *evsAccessTestDevice {
	t.Helper()
	test := world.reader(t, sidecarId)
	self.judge(test)
	receipts := &evsAccessTestReceipts{clock: test.clock, covered: map[string]bool{}}
	test.client.SetReceiptDepositor(receipts.deposit)
	return &evsAccessTestDevice{
		name: name, repoId: world.repoId, test: test, receipts: receipts,
		handle: storageCurrentRemoteTestUse(t, test, newStorageCurrentRemoteTestDevice(t, holder, nil)),
	}
}

func (self *evsAccessTestDevice) read(t *testing.T, path string) ([]byte, *EvsFileInfo, error) {
	t.Helper()
	return evsReadOfflineTestRead(t.Context(), self.test, self.repoId, &EvsReadArgs{Path: path, NoWait: true})
}

// The file opens on the device, from its cache or from the holder.
func (self *evsAccessTestDevice) opens(t *testing.T, when string, path string, content []byte, cached bool) {
	t.Helper()
	got, info, err := self.read(t, path)
	if err != nil || !bytes.Equal(got, content) || (info.Offline != nil) != cached {
		t.Fatalf("%s, %s: %d bytes, %+v, %v", self.name, when, len(got), info, err)
	}
}

// The holder is gone for these devices, and takes no receipt either.
func evsAccessTestGoAway(holder *storageCurrentRemoteTestHolder, devices ...*evsAccessTestDevice) {
	holder.goAway()
	for _, device := range devices {
		storageCurrentRemoteTestCloseIdle(device.handle)
		device.receipts.stateLock.Lock()
		device.receipts.away = true
		device.receipts.stateLock.Unlock()
	}
}

var evsAccessTestKinds = []protocol.RepoKind{protocol.RepoKind_REPO_KIND_VAULT, protocol.RepoKind_REPO_KIND_GENERAL}

func TestEvsCachedReadEndsWithItsShare(t *testing.T) {
	content := evsTestContent("a shared file", 4096)
	for _, kind := range evsAccessTestKinds {
		for _, end := range []string{"by its time", "by being taken back"} {
			t.Run(kind.String()+" "+end, func(t *testing.T) {
				world := newEvsTestWorld(t)
				repo := newEvsAccessTestRepo(world, kind)
				world.push(&evsTestChange{path: "a.txt", content: content, segment: true})
				holder := newStorageCurrentRemoteTestHolder(t, world)
				friend := repo.device(t, world, holder, "the member it is shared with", repo.friend)
				others := []*evsAccessTestDevice{
					repo.device(t, world, holder, "the repo's own device", repo.owner),
					repo.device(t, world, holder, "a member with a right of their own", repo.lasting),
				}
				var expires time.Time
				if end == "by its time" {
					expires = friend.test.clock.Now().Add(10 * time.Minute)
				}
				repo.share(t, &expires)
				devices := append([]*evsAccessTestDevice{friend}, others...)
				for _, device := range devices {
					device.opens(t, "the holder there", "a.txt", content, false)
				}
				evsAccessTestGoAway(holder, devices...)
				for _, device := range devices {
					device.opens(t, "the holder away", "a.txt", content, true)
				}

				if end == "by its time" {
					// the same day still, so each object's receipt stands
					for _, device := range devices {
						device.test.clock.advance(10*time.Minute + 2*aclClockSkew)
					}
				} else {
					repo.share(t, nil)
				}
				if got, info, err := friend.read(t, "a.txt"); !errors.Is(err, ErrAclShareReadRefused) || len(got) != 0 || info != nil {
					t.Fatalf("the share over: %d bytes, %+v, %v", len(got), info, err)
				}
				for _, device := range others {
					device.opens(t, "another's share over", "a.txt", content, true)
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

// The devices of the repo's own that don't write it answer as they did before a cached read was judged. One that only
// reads and leaves receipts opens its cached file under the receipt of the day. One that only deposits never holds a
// file to open: evs gives it none to cache, so while the holder is away its own file is the holder's to give, and no
// refusal.
func TestEvsCachedReadOfTheReposOtherOwnDevices(t *testing.T) {
	content := evsTestContent("a file of the repo's own", 4096)
	for _, kind := range evsAccessTestKinds {
		t.Run(kind.String(), func(t *testing.T) {
			world := newEvsTestWorld(t)
			repo := newEvsAccessTestRepo(world, kind)
			world.push(&evsTestChange{path: "a.txt", content: content, segment: true})
			holder := newStorageCurrentRemoteTestHolder(t, world)
			// a person's later device is theirs by the yes of their first
			readOnlyId := repo.fixture.device(repo.member, repo.owner.Bytes())
			repo.fixture.admission(readOnlyId).Row.Capabilities |= uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)
			depositorId := repo.fixture.device(repo.member, NewId().Bytes())
			if aclRepoKindOwnerBound(kind) {
				repo.row.ConsentedSidecarIds = append(repo.row.ConsentedSidecarIds, readOnlyId.Bytes())
			}
			repo.share(t, nil)
			if !aclRepoKindOwnerBound(kind) {
				for sidecarId, role := range map[Id]protocol.RepoGrantRole{
					readOnlyId: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER, depositorId: protocol.RepoGrantRole_REPO_GRANT_ROLE_DEPOSIT,
				} {
					repo.row.Grants = append(repo.row.Grants, &protocol.AclRepoGrantRow{
						Subject: sidecarId.Bytes(), Role: role, Signer: repo.owner.Bytes(), At: repo.fixture.next(),
					})
				}
				repo.view.Store(&evsAccessTestView{evsTestConfig: repo.config, acl: repo.fixture.state(t)})
			}
			acl := repo.view.Load().acl
			rights := func(sidecarId Id) AclEvsRights {
				return acl.EvsAccess(AclSidecarSubject(sidecarId), world.repoId, AclTokenAudienceEvs, newEvsTestClock().Now()).Rights
			}
			if reads, deposits := rights(readOnlyId), rights(depositorId); !reads.Has(AclEvsRead) || reads.Has(AclEvsWrite) || deposits != AclEvsDeposit {
				t.Fatalf("the read-only device's rights %b, the depositor's %b", reads, deposits)
			}
			readOnly := repo.device(t, world, holder, "the owner's read-only device", readOnlyId)
			depositor := repo.device(t, world, holder, "the owner's depositing device", depositorId)
			readOnly.opens(t, "the holder there", "a.txt", content, false)
			evsAccessTestGoAway(holder, readOnly, depositor)
			readOnly.opens(t, "the holder away", "a.txt", content, true)
			_, _, err := depositor.read(t, "a.txt")
			evsReadOfflineTestRequireOffline(t, depositor.name, err, holder)
		})
	}
}

// A phone that was offline for two days, its clock right, holds an old state and rights that stand. Its own repo and a
// share with no end open from its cache as on the first day. A vault that is shared with it asks for a receipt each
// day (§16.8), which only the holder can take, so on a later day that file is the holder's to give, and no refusal.
func TestEvsCachedReadAfterTwoDaysOffline(t *testing.T) {
	content := evsTestContent("a file read before the journey", 4096)
	for _, kind := range evsAccessTestKinds {
		t.Run(kind.String(), func(t *testing.T) {
			world := newEvsTestWorld(t)
			repo := newEvsAccessTestRepo(world, kind)
			world.push(&evsTestChange{path: "a.txt", content: content, segment: true})
			holder := newStorageCurrentRemoteTestHolder(t, world)
			repo.share(t, nil)
			own := repo.device(t, world, holder, "the phone in its own repo", repo.owner)
			shared := repo.device(t, world, holder, "the phone in a repo shared with it for good", repo.lasting)
			for _, phone := range []*evsAccessTestDevice{own, shared} {
				phone.opens(t, "the holder there", "a.txt", content, false)
			}
			evsAccessTestGoAway(holder, own, shared)
			for _, phone := range []*evsAccessTestDevice{own, shared} {
				phone.test.clock.advance(48 * time.Hour)
			}
			own.opens(t, "two days later", "a.txt", content, true)
			if aclRepoKindOwnerBound(kind) {
				_, _, err := shared.read(t, "a.txt")
				evsReadOfflineTestRequireOffline(t, shared.name, err, holder)
				return
			}
			shared.opens(t, "two days later", "a.txt", content, true)
		})
	}
}

//go:build !ios_extension && !sidecar_http

package sidecartest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A repo a phone merged into a network's store, whose devices follow the network's real log: its entries, the bases its
// config writer folds and the states a restarted and a joining device rebuild from them. evs judges at the same log.
type movedRemovalWorld struct {
	*migrateWorld
	log *AdmissionNet
	// the phone that moves the repo in, a member's, the network owner's laptop, and a device of the owner's admitted later
	phone  *AdmissionDevice
	laptop *AdmissionDevice
	joiner *AdmissionDevice
}

// byRow is a network whose policy names nobody an admin of a repo, so that its rows alone do; else the owner's devices
// administer it by the default policy.
func newMovedRemovalWorld(t *testing.T, byRow bool) *movedRemovalWorld {
	t.Helper()
	source := newEpochWorldOf(t, protocol.RepoKind_REPO_KIND_GENERAL)
	writer := source.device("w", nil)
	for path, content := range migrateWorldPaths() {
		if _, err := writer.write(path, content); err != nil {
			t.Fatal(err)
		}
	}
	tier := admissionT2Tier(t)
	tier.Clock = source.clock
	tier.Context = t.Context()
	tier.AclCompile = AclAdmissionCompile
	log := NewAdmissionNet(t, tier)
	t.Cleanup(log.Close)
	world := &movedRemovalWorld{log: log}
	device := func(label string, memberId sidecar.Id) *AdmissionDevice {
		signer := source.signers[label]
		return &AdmissionDevice{Name: label, SidecarId: signer.SidecarId, MemberId: memberId, Key: signer.PrivateKey}
	}
	memberId := log.AdmitMember(log.Owner(), "the phone's member", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	world.phone, world.laptop, world.joiner = device("w", memberId), device("v", log.Owner().MemberId), device("r", log.Owner().MemberId)

	config := func() sidecar.GkmAuthView { return log.State() }
	gate := source.gate
	source.gate = &epochGateViews{networkId: source.networkId, config: config}
	world.migrateWorld = newMigrateWorldOf(t, source, writer)
	source.gate = gate
	world.destination.config = config

	world.admit(world.phone)
	world.admit(world.laptop)
	log.Fold(true)
	world.file(world.phone, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		RepoId: world.repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
	})
	if byRow {
		world.file(world.phone, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{
			RepoId: world.repoId.Bytes(), Subject: log.Owner().MemberId.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER,
		})
		log.SaveAclPolicy([]byte(`{"grants": []}`), nil)
	}
	if stands := sidecar.EvsRepoAdminStands(log.State(), world.repoId, world.laptop.SidecarId); stands == byRow {
		t.Fatalf("the laptop administers the repo before anybody named it: %v", stands)
	}
	world.keys = &migrateWorldKeys{
		world: world.migrateWorld, sourceGenesis: sha256.Sum256([]byte("source Genesis")),
		holder: sidecar.GkmHolder{Kind: sidecar.GkmHolderLeaf, Id: world.phone.SidecarId.Bytes()},
	}
	engine := world.engine(nil)
	world.proposeMerge(engine)
	migration, err := engine.Start(world.ctx, world.migrationId, world.holderId, sidecar.SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	if migration.State != sidecar.SidecarMigrationDone {
		t.Fatalf("the merge ended %s (%s)", migration.State, migration.Error)
	}
	return world
}

// Admits device to the network's log.
func (self *movedRemovalWorld) admit(device *AdmissionDevice) {
	self.t.Helper()
	self.log.AdmitSidecar(self.log.Owner(), &sidecar.SidecarIdentity{
		SidecarId: device.SidecarId, IdentityPublicKey: device.PublicKey(),
	}, device.MemberId, 0)
}

// Lands device's statement in the network's log, its header filled in.
func (self *movedRemovalWorld) file(device *AdmissionDevice, signedType bridge.SignedType, statement proto.Message) {
	self.t.Helper()
	switch statement := statement.(type) {
	case *protocol.RepoCreate:
		statement.Header = self.log.Header()
	case *protocol.RepoAdmin:
		statement.Header = self.log.Header()
	case *protocol.RepoGrant:
		statement.Header = self.log.Header()
	case *bridge.SidecarRevoke:
		statement.Header = self.log.Header()
	default:
		self.t.Fatalf("no header for a %T", statement)
	}
	self.log.MustLand(self.log.Sign(device, signedType, statement))
}

// device's client as it starts at the newest base, over its sealed store.
func (self *movedRemovalWorld) start(device *AdmissionDevice, sealed sidecar.SidecarStore) *sidecar.EvsClient {
	self.t.Helper()
	state := self.log.ForkedReader(false).State()
	store := *self.destination
	// a live follower goes on from where it started
	started := state.Pin().GetVersion()
	store.config = func() sidecar.GkmAuthView {
		if newest := self.log.State(); newest.Pin().GetVersion() != started {
			return self.log.ForkedReader(false).State()
		}
		return state
	}
	store.file = func(label string) sidecar.EvsFileStatementFunction {
		return func(ctx context.Context, signedType bridge.SignedType, statement proto.Message) error {
			self.file(device, signedType, statement)
			return nil
		}
	}
	return self.migrateClient(device.Name, &store, sealed)
}

// Whether client reads the merged history whole.
func (self *movedRemovalWorld) readsMerged(client *sidecar.EvsClient) error {
	for path, want := range migrateWorldPaths() {
		out := &bytes.Buffer{}
		if _, err := client.Repo(self.repoId).ReadHead(self.ctx, &sidecar.EvsReadArgs{Path: path}, out); err != nil {
			return err
		}
		if !bytes.Equal(out.Bytes(), want) {
			return io.ErrUnexpectedEOF
		}
	}
	return nil
}

// Signs what is owed in the repo again as device, over client: leavingIds are about to go.
func (self *movedRemovalWorld) signAgain(client *sidecar.EvsClient, leavingIds ...sidecar.Id) error {
	self.t.Helper()
	repo := client.Repo(self.repoId)
	owed, err := repo.MovedOwed(self.ctx, leavingIds)
	if err != nil {
		return err
	}
	if len(owed) == 0 {
		self.t.Fatal("nothing is owed")
	}
	if err := repo.SignMovedAgain(self.ctx, owed); err != nil {
		return err
	}
	for _, ref := range owed {
		if ref.Err != nil {
			return ref.Err
		}
	}
	if owed, err = repo.MovedOwed(self.ctx, leavingIds); err != nil {
		return err
	}
	if len(owed) != 0 {
		self.t.Fatalf("%d refs are owed still, the first signed by %s", len(owed), owed[0].SignerId)
	}
	return nil
}

const movedRemovalDemoted = "no longer an admin"

// Every way the phone's say in the repo ends. The default policy makes every member an admin of the repos they reach, so
// a RepoAdmin{remove} ends the phone's only where the rows alone name admins.
func movedRemovalEnds() map[string]func(world *movedRemovalWorld) {
	return map[string]func(world *movedRemovalWorld){
		"revoked": func(world *movedRemovalWorld) {
			world.file(world.log.Owner(), bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
				SidecarId: world.phone.SidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST,
			})
		},
		movedRemovalDemoted: func(world *movedRemovalWorld) {
			world.file(world.laptop, bridge.SignedType_SIGNED_REPO_ADMIN, &protocol.RepoAdmin{
				RepoId: world.repoId.Bytes(), SidecarId: world.phone.SidecarId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_REMOVE,
			})
		},
	}
}

// The laptop signs again what the phone moved in, before the phone's end, at once after it, or once bases have passed it:
// a device that starts again and one that joins go on reading it past every base that follows.
func TestEvsMovedOutlivesTheDeviceThatSignedIt(t *testing.T) {
	const before, after = -1, 0
	for name, end := range movedRemovalEnds() {
		for i := range 6 {
			signedAt, byRow := []int{before, after, 2}[i%3], 3 <= i
			if name == movedRemovalDemoted && !byRow {
				continue
			}
			world := newMovedRemovalWorld(t, byRow)
			sealed := NewFakeStore().Root()
			laptop := world.start(world.laptop, sealed)
			if err := world.readsMerged(laptop); err != nil {
				t.Fatalf("%s: the laptop before: %v", name, err)
			}
			if signedAt == before {
				if err := world.signAgain(laptop, world.phone.SidecarId); err != nil {
					t.Fatalf("%s, by row %v: signed again before: %v", name, byRow, err)
				}
			}
			end(world)
			for bases := 0; bases <= 4; bases += 1 {
				if 0 < bases {
					world.admitAnother()
					world.log.Fold(true)
				}
				if bases == 1 {
					world.admit(world.joiner)
				}
				if bases == signedAt {
					if err := world.signAgain(world.start(world.laptop, sealed)); err != nil {
						t.Fatalf("%s, by row %v: signed again after %d bases: %v", name, byRow, bases, err)
					}
				}
				if bases < max(signedAt, 1) {
					continue
				}
				if err := world.readsMerged(world.start(world.laptop, sealed)); err != nil {
					t.Errorf("%s, signed at %d, by row %v: the laptop started again after base %d: %v", name, signedAt, byRow, bases, err)
				}
				if 1 < bases {
					if err := world.readsMerged(world.start(world.joiner, NewFakeStore().Root())); err != nil {
						t.Errorf("%s, signed at %d, by row %v: a device that joined, after base %d: %v", name, signedAt, byRow, bases, err)
					}
				}
			}
		}
	}
}

// Nobody vouches for a history who couldn't sign a move there now: past a base the phone's word is worth nothing once it
// is revoked or no admin, and a device that never verified the history has nothing to sign on.
func TestEvsMovedOfADeviceThatIsGoneVouchesNoMore(t *testing.T) {
	for name, end := range movedRemovalEnds() {
		world := newMovedRemovalWorld(t, name == movedRemovalDemoted)
		end(world)
		world.admit(world.joiner)
		world.log.Fold(true)
		world.admitAnother()
		world.log.Fold(true)
		joiner := world.start(world.joiner, NewFakeStore().Root())
		if err := world.readsMerged(joiner); err == nil {
			t.Errorf("%s: a device that joined took the phone's word", name)
		} else {
			t.Logf("%s: refused as it should be: %v", name, err)
		}
		if err := world.signAgain(joiner); !errors.Is(err, sidecar.ErrEvsMovedUnproven) {
			t.Errorf("%s: a device that never verified the history signed for it: %v", name, err)
		}
	}
}

// Two devices that sign for the phone at once leave one of the two, and both are done. When the device whose signing
// stands is lost in turn, the other signs for it the same way.
func TestEvsMovedSignedAgainByTwoAtOnce(t *testing.T) {
	world := newMovedRemovalWorld(t, false)
	world.admit(world.joiner)
	devices := map[sidecar.Id]*AdmissionDevice{world.laptop.SidecarId: world.laptop, world.joiner.SidecarId: world.joiner}
	clients, owedOf := map[sidecar.Id]*sidecar.EvsClient{}, map[sidecar.Id][]*sidecar.EvsMovedOwed{}
	for sidecarId, device := range devices {
		clients[sidecarId] = world.start(device, NewFakeStore().Root())
		if err := world.readsMerged(clients[sidecarId]); err != nil {
			t.Fatalf("%s before: %v", device.Name, err)
		}
	}
	movedRemovalEnds()["revoked"](world)
	for sidecarId, client := range clients {
		owed, err := client.Repo(world.repoId).MovedOwed(world.ctx, nil)
		if err != nil || len(owed) == 0 {
			t.Fatalf("%d refs are owed: %v", len(owed), err)
		}
		owedOf[sidecarId] = owed
	}
	var signing sync.WaitGroup
	for sidecarId, client := range clients {
		signing.Add(1)
		go func() {
			defer signing.Done()
			err := client.Repo(world.repoId).SignMovedAgain(world.ctx, owedOf[sidecarId])
			for _, ref := range owedOf[sidecarId] {
				err = errors.Join(err, ref.Err)
			}
			if err != nil {
				t.Errorf("%s signs at once with another: %v", devices[sidecarId].Name, err)
			}
		}()
	}
	signing.Wait()

	owed, err := clients[world.laptop.SidecarId].Repo(world.repoId).MovedOwed(world.ctx, []sidecar.Id{world.laptop.SidecarId, world.joiner.SidecarId})
	if err != nil || len(owed) == 0 {
		t.Fatalf("who signed: %d refs, %v", len(owed), err)
	}
	lost, stays := devices[owed[0].SignerId], world.laptop
	if lost == world.laptop {
		stays = world.joiner
	}
	world.file(world.log.Owner(), bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
		SidecarId: lost.SidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST,
	})
	if err := world.signAgain(clients[stays.SidecarId]); err != nil {
		t.Fatalf("%s signs for %s: %v", stays.Name, lost.Name, err)
	}
	for bases := 1; bases <= 2; bases += 1 {
		world.admitAnother()
		world.log.Fold(true)
		if err := world.readsMerged(world.start(stays, NewFakeStore().Root())); err != nil {
			t.Errorf("a device that starts anew after base %d: %v", bases, err)
		}
	}
}

// Lands one more entry, so that the next base has something to fold.
func (self *movedRemovalWorld) admitAnother() {
	self.t.Helper()
	signer := NewFakeGkmSigner()
	self.admit(&AdmissionDevice{SidecarId: signer.SidecarId, MemberId: self.log.Owner().MemberId, Key: signer.PrivateKey})
}

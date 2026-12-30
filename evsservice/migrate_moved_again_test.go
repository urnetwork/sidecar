package evsservice

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"net/http"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// An activated merge whose EvsMoved adminId signed, and the network's other device.
type movedAgainFixture struct {
	*mergeArrivalFixture
	first      []byte
	otherToken string
}

func newMovedAgainFixture(t *testing.T) *movedAgainFixture {
	t.Helper()
	world := newMergeArrivalFixture(t)
	world.requireCommitted(world.take(world.sourceOnlyPush(world.check.refId, 0, sidecar.EvsChainStart(world.check.repoId, world.check.refId))), 1)
	fixture := &movedAgainFixture{mergeArrivalFixture: world, otherToken: world.pushFixture.token(world.check.signerId, "admin")}
	fixture.admins(world.adminId)
	fixture.first = world.fileBoundary(world.genesis[:])
	world.requireCommitted(world.take(&protocol.EvsMigrateRequest{Moved: fixture.first}), 1)
	fixture.requireActivated()
	// the gate lets the other device's admin token through, so the route's own check of who may sign is what is seen
	world.auth.grant(world.check.signerId, world.check.repoId, sidecar.AclEvsAdmin)
	return fixture
}

// Moves the log on to a state whose repo admins these are.
func (self *movedAgainFixture) admins(adminIds ...sidecar.Id) {
	self.appendState(self.check.signingKey, []sidecar.Id{self.check.signerId, self.check.otherId}, adminIds...)
}

// The activation's receipt answers its resend, over whichever EvsMoved stands now.
func (self *movedAgainFixture) requireActivated() {
	self.t.Helper()
	if recorder := self.activate(); recorder.Code != http.StatusOK {
		self.t.Fatalf("activate: %d %s", recorder.Code, refusalOf(self.t, recorder).GetCode())
	}
}

// The boundary signed by signerId at the newest state, one version on where another head is asked for.
func (self *movedAgainFixture) sign(key ed25519.PrivateKey, signerId sidecar.Id, versionsOn uint64) []byte {
	self.t.Helper()
	held, _ := movedWitnessesOf(self.t, self.first)
	return self.signProvenBy(key, signerId, versionsOn, held.GetRefsProof())
}

// sign with a proof of the test's choice.
func (self *movedAgainFixture) signProvenBy(key ed25519.PrivateKey, signerId sidecar.Id, versionsOn uint64, proof *protocol.EvsMerkleProof) []byte {
	self.t.Helper()
	held, _ := movedWitnessesOf(self.t, self.first)
	signed, err := sidecar.SignEvsMoved(sidecar.EvsMovedSign(checkTestSign(key, signerId)), &sidecar.EvsMovedArgs{
		RepoId: self.check.repoId, RefId: self.check.refId, Version: held.GetVersion() + versionsOn, Chain: [sha256.Size]byte(held.GetChain()),
		MigrationId: self.migrationId, SourceGenesisSha256: self.genesis[:], Auth: self.check.auth.Pin(), RefsProof: proof,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return signed
}

func movedWitnessesOf(t *testing.T, signed []byte) (*protocol.EvsMoved, *protocol.EvsMoved) {
	t.Helper()
	held, offered, _ := movedWitnessesOfOneRef(signed, signed)
	if held == nil {
		t.Fatal("no EvsMoved")
	}
	return held, offered
}

func (self *movedAgainFixture) requireServed(name string, want []byte) {
	self.t.Helper()
	read := self.read(self.token, &protocol.EvsReadRequest{RefId: self.check.refId.Bytes(), Fresh: true})
	if len(read.objects) != 1 || !bytes.Equal(read.objects[0].GetBody(), want) {
		self.t.Fatalf("%s: another EvsMoved is served", name)
	}
}

// An active merged repo takes one ref's EvsMoved again from another repo admin that stands, of the same boundary alone,
// and the activation's receipt goes on answering.
func TestMovedIsSignedAgainByAnotherAdminAlone(t *testing.T) {
	world := newMovedAgainFixture(t)
	adminId, otherId := world.adminId, world.check.signerId
	adminKey, otherKey := world.check.otherKey, world.check.signingKey
	offer := func(token string, signed []byte) int {
		return world.call(token, http.MethodPost, "/migrate", &protocol.EvsMigrateRequest{Moved: signed}).Code
	}

	if code := offer(world.otherToken, world.sign(otherKey, otherId, 0)); code/100 == 2 {
		t.Fatal("a device that administers nothing here vouched for the history")
	}
	world.requireServed("no admin", world.first)

	world.admins(adminId, otherId)
	requireRefusal(t, world.call(world.otherToken, http.MethodPost, "/migrate", &protocol.EvsMigrateRequest{Moved: world.sign(otherKey, otherId, 1)}),
		http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE)
	requireRefusal(t, world.call(world.token, http.MethodPost, "/migrate", &protocol.EvsMigrateRequest{Moved: world.sign(otherKey, otherId, 0)}),
		http.StatusForbidden, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	world.requireServed("another head and another caller", world.first)

	// without the held one's proof the log's merge entry would vouch for the history no more
	held, _ := movedWitnessesOf(t, world.first)
	if held.GetRefsProof() == nil {
		t.Fatal("the boundary of the move carries no proof")
	}
	other := proto.Clone(held.GetRefsProof()).(*protocol.EvsMerkleProof)
	other.Size += 1
	for name, proof := range map[string]*protocol.EvsMerkleProof{"no proof": nil, "another proof": other} {
		requireRefusal(t, world.call(world.otherToken, http.MethodPost, "/migrate", &protocol.EvsMigrateRequest{Moved: world.signProvenBy(otherKey, otherId, 0, proof)}),
			http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		world.requireServed(name, world.first)
	}

	again := world.sign(otherKey, otherId, 0)
	for range 2 {
		if code := offer(world.otherToken, again); code != http.StatusOK {
			t.Fatalf("signed again: %d", code)
		}
	}
	world.requireServed("signed again", again)
	world.requireActivated()

	// two at once: the one at the older pin changes nothing while the other's signer stands
	if code := offer(world.token, world.first); code != http.StatusOK {
		t.Fatalf("the older one: %d", code)
	}
	world.requireServed("the older one", again)

	// its signer goes in turn: what it signed while it was an admin is taken from it no more, and the next admin's is
	world.admins(adminId)
	third := world.sign(adminKey, adminId, 0)
	if code := offer(world.token, third); code != http.StatusOK {
		t.Fatalf("signed a third time: %d", code)
	}
	world.requireServed("a third time", third)
	// 403 SCOPE: a device that evs holds to be no admin yet asks again on it with a newer token (signMovedAgain), and a
	// bad statement's 400 would end that
	requireRefusal(t, world.call(world.otherToken, http.MethodPost, "/migrate", &protocol.EvsMigrateRequest{Moved: again}),
		http.StatusForbidden, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	world.requireServed("an admin that was", third)
	world.requireActivated()
}

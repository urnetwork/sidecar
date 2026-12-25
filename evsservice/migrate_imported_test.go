package evsservice

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The arriving repo's import over its one ref's head, signed by key as signerId at the state's pin.
func (self *mergeArrivalFixture) signImported(key ed25519.PrivateKey, signerId sidecar.Id, change func(args *sidecar.EvsImportedArgs)) *protocol.EvsImported {
	self.t.Helper()
	head := self.head()
	refs := append(self.check.refId.Bytes(), binary.BigEndian.AppendUint64(nil, head.Version())...)
	args := &sidecar.EvsImportedArgs{
		MigrationId: self.migrationId, SourceGenesisSha256: self.genesis[:], ExportTime: self.clock.Now().Add(-24 * time.Hour),
		Refs: append(refs, head.Head.GetChain()...),
	}
	if change != nil {
		change(args)
	}
	imported, err := sidecar.SignEvsImported(checkTestSign(key, signerId), self.check.repoId, self.check.auth.Pin(), args)
	if err != nil {
		self.t.Fatal(err)
	}
	return imported
}

// What evs answers a reader that asks for the repo's import: its bytes, nil for the word that there is none.
func (self *mergeArrivalFixture) askImported() []byte {
	self.t.Helper()
	reply := self.read(self.token, &protocol.EvsReadRequest{RefId: self.check.refId.Bytes(), Imported: true})
	for _, object := range reply.objects {
		if object.GetKind() == protocol.EvsReadObjectKind_EVS_READ_OBJECT_IMPORTED {
			if !bytes.Equal(object.GetId(), self.check.repoId.Bytes()) {
				self.t.Fatalf("the import of %x", object.GetId())
			}
			if object.GetMissing() {
				return nil
			}
			return object.GetBody()
		}
	}
	self.t.Fatal("evs said nothing of the repo's import")
	return nil
}

// evs keeps the import its arrival's driver signed while the repo arrives, the newest in place of one before, and gives
// it to a reader that asks once the repo is active; nobody else files one, nobody files one of another move, and nobody
// files one for a repo that has arrived.
func TestMigrateKeepsTheImportItsDriverSigned(t *testing.T) {
	world := newMergeArrivalFixture(t)
	check := world.check
	world.requireCommitted(world.take(world.sourceOnlyPush(check.refId, 0, sidecar.EvsChainStart(check.repoId, check.refId))), 1)
	world.requireCommitted(world.take(&protocol.EvsMigrateRequest{Moved: world.fileBoundary(world.genesis[:])}), 1)

	refused := func(what string, status int, code protocol.EvsRefusalCode, body *protocol.EvsMigrateRequest) {
		t.Helper()
		t.Log(what)
		requireRefusal(t, world.take(body), status, code)
	}
	driver := check.otherKey
	refused("a sidecar that is not the request's", http.StatusForbidden, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE,
		&protocol.EvsMigrateRequest{Imported: world.signImported(check.signingKey, check.signerId, nil)})
	refused("another key", http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID,
		&protocol.EvsMigrateRequest{Imported: world.signImported(check.signingKey, world.adminId, nil)})
	refused("another move", http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID,
		&protocol.EvsMigrateRequest{Imported: world.signImported(driver, world.adminId, func(args *sidecar.EvsImportedArgs) { args.MigrationId = testId("another move") })})
	refused("another source", http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID,
		&protocol.EvsMigrateRequest{Imported: world.signImported(driver, world.adminId, func(args *sidecar.EvsImportedArgs) { args.SourceGenesisSha256 = bytes.Repeat([]byte{9}, sha256.Size) })})
	others := world.signImported(driver, world.adminId, nil)
	others.Refs = append(slices.Clone(others.Refs), others.Refs...)
	refused("other refs", http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID, &protocol.EvsMigrateRequest{Imported: others})
	refused("an import beside an EvsMoved", http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID,
		&protocol.EvsMigrateRequest{Imported: world.signImported(driver, world.adminId, nil), Moved: world.fileBoundary(world.genesis[:])})

	first := world.signImported(driver, world.adminId, nil)
	newest := world.signImported(driver, world.adminId, func(args *sidecar.EvsImportedArgs) { args.ExportTime = args.ExportTime.Add(time.Hour) })
	for _, imported := range []*protocol.EvsImported{first, first, newest} {
		if response := world.take(&protocol.EvsMigrateRequest{Imported: imported}); response.Code != http.StatusOK {
			t.Fatalf("the driver's import: %d %s", response.Code, response.Body.String())
		}
	}
	if response := world.activate(); response.Code != http.StatusOK {
		t.Fatalf("activate: %d %s", response.Code, response.Body.String())
	}
	served := &protocol.EvsImported{}
	if err := proto.Unmarshal(world.askImported(), served); err != nil || !proto.Equal(served, newest) {
		t.Fatalf("the import evs serves is not the driver's newest: %v", err)
	}
	if response := world.take(&protocol.EvsMigrateRequest{Imported: first}); response.Code == http.StatusOK {
		t.Fatal("an active repo took an import")
	}
	if !slices.Contains(evsShredMetadataFamilies, reseedImportKeyPrefix) {
		t.Error("a repo's shred leaves its import")
	}
}

// A repo that came by no import answers so.
func TestReadSaysARepoHasNoImport(t *testing.T) {
	world := newMergeArrivalFixture(t)
	check := world.check
	world.requireCommitted(world.take(world.sourceOnlyPush(check.refId, 0, sidecar.EvsChainStart(check.repoId, check.refId))), 1)
	world.requireCommitted(world.take(&protocol.EvsMigrateRequest{Moved: world.fileBoundary(world.genesis[:])}), 1)
	if response := world.activate(); response.Code != http.StatusOK {
		t.Fatalf("activate: %d %s", response.Code, response.Body.String())
	}
	if held := world.askImported(); held != nil {
		t.Fatalf("an import of %d bytes for a repo that came by none", len(held))
	}
}

// A whole move brings a repo with its store's log: its driver files the import that store kept, whoever signed it and
// whether or not the signer is still a repo admin, as the log judges it at its own pin. One of another log's pin, one whose
// signer was no repo admin there, one of another repo and one filed by a driver that is no repo admin are refused.
func TestMigrateWholeTakesTheImportTheStoreBeforeKept(t *testing.T) {
	world := newMergeArrivalFixture(t)
	check := world.check
	repoId, refId, pin := check.repoId, check.refId, check.auth.Pin()
	start := sidecar.EvsChainStart(repoId, refId)
	refs := append(binary.BigEndian.AppendUint64(refId.Bytes(), 1), start[:]...)
	importId := world.migrationId
	sign := func(key ed25519.PrivateKey, signerId sidecar.Id, of sidecar.Id, at *bridge.AuthPin) *protocol.EvsImported {
		t.Helper()
		imported, err := sidecar.SignEvsImported(checkTestSign(key, signerId), of, at, &sidecar.EvsImportedArgs{
			MigrationId: importId, SourceGenesisSha256: world.genesis[:], ExportTime: world.clock.Now().Add(-24 * time.Hour), Refs: refs,
		})
		if err != nil {
			t.Fatal(err)
		}
		return imported
	}
	kept := sign(check.otherKey, world.adminId, repoId, pin)
	otherLog := proto.Clone(pin).(*bridge.AuthPin)
	otherLog.Chain[0] ^= 1
	refused := map[string]*protocol.EvsImported{
		"another log's pin":               sign(check.otherKey, world.adminId, repoId, otherLog),
		"a signer that was no repo admin": sign(check.signingKey, check.signerId, repoId, pin),
		"another repo":                    sign(check.otherKey, world.adminId, testId("another repo"), pin),
	}

	// a newer admin drives the whole move, and the import's own driver is no repo admin any more
	former := world.token
	world.appendState(check.signingKey, []sidecar.Id{check.signerId}, check.signerId)
	world.auth.grant(check.signerId, repoId, sidecar.AclEvsAdmin)
	world.token = world.pushFixture.token(check.signerId, "admin")
	world.migrationId = testId("the whole move")
	world.wholeArriving()
	world.bindWhole("/migrate?migration="+sidecar.EvsKeyId(world.migrationId), 1)
	for what, imported := range refused {
		t.Log(what)
		requireRefusal(t, world.take(&protocol.EvsMigrateRequest{Imported: imported}), http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	}
	mover := world.token
	world.token = former
	requireRefusal(t, world.take(&protocol.EvsMigrateRequest{Imported: kept}), http.StatusForbidden, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	if _, err := world.cluster.Head(world.ctx, ReseedImportKey(repoId)); !errors.Is(err, sidecar.ErrBlobNotFound) {
		t.Errorf("a refused import was kept: %v", err)
	}
	world.token = mover
	for range 2 {
		if response := world.take(&protocol.EvsMigrateRequest{Imported: kept}); response.Code != http.StatusOK {
			t.Fatalf("the import the store before kept: %d %s", response.Code, response.Body.String())
		}
	}
	object, err := world.cluster.Get(world.ctx, ReseedImportKey(repoId))
	if err != nil {
		t.Fatal(err)
	}
	defer object.Body.Close()
	held := &protocol.EvsImported{}
	if data, err := io.ReadAll(object.Body); err != nil || proto.Unmarshal(data, held) != nil || !proto.Equal(held, kept) {
		t.Fatalf("the import kept is not the one carried: %v", err)
	}
}

// evs may stand behind the log its driver signed at, as after a restart. An import signed past where it stands is answered
// for another try, never refused: a whole move takes a refusal for the last word on an import, and leaves it behind.
func TestMigrateWaitsForTheLogOfAnImport(t *testing.T) {
	for _, whole := range []bool{false, true} {
		world := newMergeArrivalFixture(t)
		check := world.check
		if whole {
			world.wholeArriving()
			world.bindWhole("/migrate?migration="+sidecar.EvsKeyId(world.migrationId), 1)
		} else {
			world.requireCommitted(world.take(world.sourceOnlyPush(check.refId, 0, sidecar.EvsChainStart(check.repoId, check.refId))), 1)
			world.requireCommitted(world.take(&protocol.EvsMigrateRequest{Moved: world.fileBoundary(world.genesis[:])}), 1)
		}
		start := sidecar.EvsChainStart(check.repoId, check.refId)
		sign := func(pin *bridge.AuthPin) *protocol.EvsImported {
			t.Helper()
			imported, err := sidecar.SignEvsImported(checkTestSign(check.otherKey, world.adminId), check.repoId, pin, &sidecar.EvsImportedArgs{
				MigrationId: world.migrationId, SourceGenesisSha256: world.genesis[:], ExportTime: world.clock.Now().Add(-24 * time.Hour),
				Refs: append(binary.BigEndian.AppendUint64(check.refId.Bytes(), 1), start[:]...),
			})
			if err != nil {
				t.Fatal(err)
			}
			return imported
		}
		ahead := proto.Clone(check.auth.Pin()).(*bridge.AuthPin)
		ahead.Version += 1
		if response := world.take(&protocol.EvsMigrateRequest{Imported: sign(ahead)}); response.Code != http.StatusServiceUnavailable {
			t.Errorf("a whole move %t: an import signed past evs's log: %d %s", whole, response.Code, response.Body.String())
		}
		if response := world.take(&protocol.EvsMigrateRequest{Imported: sign(check.auth.Pin())}); response.Code != http.StatusOK {
			t.Errorf("a whole move %t: an import signed where evs stands: %d %s", whole, response.Code, response.Body.String())
		}
	}
}

package evsservice

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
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

// A whole move brings a repo on with the import it came by earlier, as that import's driver signed it, whoever drives the
// move and though the driver of then is no admin any more: a device away since before the import still needs it. It is
// an earlier migration's, never one of this move, and one that no admin signed is refused as ever.
func TestMigrateCarriesAnEarlierImportThroughAWholeMove(t *testing.T) {
	world := newMergeArrivalFixture(t)
	check := world.check
	prior := world.migrationId
	world.migrationId = testId("same-lineage move")
	refs := append(check.refId.Bytes(), binary.BigEndian.AppendUint64(nil, 2)...)
	refs = append(refs, bytes.Repeat([]byte{3}, sha256.Size)...)
	sign := func(key ed25519.PrivateKey, signerId sidecar.Id, migrationId sidecar.Id) *protocol.EvsMigrateRequest {
		return &protocol.EvsMigrateRequest{Imported: world.signImported(key, signerId, func(args *sidecar.EvsImportedArgs) {
			args.MigrationId, args.Refs = migrationId, refs
		})}
	}
	earlier := sign(check.otherKey, world.adminId, prior)
	strangers := sign(check.signingKey, check.signerId, prior)
	own := sign(check.otherKey, world.adminId, world.migrationId)

	world.appendState(check.signingKey, []sidecar.Id{check.signerId}, check.signerId)
	world.auth.grant(check.signerId, check.repoId, sidecar.AclEvsAdmin)
	world.token = world.pushFixture.token(check.signerId, "admin")
	world.wholeArriving()
	world.bindWhole("/migrate?migration="+sidecar.EvsKeyId(world.migrationId), 1)
	requireRefusal(t, world.take(own), http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	requireRefusal(t, world.take(strangers), http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	if _, err := world.cluster.Head(world.ctx, ReseedImportKey(check.repoId)); !errors.Is(err, sidecar.ErrBlobNotFound) {
		t.Fatalf("a refused import is kept: %v", err)
	}
	// a move killed after it files the import again
	for range 2 {
		if response := world.take(earlier); response.Code != http.StatusOK {
			t.Fatalf("the earlier import: %d %s", response.Code, response.Body.String())
		}
	}
	object, err := world.cluster.Get(world.ctx, ReseedImportKey(check.repoId))
	if err != nil {
		t.Fatal(err)
	}
	defer object.Body.Close()
	data, err := readAllLimited(object, world.settings.ReseedImportMaxByteCount)
	if err != nil {
		t.Fatal(err)
	}
	held := &protocol.EvsImported{}
	if err := proto.Unmarshal(data, held); err != nil || !proto.Equal(held, earlier.GetImported()) {
		t.Fatalf("the import kept is not the one its driver signed: %v", err)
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

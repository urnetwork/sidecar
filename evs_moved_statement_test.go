// EvsMoved (evs_moved_statement.go) and the boundary row (storage_migrate_boundary.go): what the driver signs is what
// a reader takes from a repo admin alone, for its own repo, ref and head; a merged history whose signer this store does
// not admit reads at or below its EvsMoved and refuses without it; a push above the boundary is judged in this store's
// log; and a boundary whose chain is not the history's breaks the walk (FS-133's boundary clauses).

package sidecar

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func evsMovedTestArgs(world *evsTestWorld, version uint64, chain [sha256.Size]byte) *EvsMovedArgs {
	genesis := sha256.Sum256([]byte("the source store's Genesis"))
	return &EvsMovedArgs{
		RepoId: world.repoId, RefId: world.refId, Version: version, Chain: chain,
		MigrationId: evsTestId("migration"), SourceGenesisSha256: genesis[:],
	}
}

// A repo admin of the destination, whose key the world's config admits.
func evsMovedTestAdmin(world *evsTestWorld) *evsTestSigner {
	admin := newEvsTestSigner("destination admin")
	world.config.stateLock.Lock()
	world.config.identityKeys[admin.sidecarId] = admin.privateKey.Public().(ed25519.PublicKey)
	world.config.stateLock.Unlock()
	world.config.repo.Admins = append(world.config.repo.Admins, &protocol.AclRepoAdminRow{SidecarId: admin.sidecarId.Bytes()})
	return admin
}

func TestEvsMovedSignedIsWhatAReaderAccepts(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("1")})
	reader := world.reader(t, evsTestId("reader"))
	chain := world.commits[0].chain
	admin := evsMovedTestAdmin(world)
	stranger := newEvsTestSigner("not an admin")

	if _, err := NewEvsMovedBody(&EvsMovedArgs{RepoId: world.repoId}); !errors.Is(err, ErrEvsStatementRefused) {
		t.Errorf("a body with no head: %v", err)
	}
	byStranger, err := SignEvsMoved(stranger.sign, evsMovedTestArgs(world, 1, chain))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reader.client.verifier.AcceptMoved(byStranger, world.repoId, world.refId); !errors.Is(err, ErrEvsStatementRefused) {
		t.Errorf("an EvsMoved by a non-admin: %v", err)
	}
	signed, err := SignEvsMoved(admin.sign, evsMovedTestArgs(world, 1, chain))
	if err != nil {
		t.Fatal(err)
	}
	if !evsSignedIsMoved(signed) || evsSignedIsMoved([]byte("no Signed")) {
		t.Error("an EvsMoved is not told from other bytes")
	}
	if _, err := reader.client.verifier.AcceptMoved(signed, world.repoId, evsTestId("another ref")); !errors.Is(err, ErrEvsStatementRefused) {
		t.Errorf("an EvsMoved of another ref: %v", err)
	}
	// a body changed under the signature
	tampered := &bridge.Signed{}
	if err := proto.Unmarshal(signed, tampered); err != nil {
		t.Fatal(err)
	}
	tampered.Body = append(bytes.Clone(tampered.Body), 0x50, 0x01)
	tamperedBytes, _ := proto.Marshal(tampered)
	if _, err := reader.client.verifier.AcceptMoved(tamperedBytes, world.repoId, world.refId); !errors.Is(err, ErrEvsStatementRefused) {
		t.Errorf("a tampered EvsMoved: %v", err)
	}
	// an EvsMoved is never an EvsReseed
	if err := reader.client.verifier.AcceptReseed(signed, world.repoId, world.refId, nil); !errors.Is(err, ErrEvsStatementRefused) {
		t.Errorf("an EvsMoved taken as an EvsReseed: %v", err)
	}
	boundary, err := reader.client.verifier.AcceptMoved(signed, world.repoId, world.refId)
	if err != nil {
		t.Fatal(err)
	}
	if boundary.Version != 1 || boundary.Chain != chain || boundary.SignerId != admin.sidecarId || reader.client.MovedBoundary(world.repoId, world.refId) != boundary {
		t.Fatalf("the boundary kept: %+v", boundary)
	}
	other, err := SignEvsMoved(admin.sign, evsMovedTestArgs(world, 2, chain))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reader.client.verifier.AcceptMoved(other, world.repoId, world.refId); !errors.Is(err, ErrEvsStatementRefused) {
		t.Errorf("a second boundary with another head: %v", err)
	}
}

// The merged history's signer is one the destination does not admit: refused with no EvsMoved, read at or below one.
func TestEvsMovedBoundaryTakesTheMergedHistory(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("1")})
	world.push(&evsTestChange{path: "a.txt", content: []byte("2")})
	admin := evsMovedTestAdmin(world)
	// the source's writer is no sidecar this store admits
	world.config.stateLock.Lock()
	delete(world.config.identityKeys, world.signer.sidecarId)
	world.config.stateLock.Unlock()

	reader := world.reader(t, evsTestId("reader"))
	if _, _, err := evsTestRead(t, reader, world, "a.txt"); !errors.Is(err, ErrEvsStatementRefused) {
		t.Fatalf("a merged history with no EvsMoved: %v", err)
	}
	signed, err := SignEvsMoved(admin.sign, evsMovedTestArgs(world, 2, world.commits[1].chain))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reader.client.verifier.AcceptMoved(signed, world.repoId, world.refId); err != nil {
		t.Fatal(err)
	}
	content, _, err := evsTestRead(t, reader, world, "a.txt")
	if err != nil {
		t.Fatalf("the merged history below its EvsMoved: %v", err)
	}
	if string(content) != "2" {
		t.Errorf("read %q", content)
	}
}

// Above the boundary every push is judged here: the source's writer, unadmitted, is refused past it.
func TestEvsMovedPushAboveTheBoundaryIsJudged(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("1")})
	world.push(&evsTestChange{path: "a.txt", content: []byte("2")})
	admin := evsMovedTestAdmin(world)
	world.config.stateLock.Lock()
	delete(world.config.identityKeys, world.signer.sidecarId)
	world.config.stateLock.Unlock()
	reader := world.reader(t, evsTestId("reader"))
	signed, err := SignEvsMoved(admin.sign, evsMovedTestArgs(world, 1, world.commits[0].chain))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reader.client.verifier.AcceptMoved(signed, world.repoId, world.refId); err != nil {
		t.Fatal(err)
	}
	if _, _, err := evsTestRead(t, reader, world, "a.txt"); !errors.Is(err, ErrEvsStatementRefused) {
		t.Fatalf("a push above the boundary by a signer this store does not admit: %v", err)
	}
}

// A boundary whose C_v is not the served history's: the walk is broken.
func TestEvsMovedBoundaryOffTheChainBreaksTheWalk(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("1")})
	world.push(&evsTestChange{path: "a.txt", content: []byte("2")})
	admin := evsMovedTestAdmin(world)
	reader := world.reader(t, evsTestId("reader"))
	signed, err := SignEvsMoved(admin.sign, evsMovedTestArgs(world, 1, sha256.Sum256([]byte("another history"))))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reader.client.verifier.AcceptMoved(signed, world.repoId, world.refId); err != nil {
		t.Fatal(err)
	}
	if _, _, err := evsTestRead(t, reader, world, "a.txt"); !errors.Is(err, ErrEvsChainBroken) {
		t.Fatalf("a boundary off the chain: %v", err)
	}
}

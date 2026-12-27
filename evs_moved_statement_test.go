// EvsMoved (evs_moved_statement.go) and the boundary row (storage_migrate_boundary.go): what the driver signs is what
// a reader takes from a repo admin alone, for its own repo, ref and head; a merged history whose signer this store does
// not admit reads at or below its EvsMoved and refuses without it; a push above the boundary is judged in this store's
// log; a boundary whose chain is not the history's breaks the walk; the auth pins on the two sides of the boundary
// are never compared; a statement checked alone, below the walk or in a gap's window, by a signer this store does not
// admit is taken only once the log proves it lies on the EvsMoved's chain; its payload is held to the rules no
// right excuses (FS-133's boundary clauses); the driver files one per ref at the cut-over, each over the head its
// mirror holds, which a reader then takes; a reader keeps the EvsMoved evs serves with a head before it walks, by
// whichever read meets the ref first; and a boundary's proof reads each page of the moved history's log once.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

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
	world.config.identityKeys[admin.sidecarId] = admin.publicKey()
	if world.config.rows == nil {
		world.config.rows = map[Id]*bridge.SidecarRow{}
	}
	world.config.rows[admin.sidecarId] = &bridge.SidecarRow{SidecarId: admin.sidecarId.Bytes()}
	world.config.stateLock.Unlock()
	world.config.repo.Admins = append(world.config.repo.Admins, &protocol.AclRepoAdminRow{SidecarId: admin.sidecarId.Bytes()})
	return admin
}

// This test view supplies explicit synthetic admins for the pinned witness tests.
func (self *evsTestConfig) EvsAdminAtPin(repoId Id, sidecarId Id) (bool, error) {
	return EvsRepoAdminIn(self, repoId, sidecarId), nil
}

// A boundary is judged at its signed pin. Once its signer is no admin any more, the log's merge entry has to name what it
// brought too (decision 1439).
func TestEvsMovedVerifiesTheSignedPinAfterAdminRemoval(t *testing.T) {
	world := newEvsTestWorld(t)
	admin := evsMovedTestAdmin(world)
	historical := world.config
	current := &evsTestConfig{
		pinVersion: 2,
		states:     map[uint64]GkmAuthView{1: historical},
		repo:       &protocol.AclRepo{RepoId: world.repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL},
	}
	args := evsMovedTestArgs(world, 1, [sha256.Size]byte{1})
	args.Auth = historical.Pin()
	refs := NewEvsMovedRefs(world.repoId)
	refs.Add(world.refId, args.Version, args.Chain)
	args.RefsProof, _ = refs.Proof(world.refId)
	boundary, err := SignEvsMoved(admin.sign, args)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyEvsMoved(current, boundary, world.repoId, world.refId); !errors.Is(err, ErrEvsStatementRefused) {
		t.Fatalf("the historical admin's boundary that no entry names: %v", err)
	}
	named := &evsMovedEntryConfig{evsTestConfig: current, at: current.At, entry: &ConfigHostedMerge{
		SourceGenesisSha256: [sha256.Size]byte(args.SourceGenesisSha256), SidecarId: admin.sidecarId, MigrationId: args.MigrationId, At: 2,
		Repos: []ConfigHostedMergeRepo{{RepoId: world.repoId, RefsSha256: refs.Digest()}},
	}}
	if _, err := VerifyEvsMoved(named, boundary, world.repoId, world.refId); err != nil {
		t.Fatalf("the historical admin's already filed boundary: %v", err)
	}
	current.atErr = ErrGkmAuthNotRetained
	if _, err := VerifyEvsMoved(current, boundary, world.repoId, world.refId); !errors.Is(err, ErrGkmAuthNotRetained) {
		t.Fatalf("a pruned authorization pin: %v", err)
	}
	// a device that joined at a later base takes it from a signer that is an admin still, under its own key alone
	joined := newEvsTestWorld(t)
	joined.repoId, joined.config.repo = world.repoId, historical.repo
	joined.config.pinVersion, joined.config.atErr = 2, ErrGkmAuthNotRetained
	joined.config.identityKeys, joined.config.rows = historical.identityKeys, historical.rows
	if _, err := VerifyEvsMoved(joined.config, boundary, world.repoId, world.refId); err != nil {
		t.Fatalf("a standing admin's boundary at a pruned pin: %v", err)
	}
	impostor := newEvsTestSigner("impostor")
	forged, err := SignEvsMoved((&evsTestSigner{sidecarId: admin.sidecarId, privateKey: impostor.privateKey}).sign, args)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyEvsMoved(joined.config, forged, world.repoId, world.refId); !errors.Is(err, ErrEvsStatementRefused) {
		t.Fatalf("a forged boundary at a pruned pin: %v", err)
	}
	stranger, err := SignEvsMoved(impostor.sign, args)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyEvsMoved(joined.config, stranger, world.repoId, world.refId); !errors.Is(err, ErrEvsStatementRefused) {
		t.Fatalf("a stranger's boundary at a pruned pin: %v", err)
	}
	current.atErr = nil
	args.Auth.Chain[0] ^= 1
	fork, err := SignEvsMoved(admin.sign, args)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyEvsMoved(current, fork, world.repoId, world.refId); !errors.Is(err, ErrGkmAuthOffChain) {
		t.Fatalf("a boundary on another destination chain: %v", err)
	}
	args.Auth = nil
	legacy, err := SignEvsMoved(admin.sign, args)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyEvsMoved(current, legacy, world.repoId, world.refId); !errors.Is(err, ErrEvsStatementRefused) {
		t.Fatalf("a legacy boundary by a removed admin: %v", err)
	}
}

// A new base folds the pin a merge's EvsMoved was signed at, and the device starts again, holding no boundary: it reads
// the merged history while the signer is still a repo admin, and takes no boundary of one that is none any more.
func TestEvsMovedReadsPastTheBaseThatFoldedItsPin(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("1")})
	world.push(&evsTestChange{path: "a.txt", content: []byte("2")})
	admin := evsMovedTestAdmin(world)
	args := evsMovedTestArgs(world, 2, world.commits[1].chain)
	args.Auth = world.config.Pin()
	signed, err := SignEvsMoved(admin.sign, args)
	if err != nil {
		t.Fatal(err)
	}
	evsMovedTestUnadmit(world)
	world.config.stateLock.Lock()
	world.config.atErr = ErrConfigPinNotRetained
	world.config.stateLock.Unlock()

	tampered := &bridge.Signed{}
	if err := proto.Unmarshal(signed, tampered); err != nil {
		t.Fatal(err)
	}
	tampered.Body = append(bytes.Clone(tampered.Body), 0x50, 0x01)
	tamperedBytes, err := proto.Marshal(tampered)
	if err != nil {
		t.Fatal(err)
	}
	reader := world.reader(t, evsTestId("reader"))
	if _, err := reader.client.verifier.AcceptMoved(tamperedBytes, world.repoId, world.refId); !errors.Is(err, ErrEvsStatementRefused) {
		t.Errorf("a tampered EvsMoved at a folded pin: %v", err)
	}
	if _, err := reader.client.verifier.AcceptMoved(signed, world.repoId, evsTestId("another ref")); !errors.Is(err, ErrEvsStatementRefused) {
		t.Errorf("an EvsMoved of another ref at a folded pin: %v", err)
	}
	if boundary, err := reader.client.verifier.AcceptMoved(signed, world.repoId, world.refId); err != nil || boundary.Version != 2 {
		t.Fatalf("a repo admin's EvsMoved at a folded pin: %+v, %v", boundary, err)
	}
	if content, _, err := evsTestRead(t, reader, world, "a.txt"); err != nil || string(content) != "2" {
		t.Errorf("the merged history reads %q, %v", content, err)
	}

	world.config.stateLock.Lock()
	world.config.repo.Admins = nil
	world.config.stateLock.Unlock()
	later := world.reader(t, evsTestId("later reader"))
	if _, err := later.client.verifier.AcceptMoved(signed, world.repoId, world.refId); !errors.Is(err, ErrEvsStatementRefused) {
		t.Errorf("an EvsMoved at a folded pin by one that is no repo admin now: %v", err)
	}
}

func TestEvsMovedUsesEffectiveRepoAdminAtTheSignedPin(t *testing.T) {
	signer := newEvsTestSigner("implicit directory admin")
	memberId, directoryId, vaultId := NewId(), NewId(), NewId()
	state := &ConfigState{
		n: 2, chain: [sha256.Size]byte{1}, timeMs: aclTestNow.UnixMilli(), base: &configBase{},
		genesis: &bridge.Genesis{
			OwnerSidecarId: signer.sidecarId.Bytes(), OwnerMemberId: memberId.Bytes(),
			OwnerIdentityPublicKey: signer.publicKey(), ConfigRepoId: NewId().Bytes(),
		},
		members: map[Id]*bridge.MemberRow{
			memberId: {MemberId: memberId.Bytes(), Role: bridge.MemberRole_MEMBER_ROLE_OWNER},
		},
		sidecars: map[Id]*bridge.SidecarRow{
			signer.sidecarId: {SidecarId: signer.sidecarId.Bytes(), MemberId: memberId.Bytes(), AdmittedAt: 1},
		},
		aclRows: &protocol.AclRows{Repos: []*protocol.AclRepo{
			{RepoId: directoryId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_DIRECTORY},
			{
				RepoId: vaultId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT, OwnerMemberId: memberId.Bytes(),
				Admins: []*protocol.AclRepoAdminRow{{SidecarId: signer.sidecarId.Bytes(), At: 1}},
			},
		}},
	}
	for _, test := range []struct {
		repoId Id
		want   error
	}{
		{repoId: directoryId},
		{repoId: vaultId, want: ErrEvsStatementRefused},
	} {
		args := &EvsMovedArgs{
			RepoId: test.repoId, RefId: NewId(), Version: 1, Chain: [sha256.Size]byte{2},
			MigrationId: NewId(), SourceGenesisSha256: evsTestBytes("source Genesis", sha256.Size), Auth: state.Pin(),
		}
		boundary, err := SignEvsMoved(signer.sign, args)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyEvsMoved(state, boundary, test.repoId, args.RefId); !errors.Is(err, test.want) {
			t.Fatalf("repo %s: got %v, want %v", test.repoId, err, test.want)
		}
	}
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
	if !EvsSignedIsMoved(signed) || EvsSignedIsMoved([]byte("no Signed")) {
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

func TestEvsMovedKnownSignerStillNeedsChainProof(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("first")})
	world.push(&evsTestChange{path: "b.txt", content: []byte("second")})
	admin := evsMovedTestAdmin(world)
	reader := world.reader(t, evsTestId("reader"))
	evsMovedTestAccept(t, world, admin, reader, 2)
	verify := reader.client.verifier
	if _, err := verify.verifyAlone(t.Context(), world.commits[0].statement, world.repoId, world.refId, 1); err != nil {
		t.Fatalf("the statement at its signed boundary's version: %v", err)
	}
	if _, err := verify.verifyAlone(t.Context(), world.commits[1].statement, world.repoId, world.refId, 1); !errors.Is(err, ErrEvsStatementRefused) {
		t.Fatalf("a valid signature for a different statement at version 1: %v", err)
	}
	wrongChain := sha256.Sum256([]byte("unrelated chain"))
	if _, err := verify.Walk(t.Context(), world.repoId, world.refId, 0, wrongChain, 1); !errors.Is(err, ErrEvsChainBroken) {
		t.Fatalf("a partial walk that cannot reach the moved boundary: %v", err)
	}
}

// The source's writer leaves this store's rows: what a merged history's signer is to the destination.
func evsMovedTestUnadmit(world *evsTestWorld) {
	world.config.stateLock.Lock()
	delete(world.config.identityKeys, world.signer.sidecarId)
	world.config.stateLock.Unlock()
}

// A writer the destination admits, which signs the world's pushes from here on.
func evsMovedTestDestinationWriter(world *evsTestWorld) *evsTestSigner {
	writer := newEvsTestSigner("destination writer")
	world.config.stateLock.Lock()
	world.config.identityKeys[writer.sidecarId] = writer.publicKey()
	world.config.writers = append(world.config.writers, writer.sidecarId)
	world.config.readers = append(world.config.readers, writer.sidecarId)
	world.config.stateLock.Unlock()
	world.signer = writer
	return writer
}

// The world's head signed as the ref's EvsMoved by a repo admin, and taken by reader.
func evsMovedTestAccept(t *testing.T, world *evsTestWorld, admin *evsTestSigner, reader *evsTestClient, version uint64) *EvsMovedBoundary {
	t.Helper()
	signed, err := SignEvsMoved(admin.sign, evsMovedTestArgs(world, version, world.commits[version-1].chain))
	if err != nil {
		t.Fatal(err)
	}
	boundary, err := reader.client.verifier.AcceptMoved(signed, world.repoId, world.refId)
	if err != nil {
		t.Fatal(err)
	}
	return boundary
}

// The moved history was pinned in a log longer than this store's: the first push here pins far below it, and the walk
// across the boundary compares no auth pin, where the same fall inside one log breaks the walk.
func TestEvsMovedSeamComparesNoAuthPins(t *testing.T) {
	world := newEvsTestWorld(t)
	world.authVersion = 9
	world.push(&evsTestChange{path: "a.txt", content: []byte("1")})
	world.push(&evsTestChange{path: "a.txt", content: []byte("2")})
	admin := evsMovedTestAdmin(world)
	evsMovedTestUnadmit(world)
	evsMovedTestDestinationWriter(world)
	world.authVersion = 2
	world.push(&evsTestChange{path: "a.txt", content: []byte("3")})

	unvouched := world.reader(t, evsTestId("reader with no EvsMoved"))
	if _, _, err := evsTestRead(t, unvouched, world, "a.txt"); !errors.Is(err, ErrEvsStatementRefused) {
		t.Fatalf("a merged history with no EvsMoved: %v", err)
	}
	reader := world.reader(t, evsTestId("reader"))
	evsMovedTestAccept(t, world, admin, reader, 2)
	content, info, err := evsTestRead(t, reader, world, "a.txt")
	if err != nil {
		t.Fatalf("the walk across the boundary: %v", err)
	}
	if string(content) != "3" || info.CommitVersion != 3 {
		t.Errorf("read %q at %d", content, info.CommitVersion)
	}
	evsTestRequireNoAlarm(t, "across the boundary", reader)

	// `ur evs log` marks the boundary above the first version taken from the source store
	repo := reader.client.Repo(world.repoId)
	history, err := repo.History(context.Background(), &EvsReadArgs{Path: "a.txt"})
	if err != nil || len(history.Versions) != 3 {
		t.Fatalf("the history across the boundary: %+v %v", history, err)
	}
	if boundary, below := repo.EvsHistoryMovedBelow(history); boundary == nil || boundary.Version != 2 || below != 2 {
		t.Errorf("%d versions at or below the boundary %+v", below, boundary)
	}
	// naming the source store as its directory is named, by its Genesis's first 8 bytes
	source := evsMovedTestArgs(world, 2, [sha256.Size]byte{}).SourceGenesisSha256
	lines := repo.EvsHistoryMarkMoved(history, []string{"3", "2", "1"})
	if len(lines) != 4 || lines[0] != "3" || !strings.HasPrefix(lines[1], fmt.Sprintf("moved from store %x at ref version 2 by migration ", source[:8])) || lines[2] != "2" || lines[3] != "1" {
		t.Errorf("the marked log: %q", lines)
	}
	if lines := unvouched.client.Repo(world.repoId).EvsHistoryMarkMoved(history, []string{"3", "2", "1"}); len(lines) != 3 {
		t.Errorf("a ref no merge moved is marked: %q", lines)
	}
	evsTestRequireNoAlarm(t, "the history across the boundary", reader)

	// the same fall with the boundary below both pushes is one log's, and breaks the walk
	fallen := world.reader(t, evsTestId("reader of a fall"))
	evsMovedTestAccept(t, world, admin, fallen, 1)
	world.config.stateLock.Lock()
	world.config.identityKeys[evsTestId("sidecar world writer")] = newEvsTestSigner("world writer").publicKey()
	world.config.stateLock.Unlock()
	if _, _, err := evsTestRead(t, fallen, world, "a.txt"); !errors.Is(err, ErrEvsChainBroken) {
		t.Fatalf("an auth pin that fell above the boundary: %v", err)
	}
}

// A merged history's pins lie in the source store's log, off this store's chain: a file written there reads, though
// format 2's rules ask for the repo's lock at the pin, its names list, and its committer's and import's keys are this
// log's where it gives them and vouched for where it gives none. A push above the boundary is judged at its pin.
func TestEvsMovedHistoryPinnedInTheSourceLogReads(t *testing.T) {
	for _, admitted := range []bool{false, true} {
		world := newEvsTestWorld(t)
		world.format2Reader = true
		world.authVersion = 9
		world.push(&evsTestChange{path: "a.txt", content: []byte("1")})
		world.push(&evsTestChange{path: "b.txt", content: []byte("2")})
		admin, source := evsMovedTestAdmin(world), world.signer
		if !admitted {
			evsMovedTestUnadmit(world)
		}
		world.config.stateLock.Lock()
		world.config.offChainFrom = 9
		world.config.stateLock.Unlock()
		unvouched := world.reader(t, evsTestId("reader with no EvsMoved"))
		if _, _, err := evsTestRead(t, unvouched, world, "a.txt"); !errors.Is(err, ErrConfigPinOffChain) {
			t.Fatalf("a history pinned in another log with no EvsMoved: %v", err)
		}
		reader := world.reader(t, evsTestId("reader"))
		evsMovedTestAccept(t, world, admin, reader, 2)
		for path, want := range map[string]string{"a.txt": "1", "b.txt": "2"} {
			if content, _, err := evsTestRead(t, reader, world, path); err != nil || string(content) != want {
				t.Fatalf("%s of the source's log, its signer admitted here %t: %q %v", path, admitted, content, err)
			}
		}
		evsTestRequireNoAlarm(t, "a history pinned in the source's log", reader)

		// what a git replay asks of a statement's signer
		verifier := reader.client.verifier
		statement, err := verifier.verifyWalked(t.Context(), world.commits[0].parsed.Bytes, world.repoId, world.refId, 1, reader.client.MovedBoundary(world.repoId, world.refId))
		if err != nil {
			t.Fatal(err)
		}
		key, judged, err := verifier.signerIdentityKey(statement)
		if err != nil || judged != admitted || (admitted && !bytes.Equal(key, source.publicKey())) {
			t.Errorf("the committer's key of the source's log, admitted here %t: %x %t %v", admitted, key, judged, err)
		}
		if err := evsDropSignedBy(verifier, statement, world.repoId, false); err != nil {
			t.Errorf("a DROP of the source's log: %v", err)
		}
		importBody, err := proto.Marshal(&protocol.EvsImport{RepoId: world.repoId.Bytes(), RefId: world.refId.Bytes()})
		if err != nil {
			t.Fatal(err)
		}
		signedImport, err := source.sign(evsImportPurpose, bridge.SignedType_SIGNED_EVS_IMPORT, importBody, nil)
		if err != nil {
			t.Fatal(err)
		}
		signedImportBytes, err := proto.Marshal(signedImport)
		if err != nil {
			t.Fatal(err)
		}
		if evsImport, err := verifier.verifyImport(signedImportBytes, world.repoId, statement); err != nil || !bytes.Equal(evsImport.GetRepoId(), world.repoId.Bytes()) {
			t.Errorf("a push's import of the source's log, its signer admitted here %t: %v, %v", admitted, evsImport, err)
		}

		// above the boundary a pin off this chain is a fork
		evsMovedTestDestinationWriter(world)
		world.push(&evsTestChange{path: "c.txt", content: []byte("3")})
		if _, _, err := evsTestRead(t, reader, world, "c.txt"); !errors.Is(err, ErrConfigPinOffChain) {
			t.Errorf("a push above the boundary pinned in another log: %v", err)
		}
	}
}

// A run of a merged ref's log is proven in one fold, and a statement put at another version of it refuses the run.
func TestEvsMovedRunIsVouchedInOneFold(t *testing.T) {
	world := newEvsTestWorld(t)
	evsTestPushOthers(world, "f", 70)
	head, _ := world.head()
	admin := evsMovedTestAdmin(world)
	reader := world.reader(t, evsTestId("reader"))
	reader.client.settings.MovedFoldPageCount = 16
	boundary := evsMovedTestAccept(t, world, admin, reader, head)
	verifier := reader.client.verifier
	if err := verifier.vouchMovedStatement(t.Context(), boundary, 1, world.commits[0].parsed.Sha256); err != nil {
		t.Fatal(err)
	}
	run := map[uint64][sha256.Size]byte{}
	for version := uint64(20); version <= 40; version++ {
		run[version] = world.commits[version-1].parsed.Sha256
	}
	pages := world.logPageCount
	if err := verifier.vouchMovedStatements(t.Context(), boundary, run); err != nil {
		t.Fatalf("a run of the history: %v", err)
	}
	if read := world.logPageCount - pages; read != 2 {
		t.Errorf("a run over two strides read %d pages", read)
	}
	run[30] = world.commits[30].parsed.Sha256
	if err := verifier.vouchMovedStatements(t.Context(), boundary, run); !errors.Is(err, ErrEvsStatementRefused) {
		t.Errorf("a run with another version's statement: %v", err)
	}
	if err := verifier.vouchMovedStatements(t.Context(), boundary, nil); err != nil {
		t.Errorf("no statement at all: %v", err)
	}
}

// A version below the walk, written in the source by a signer this store does not admit: its statement comes alone,
// with no chain around it, and is taken only once the ref's log, folded to the EvsMoved's C_v, holds its bytes there.
func TestEvsMovedStatementBelowTheWalkIsVouchedByTheLog(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("1")})
	world.push(&evsTestChange{path: "b.txt", content: []byte("2")})
	evsTestPushOthers(world, "f", 70)
	head, _ := world.head()
	admin := evsMovedTestAdmin(world)
	evsMovedTestUnadmit(world)

	reader := world.reader(t, evsTestId("reader"))
	boundary := evsMovedTestAccept(t, world, admin, reader, head)
	if content, _, err := evsTestRead(t, reader, world, "b.txt"); err != nil || string(content) != "2" {
		t.Fatalf("b.txt through the walk: %q %v", content, err)
	}
	if pin, ok, _ := reader.client.pins.Pin(world.repoId, world.refId); !ok || pin.Version != head {
		t.Fatalf("pin %+v, not the head %d", pin, head)
	}
	pages := world.logPageCount
	content, info, err := evsTestRead(t, reader, world, "a.txt")
	if err != nil || string(content) != "1" || info.CommitVersion != 1 {
		t.Fatalf("a.txt below the walk: %q %v", content, err)
	}
	if world.logPageCount == pages {
		t.Error("a statement by a signer this store does not admit was taken with no proof read")
	}
	evsTestRequireNoAlarm(t, "below the walk", reader)

	// the proof itself: a statement's own hash at its own version, and nothing else
	ctx := context.Background()
	verifier := reader.client.verifier
	for _, version := range []uint64{1, 64, 65, head} {
		if err := verifier.vouchMovedStatement(ctx, boundary, version, world.commits[version-1].parsed.Sha256); err != nil {
			t.Errorf("the history's statement at %d: %v", version, err)
		}
		if err := verifier.vouchMovedChain(ctx, boundary, version, world.commits[version-1].chain); err != nil {
			t.Errorf("the history's chain at %d: %v", version, err)
		}
	}
	if err := verifier.vouchMovedStatement(ctx, boundary, 2, world.commits[0].parsed.Sha256); !errors.Is(err, ErrEvsStatementRefused) {
		t.Errorf("a statement vouched at another version: %v", err)
	}
	if err := verifier.vouchMovedStatement(ctx, boundary, head+1, world.commits[0].parsed.Sha256); !errors.Is(err, ErrEvsStatementRefused) {
		t.Errorf("a statement vouched above the boundary: %v", err)
	}
	if err := verifier.vouchMovedChain(ctx, boundary, 10, world.commits[10].chain); !errors.Is(err, ErrEvsChainBroken) {
		t.Errorf("a walk's end the history does not hold: %v", err)
	}

	// the proof's bounds are settings: a page of five and four chains fold the same history, the chains further
	// apart, and a setting that is not positive reads a version a page and keeps the two ends alone
	for _, bounds := range []struct {
		name       string
		pageCount  int
		chainCount int
		stride     uint64
		kept       int
	}{
		{name: "reader of small pages", pageCount: 5, chainCount: 4, stride: 18, kept: 5},
		{name: "reader of no bounds", pageCount: 0, chainCount: 0, stride: head, kept: 2},
	} {
		bounded := world.reader(t, evsTestId(bounds.name))
		bounded.client.settings.MovedFoldPageCount, bounded.client.settings.MovedVouchChainCount = bounds.pageCount, bounds.chainCount
		kept := evsMovedTestAccept(t, world, admin, bounded, head)
		for _, version := range []uint64{1, 18, 19, head} {
			if err := bounded.client.verifier.vouchMovedStatement(ctx, kept, version, world.commits[version-1].parsed.Sha256); err != nil {
				t.Errorf("%s: the history's statement at %d: %v", bounds.name, version, err)
			}
		}
		if err := bounded.client.verifier.vouchMovedStatement(ctx, kept, 19, world.commits[17].parsed.Sha256); !errors.Is(err, ErrEvsStatementRefused) {
			t.Errorf("%s: a statement vouched at another version: %v", bounds.name, err)
		}
		stride, chains, err := bounded.client.verifier.movedChains(ctx, kept)
		if err != nil || stride != bounds.stride || len(chains) != bounds.kept || chains[head] != world.commits[head-1].chain {
			t.Errorf("%s: the proof keeps %d chains %d apart: %v", bounds.name, len(chains), stride, err)
		}
	}

	// a store that cannot show the history's log proves nothing: the statement alone is refused
	other := world.reader(t, evsTestId("another reader"))
	evsMovedTestAccept(t, world, admin, other, head)
	if _, _, err := evsTestRead(t, other, world, "b.txt"); err != nil {
		t.Fatal(err)
	}
	world.stateLock.Lock()
	world.omitVersion = 3
	world.stateLock.Unlock()
	if _, _, err := evsTestRead(t, other, world, "a.txt"); !errors.Is(err, ErrEvsChainBroken) {
		t.Fatalf("a statement alone with no log to vouch for it: %v", err)
	}
}

// Past the catch-up budget the head is evs's word and the window's statements are checked alone: those at or below
// the boundary by a signer this store does not admit are vouched by the log, and a boundary the log does not reach
// takes none of them.
func TestEvsMovedGapWindowIsVouchedByTheLog(t *testing.T) {
	world := newEvsTestWorld(t)
	world.window = 4
	world.push(&evsTestChange{path: "x.txt", content: []byte("first")})
	// the reader pins the ref in the source's day, so its next read asks from that pin
	reader := world.reader(t, evsTestId("reader"))
	if content, _, err := evsTestRead(t, reader, world, "x.txt"); err != nil || string(content) != "first" {
		t.Fatalf("x.txt at 1: %q %v", content, err)
	}
	evsTestPushOthers(world, "f", 40)
	head, _ := world.head()
	admin := evsMovedTestAdmin(world)
	evsMovedTestUnadmit(world)

	reader.client.settings.CatchUpByteCount = 2 * 1024
	evsMovedTestAccept(t, world, admin, reader, head)
	if content, _, err := evsTestRead(t, reader, world, "f39"); err != nil || string(content) != "f" {
		t.Fatalf("the window's newest path past the gap: %q %v", content, err)
	}
	if len(reader.eventsOf(SidecarEventEvsGap)) != 1 {
		t.Fatalf("gap events %v: no gap", reader.eventsOf(SidecarEventEvsGap))
	}
	evsTestRequireNoAlarm(t, "past the gap", reader)

	// an EvsMoved whose chain is not this history's: nothing below it is anyone's
	forged := world.reader(t, evsTestId("reader of a forged boundary"))
	forged.client.settings.CatchUpByteCount = 2 * 1024
	signed, err := SignEvsMoved(admin.sign, evsMovedTestArgs(world, head+1, sha256.Sum256([]byte("another history"))))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := forged.client.verifier.AcceptMoved(signed, world.repoId, world.refId); err != nil {
		t.Fatal(err)
	}
	if _, _, err := evsTestRead(t, forged, world, "f39"); !errors.Is(err, ErrEvsChainBroken) {
		t.Fatalf("a gap's window under a boundary the log does not reach: %v", err)
	}
}

// A moved statement's payload is held to the refs table's rules no right excuses, never to a state at its pin, which
// lies in the source store's log; with no boundary the same pin refuses it.
func TestEvsMovedPayloadIsHeldToTheUnjudgedRules(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("1")})
	world.push(&evsTestChange{path: "a.txt", content: []byte("2")})
	admin := evsMovedTestAdmin(world)
	reader := world.reader(t, evsTestId("reader"))
	statement := world.commits[0].parsed
	// this store's log does not place the source's pin
	world.config.stateLock.Lock()
	world.config.atErr = ErrGkmAuthOffChain
	world.config.stateLock.Unlock()
	if err := reader.client.verifier.VerifyPayloadRefRules(statement, world.repoId, world.refId, statement.Changes, nil); !errors.Is(err, ErrEvsStatementRefused) {
		t.Fatalf("a payload pinned off this log with no boundary: %v", err)
	}
	evsMovedTestAccept(t, world, admin, reader, 2)
	verified, err := reader.client.verifier.verifyAlone(t.Context(), statement.Bytes, world.repoId, world.refId, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.client.verifier.VerifyPayloadRefRules(verified, world.repoId, world.refId, verified.Changes, nil); err != nil {
		t.Fatalf("a moved statement's payload: %v", err)
	}
}

// What a second device brought in stays readable for a reader of format 2, though its pins lie in the log that the device
// left: the versions' rules are held to the repo as it is now, and a statement above the boundary is judged at its pin still.
func TestEvsMovedVersionsReadWithTheirPinsInTheLeftLog(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("1")})
	world.push(&evsTestChange{path: "a.txt", content: []byte("2")})
	admin := evsMovedTestAdmin(world)
	offChain := func() {
		world.config.stateLock.Lock()
		defer world.config.stateLock.Unlock()
		world.config.atErr = ErrGkmAuthOffChain
	}
	reader := evsTestFormat2Reader(t, world)
	evsMovedTestAccept(t, world, admin, reader, 2)
	offChain()
	if content, _, err := evsTestRead(t, reader, world, "a.txt"); err != nil || string(content) != "2" {
		t.Fatalf("a file that was brought in: %q %v", content, err)
	}
	evsTestRequireNoAlarm(t, "what was brought in", reader)

	above := newEvsTestWorld(t)
	above.push(&evsTestChange{path: "a.txt", content: []byte("1")})
	above.push(&evsTestChange{path: "a.txt", content: []byte("2")})
	admin = evsMovedTestAdmin(above)
	reader = evsTestFormat2Reader(t, above)
	evsMovedTestAccept(t, above, admin, reader, 1)
	world = above
	offChain()
	if _, _, err := evsTestRead(t, reader, above, "a.txt"); !errors.Is(err, ErrEvsStatementRefused) {
		t.Fatalf("a push above the boundary with a pin off this log: %v", err)
	}
}

// The commits that a merged git ref carries are checked with the key that this store's log admits their pusher with, and a
// DROP in its history is taken as it was there, but proves no deletion here.
func TestEvsMovedSignersAreHeldToThisLogsKeys(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("1")})
	admin := evsMovedTestAdmin(world)
	reader := world.reader(t, evsTestId("reader"))
	verifier := reader.client.verifier
	plain := world.commits[0].parsed
	evsMovedTestAccept(t, world, admin, reader, 1)
	moved, err := verifier.verifyAlone(t.Context(), plain.Bytes, world.repoId, world.refId, 1)
	if err != nil {
		t.Fatal(err)
	}
	world.config.stateLock.Lock()
	world.config.atErr = ErrGkmAuthOffChain
	world.config.stateLock.Unlock()
	if key, judged, err := verifier.signerIdentityKey(moved); err != nil || !judged || !bytes.Equal(key, world.signer.publicKey()) {
		t.Fatalf("a merged push's key: %x %v", key, err)
	}
	if _, _, err := verifier.signerIdentityKey(plain); !errors.Is(err, ErrEvsStatementRefused) {
		t.Fatalf("a push that no merge brought: %v", err)
	}
	if err := evsDropSignedBy(verifier, moved, world.repoId, false); err != nil {
		t.Fatalf("a merged statement's drop: %v", err)
	}
	if err := evsDropSignerProved(verifier, moved, world.repoId); !errors.Is(err, ErrEvsDropUnproved) {
		t.Fatalf("a merged drop deletes here: %v", err)
	}
	if err := evsDropSignedBy(verifier, plain, world.repoId, false); !errors.Is(err, ErrEvsStatementRefused) {
		t.Fatalf("a drop that no merge brought: %v", err)
	}
	evsMovedTestUnadmit(world)
	if key, judged, err := verifier.signerIdentityKey(moved); err != nil || judged || len(key) != 0 {
		t.Fatalf("a pusher that this log never admitted, whom the merge vouches for: %x %t %v", key, judged, err)
	}
}

// The destination's migrate route as a merge's cut-over meets it: each call's Signed EvsMoved kept by ref, a call that
// carries anything else or none refused, one ref refused outright and one answered at another head.
type evsMovedTestDestination struct {
	repoId Id

	stateLock sync.Mutex
	// what each call carried, in order, and the calls a refusal answered
	moved         []*EvsMovedBoundary
	refusedRefId  Id
	otherHeadRef  Id
	refusedCount  int
	unshapedCount int
}

func (self *evsMovedTestDestination) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	refuse := func() {
		body, _ := proto.Marshal(&protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_INVALID})
		writer.WriteHeader(http.StatusBadRequest)
		writer.Write(body)
	}
	body, err := io.ReadAll(request.Body)
	migrate := &protocol.EvsMigrateRequest{}
	if err != nil || request.Method != http.MethodPost || request.URL.Path != "/evs/v1/repos/"+evsUrlId(self.repoId)+"/migrate" ||
		proto.Unmarshal(body, migrate) != nil || len(migrate.GetMoved()) == 0 || len(migrate.GetStatement()) != 0 ||
		len(migrate.GetPayload()) != 0 || len(migrate.GetSlot()) != 0 {
		self.unshapedCount += 1
		refuse()
		return
	}
	_, boundary, err := parseEvsMoved(migrate.GetMoved())
	if err != nil || boundary.RepoId != self.repoId {
		self.unshapedCount += 1
		refuse()
		return
	}
	if boundary.RefId == self.refusedRefId {
		self.refusedCount += 1
		refuse()
		return
	}
	self.moved = append(self.moved, boundary)
	version := boundary.Version
	if boundary.RefId == self.otherHeadRef {
		version += 1
	}
	reply, _ := proto.Marshal(&protocol.EvsPushReply{Version: version})
	writer.Write(reply)
}

// At the cut-over the driver signs one EvsMoved per ref over the head its mirror holds, the erasure ref's first, and
// sends each alone through the destination's migrate route; what the destination refuses is that ref's, the others
// still filed; and a reader of the destination takes a filed one as its ref's boundary.
func TestEvsMovedFiledPerRefAtTheCutOver(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("1")})
	world.push(&evsTestChange{path: "a.txt", content: []byte("2")})
	admin := evsMovedTestAdmin(world)
	genesis := sha256.Sum256([]byte("the source store's Genesis"))
	migrationId := evsTestId("migration")
	erasureRefId, otherRefId, emptyRefId := EvsErasureRefId(world.repoId), evsTestId("another ref"), evsTestId("a ref with no version")

	destination := &evsMovedTestDestination{repoId: world.repoId}
	driver := newEvsTestClient(t, destination, newEvsTestStore(t))
	driver.client.args.Config = func() GkmAuthView { return world.config }
	repo := driver.client.Repo(world.repoId)
	args := &EvsMovedFileArgs{MigrationId: migrationId, SourceGenesisSha256: genesis[:]}
	ctx := context.Background()

	// the mirror as the copy's final round left it: the world's ref at its head, the erasure ref, and another
	mirror, err := driver.client.Mirror(world.repoId)
	if err != nil {
		t.Fatal(err)
	}
	heads := map[Id]*EvsMirrorRef{
		world.refId:  {RefId: world.refId, Version: 2, Chain: world.commits[1].chain},
		erasureRefId: {RefId: erasureRefId, Version: 1, Chain: sha256.Sum256([]byte("the erasure ref's head"))},
		otherRefId:   {RefId: otherRefId, Version: 7, Chain: sha256.Sum256([]byte("another ref's head"))},
		emptyRefId:   {RefId: emptyRefId},
	}
	for _, head := range heads {
		head.MirroredAt = time.UnixMilli(1)
		if err := mirror.RaiseRef(head); err != nil {
			t.Fatal(err)
		}
	}

	// no signer, no migration, no Genesis: nothing is sent
	if _, err := repo.FileMoved(ctx, args); err == nil {
		t.Fatal("an EvsMoved filed with no signer")
	}
	driver.client.args.Sign = admin.sign
	if _, err := repo.FileMoved(ctx, &EvsMovedFileArgs{SourceGenesisSha256: genesis[:]}); !errors.Is(err, ErrEvsStatementRefused) {
		t.Errorf("an EvsMoved with no migration: %v", err)
	}
	if _, err := repo.FileMoved(ctx, &EvsMovedFileArgs{MigrationId: migrationId}); !errors.Is(err, ErrEvsStatementRefused) {
		t.Errorf("an EvsMoved with no source Genesis: %v", err)
	}
	if _, err := driver.client.Repo(evsTestId("another repo")).FileMoved(ctx, &EvsMovedFileArgs{MigrationId: migrationId, SourceGenesisSha256: genesis[:], Mirror: mirror}); !errors.Is(err, ErrEvsStatementRefused) {
		t.Errorf("an EvsMoved over another repo's mirror: %v", err)
	}
	if len(destination.moved) != 0 || destination.unshapedCount != 0 {
		t.Fatalf("%d calls reached the destination before anything was signed", len(destination.moved)+destination.unshapedCount)
	}

	filed, err := repo.FileMoved(ctx, args)
	if err != nil {
		t.Fatal(err)
	}
	if len(filed) != 3 || filed[0].RefId != erasureRefId || !EvsMovedAllFiled(filed) || destination.unshapedCount != 0 {
		t.Fatalf("filed %d refs, %d calls out of shape", len(filed), destination.unshapedCount)
	}
	for i, entry := range filed {
		head := heads[entry.RefId]
		if head == nil || entry.Version != head.Version || entry.Chain != head.Chain || entry.Refused != nil {
			t.Fatalf("ref %s filed at %d: %v", entry.RefId, entry.Version, entry.Refused)
		}
		// what the destination took is what a repo admin signed, for this ref and head and this migration
		boundary, err := VerifyEvsMoved(world.config, entry.Signed, world.repoId, entry.RefId)
		if err != nil {
			t.Fatalf("the filed EvsMoved of ref %s: %v", entry.RefId, err)
		}
		taken := destination.moved[i]
		if boundary.Version != head.Version || boundary.Chain != head.Chain || boundary.MigrationId != migrationId ||
			!bytes.Equal(boundary.SourceGenesisSha256, genesis[:]) || boundary.SignerId != admin.sidecarId ||
			!proto.Equal(boundary.Auth, world.config.Pin()) ||
			taken.RefId != entry.RefId || !bytes.Equal(taken.Signed, entry.Signed) {
			t.Fatalf("the filed EvsMoved of ref %s names %+v", entry.RefId, boundary)
		}
	}

	// a reader of the destination takes the filed one as its ref's boundary and reads the moved history under it
	evsMovedTestUnadmit(world)
	reader := world.reader(t, evsTestId("reader"))
	for _, entry := range filed {
		if entry.RefId != world.refId {
			continue
		}
		if _, err := reader.client.verifier.AcceptMoved(entry.Signed, world.repoId, world.refId); err != nil {
			t.Fatal(err)
		}
	}
	if content, _, err := evsTestRead(t, reader, world, "a.txt"); err != nil || string(content) != "2" {
		t.Fatalf("the moved history under the filed EvsMoved: %q %v", content, err)
	}

	// a ref the destination refuses is that ref's alone, and one it answers at another head is refused here
	destination.stateLock.Lock()
	destination.refusedRefId, destination.otherHeadRef, destination.moved = otherRefId, world.refId, nil
	destination.stateLock.Unlock()
	filed, err = repo.FileMoved(ctx, args)
	if err != nil {
		t.Fatal(err)
	}
	if len(filed) != 3 || EvsMovedAllFiled(filed) || destination.refusedCount != 1 {
		t.Fatalf("filed %d refs against a destination that refuses one: %d refusals", len(filed), destination.refusedCount)
	}
	for _, entry := range filed {
		switch entry.RefId {
		case otherRefId:
			if !IsEvsRefusal(entry.Refused, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID) {
				t.Errorf("the refused ref: %v", entry.Refused)
			}
		case world.refId:
			if !errors.Is(entry.Refused, ErrEvsMovedHead) {
				t.Errorf("a ref answered at another head: %v", entry.Refused)
			}
		default:
			if entry.Refused != nil {
				t.Errorf("ref %s beside a refused one: %v", entry.RefId, entry.Refused)
			}
		}
	}

	// a cancelled run sends nothing more
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if filed, err := repo.FileMoved(cancelled, args); !errors.Is(err, context.Canceled) || len(filed) != 0 {
		t.Errorf("a cancelled filing: %d refs, %v", len(filed), err)
	}
}

// The destination's evs as a merged ref's reader meets it: the world's own replies, with the Signed EvsMoved it keeps
// at reseed/<repo>/<ref> in the reseed frame after every head of that ref (§11.13.1's boundary row).
type evsMovedTestServing struct {
	world *evsTestWorld

	stateLock sync.Mutex
	moved     []byte
}

// Serves moved with every head of the world's ref from now on.
func (self *evsMovedTestServing) serve(moved []byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.moved = moved
}

func (self *evsMovedTestServing) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	self.stateLock.Lock()
	moved := self.moved
	self.stateLock.Unlock()
	if moved == nil || request.Method != http.MethodPost || !strings.HasSuffix(request.URL.Path, "/read") {
		self.world.ServeHTTP(writer, request)
		return
	}
	body, _ := io.ReadAll(request.Body)
	request.Body = io.NopCloser(bytes.NewReader(body))
	read := &protocol.EvsReadRequest{}
	if err := proto.Unmarshal(body, read); err != nil || !bytes.Equal(read.GetRefId(), self.world.refId.Bytes()) {
		self.world.ServeHTTP(writer, request)
		return
	}
	recorder := httptest.NewRecorder()
	self.world.ServeHTTP(recorder, request)
	writer.WriteHeader(recorder.Code)
	if recorder.Code != http.StatusOK {
		writer.Write(recorder.Body.Bytes())
		return
	}
	frames := NewEvsReadFrames(recorder.Body)
	for {
		frame, err := frames.Next()
		if err == io.EOF {
			return
		}
		if err != nil {
			self.world.t.Error(err)
			return
		}
		sent := []*protocol.EvsReadFrame{frame}
		if frame.GetEnd() {
			sent = []*protocol.EvsReadFrame{evsTestReseedFrame(self.world.refId, moved), frame}
		}
		for _, frame := range sent {
			encoded, err := EncodeEvsReadFrame(frame)
			if err != nil {
				self.world.t.Error(err)
				return
			}
			writer.Write(encoded)
		}
	}
}

// evs serves a merged ref's EvsMoved with every head, and a reader that never met the ref keeps it from its first
// read of a head, before anything walks: the merged history then reads by a path, by a listing and by a history, each
// on a reader that begins there. With none served, and with one a non-admin signed, which is dropped, the history
// refuses.
func TestEvsMovedServedWithTheHeadIsKeptBeforeTheWalk(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "", children: []string{"a.txt", "d"}}, &evsTestChange{path: "a.txt", content: []byte("1")},
		&evsTestChange{path: "d", children: []string{"b.txt"}}, &evsTestChange{path: "d/b.txt", content: []byte("2")})
	world.push(&evsTestChange{path: "a.txt", content: []byte("3")})
	head, chain := world.head()
	admin := evsMovedTestAdmin(world)
	stranger := newEvsTestSigner("not an admin")
	evsMovedTestUnadmit(world)
	site := &evsMovedTestServing{world: world}
	ctx := context.Background()
	reader := func(label string) *evsTestClient {
		return evsTestReaderThrough(t, world, site, newEvsTestStore(t), world.gkm, evsTestId(label))
	}

	if _, _, err := evsTestRead(t, reader("reader with none served"), world, "a.txt"); !errors.Is(err, ErrEvsStatementRefused) {
		t.Fatalf("a merged history with no EvsMoved served: %v", err)
	}
	byStranger, err := SignEvsMoved(stranger.sign, evsMovedTestArgs(world, head, chain))
	if err != nil {
		t.Fatal(err)
	}
	site.serve(byStranger)
	refused := reader("reader of a stranger's")
	if _, _, err := evsTestRead(t, refused, world, "a.txt"); !errors.Is(err, ErrEvsStatementRefused) {
		t.Fatalf("a merged history under an EvsMoved no admin signed: %v", err)
	}
	if refused.client.MovedBoundary(world.repoId, world.refId) != nil {
		t.Fatal("an EvsMoved no admin signed was kept")
	}

	signed, err := SignEvsMoved(admin.sign, evsMovedTestArgs(world, head, chain))
	if err != nil {
		t.Fatal(err)
	}
	site.serve(signed)
	kept := func(label string, reader *evsTestClient) {
		t.Helper()
		boundary := reader.client.MovedBoundary(world.repoId, world.refId)
		if boundary == nil || boundary.Version != head || boundary.Chain != chain || boundary.SignerId != admin.sidecarId {
			t.Errorf("%s: the boundary kept is %+v", label, boundary)
		}
		evsTestRequireNoAlarm(t, label, reader)
	}
	byPath := reader("reader by a path")
	for range 2 {
		// the second read meets the same bytes again and keeps the one boundary
		if content, _, err := evsTestRead(t, byPath, world, "a.txt"); err != nil || string(content) != "3" {
			t.Fatalf("a path of the merged history under the served EvsMoved: %q %v", content, err)
		}
	}
	kept("by a path", byPath)
	byListing := reader("reader by a listing")
	if listing, err := byListing.client.Repo(world.repoId).List(ctx, &EvsReadArgs{Path: "d"}); err != nil || len(listing.Entries) != 1 {
		t.Fatalf("a listing of the merged history under the served EvsMoved: %+v %v", listing, err)
	}
	kept("by a listing", byListing)
	byHistory := reader("reader by a history")
	repo := byHistory.client.Repo(world.repoId)
	history, err := repo.History(ctx, &EvsReadArgs{Path: "a.txt"})
	if err != nil || len(history.Versions) != 2 {
		t.Fatalf("a history of the merged ref under the served EvsMoved: %+v %v", history, err)
	}
	if boundary, below := repo.EvsHistoryMovedBelow(history); boundary == nil || below != 2 {
		t.Errorf("%d versions at or below the boundary %+v", below, boundary)
	}
	kept("by a history", byHistory)
}

// evs's page of a ref's log: 1,000 statements from the version asked (§11.9's log row; evsservice's serveLog).
const evsMovedTestLogPageCount = 1000

// A moved ref's log too long to hold, served as evs serves it, each statement made from its version alone: nothing of
// the history is kept anywhere, so what a fold of it holds is the fold's own.
type evsMovedTestLongLog struct {
	repoId       Id
	refId        Id
	versionCount uint64
	// one of a world's pushes, which every version's statement is but for its push id; the signature is the world's
	// writer's over that one push, which a fold never checks
	signed *bridge.Signed
	push   *protocol.EvsPush
	// A synthetic statement body for testing the page reader at the larger signature size.
	wireStatement []byte

	stateLock sync.Mutex
	// the log calls answered, and the statements they carried
	callCount      int
	statementCount int
}

func newEvsMovedTestLongLog(t *testing.T, versionCount uint64) *evsMovedTestLongLog {
	t.Helper()
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("1")})
	first := world.commits[0].parsed
	log := &evsMovedTestLongLog{repoId: world.repoId, refId: world.refId, versionCount: versionCount, signed: first.Signed, push: first.Push}
	if _, err := ParseEvsStatement(log.statement(versionCount)); err != nil {
		t.Fatalf("the long log's statements do not parse: %v", err)
	}
	return log
}

// The push id of the statement at version.
func (self *evsMovedTestLongLog) pushId(version uint64) Id {
	pushId := Id{0: 0x70}
	binary.BigEndian.PutUint64(pushId[8:], version)
	return pushId
}

// The statement at version, the same bytes at every call.
func (self *evsMovedTestLongLog) statement(version uint64) []byte {
	if self.wireStatement != nil {
		return self.wireStatement
	}
	push := proto.Clone(self.push).(*protocol.EvsPush)
	push.PushId = self.pushId(version).Bytes()
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(push)
	if err != nil {
		panic(err)
	}
	signed := proto.Clone(self.signed).(*bridge.Signed)
	signed.Body = body
	statementBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		panic(err)
	}
	return statementBytes
}

// C at version, folded from C_0 with nothing kept.
func (self *evsMovedTestLongLog) chainAt(version uint64) [sha256.Size]byte {
	chain := EvsChainStart(self.repoId, self.refId)
	for at := uint64(1); at <= version; at += 1 {
		chain = EvsChainNext(chain, self.pushId(at), sha256.Sum256(self.statement(at)))
	}
	return chain
}

func (self *evsMovedTestLongLog) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	query := request.URL.Query()
	since, err := strconv.ParseUint(query.Get("since"), 10, 64)
	if err != nil || since == 0 || request.Method != http.MethodGet || !strings.HasSuffix(request.URL.Path, "/log") {
		writer.WriteHeader(http.StatusNotFound)
		return
	}
	limit := uint64(evsMovedTestLogPageCount)
	if query.Has("limit") {
		requested, err := strconv.ParseUint(query.Get("limit"), 10, 64)
		if err != nil || requested == 0 {
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		limit = min(limit, requested)
	}
	reply := &protocol.EvsLogReply{}
	for version := since; version <= self.versionCount && version < since+limit; version += 1 {
		reply.Statements = append(reply.Statements, &protocol.EvsReadStatement{Version: version, Statement: self.statement(version)})
	}
	if since+limit <= self.versionCount {
		reply.NextVersion = since + limit
	}
	self.stateLock.Lock()
	self.callCount += 1
	self.statementCount += len(reply.Statements)
	self.stateLock.Unlock()
	body, _ := proto.Marshal(reply)
	writer.Write(body)
}

// The log calls answered so far, and the statements they carried.
func (self *evsMovedTestLongLog) served() (callCount int, statementCount int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.callCount, self.statementCount
}

// A reader of the log's store that keeps the ref's boundary at the log's head, as a verified EvsMoved leaves it.
func (self *evsMovedTestLongLog) reader(t *testing.T) (*evsTestClient, *EvsMovedBoundary) {
	t.Helper()
	reader := newEvsTestClient(t, self, newEvsTestStore(t))
	boundary, err := reader.client.verifier.moved.keep(&EvsMovedBoundary{
		RepoId: self.repoId, RefId: self.refId, Version: self.versionCount, Chain: self.chainAt(self.versionCount),
		MigrationId: evsTestId("migration"),
	})
	if err != nil {
		t.Fatal(err)
	}
	return reader, boundary
}

// The fold reads each moved version once, whether it uses the default page limit or a smaller page setting.
func TestEvsMovedFoldReadsEachLogPageOnce(t *testing.T) {
	pageCount := uint64(DefaultEvsSettings().MovedFoldPageCount)
	versionCount := 2*pageCount + pageCount/2
	log := newEvsMovedTestLongLog(t, versionCount)
	reader, boundary := log.reader(t)
	ctx := context.Background()
	verifier := reader.client.verifier
	t.Logf("a statement of the long log is %d bytes", len(log.statement(1)))

	for range 2 {
		stride, chains, err := verifier.movedChains(ctx, boundary)
		if err != nil {
			t.Fatal(err)
		}
		if stride != pageCount || len(chains) != 4 || chains[versionCount] != boundary.Chain ||
			chains[pageCount] != log.chainAt(pageCount) {
			t.Fatalf("the proof keeps %d chains %d apart", len(chains), stride)
		}
		if calls, statements := log.served(); calls != 3 || uint64(statements) != versionCount {
			t.Fatalf("the fold of %d versions read %d statements in %d log calls", versionCount, statements, calls)
		}
	}
	for i, version := range []uint64{1, pageCount, pageCount + 1, versionCount} {
		if err := verifier.vouchMovedStatement(ctx, boundary, version, sha256.Sum256(log.statement(version))); err != nil {
			t.Errorf("the history's statement at %d: %v", version, err)
		}
		if calls, _ := log.served(); calls != 3+i+1 {
			t.Errorf("vouching for the statement at %d: %d log calls so far", version, calls)
		}
	}
	if err := verifier.vouchMovedStatement(ctx, boundary, 7, sha256.Sum256(log.statement(8))); !errors.Is(err, ErrEvsStatementRefused) {
		t.Errorf("another version's statement vouched at 7: %v", err)
	}
	// a walk's end at a kept chain reads nothing, and one between two reads on to the next
	calls, _ := log.served()
	if err := verifier.vouchMovedChain(ctx, boundary, 2*pageCount, log.chainAt(2*pageCount)); err != nil {
		t.Errorf("a walk's end at a kept chain: %v", err)
	}
	if after, _ := log.served(); after != calls {
		t.Errorf("a walk's end at a kept chain read %d log pages", after-calls)
	}
	between := pageCount + pageCount/2
	if err := verifier.vouchMovedChain(ctx, boundary, between, log.chainAt(between)); err != nil {
		t.Errorf("a walk's end between two kept chains: %v", err)
	}
	if after, _ := log.served(); after != calls+1 {
		t.Errorf("a walk's end between two kept chains read %d log pages", after-calls)
	}
	if err := verifier.vouchMovedChain(ctx, boundary, between, log.chainAt(between-1)); !errors.Is(err, ErrEvsChainBroken) {
		t.Errorf("a walk's end the history does not hold: %v", err)
	}

	// Smaller pages prove the same history without fetching any statements twice.
	quarter, kept := log.reader(t)
	quarter.client.settings.MovedFoldPageCount = int(pageCount / 4)
	calls, statements := log.served()
	stride, chains, err := quarter.client.verifier.movedChains(ctx, kept)
	if err != nil || stride != pageCount/4 || len(chains) != 11 || chains[versionCount] != boundary.Chain {
		t.Fatalf("a reader of quarter pages keeps %d chains %d apart: %v", len(chains), stride, err)
	}
	if afterCalls, afterStatements := log.served(); afterCalls-calls != 10 || uint64(afterStatements-statements) != versionCount {
		t.Errorf("a reader of quarter pages read %d statements in %d log calls", afterStatements-statements, afterCalls-calls)
	}
}

func TestEvsMovedFoldRefusesExcessStatementObjects(t *testing.T) {
	serve := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		// Two empty EvsLogReply.statements fields fit easily in the byte budget, but the request asks for one.
		writer.Write([]byte{0x0a, 0, 0x0a, 0})
	})
	reader := newEvsTestClient(t, serve, newEvsTestStore(t))
	_, err := reader.client.readLogWithin(t.Context(), evsTestId("repo"), evsTestId("ref"), 1, 1, evsMovedFoldReplyDefaultByteCount)
	if !errors.Is(err, ErrEvsReplyInvalid) {
		t.Fatalf("a page with excess statement objects: %v", err)
	}
}

// A network's log years after a move: the pin of what the move's device signed is in at's hands, and the merge entry stands.
type evsMovedEntryConfig struct {
	*evsTestConfig
	entry *ConfigHostedMerge
	at    func(pin *bridge.AuthPin) (GkmAuthView, error)
}

func (self *evsMovedEntryConfig) At(pin *bridge.AuthPin) (GkmAuthView, error) { return self.at(pin) }

func (self *evsMovedEntryConfig) HostedStoreMergeOf(sourceGenesisSha256 [sha256.Size]byte) (ConfigHostedMerge, bool) {
	if self.entry == nil || self.entry.SourceGenesisSha256 != sourceGenesisSha256 {
		return ConfigHostedMerge{}, false
	}
	return *self.entry, true
}

// The device that gave its store over is gone, and another repo admin signed its boundary again. Once no reader retains that
// pin either, it counts while that admin stands and over what the log's merge entry names, nothing else.
func TestEvsMovedSignedAgainIsHeldToTheEntry(t *testing.T) {
	world := newEvsTestWorld(t)
	admin, giver := evsMovedTestAdmin(world), newEvsTestSigner("the removed device")
	args := evsMovedTestArgs(world, 2, [sha256.Size]byte{1})
	args.Auth = &bridge.AuthPin{Version: 7, Chain: evsTestBytes("auth chain", 32)}
	refs := NewEvsMovedRefs(world.repoId)
	refs.Add(world.refId, args.Version, args.Chain)
	args.RefsProof, _ = refs.Proof(world.refId)
	world.config.rows[giver.sidecarId] = &bridge.SidecarRow{SidecarId: giver.sidecarId.Bytes(), RevokedAt: 9}
	state := &evsMovedEntryConfig{
		evsTestConfig: world.config,
		at:            func(*bridge.AuthPin) (GkmAuthView, error) { return nil, ErrGkmAuthNotRetained },
		entry: &ConfigHostedMerge{
			SourceGenesisSha256: [sha256.Size]byte(args.SourceGenesisSha256), SidecarId: giver.sidecarId, MigrationId: args.MigrationId, At: 3,
			Repos: []ConfigHostedMergeRepo{{RepoId: world.repoId, RefsSha256: refs.Digest()}},
		},
	}
	verify := func(args EvsMovedArgs) error {
		t.Helper()
		signed, err := SignEvsMoved(admin.sign, &args)
		if err != nil {
			t.Fatal(err)
		}
		_, err = VerifyEvsMoved(state, signed, world.repoId, world.refId)
		return err
	}
	if err := verify(*args); err != nil {
		t.Fatalf("a standing admin's over what the entry names: %v", err)
	}
	unproven, longer := *args, *args
	unproven.RefsProof = nil
	longer.Version = 3
	for name, other := range map[string]EvsMovedArgs{"with no proof": unproven, "of a longer history": longer} {
		if err := verify(other); !errors.Is(err, ErrEvsStatementRefused) {
			t.Errorf("a standing admin's %s: %v", name, err)
		}
	}
	world.config.rows[admin.sidecarId].RevokedAt = 9
	if err := verify(*args); !errors.Is(err, ErrEvsStatementRefused) {
		t.Errorf("a removed admin's, which gave no store over: %v", err)
	}
}

// Four readers take a statement of the ref's log beside its walk: a DROP on its approval card, the time of the oldest
// version a mirror lacks, the devices that had read a version, and the pushes that changed a name. Each places it at or
// below the ref's EvsMoved, where this store admits none of the source's signers.
func TestEvsMovedStatementsReadBesideTheWalkStand(t *testing.T) {
	ctx := t.Context()
	world := newEvsTestDroppedWorld(t)
	source := world.signer.sidecarId
	world.push(&evsTestChange{path: "a.txt", content: []byte("1")})
	version, _ := world.drop("a.txt", "what stays")
	world.push(&evsTestChange{path: "b.txt", content: []byte("2")})
	headVersion, _ := world.head()
	admin := evsMovedTestAdmin(world)
	evsMovedTestUnadmit(world)
	reader := world.reader(t, evsTestId("reader"))
	evsMovedTestAccept(t, world, admin, reader, headVersion)
	repo := reader.client.Repo(world.repoId)
	// the history is walked and pinned once, so a later read's head walks none of it
	evsTestVerifiedHistory(t, reader, world)
	head, err := repo.readHeadAlone(ctx, world.refId, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, walked := head.StatementAt(version); walked || head.Version != headVersion {
		t.Fatalf("a head at %d walks the DROP at %d again: %t", head.Version, version, walked)
	}

	pushId := world.commits[version-1].parsed.Push.GetPushId()
	if statement, err := repo.dropStatement(ctx, head, &protocol.EvsDropStatus{Version: version, PushId: pushId}); err != nil || statement.Version != version {
		t.Errorf("the DROP of the source's log: %+v, %v", statement, err)
	}
	mirror, err := NewEvsMirror(reader.client, world.repoId, nil)
	if err != nil {
		t.Fatal(err)
	}
	written := evsTime(world.commits[0].parsed.Push.GetTimeMs())
	if at, known, err := mirror.firstMissingTime(ctx, world.refId, 1, nil); err != nil || !known || !at.Equal(written) {
		t.Errorf("the oldest version a mirror lacks is of %s, known %t, %v; want %s", at, known, err, written)
	}
	if syncs, err := repo.signedSyncs(ctx, world.refId); err != nil || uint64(len(syncs[source])) != headVersion {
		t.Errorf("the source's writer showed %d reads by its %d pushes, %v", len(syncs[source]), headVersion, err)
	}
	seen := []uint64{}
	if err := repo.eachLogged(ctx, world.refId, 1, headVersion, func(signer Id, statement *EvsVerifiedStatement) (bool, error) {
		seen = append(seen, statement.Version)
		return true, nil
	}); err != nil || uint64(len(seen)) != headVersion {
		t.Errorf("the log's pushes read for names are %v, %v", seen, err)
	}
	evsTestRequireNoAlarm(t, "the statements of the source's log", reader)
}

// A dropped version's DROP, which evs serves with the version past the reader's walk, stands at or below the ref's
// EvsMoved as every statement there does, its signer no sidecar of this store.
func TestEvsMovedDropServedWithItsVersionStands(t *testing.T) {
	world := newEvsTestDropReadWorld(t, true)
	source := world.writer.world
	headVersion, _ := source.head()
	admin := evsMovedTestAdmin(source)
	evsMovedTestUnadmit(source)
	evsMovedTestAccept(t, source, admin, world.reader, headVersion)
	evsTestVerifiedHistory(t, world.reader, source)
	if _, err := world.readVersion(3); !errors.Is(err, ErrEvsDropped) {
		t.Fatalf("a version the source dropped: %v", err)
	}
	evsTestRequireNoAlarm(t, "a DROP of the source's log", world.reader)
}

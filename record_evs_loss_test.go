//go:build !ios_extension

package sidecar

// What evs tells the record's and the directory's readers of a ref that came back shorter (record_evs_loss.go).

import (
	"bytes"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A repo admin's EvsReseed explains the gap to both readers: a device that pinned the lost head names the loss from its own
// pin, and one enrolled since, whose pins never stood above it, asks evs for the statement. A statement that no admin signed,
// and one of another ref, explain nothing.
func TestEvsRecordLossesNameWhereAReseedCutTheRef(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("1")})
	world.stateLock.Lock()
	low := proto.Clone(world.headSummaryWithLock()).(*protocol.EvsHeadSummary)
	world.stateLock.Unlock()
	lowChain := world.commits[0].chain
	world.push(&evsTestChange{path: "a.txt", content: []byte("2")})
	world.config.repo.Admins = []*protocol.AclRepoAdminRow{{SidecarId: world.signer.sidecarId.Bytes()}}
	site := &evsTestLostSite{world: world}
	ctx := t.Context()
	losses := func(reader string) (*evsTestClient, func() []*RecordStreamLoss, func() []*RecordStreamLoss) {
		test := evsTestReaderThrough(t, world, site, newEvsTestStore(t), world.gkm, evsTestId(reader))
		binding := &evsRecordLosses{client: test.client}
		held := func() []*RecordStreamLoss {
			t.Helper()
			losses, err := binding.StreamLosses(ctx, world.repoId)
			if err != nil {
				t.Fatal(err)
			}
			return losses
		}
		cuts := func() []*RecordStreamLoss {
			t.Helper()
			cuts, err := binding.StreamCuts(ctx, world.repoId, []Id{world.refId})
			if err != nil {
				t.Fatal(err)
			}
			return cuts
		}
		return test, held, cuts
	}
	names := func(found []*RecordStreamLoss) bool {
		return len(found) == 1 && found[0].RefId == world.refId && found[0].Version == 1 && bytes.Equal(found[0].IncidentId, []byte("incident"))
	}
	reader, held, _ := losses("reader")
	repo := reader.client.Repo(world.repoId)
	if head, err := repo.readHeadAlone(ctx, world.refId, true); err != nil || head.Version != 2 {
		t.Fatalf("the head before the loss: %v", err)
	}
	if found := held(); len(found) != 0 {
		t.Fatalf("a loss before any: %+v", found[0])
	}
	sign := func(signer *evsTestSigner, refId Id) *protocol.EvsReadFrame {
		t.Helper()
		statement, err := SignEvsReseed(signer.sign, world.repoId, refId, 1, lowChain, []byte("incident"))
		if err != nil {
			t.Fatal(err)
		}
		return evsTestReseedFrame(world.refId, statement)
	}
	other := newEvsTestSigner("no admin")
	world.config.identityKeys[other.sidecarId] = other.publicKey()

	_, heldSince, cutsSince := losses("enrolled since")
	for what, frame := range map[string]*protocol.EvsReadFrame{
		"a non-admin's statement":    sign(other, world.refId),
		"a statement of another ref": sign(world.signer, evsTestId("another ref")),
	} {
		site.lose(low, frame)
		if found := cutsSince(); len(found) != 0 {
			t.Errorf("%s explains a cut: %+v", what, found[0])
		}
	}
	site.lose(low, sign(world.signer, world.refId))
	if head, err := repo.readHeadAlone(ctx, world.refId, true); err != nil || head.Version != 1 {
		t.Fatalf("the head under the admin's EvsReseed: %v", err)
	}
	if found := held(); !names(found) {
		t.Fatalf("the reader's own loss: %+v", found)
	}
	if found := heldSince(); len(found) != 0 {
		t.Fatalf("a device enrolled since holds a loss: %+v", found[0])
	}
	if found := cutsSince(); !names(found) || !bytes.Equal(found[0].Chain, lowChain[:]) {
		t.Fatalf("the cut a device enrolled since is told: %+v", found)
	}
}

//go:build !ios_extension && !sidecar_http && !js

// A run's nodes by their seqs (session_page_nodes.go), on session_page_test.go's world: what an open run reads its text
// back by. The reads are counted, never timed.

package sidecar_test

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A run of 150 nodes, the last a tool's result kept in a part of several pieces, and what each node said.
type testSessionNodesWorld struct {
	*testSessionJournalWorld
	run       *sidecar.SessionRun
	journaled []*sidecar.SessionJournaled
	texts     []string
}

// The nodes first to first+count of the run journaled.
func (self *testSessionNodesWorld) journalText(first int, count int) {
	for i := first; i < first+count; i++ {
		parent := ""
		if 0 < i {
			parent = fmt.Sprintf("%08x", i)
		}
		text := fmt.Sprintf("text %d", i)
		if i%50 == 49 {
			text = strings.Repeat(fmt.Sprintf("line of node %d\n", i), 12000)
		}
		self.texts = append(self.texts, text)
		self.journaled = append(self.journaled,
			self.journalNodes(self.run, testSessionToolResult(fmt.Sprintf("%08x", i+1), parent, "bash", text, "", nil))...)
	}
}

// Reads the nodes at and holds each to its own id, item and whole text, those of missing to be left out.
func (self *testSessionNodesWorld) check(when string, reader *sidecar.SessionReader, localOnly bool, at []int, missing ...int) {
	self.t.Helper()
	seqs := []uint64{}
	for _, i := range at {
		seqs = append(seqs, self.journaled[i].Entry.Seq)
	}
	nodes, err := sidecar.SessionNodesAtForTest(self.t.Context(), reader, self.run.RunId, seqs, localOnly)
	if err != nil {
		self.t.Fatalf("%s: %v", when, err)
	}
	wanted := slices.DeleteFunc(slices.Compact(slices.Sorted(slices.Values(at))), func(i int) bool { return slices.Contains(missing, i) })
	if len(nodes) != len(wanted) {
		self.t.Fatalf("%s: %d nodes answered of %d", when, len(nodes), len(wanted))
	}
	for n, i := range wanted {
		if nodes[n].NodeId != self.journaled[i].NodeId || !bytes.Equal(nodes[n].Item, self.journaled[i].Item) {
			self.t.Fatalf("%s: node %d is answered with another's id or item", when, i)
		}
		if text := testSessionPageText(self.t, &sidecar.SessionPageNode{Item: nodes[n].Whole}); text != self.texts[i] {
			self.t.Fatalf("%s: node %d says %d bytes of %d", when, i, len(text), len(self.texts[i]))
		}
	}
}

func newTestSessionNodesWorld(t *testing.T) (*testSessionNodesWorld, *sidecar.SessionSettings) {
	t.Helper()
	settings := sidecar.DefaultSessionSettings()
	body := *settings.Body
	// a long node's part is three pieces
	body.BlobByteCount = 64 * 1024
	settings.Body = &body
	world := &testSessionNodesWorld{testSessionJournalWorld: newTestSessionJournalWorld(t, settings, nil), run: testSessionRun()}
	world.world.runs.StartRun(world.run.RunId)
	return world, settings
}

// The device that wrote a run answers any of its nodes whole, wherever they stand and however they are asked, without
// the network: queued, pushed, synced, and in a new process. Each file of the copy is opened once.
func TestSessionNodesOfThisDevicesRun(t *testing.T) {
	world, settings := newTestSessionNodesWorld(t)
	files := sidecartest.NewFakeStore()
	store, err := files.Root().Directory("session", "session")
	if err != nil {
		t.Fatal(err)
	}
	opens := &testSessionCountingStore{SidecarStore: store}
	streams := &testSessionCountingStreams{RecordStreams: world.device.tap.RecordStreams}
	world.device.tap.RecordStreams = streams
	world.record.KeepSessionText(opens, settings)
	reader := world.record.SessionReader()
	asked := []int{0, 1, 2, 60, 49, 50, 48, 50, 74, 73}

	world.journalText(0, 75)
	world.check("queued", reader, true, asked)
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.journalText(75, 75)
	asked = append(asked, 149, 75, 100)
	world.check("half pushed", reader, true, asked)
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := world.record.Reader().Sync(t.Context(), world.world.vaultId); err != nil {
		t.Fatal(err)
	}
	world.check("synced", reader, true, asked)
	consecutive := []int{}
	for i := range 32 {
		consecutive = append(consecutive, 60+i)
	}
	opens.opens = 0
	world.check("32 in a line", reader, true, consecutive)
	if 6 < opens.opens {
		t.Errorf("32 nodes in a line opened %d files", opens.opens)
	}
	restarted := world.device.open()
	restarted.KeepSessionText(opens, settings)
	world.check("restarted", restarted.SessionReader(), true, asked)
	if reads := streams.reads(); reads != 0 {
		t.Errorf("the device that wrote the run asked evs for %d bodies", reads)
	}
	// a place the run has no node at, and none asked
	if nodes, err := sidecar.SessionNodesAtForTest(t.Context(), reader, world.run.RunId, []uint64{1 << 40}, true); err != nil || len(nodes) != 0 {
		t.Errorf("a seq past the run's: %d nodes, %v", len(nodes), err)
	}
	if nodes, err := sidecar.SessionNodesAtForTest(t.Context(), reader, world.run.RunId, nil, true); err != nil || len(nodes) != 0 {
		t.Errorf("no seq: %d nodes, %v", len(nodes), err)
	}
}

// Another device leaves out what it does not hold where the read is local, and otherwise fetches the bodies asked for
// and no other, once.
func TestSessionNodesFetchedAlone(t *testing.T) {
	world, settings := newTestSessionNodesWorld(t)
	world.journalText(0, 75)
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	phone := world.world.device(true)
	streams := &testSessionCountingStreams{RecordStreams: phone.tap.RecordStreams}
	phone.tap.RecordStreams = streams
	record := phone.open()
	_, store := testSessionPageStore(t)
	record.KeepSessionText(store, settings)
	if err := record.Reader().Sync(t.Context(), world.world.vaultId); err != nil {
		t.Fatal(err)
	}
	reader := record.SessionReader()
	asked := []int{3, 20, 49}
	world.check("away", reader, true, asked, asked...)
	if reads := streams.reads(); reads != 0 {
		t.Fatalf("a local read asked evs for %d bodies", reads)
	}
	world.check("fetched", reader, false, asked)
	if reads := streams.reads(); reads != 3+3 {
		t.Errorf("three nodes, one of three pieces, took %d body reads", reads)
	}
	world.check("kept", reader, true, asked)
	world.check("one kept, one away", reader, true, []int{20, 21}, 21)
	if reads := streams.reads(); reads != 3+3 {
		t.Errorf("the same nodes again took %d more body reads", reads-6)
	}
}

// A node pruned, and one whose part was, are left out, on the device that wrote them.
func TestSessionNodesLeavesOutWhatIsPruned(t *testing.T) {
	world := newTestSessionAdminWorld(t)
	_, store := testSessionPageStore(t)
	world.record.KeepSessionText(store, nil)
	run := testSessionRun()
	world.world.runs.StartRun(run.RunId)
	journaled := world.journalNodes(run, testSessionMessage("00000001", "", "user", "kept"))
	journaled = append(journaled, world.journalNodes(run, testSessionMessage("00000002", "00000001", "user", "pruned"))...)
	journaled = append(journaled, world.journalNodes(run,
		testSessionToolResult("00000003", "00000002", "bash", strings.Repeat("a long line\n", 6000), "", nil))...)
	seqs := []uint64{}
	for _, node := range journaled {
		seqs = append(seqs, node.Entry.Seq)
	}
	answered := func() []sidecar.Id {
		t.Helper()
		nodes, err := sidecar.SessionNodesAtForTest(t.Context(), world.record.SessionReader(), run.RunId, seqs, false)
		if err != nil {
			t.Fatal(err)
		}
		nodeIds := []sidecar.Id{}
		for _, node := range nodes {
			nodeIds = append(nodeIds, node.NodeId)
		}
		return nodeIds
	}
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if nodeIds := answered(); len(nodeIds) != 3 {
		t.Fatalf("%d nodes answered of 3", len(nodeIds))
	}
	pruned := []sidecar.Id{journaled[1].Entry.EntryId}
	for _, entry := range world.record.Reader().Entries(world.world.vaultId) {
		if entry.Kind() == sidecar.RecordKindSessionBlob {
			pruned = append(pruned, entry.EntryId)
		}
	}
	if _, err := world.record.SessionPrune(t.Context(), &sidecar.SessionPruneSpec{EntryIds: pruned}, true, false); err != nil {
		t.Fatal(err)
	}
	if err := world.record.Reader().Sync(t.Context(), world.world.vaultId); err != nil {
		t.Fatal(err)
	}
	if nodeIds := answered(); !slices.Equal(nodeIds, []sidecar.Id{journaled[0].NodeId}) {
		t.Errorf("%d nodes answered once two were pruned", len(nodeIds))
	}
}

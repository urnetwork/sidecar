//go:build !ios_extension && !sidecar_http && !js

// A run's session a page at a time (session_page.go; DESIGN-COMPUTE §24.6, §24.7): paging back reaches the first node
// with every node once and in order, whatever the page's size, on the device that wrote the run, before its push, after
// it and after a restart without the network, and on another device of the member, which fetches a page's bodies alone;
// what the full reader calls invalid, untrusted or erased, a page does too; and a long part pages by range, held to its
// digest. The reads and the bytes are counted, never timed. External, on session_journal_test.go's world, all synthetic.

package sidecar_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A device's session directory, which its copy of session text lives in.
func testSessionPageStore(t *testing.T) (*sidecartest.FakeStore, sidecar.SidecarStore) {
	t.Helper()
	files := sidecartest.NewFakeStore()
	store, err := files.Root().Directory("session", "session")
	if err != nil {
		t.Fatal(err)
	}
	return files, store
}

// A message node as testSessionMessage makes one, written at a time of its own, as a run's are: index minutes after the
// synthetic run began.
func testSessionTimedMessage(index int, key string, parentKey string, role string, text string) *sidecar.SessionNode {
	node := testSessionMessage(key, parentKey, role, text)
	at := time.Date(2026, 11, 6, 0, index, 0, 0, time.UTC).Format("2006-01-02T15:04:05.000Z")
	node.Item = bytes.Replace(node.Item, []byte("2026-11-06T00:00:00.000Z"), []byte(at), 1)
	return node
}

// count message nodes of run journaled after the first already there, in a line.
func testSessionPageNodes(world *testSessionJournalWorld, run *sidecar.SessionRun, first int, count int) {
	for i := first; i < first+count; i++ {
		parent := ""
		if 0 < i {
			parent = fmt.Sprintf("%08x", i)
		}
		role := "user"
		if i%2 == 1 {
			role = "assistant"
		}
		world.journalNodes(run, testSessionTimedMessage(i, fmt.Sprintf("%08x", i+1), parent, role, fmt.Sprintf("text %d", i)))
	}
}

// A page node's text, "" where it has none.
func testSessionPageText(t *testing.T, node *sidecar.SessionPageNode) string {
	t.Helper()
	if node.Item == nil {
		return ""
	}
	item := struct {
		Message struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"message"`
	}{}
	if err := json.Unmarshal(node.Item, &item); err != nil {
		t.Fatal(err)
	}
	text := ""
	for _, block := range item.Message.Content {
		text += block.Text
	}
	return text
}

// The run read back from its newest node to its first, count nodes a page.
func testSessionPageBack(t *testing.T, reader *sidecar.SessionReader, runId sidecar.Id, count int, localOnly bool) []string {
	t.Helper()
	texts := []string{}
	args := &sidecar.SessionPageArgs{RunId: runId, NodeCount: count, LocalOnly: localOnly}
	for {
		page, err := reader.Page(t.Context(), args)
		if err != nil {
			t.Fatal(err)
		}
		pageTexts := []string{}
		for i, node := range page.Nodes {
			if node.Invalid != "" || node.ChainUnread || node.SameAsUnread {
				t.Fatalf("node %d of a page: invalid %q, chain unread %t, same_as unread %t", i, node.Invalid, node.ChainUnread, node.SameAsUnread)
			}
			pageTexts = append(pageTexts, testSessionPageText(t, node))
		}
		if page.HasNewer != (args.From != nil) || page.AwayCount != 0 {
			t.Fatalf("a page from %v: newer %t, %d away", args.From, page.HasNewer, page.AwayCount)
		}
		texts = append(pageTexts, texts...)
		if !page.HasOlder {
			return texts
		}
		args.From = &page.Nodes[0].SessionPagePosition
	}
}

// Holds texts to be those of nodes 0 to count, once each and in order.
func checkSessionPageTexts(t *testing.T, when string, texts []string, count int) {
	t.Helper()
	if len(texts) != count {
		t.Fatalf("%s: %d nodes of %d", when, len(texts), count)
	}
	for i, text := range texts {
		if text != fmt.Sprintf("text %d", i) {
			t.Fatalf("%s: node %d says %q", when, i, text)
		}
	}
}

// The nodes the Harness writes again where it compacts or edits the context are marked as the copies they are, on every
// page they fall in and whatever its size, and no other node is.
func TestSessionPageMarksCopies(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	run := testSessionRun()
	world.world.runs.StartRun(run.RunId)
	testSessionPageNodes(world, run, 0, 6)
	// what a compaction writes: its start, naming the last copy, then the copies, all at one time
	start := &sidecar.SessionNode{Key: "c0000000", ParentKey: "00000002", Type: sidecar.SessionNodeCustom,
		Item: []byte(`{"type":"custom","id":"c0000000","parentId":"00000002","timestamp":"2026-11-06T01:00:00.000Z",` +
			`"customType":"ur-harness-context-edit","data":{"from":"00000006","tail":"c0000004","op":"compact","targets":[]}}`)}
	world.journalNodes(run, start)
	parent := start.Key
	for i := range 4 {
		copied := testSessionTimedMessage(60, fmt.Sprintf("c000000%d", i+1), parent, "user", fmt.Sprintf("text %d", i+2))
		world.journalNodes(run, copied)
		parent = copied.Key
	}
	for i := range 3 {
		node := testSessionTimedMessage(61+i, fmt.Sprintf("d000000%d", i+1), parent, "user", fmt.Sprintf("text %d", i+6))
		world.journalNodes(run, node)
		parent = node.Key
	}
	for _, count := range []int{1, 2, 3, 5, 64} {
		texts := []string{}
		copies := 0
		args := &sidecar.SessionPageArgs{RunId: run.RunId, NodeCount: count}
		for {
			page, err := world.record.SessionReader().Page(t.Context(), args)
			if err != nil {
				t.Fatal(err)
			}
			pageTexts := []string{}
			for _, node := range page.Nodes {
				if node.Copied {
					copies += 1
				} else if text := testSessionPageText(t, node); text != "" {
					pageTexts = append(pageTexts, text)
				}
			}
			texts = append(pageTexts, texts...)
			if !page.HasOlder {
				break
			}
			args.From = &page.Nodes[0].SessionPagePosition
		}
		if copies != 4 {
			t.Errorf("pages of %d: %d copies of 4", count, copies)
		}
		checkSessionPageTexts(t, fmt.Sprintf("pages of %d", count), texts, 9)
	}
}

// A page is read from the node an entry's own id names, the place where a live view and the record join.
func TestSessionPageFromAnItemsId(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	run := testSessionRun()
	world.world.runs.StartRun(run.RunId)
	testSessionPageNodes(world, run, 0, 150)
	page, err := world.record.SessionReader().Page(t.Context(), &sidecar.SessionPageArgs{RunId: run.RunId, FromItemId: fmt.Sprintf("%08x", 11), Inclusive: true, NodeCount: 4})
	if err != nil {
		t.Fatal(err)
	}
	texts := []string{}
	for _, node := range page.Nodes {
		texts = append(texts, testSessionPageText(t, node))
	}
	if !slices.Equal(texts, []string{"text 7", "text 8", "text 9", "text 10"}) || !page.HasNewer || !page.HasOlder {
		t.Fatalf("the page from node 10: %v, newer %t, older %t", texts, page.HasNewer, page.HasOlder)
	}
	if _, err := world.record.SessionReader().Page(t.Context(), &sidecar.SessionPageArgs{RunId: run.RunId, FromItemId: "ffffffff"}); !errors.Is(err, sidecar.ErrSessionPageFrom) {
		t.Fatalf("a page from an id the run does not hold: %v", err)
	}
}

// Another device reads on in a run from where it left it, over more than one page, and hears of what comes later.
func TestSessionReadAfter(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	run := testSessionRun()
	world.world.runs.StartRun(run.RunId)
	other := world.world.device(true)
	record := other.open()
	read := func(after uint64, first int, count int) uint64 {
		t.Helper()
		if err := world.record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		entries, after, err := sidecar.SessionReadAfterForTest(t.Context(), record.SessionReader(), run.RunId, after)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != count {
			t.Fatalf("%d nodes, want %d", len(entries), count)
		}
		for i, entry := range entries {
			if want := fmt.Sprintf("%08x", first+i+1); entry == nil || entry.Id() != want {
				t.Fatalf("node %d is %v, want %s", i, entry, want)
			}
		}
		return after
	}
	testSessionPageNodes(world, run, 0, 150)
	after := read(0, 0, 150)
	if again := read(after, 0, 0); again != after {
		t.Fatalf("nothing new moves the place from %d to %d", after, again)
	}
	testSessionPageNodes(world, run, 150, 3)
	read(after, 150, 3)
}

// The device that wrote a run pages it back whole from what it holds, with no body asked of evs: before the push, with
// half of it pushed and not yet synced, after the sync, and in a new process that never reaches the network.
func TestSessionPageOwnRunFromThisDevice(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	_, store := testSessionPageStore(t)
	streams := &testSessionCountingStreams{RecordStreams: world.device.tap.RecordStreams}
	world.device.tap.RecordStreams = streams
	world.record.KeepSessionText(store, nil)
	run := testSessionRun()
	world.world.runs.StartRun(run.RunId)
	testSessionPageNodes(world, run, 0, 75)
	reader := world.record.SessionReader()
	checkSessionPageTexts(t, "queued", testSessionPageBack(t, reader, run.RunId, 20, true), 75)

	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	testSessionPageNodes(world, run, 75, 75)
	checkSessionPageTexts(t, "half pushed", testSessionPageBack(t, reader, run.RunId, 33, true), 150)
	checkSessionPageTexts(t, "synced", testSessionPageBack(t, reader, run.RunId, 64, false), 150)

	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	restarted := world.device.open()
	restarted.KeepSessionText(store, nil)
	checkSessionPageTexts(t, "restarted", testSessionPageBack(t, restarted.SessionReader(), run.RunId, 7, true), 150)
	page, err := restarted.SessionReader().Page(t.Context(), &sidecar.SessionPageArgs{RunId: run.RunId, LocalOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if !page.Unsynced {
		t.Error("a page read before the vault was synced does not say so")
	}
	if reads := streams.reads(); reads != 0 {
		t.Errorf("the device that wrote the run asked evs for %d bodies", reads)
	}
}

// Another device fetches the bodies of the page it shows and one more for the chain, keeps them, and asks for none a
// second time; none of them stays in the record reader's memory.
func TestSessionPageFetchesAPageAlone(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	run := testSessionRun()
	world.world.runs.StartRun(run.RunId)
	testSessionPageNodes(world, run, 0, 200)
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	phone := world.world.device(true)
	streams := &testSessionCountingStreams{RecordStreams: phone.tap.RecordStreams}
	phone.tap.RecordStreams = streams
	record := phone.open()
	_, store := testSessionPageStore(t)
	record.KeepSessionText(store, nil)
	reader := record.SessionReader()

	page, err := reader.Page(t.Context(), &sidecar.SessionPageArgs{RunId: run.RunId, NodeCount: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Nodes) != 10 || !page.HasOlder || page.HasNewer || page.TotalCount != 200 || testSessionPageText(t, page.Nodes[9]) != "text 199" {
		t.Fatalf("the first page: %d nodes of %d, older %t, newer %t", len(page.Nodes), page.TotalCount, page.HasOlder, page.HasNewer)
	}
	if reads := streams.reads(); reads != 11 {
		t.Fatalf("the first page of 10 of 200 nodes read %d bodies", reads)
	}
	if _, err := reader.Page(t.Context(), &sidecar.SessionPageArgs{RunId: run.RunId, NodeCount: 10}); err != nil {
		t.Fatal(err)
	}
	if reads := streams.reads(); reads != 11 {
		t.Fatalf("the same page again read %d bodies more", reads-11)
	}
	checkSessionPageTexts(t, "paged back", testSessionPageBack(t, reader, run.RunId, 30, false), 200)
	if reads := streams.reads(); reads != 200 {
		t.Errorf("the whole run took %d body reads", reads)
	}
	for _, entry := range record.Reader().Entries(world.world.vaultId) {
		if entry.Kind() == sidecar.RecordKindSessionEntry && entry.BodySource() != nil {
			t.Fatal("a paged body stayed in the record reader's memory")
		}
	}

	// from a node onwards, and from a node by its own id
	from := &page.Nodes[0].SessionPagePosition
	newer, err := reader.Page(t.Context(), &sidecar.SessionPageArgs{RunId: run.RunId, From: from, Newer: true, NodeCount: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(newer.Nodes) != 5 || testSessionPageText(t, newer.Nodes[0]) != "text 191" || !newer.HasNewer || !newer.HasOlder || newer.Nodes[0].ChainUnread {
		t.Errorf("newer from node 190: %d nodes from %q", len(newer.Nodes), testSessionPageText(t, newer.Nodes[0]))
	}
	named, err := reader.Page(t.Context(), &sidecar.SessionPageArgs{RunId: run.RunId, FromNodeId: &page.Nodes[4].NodeId, Inclusive: true, NodeCount: 3})
	if err != nil {
		t.Fatal(err)
	}
	if len(named.Nodes) != 3 || testSessionPageText(t, named.Nodes[2]) != "text 194" {
		t.Errorf("from a node's own id: %d nodes, the last %q", len(named.Nodes), testSessionPageText(t, named.Nodes[len(named.Nodes)-1]))
	}
}

// A device that does not hold a page's text says so without the network, and names each node.
func TestSessionPageLocalOnlyNamesWhatIsAway(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	run := testSessionRun()
	world.world.runs.StartRun(run.RunId)
	testSessionPageNodes(world, run, 0, 12)
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	phone := world.world.device(true)
	streams := &testSessionCountingStreams{RecordStreams: phone.tap.RecordStreams}
	phone.tap.RecordStreams = streams
	record := phone.open()
	if err := record.Reader().Sync(t.Context(), world.world.vaultId); err != nil {
		t.Fatal(err)
	}
	page, err := record.SessionReader().Page(t.Context(), &sidecar.SessionPageArgs{RunId: run.RunId, LocalOnly: true, NodeCount: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Nodes) != 5 || page.AwayCount != 5 || page.Nodes[0].Item != nil || page.Nodes[0].State != sidecar.RecordEntryDeferred || streams.reads() != 0 {
		t.Errorf("%d nodes, %d away, state %s, %d reads", len(page.Nodes), page.AwayCount, page.Nodes[0].State, streams.reads())
	}
	if _, err := record.SessionReader().Page(t.Context(), &sidecar.SessionPageArgs{RunId: sidecar.NewId()}); !errors.Is(err, sidecar.ErrSessionRunUnknown) {
		t.Errorf("a run the vault does not hold: %v", err)
	}
}

// A page is bounded in bytes too, at one node at least.
func TestSessionPageByteBound(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	run := testSessionRun()
	world.world.runs.StartRun(run.RunId)
	testSessionPageNodes(world, run, 0, 20)
	reader := world.record.SessionReader()
	one, err := reader.Page(t.Context(), &sidecar.SessionPageArgs{RunId: run.RunId, ByteCount: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(one.Nodes) != 1 || !one.HasOlder || testSessionPageText(t, one.Nodes[0]) != "text 19" {
		t.Errorf("a page of one byte: %d nodes, older %t", len(one.Nodes), one.HasOlder)
	}
}

// What the full reader calls invalid or another writer's, a page does too, and a node off a chain it can check raises
// the same alarm; a branch's node, whose parent the page did not read, says that its chain was not checked.
func TestSessionPageChecksWhatOpenChecks(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	recorder := newTestSessionRecorder(t, world)
	system := recorder.message("", testSessionRebuildSystem("Read."), "")
	prompt := recorder.message(system, testSessionRebuildUser("Hello."), "")
	last := recorder.message(prompt, testSessionRebuildAssistant("Hello back.", ""), "")
	branch := recorder.message(system, testSessionRebuildUser("Hello again."), "a sender outside")
	honest := recorder.nodes[last].journaled
	forge := func(record *sidecar.SidecarRecord, parentNodeId []byte, chainOff bool) sidecar.Id {
		t.Helper()
		item := []byte(`{"id":"` + sidecar.NewHarnessPiEntryId() + `","message":{"content":"forged","role":"user","timestamp":1800000000000},"parentId":null,"timestamp":"2027-01-15T08:00:00.000Z","type":"message"}`)
		itemSha256 := testSessionSha256(string(item))
		chain := testSessionChain(honest.ChainSha256[:], itemSha256[:])
		if chainOff {
			chain[0] ^= 0xff
		}
		nodeId := sidecar.NewId()
		if _, err := record.Writer().Append(&sidecar.RecordDraft{
			Kind: sidecar.RecordKindSessionEntry, Source: sidecar.RecordSourceObserved, RunId: &recorder.run.RunId, Rides: true,
			Body: &protocol.SessionEntryBody{NodeId: nodeId.Bytes(), ParentNodeId: parentNodeId, Type: uint32(sidecar.SessionNodeMessage),
				Item: item, ItemSha256: itemSha256[:], ChainSha256: chain[:]},
		}); err != nil {
			t.Fatal(err)
		}
		return nodeId
	}
	offChain := forge(world.record, honest.NodeId.Bytes(), true)
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	intruderRecord := world.world.device(true).open()
	forge(intruderRecord, honest.NodeId.Bytes(), false)
	if err := intruderRecord.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}

	device := world.world.device(true)
	reader := device.open().SessionReader()
	page, err := reader.Page(t.Context(), &sidecar.SessionPageArgs{RunId: recorder.run.RunId})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Nodes) != 5 || page.OtherWriterCount != 1 || page.HasOlder || page.HasNewer {
		t.Fatalf("%d nodes, %d of another writer", len(page.Nodes), page.OtherWriterCount)
	}
	for _, node := range page.Nodes {
		if (node.Invalid != "") != (node.NodeId == offChain) || node.Invalid != "" && node.Item != nil {
			t.Errorf("node %s: invalid %q with an item of %d bytes", node.NodeId, node.Invalid, len(node.Item))
		}
		if node.Untrusted != (node.NodeId == recorder.nodes[branch].journaled.NodeId) || node.ChainUnread {
			t.Errorf("node %s: untrusted %t, chain unread %t", node.NodeId, node.Untrusted, node.ChainUnread)
		}
	}
	if reasons := device.alarmReasons(); !slices.Contains(reasons, sidecar.SidecarRecordAlarmBadEntry) {
		t.Errorf("a node off its chain raised %v", reasons)
	}
	// the newest two: the forged node's parent is two back, past the one node read beyond the page
	short, err := reader.Page(t.Context(), &sidecar.SessionPageArgs{RunId: recorder.run.RunId, NodeCount: 1, From: &page.Nodes[4].SessionPagePosition})
	if err != nil {
		t.Fatal(err)
	}
	if len(short.Nodes) != 1 || !short.Nodes[0].ChainUnread || short.Nodes[0].Invalid != "" {
		t.Errorf("a branch's node alone: chain unread %t, invalid %q", short.Nodes[0].ChainUnread, short.Nodes[0].Invalid)
	}
}

// A node or a part the person pruned keeps its place with no text, on the device that wrote it, whose copy loses it,
// and on the one that fetched it.
func TestSessionPageErasedTextLeavesEveryCopy(t *testing.T) {
	world := newTestSessionAdminWorld(t)
	files, store := testSessionPageStore(t)
	world.record.KeepSessionText(store, nil)
	run := testSessionRun()
	world.world.runs.StartRun(run.RunId)
	secret := "text that is pruned"
	long := strings.Repeat("a long tool output line that is pruned\n", 2000)
	world.journalNodes(run, testSessionMessage("00000001", "", "user", "kept"))
	pruned := world.journalNodes(run, testSessionMessage("00000002", "00000001", "user", secret))[0]
	world.journalNodes(run, testSessionToolResult("00000003", "00000002", "bash", long, "", nil))
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	reader := world.record.SessionReader()
	page, err := reader.Page(t.Context(), &sidecar.SessionPageArgs{RunId: run.RunId})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Nodes) != 3 || len(page.Nodes[2].Parts) != 1 {
		t.Fatalf("%d nodes", len(page.Nodes))
	}
	partArgs := &sidecar.SessionPartArgs{RunId: run.RunId, SessionPagePosition: page.Nodes[2].SessionPagePosition, Pointer: page.Nodes[2].Parts[0].Pointer}
	if _, err := reader.Part(t.Context(), partArgs); err != nil {
		t.Fatal(err)
	}
	held := func(text string) bool {
		for _, path := range files.Paths() {
			if content, _ := files.Contents(path); bytes.Contains(content, []byte(text)) {
				return true
			}
		}
		return false
	}
	if !held(secret) || !held("a long tool output line that is pruned") {
		t.Fatal("the device's copy does not hold the run it wrote")
	}
	blobs := []sidecar.Id{}
	for _, entry := range world.record.Reader().Entries(world.world.vaultId) {
		if entry.Kind() == sidecar.RecordKindSessionBlob {
			blobs = append(blobs, entry.EntryId)
		}
	}
	if len(blobs) != 1 {
		t.Fatalf("%d blobs", len(blobs))
	}
	if _, err := world.record.SessionPrune(t.Context(), &sidecar.SessionPruneSpec{EntryIds: []sidecar.Id{pruned.Entry.EntryId, blobs[0]}}, true, false); err != nil {
		t.Fatal(err)
	}
	after, err := reader.Page(t.Context(), &sidecar.SessionPageArgs{RunId: run.RunId})
	if err != nil {
		t.Fatal(err)
	}
	if len(after.Nodes) != 3 || after.Nodes[1].State != sidecar.RecordEntryErased || after.Nodes[1].Item != nil || testSessionPageText(t, after.Nodes[0]) != "kept" {
		t.Errorf("the pruned node reads %s with %d bytes", after.Nodes[1].State, len(after.Nodes[1].Item))
	}
	if held(secret) || held("a long tool output line that is pruned") {
		t.Error("the device's copy still holds the pruned text")
	}
	if _, err := reader.Part(t.Context(), partArgs); !errors.Is(err, sidecar.ErrSessionPartGone) {
		t.Errorf("a pruned part: %v", err)
	}
}

// A part of several pieces reads by range, from its start, across its pieces and from its end, on the device that wrote
// it and on one that fetches the pieces a range touches, and once every piece is held it is checked whole.
func TestSessionPartReadsByRange(t *testing.T) {
	settings := sidecar.DefaultSessionSettings()
	body := *settings.Body
	body.BlobByteCount = 64 * 1024
	settings.Body = &body
	world := newTestSessionJournalWorld(t, settings, nil)
	_, store := testSessionPageStore(t)
	world.record.KeepSessionText(store, settings)
	run := testSessionRun()
	world.world.runs.StartRun(run.RunId)
	output := &strings.Builder{}
	for i := 0; output.Len() < 200*1024; i++ {
		fmt.Fprintf(output, "line %d of the synthetic output\n", i)
	}
	text := output.String()
	world.journalNodes(run, testSessionMessage("00000001", "", "user", "run it"))
	world.journalNodes(run, testSessionToolResult("00000002", "00000001", "bash", text, "", nil))

	check := func(when string, reader *sidecar.SessionReader, wholeUnread []bool) {
		t.Helper()
		page, err := reader.Page(t.Context(), &sidecar.SessionPageArgs{RunId: run.RunId})
		if err != nil {
			t.Fatal(err)
		}
		node := page.Nodes[1]
		if len(node.Parts) != 1 || int(node.Parts[0].Size) != len(text) || 16*1024 < len(node.Item) {
			t.Fatalf("%s: %d parts, an item of %d bytes", when, len(node.Parts), len(node.Item))
		}
		args := &sidecar.SessionPartArgs{RunId: run.RunId, SessionPagePosition: node.SessionPagePosition, Pointer: node.Parts[0].Pointer}
		for i, asked := range []struct {
			offset  int64
			count   int
			fromEnd bool
		}{{offset: 0, count: 100}, {offset: 64*1024 - 50, count: 100}, {count: 1000, fromEnd: true}, {offset: 0, count: len(text)}} {
			args.Offset, args.Count, args.FromEnd = asked.offset, asked.count, asked.fromEnd
			part, err := reader.Part(t.Context(), args)
			if err != nil {
				t.Fatalf("%s: range %d: %v", when, i, err)
			}
			offset := asked.offset
			if asked.fromEnd {
				offset = int64(len(text) - asked.count)
			}
			if part.Offset != offset || string(part.Data) != text[offset:offset+int64(asked.count)] || int(part.Size) != len(text) {
				t.Errorf("%s: range %d answered %d bytes at %d", when, i, len(part.Data), part.Offset)
			}
			if part.WholeUnread != wholeUnread[i] {
				t.Errorf("%s: range %d says the whole was unread: %t", when, i, part.WholeUnread)
			}
		}
		args.Pointer = "/no/such/part"
		if _, err := reader.Part(t.Context(), args); !errors.Is(err, sidecar.ErrSessionPartUnknown) {
			t.Errorf("%s: a pointer the node does not have: %v", when, err)
		}
	}
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	check("own", world.record.SessionReader(), []bool{false, false, false, false})

	phone := world.world.device(true)
	streams := &testSessionCountingStreams{RecordStreams: phone.tap.RecordStreams}
	phone.tap.RecordStreams = streams
	record := phone.open()
	_, phoneStore := testSessionPageStore(t)
	record.KeepSessionText(phoneStore, settings)
	check("another device", record.SessionReader(), []bool{true, true, true, false})
	if reads := streams.reads(); reads != 2+4 {
		t.Errorf("two nodes and four pieces took %d body reads", reads)
	}
}

// The copy stays within its bound, whole runs going first the one used longest ago, and a page of a run it let go is
// fetched again.
func TestSessionCopyKeepsWithinItsBound(t *testing.T) {
	write := func(world *testSessionJournalWorld) *sidecar.SessionRun {
		t.Helper()
		run := testSessionRun()
		world.world.runs.StartRun(run.RunId)
		testSessionPageNodes(world, run, 0, 20)
		if err := world.record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		return run
	}
	keep := func(settings *sidecar.SessionSettings, runCount int) (*testSessionJournalWorld, *sidecartest.FakeStore, []*sidecar.SessionRun, int64) {
		world := newTestSessionJournalWorld(t, settings, nil)
		files, store := testSessionPageStore(t)
		world.record.KeepSessionText(store, settings)
		runs := []*sidecar.SessionRun{}
		for range runCount {
			runs = append(runs, write(world))
		}
		byteCount := int64(0)
		for _, path := range files.Paths() {
			content, _ := files.Contents(path)
			byteCount += int64(len(content))
		}
		return world, files, runs, byteCount
	}
	_, _, _, runByteCount := keep(sidecar.DefaultSessionSettings(), 1)
	if runByteCount == 0 {
		t.Fatal("the copy holds nothing of a run")
	}
	settings := sidecar.DefaultSessionSettings()
	settings.LocalCopyByteCount = 3*runByteCount + runByteCount/2
	world, files, runs, byteCount := keep(settings, 6)
	if byteCount < 2*runByteCount || settings.LocalCopyByteCount < byteCount {
		t.Fatalf("the copy holds %d bytes of runs of %d within %d", byteCount, runByteCount, settings.LocalCopyByteCount)
	}
	// the runs the copy holds, by their place in runs
	held := func() []int {
		places := []int{}
		for i, run := range runs {
			if slices.ContainsFunc(files.Paths(), func(path string) bool { return strings.Contains(path, hex.EncodeToString(run.RunId[:])) }) {
				places = append(places, i)
			}
		}
		return places
	}
	if places := held(); !slices.Equal(places, []int{3, 4, 5}) {
		t.Fatalf("the copy holds the runs %v of 6, not the last three", places)
	}
	// a run read again was used last, so the next one takes the place of the one after it
	checkSessionPageTexts(t, "read again", testSessionPageBack(t, world.record.SessionReader(), runs[3].RunId, 8, false), 20)
	runs = append(runs, write(world))
	if places := held(); !slices.Equal(places, []int{3, 5, 6}) {
		t.Fatalf("after run 3 was read and one more written the copy holds %v", places)
	}
	for _, run := range runs {
		checkSessionPageTexts(t, "after the bound", testSessionPageBack(t, world.record.SessionReader(), run.RunId, 8, false), 20)
	}
}

// Showing the newest page of a long run reads as many bodies as of a short one, and as many files of the copy.
func TestSessionPageCostIsThePages(t *testing.T) {
	costs := [][2]int{}
	for _, count := range []int{100, 1000} {
		world := newTestSessionJournalWorld(t, nil, nil)
		run := testSessionPerfRun(t, world, count)
		phone := world.world.device(true)
		streams := &testSessionCountingStreams{RecordStreams: phone.tap.RecordStreams}
		phone.tap.RecordStreams = streams
		record := phone.open()
		_, store := testSessionPageStore(t)
		opens := &testSessionCountingStore{SidecarStore: store}
		record.KeepSessionText(opens, nil)
		if _, err := record.SessionReader().Page(t.Context(), &sidecar.SessionPageArgs{RunId: run.RunId}); err != nil {
			t.Fatal(err)
		}
		reads := streams.reads()
		if _, err := record.SessionReader().Page(t.Context(), &sidecar.SessionPageArgs{RunId: run.RunId, LocalOnly: true}); err != nil {
			t.Fatal(err)
		}
		costs = append(costs, [2]int{reads, opens.opens})
	}
	if costs[0] != costs[1] {
		t.Errorf("the newest page of 100 nodes read %d bodies and %d files, of 1000 nodes %d and %d", costs[0][0], costs[0][1], costs[1][0], costs[1][1])
	}
}

// A store counting the files opened.
type testSessionCountingStore struct {
	sidecar.SidecarStore
	opens int
}

func (self *testSessionCountingStore) Open(name string) (io.ReadCloser, error) {
	self.opens += 1
	return self.SidecarStore.Open(name)
}

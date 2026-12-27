//go:build !ios_extension && !sidecar_http

// The mentions of a continued or forked run, and which removal ends the file a link is of.
package sidecar

import (
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A run's view whose nodes each hang from the one before, the first from a node of another run where it is given.
func newTestFileMentionRun(parentRun, parentNode Id, nodeIds ...Id) *SessionRunView {
	view := &SessionRunView{RunId: NewId(), nodeIds: map[Id]*SessionReadNode{}}
	for i, id := range nodeIds {
		body := &protocol.SessionEntryBody{NodeId: id.Bytes()}
		switch {
		case i != 0:
			body.ParentNodeId = nodeIds[i-1].Bytes()
		case parentRun != (Id{}):
			body.ParentRunId, body.ParentNodeId = parentRun.Bytes(), parentNode.Bytes()
		}
		node := &SessionReadNode{EntryId: NewId(), Body: body}
		view.Nodes = append(view.Nodes, node)
		view.nodeIds[id] = node
	}
	return view
}

// A fork shows its parent's nodes up to the one it was taken at, each once and beside the run that holds it, and none
// the parent added later. A fork of a fork shows both.
func TestFileMentionNodesOfAFork(t *testing.T) {
	ids := []Id{NewId(), NewId(), NewId(), NewId(), NewId(), NewId()}
	first := newTestFileMentionRun(Id{}, Id{}, ids[0], ids[1], ids[2])
	second := newTestFileMentionRun(first.RunId, ids[1], ids[3], ids[4])
	third := newTestFileMentionRun(second.RunId, ids[3], ids[5])
	runs := map[Id]*SessionRunView{first.RunId: first, second.RunId: second, third.RunId: third}
	shown := func(view *SessionRunView) ([]Id, []Id) {
		t.Helper()
		nodes, err := fileMentionNodes(view, func(runId Id) (*SessionRunView, error) { return runs[runId], nil })
		if err != nil {
			t.Fatal(err)
		}
		var nodeIds, runIds []Id
		for _, held := range nodes {
			id, _ := held.node.NodeId()
			nodeIds, runIds = append(nodeIds, id), append(runIds, held.runId)
		}
		return nodeIds, runIds
	}
	if nodeIds, _ := shown(first); !slices.Equal(nodeIds, ids[:3]) {
		t.Errorf("the first run shows %v", nodeIds)
	}
	nodeIds, runIds := shown(second)
	if !slices.Equal(nodeIds, []Id{ids[0], ids[1], ids[3], ids[4]}) ||
		!slices.Equal(runIds, []Id{first.RunId, first.RunId, second.RunId, second.RunId}) {
		t.Errorf("the fork shows %v of %v", nodeIds, runIds)
	}
	if nodeIds, _ := shown(third); !slices.Equal(nodeIds, []Id{ids[0], ids[1], ids[3], ids[5]}) {
		t.Errorf("the fork of the fork shows %v", nodeIds)
	}
}

// A path can hold one file after another. A link's file ended with the first removal after the version it names.
func TestFileRemovedVersions(t *testing.T) {
	wrote := func(version uint64) *EvsHistoryVersion { return &EvsHistoryVersion{Version: version} }
	removal := func(version uint64) *EvsHistoryVersion { return &EvsHistoryVersion{Version: version, Removed: true} }
	versions := []*EvsHistoryVersion{removal(12), wrote(10), wrote(9), removal(7), {Version: 6, Ignored: true}, wrote(5), wrote(3)}
	for _, item := range []struct{ linked, removed, last uint64 }{{linked: 9, removed: 12, last: 10}, {linked: 10, removed: 12, last: 10}, {linked: 3, removed: 7, last: 5}, {linked: 5, removed: 7, last: 5}, {linked: 0, removed: 12, last: 10}} {
		removed, last := fileRemovedVersions(versions, item.linked)
		if removed == nil || last == nil || removed.Version != item.removed || last.Version != item.last {
			t.Errorf("a link at version %d ends at %+v after %+v, want %d after %d", item.linked, removed, last, item.removed, item.last)
		}
	}
	if removed, _ := fileRemovedVersions(versions[1:3], 9); removed != nil {
		t.Errorf("a path that never lost its file ends at %+v", removed)
	}
}

// OPEN-2. A mention's address that names no ref tells when the main ref lost the file, as one that names it does. Who
// wrote it last isn't known here, so the card names nobody, and no device's id.
func TestFileRemovedMentionWithoutARefIsMain(t *testing.T) {
	writer := newEvsTestWriter(t)
	for _, content := range [][]byte{[]byte("one\n"), []byte("one\ntwo\n"), nil} {
		if _, err := writer.write(t, "notes/123.md", content); err != nil {
			t.Fatal(err)
		}
	}
	history, err := writer.repo.History(t.Context(), &EvsReadArgs{Path: "notes/123.md"})
	if err != nil || len(history.Versions) != 3 || !history.Versions[0].Removed {
		t.Fatalf("the removed file's history is %+v, %v", history, err)
	}
	removal, last := history.Versions[0], history.Versions[1]
	device := &Sidecar{clock: &testConfigClock{now: removal.Time.Add(time.Minute)}}
	// The content is over this limit, so the card alone tells of the file.
	settings := DefaultFileEditorSettings()
	settings.ReadByteCount = 1
	link := &protocol.FileLink{Path: "notes/123.md", Version: last.Version}
	for _, ref := range []string{"", string(EvsMainRefName)} {
		card, err := device.fileRemovedMention(t.Context(), writer.repo, &fileEvsTarget{ref: ref, remote: "ur://acme/app"}, link, settings)
		if err != nil {
			t.Fatalf("the file removed at the ref %q has no card: %v", ref, err)
		}
		if card.Path != "ur://acme/app/notes/123.md" || card.Version != last.Version || card.DeletedSeconds != removal.Time.Unix() ||
			card.ChangedSeconds != last.Time.Unix() || card.Why == "" || card.Preview != "" || card.ChangedBy != "" || card.Writer != "" {
			t.Errorf("the card of the file removed at the ref %q is %+v", ref, card)
		}
	}
}

// Exactly one of a path, words and a tapped mention names a card.
func TestFileOpenArgsSelectsCard(t *testing.T) {
	for _, item := range []struct {
		args FileOpenArgs
		want bool
	}{
		{args: FileOpenArgs{}},
		{args: FileOpenArgs{Path: "a.md"}, want: true},
		{args: FileOpenArgs{Query: "notes"}, want: true},
		{args: FileOpenArgs{Run: "r", Node: "n"}, want: true},
		{args: FileOpenArgs{Run: "r", Node: "n", Path: "a.md"}},
		{args: FileOpenArgs{Node: "n"}},
		{args: FileOpenArgs{Run: "r", Path: "a.md"}},
		{args: FileOpenArgs{Path: "a.md", Query: "notes"}},
	} {
		if got := item.args.SelectsCard(); got != item.want {
			t.Errorf("%+v selects a card: %t", item.args, got)
		}
	}
}

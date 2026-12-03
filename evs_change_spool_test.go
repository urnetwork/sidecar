// The depth sorter's spooled changes (evs_change_spool.go): a change sorted on disk reads back as itself, an inline
// change, a one-part push's, which has no leaf as listed, among them.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A cards read's directory deltas of a one-part push are inline changes, with no leaf as listed (directory_evs.go):
// sorted by depth through the store they read back as the same changes, each its token path, message and entry
// version, the shallowest first. An empty leaf read back as a change of no path and no entry, which taught the read
// no name, so the files under the directory were never placed (TestDirectoryEvsCardsReadCardsInCommitOrder).
func TestEvsChangeDepthSortKeepsInlineChanges(t *testing.T) {
	tokenPath := EvsTokenPath{evsTestToken("a directory"), evsTestToken("its file")}
	entry := []byte("a directory's entry version")
	digest := sha256.Sum256(entry)
	inline := &EvsCheckedChange{
		Change:    &protocol.EvsChange{TokenPath: tokenPath.Components(), BaseEntryVersion: 3, EntrySha256: digest[:]},
		TokenPath: tokenPath, EntryVersion: entry,
	}
	removal := &EvsCheckedChange{
		Change:    &protocol.EvsChange{TokenPath: tokenPath[:1].Components(), BaseEntryVersion: 1},
		TokenPath: tokenPath[:1],
	}
	// past a budget of nothing, so each run goes through the store
	sorter := newEvsChangeDepthSorter(newEvsTestStore(t), NewBlobBudget(0))
	for _, change := range []*EvsCheckedChange{inline, removal} {
		if err := sorter.add(change); err != nil {
			t.Fatal(err)
		}
	}
	got := []*EvsCheckedChange{}
	if err := sorter.each(func(change *EvsCheckedChange) error {
		got = append(got, change)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("%d changes read back", len(got))
	}
	for i, want := range []*EvsCheckedChange{removal, inline} {
		if !slices.Equal(got[i].TokenPath, want.TokenPath) || !proto.Equal(got[i].Change, want.Change) ||
			!bytes.Equal(got[i].EntryVersion, want.EntryVersion) || got[i].WritesEntry() != want.WritesEntry() {
			t.Errorf("change %d read back as %+v at %d tokens", i, got[i].Change, len(got[i].TokenPath))
		}
	}
}

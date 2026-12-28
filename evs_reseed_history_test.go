//go:build !ios_extension

package sidecar

import (
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// One change as a checked payload has it, its path's names joined by /: a version of the chain given, or a removal where
// there is none. Locators are kind:label.
func evsTestHistoryChange(t *testing.T, path string, versioning protocol.EvsVersioning, chain ...string) *EvsCheckedChange {
	t.Helper()
	change := &EvsCheckedChange{Change: &protocol.EvsChange{}}
	for _, name := range strings.Split(path, "/") {
		change.TokenPath = append(change.TokenPath, evsTestToken(name))
	}
	if len(chain) == 0 {
		return change
	}
	entry := &protocol.EvsEntryVersion{Versioning: uint32(versioning)}
	for _, locator := range chain {
		kind, label, _ := strings.Cut(locator, ":")
		kinds := map[string]protocol.EvsLocatorKind{
			"k1": protocol.EvsLocatorKind_EVS_LOCATOR_SEGMENT, "k5": protocol.EvsLocatorKind_EVS_LOCATOR_VERSIONLESS_SEGMENT,
		}
		entry.Chain = append(entry.Chain, &protocol.EvsLocator{Kind: uint32(kinds[kind]), Id: evsTestBytes(label, 32)})
	}
	entryBytes, err := proto.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	change.EntryVersion, change.Change.EntrySha256 = entryBytes, evsTestBytes("entry", 32)
	return change
}

// A site loss: the mirror lacks a chunk that a large file's first version wrote. It was let go of with the file's
// content only if no later version went on with it, or the last one that did was replaced too. Else the newest version
// comes back without it, which the re-seed counts as lacking and its report names as lost.
func TestEvsReseedTakesNoContentForCollectedThatALaterVersionNames(t *testing.T) {
	const off, on = protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS, protocol.EvsVersioning_EVS_VERSIONING_KEPT
	first := func(path string) []*EvsCheckedChange {
		return []*EvsCheckedChange{evsTestHistoryChange(t, path, off, "k5:c1", "k5:c2")}
	}
	remove := func(path string) *EvsCheckedChange { return evsTestHistoryChange(t, path, off) }
	for _, c := range []struct {
		name string
		// the versions' changes after the first one's
		later     [][]*EvsCheckedChange
		collected bool
	}{
		{name: "it stands"},
		{name: "written again without it", later: [][]*EvsCheckedChange{{evsTestHistoryChange(t, "d/a", off, "k5:n1", "k5:c2")}}, collected: true},
		{name: "written again with it", later: [][]*EvsCheckedChange{{evsTestHistoryChange(t, "d/a", off, "k5:c1", "k5:n2")}}},
		{name: "written again with it, then without", later: [][]*EvsCheckedChange{
			{evsTestHistoryChange(t, "d/a", off, "k5:c1", "k5:n2")}, {evsTestHistoryChange(t, "d/a", off, "k5:n3")},
		}, collected: true},
		{name: "written again with it, then removed", later: [][]*EvsCheckedChange{
			{evsTestHistoryChange(t, "d/a", off, "k5:c1", "k5:n2")}, {remove("d/a")},
		}, collected: true},
		{name: "taken over by a versioned version, then removed", later: [][]*EvsCheckedChange{
			{evsTestHistoryChange(t, "d/a", on, "k1:c1", "k1:c2")}, {remove("d/a")},
		}},
		{name: "its directory removed", later: [][]*EvsCheckedChange{{remove("d")}}, collected: true},
		{name: "written again with it, then its directory removed", later: [][]*EvsCheckedChange{
			{evsTestHistoryChange(t, "d/a", off, "k5:c1", "k5:n2")}, {remove("d")},
		}, collected: true},
		{name: "written with it in the push that removes its directory", later: [][]*EvsCheckedChange{
			{remove("d"), evsTestHistoryChange(t, "d/a", off, "k5:c1", "k5:n2")},
		}},
		{name: "renamed", later: [][]*EvsCheckedChange{{remove("d/a"), evsTestHistoryChange(t, "b", off, "k5:c1", "k5:c2")}}},
		{name: "renamed, then removed", later: [][]*EvsCheckedChange{
			{remove("d/a"), evsTestHistoryChange(t, "b", off, "k5:c1", "k5:c2")}, {remove("b")},
		}, collected: true},
	} {
		history := newEvsReseedHistory()
		var content *evsReseedContent
		introduced := []string{"c1", "c2"}
		for i, changes := range append([][]*EvsCheckedChange{first("d/a")}, c.later...) {
			checked := &EvsCheckedPayload{Changes: changes}
			for _, label := range introduced {
				checked.NewObjects = append(checked.NewObjects, &EvsNewObject{Kind: protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SEGMENT, Id: evsTestBytes(label, 32)})
			}
			introduced = []string{"n1", "n2", "n3"}
			version := uint64(i + 1)
			if i == 0 {
				content = newEvsReseedContent(version, checked)
			}
			history.note(version, checked)
		}
		if collected := content.collected(evsTestBytes("c1", 32), history); collected != c.collected {
			t.Errorf("%s: taken for collected: %t", c.name, collected)
		}
	}
}

// What replaced a path: its next change, or the removal of a directory above it, whichever paths are noted.
func TestEvsPathChangesTellWhatReplacedAPath(t *testing.T) {
	const off = protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS
	versions := [][]*EvsCheckedChange{
		{evsTestHistoryChange(t, "d/e/a", off, "k5:c1"), evsTestHistoryChange(t, "d/b", off, "k5:c2"), evsTestHistoryChange(t, "f", off, "k5:c3")},
		{evsTestHistoryChange(t, "d/b", off, "k5:n1")},
		{evsTestHistoryChange(t, "d", off), evsTestHistoryChange(t, "d/b", off, "k5:n2")},
	}
	key := func(path string) string { return evsTestHistoryChange(t, path, off).TokenPath.KeyString() }
	all, followed := newEvsPathChanges(), newEvsFollowedPathChanges()
	for i, changes := range versions {
		version := uint64(i + 1)
		all.note(version, changes)
		followed.note(version, changes)
		if version == 1 {
			for _, path := range []string{"d/e/a", "d/b"} {
				followed.follow(key(path), version)
			}
		}
	}
	for _, c := range []struct {
		path     string
		version  uint64
		replaced bool
	}{
		{path: "d/e/a", version: 1, replaced: true}, {path: "d/e/a", version: 3},
		{path: "d/b", version: 1, replaced: true}, {path: "d/b", version: 2, replaced: true}, {path: "d/b", version: 3},
		{path: "f", version: 1},
	} {
		if replaced := all.replacedSince(c.version, key(c.path)); replaced != c.replaced {
			t.Errorf("%s at %d: replaced %t", c.path, c.version, replaced)
		}
		if replaced := followed.replacedSince(c.version, key(c.path)); c.path != "f" && replaced != c.replaced {
			t.Errorf("%s at %d, followed: replaced %t", c.path, c.version, replaced)
		}
	}
	if len(followed.newest) != 2 || len(followed.removed) != 1 {
		t.Errorf("two followed paths note %d changed and %d removed", len(followed.newest), len(followed.removed))
	}
	if (*evsPathChanges)(nil).replacedSince(0, key("f")) {
		t.Error("a ref with nothing noted replaced a path")
	}
}

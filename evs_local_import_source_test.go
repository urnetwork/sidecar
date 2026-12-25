//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// What an import refuses of its source before it sends anything, and what is left of a source it did not take
// (DESIGN-DETAILS 8.2.5, 8.2.6; evs_local_import.go, evs_local_import_trees.go).

package sidecar

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// The refs under refs/ur/import/ of the publisher's mount.
func (self *evsTestPublisher) importSources() string {
	self.t.Helper()
	return strings.TrimSpace(evsTestGit(self.t, self.mount.repo.BareDir, "for-each-ref", "--format=%(refname)", evsLocalImportRefPrefix))
}

// A tree git walks and no path can name, one entry twice or a slash in a name, refuses the import before its first
// push, though it lies in the newest commit of a history that goes as several pushes: the target keeps no part of it,
// the refusal names the tree, and nothing of the source stays on the device.
func TestEvsLocalImportRefusesATreeNoPathNamesBeforeItsFirstPush(t *testing.T) {
	for _, names := range [][]string{{"a.txt", "a.txt"}, {"lib/a.txt"}} {
		publisher, _ := newEvsTestImporter(t)
		history := publisher.mount.history
		line := publisher.foreignLine(40, "lib.c", nil)
		blob := history.blob("a\n")
		raw := []byte{}
		for _, name := range names {
			raw = append(append(raw, []byte("100644 "+name+"\x00")...), blob[:]...)
		}
		bad, err := history.store.WriteGitObject(evsGitTreeKind, raw)
		if err != nil {
			t.Fatal(err)
		}
		root := append([]byte("40000 vendor\x00"), bad[:]...)
		rootOid, err := history.store.WriteGitObject(evsGitTreeKind, root)
		if err != nil {
			t.Fatal(err)
		}
		commit := []byte("tree " + rootOid.String() + "\nparent " + line.String() + "\n" +
			"author someone <someone@example.invalid> 1767225600 +0000\ncommitter someone <someone@example.invalid> 1767225600 +0000\n\nvendor\n")
		tip, err := history.store.WriteGitObject(evsGitCommitKind, commit)
		if err != nil {
			t.Fatal(err)
		}
		dir := publisher.sourceRepository(tip)
		posted := publisher.posted()
		_, err = publisher.writer.repo.Import(context.Background(), &EvsImportArgs{Dir: dir})
		if !errors.Is(err, ErrEvsImportRefused) || !strings.Contains(err.Error(), hex.EncodeToString(bad[:])) {
			t.Errorf("a tree of entries %q: %v", names, err)
		}
		if publisher.posted() != posted {
			t.Errorf("a tree of entries %q: %d pushes went before the refusal", names, publisher.posted()-posted)
		}
		if left := publisher.importSources(); left != "" {
			t.Errorf("a tree of entries %q left %s", names, left)
		}
	}
}

// A source ref that names no commit, a tag of a tree, is refused in words, and what was fetched of it does not stay in
// the mount with nothing to name it.
func TestEvsLocalImportRefusesATagOfNoCommit(t *testing.T) {
	publisher, _ := newEvsTestImporter(t)
	dir := publisher.sourceRepository(publisher.foreignLine(1, "lib.c", nil))
	evsTestGit(t, dir, "tag", "-m", "a tree", "tree", "main^{tree}")
	if _, err := publisher.writer.repo.Import(context.Background(), &EvsImportArgs{Dir: dir, Ref: "refs/tags/tree"}); !errors.Is(err, ErrEvsImportRefused) {
		t.Errorf("a tag of a tree: %v", err)
	}
	if left := publisher.importSources(); left != "" {
		t.Errorf("a refused import left %s", left)
	}
}

// An import a stop ended between its fetch and its record has no record to resume it and none to abandon it by: the next
// import drops what it fetched. One that has a record keeps its source.
func TestEvsLocalImportDropsASourceNoRecordNames(t *testing.T) {
	publisher, _ := newEvsTestImporter(t)
	tip := publisher.foreignLine(1, "lib.c", nil)
	dir := publisher.sourceRepository(tip)
	unrecorded := evsLocalImportRefPrefix + NewEvsImportId().String()
	evsTestGit(t, publisher.mount.repo.BareDir, "fetch", "-q", "--no-tags", dir, "+HEAD:"+unrecorded)
	stopped := errors.New("stopped")
	defer func() { evsImportKillHook = nil }()
	evsImportKillHook = func(point string) error { return stopped }
	if _, err := publisher.writer.repo.Import(context.Background(), &EvsImportArgs{Dir: dir}); !errors.Is(err, stopped) {
		t.Fatalf("an import stopped after its first push: %v", err)
	}
	left := publisher.importSources()
	if left == "" || strings.Contains(left, "\n") || left == unrecorded {
		t.Fatalf("the sources kept after a stop: %q", left)
	}
	evsImportKillHook = nil
	if _, err := publisher.writer.repo.Import(context.Background(), &EvsImportArgs{Dir: dir}); err != nil {
		t.Fatal(err)
	}
	if left := publisher.importSources(); left != "" {
		t.Errorf("a finished import left %s", left)
	}
}

// A second import of a repo while one runs is refused, and the one that runs is not disturbed.
func TestEvsLocalImportRunsOneAtATime(t *testing.T) {
	publisher, _ := newEvsTestImporter(t)
	dir := publisher.sourceRepository(publisher.foreignLine(1, "lib.c", nil))
	defer func() { evsImportKillHook = nil }()
	var second error
	evsImportKillHook = func(point string) error {
		_, second = publisher.writer.repo.Import(context.Background(), &EvsImportArgs{Dir: dir})
		return nil
	}
	if _, err := publisher.writer.repo.Import(context.Background(), &EvsImportArgs{Dir: dir}); err != nil {
		t.Fatalf("the import that runs: %v", err)
	}
	// no refusal, at which a left device's carry would give its branch up
	if !errors.Is(second, ErrEvsImportRunning) || errors.Is(second, ErrEvsImportRefused) {
		t.Errorf("a second import meanwhile: %v", second)
	}
}

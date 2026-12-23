//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar_test

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/evsgit"
)

// A format 2 world and its first device; the index host of the bundled git's device; and what commits files on that
// device's clone of main, which holds README.md, a nil content removing its path, and pushes them.
func newRepoIndexWorld(t *testing.T, desktop bool) (*evsgit.World, *evsgit.Device, *sidecar.RepoIndexForTest, func(files map[string]*string)) {
	t.Helper()
	settings := gitTestWorldSettings(t)
	settings.Format2 = true
	world := evsgit.NewWorld(t, settings)
	writer, bundled := world.Device("writer", nil), world.Device("bundled", nil)
	dir := writer.Clone()
	readme := "# Handbook\n"
	writer.Commit(dir, "Begin", map[string]*string{"README.md": &readme})
	if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatal(out)
	}
	index := sidecar.NewRepoIndexForTest(t, bundled.Client, bundled.SidecarId, world.RepoId(), desktop)
	repository, _, _, _ := gitWorldClone(t, world, bundled, "main", "")
	return world, writer, index, func(files map[string]*string) {
		t.Helper()
		gitTestCommit(t, repository, "main", "Edit", "bundled", bundled.Email(), files)
		if _, err := repository.Push(t.Context(), &sidecar.GitPushArgs{}); err != nil {
			t.Fatal(err)
		}
	}
}

// The names of main as device finds them, by path.
func repoIndexNames(t *testing.T, device *evsgit.Device, repoId sidecar.Id, git bool) (map[string]*sidecar.FileName, *sidecar.FileNames) {
	t.Helper()
	found, err := device.Client.Repo(repoId).FileNames(t.Context(), sidecar.EvsMainRefName, git)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]*sidecar.FileName{}
	for _, file := range found.Files {
		names[file.Path] = file
	}
	return names, found
}

// FILE-5: a file that a git push moved keeps the identity a link opens it by, though it was made and moved before any
// companion push, and another's edit of it keeps it too; the words are found under the new name alone.
func TestRepoIndexCarriesAGitMove(t *testing.T) {
	world, writer, index, push := newRepoIndexWorld(t, false)
	content := "# Tasting guide\n\nPour the darker roast second.\n"
	push(map[string]*string{"docs/a.md": &content})
	names, _ := repoIndexNames(t, writer, world.RepoId(), true)
	made := names["docs/a.md"]
	if made == nil || made.FileId == (sidecar.Id{}) {
		t.Fatalf("docs/a.md before a companion push: %+v", made)
	}
	push(map[string]*string{"docs/a.md": nil, "docs/b.md": &content})
	push(map[string]*string{"docs/b.md": nil, "docs/guide.md": &content})
	if count := index.UnitCount(t); count != 3 {
		t.Fatalf("units journaled: %d", count)
	}
	if err := index.Companion(t.Context()); err != nil {
		t.Fatal(err)
	}
	if count := index.UnitCount(t); count != 0 {
		t.Errorf("units left after the companion push: %d", count)
	}
	names, found := repoIndexNames(t, writer, world.RepoId(), true)
	if found.Coverage != "" || names["docs/guide.md"] == nil || names["docs/a.md"] != nil || names["docs/b.md"] != nil {
		t.Fatalf("names after the moves (coverage %q): %v", found.Coverage, slices.Sorted(maps.Keys(names)))
	}
	if names["docs/guide.md"].FileId != made.FileId {
		t.Errorf("docs/guide.md is %s, docs/a.md was %s", names["docs/guide.md"].FileId, made.FileId)
	}
	if _, live := index.Indexed(t, sidecar.EvsMainRefName, true, "docs/a.md", "docs/b.md", "docs/guide.md"); !slices.Equal(live, []string{"docs/guide.md"}) {
		t.Errorf("text indexed: %v", live)
	}

	edited := content + "Rinse between cups.\n"
	push(map[string]*string{"docs/guide.md": nil, "docs/tasting.md": &edited})
	if err := index.Companion(t.Context()); err != nil {
		t.Fatal(err)
	}
	names, _ = repoIndexNames(t, writer, world.RepoId(), true)
	if moved := names["docs/tasting.md"]; moved == nil || moved.FileId != made.FileId || names["docs/guide.md"] != nil {
		t.Errorf("after a move of an indexed name: %+v", moved)
	}
}

// A device's own row says that the index holds every push it made, so a push its journal missed is indexed with the
// next, and a removal of a name the index holds is folded in from the log alone.
func TestRepoIndexTakesInAPushTheJournalMissed(t *testing.T) {
	world, writer, index, push := newRepoIndexWorld(t, false)
	first, second, third := "First note.\n", "Second note.\n", "Third note.\n"
	push(map[string]*string{"notes/one.md": &first})
	if err := index.Companion(t.Context()); err != nil {
		t.Fatal(err)
	}
	index.Deafen()
	push(map[string]*string{"notes/one.md": nil, "notes/two.md": &second})
	index.Listen()
	push(map[string]*string{"notes/three.md": &third})
	if err := index.Companion(t.Context()); !sidecar.RepoIndexWaitsForTest(err) {
		t.Fatalf("a companion push beside a push that may still be at its journal: %v", err)
	}
	if err := index.CompanionPastTheWait(t.Context()); err != nil {
		t.Fatal(err)
	}
	_, live := index.Indexed(t, sidecar.EvsMainRefName, true, "notes/one.md", "notes/two.md", "notes/three.md")
	if !slices.Equal(live, []string{"notes/two.md", "notes/three.md"}) {
		t.Errorf("text indexed: %v", live)
	}
	names, found := repoIndexNames(t, writer, world.RepoId(), true)
	if found.Coverage != "" || names["notes/one.md"] != nil || names["notes/two.md"] == nil || names["notes/three.md"] == nil {
		t.Errorf("names (coverage %q): %v", found.Coverage, slices.Sorted(maps.Keys(names)))
	}
}

// A git repo past both of a find's bounds, 256 pushes and 4,096 changed paths, says that it is indexing until a desktop's
// upkeep has backfilled it, then answers with every name.
func TestRepoIndexUpkeepPastAFindsBounds(t *testing.T) {
	world, writer, index, push := newRepoIndexWorld(t, true)
	index.Deafen()
	pushCount, fileCount := repoIndexPastBounds(t, push)
	if _, found := repoIndexNames(t, writer, world.RepoId(), true); !strings.HasPrefix(found.Coverage, "indexing") {
		t.Fatalf("coverage before the upkeep: %q", found.Coverage)
	}
	if err := index.Upkeep(t.Context()); err != nil {
		t.Fatal(err)
	}
	names, found := repoIndexNames(t, writer, world.RepoId(), true)
	if found.Coverage != "" {
		t.Fatalf("coverage after the upkeep: %q", found.Coverage)
	}
	repoIndexCheckNames(t, names, pushCount, fileCount)
	last := fmt.Sprintf("p%d/f%d.md", pushCount-1, fileCount-1)
	if horizon, live := index.Indexed(t, sidecar.EvsMainRefName, true, "p0/f0.md", last, "README.md"); horizon != found.HeadVersion || len(live) != 3 {
		t.Errorf("horizon %d at head %d, text of %v", horizon, found.HeadVersion, live)
	}
}

// The same for a repo of plain folders, whose own pushes write no names once they are so far behind.
func TestRepoIndexUpkeepOfPlainFoldersPastAFindsBounds(t *testing.T) {
	settings := gitTestWorldSettings(t)
	settings.Format2 = true
	world := evsgit.NewWorld(t, settings)
	writer, reader := world.Device("writer", nil), world.Device("reader", nil)
	repo := writer.Client.Repo(world.RepoId())
	write := func(files map[string]*string) {
		writes := []*sidecar.EvsPathWrite{}
		for path, content := range files {
			writes = append(writes, &sidecar.EvsPathWrite{Path: path, Content: strings.NewReader(*content)})
		}
		if _, err := repo.WritePaths(t.Context(), &sidecar.EvsWritePathsArgs{Writes: writes}); err != nil {
			t.Fatal(err)
		}
	}
	pushCount, fileCount := repoIndexPastBounds(t, write)
	index := sidecar.NewRepoIndexForTest(t, writer.Client, writer.SidecarId, world.RepoId(), true)
	index.InstallWriter(t)
	late := "Late note.\n"
	write(map[string]*string{"late.md": &late})
	if _, found := repoIndexNames(t, reader, world.RepoId(), false); !strings.HasPrefix(found.Coverage, "indexing") {
		t.Fatalf("coverage before the upkeep: %q", found.Coverage)
	}
	if err := index.Upkeep(t.Context()); err != nil {
		t.Fatal(err)
	}
	names, found := repoIndexNames(t, reader, world.RepoId(), false)
	if found.Coverage != "" || names["late.md"] == nil {
		t.Fatalf("after the upkeep, coverage %q, late.md %+v", found.Coverage, names["late.md"])
	}
	repoIndexCheckNames(t, names, pushCount, fileCount)
	later := "Later note.\n"
	write(map[string]*string{"later.md": &later})
	if names, found := repoIndexNames(t, reader, world.RepoId(), false); found.Coverage != "" || names["later.md"] == nil {
		t.Errorf("after a push past the upkeep, coverage %q, later.md %+v", found.Coverage, names["later.md"])
	}
}

// Pushes files until both bounds are passed, each push its own directory.
func repoIndexPastBounds(t *testing.T, push func(files map[string]*string)) (int, int) {
	t.Helper()
	settings := sidecar.DefaultEvsSettings()
	pushCount := settings.NamePushCount + 4
	fileCount := settings.NameChangeCount/pushCount + 1
	for pushIndex := range pushCount {
		files := map[string]*string{}
		for fileIndex := range fileCount {
			content := fmt.Sprintf("Note %d of day %d.\n", fileIndex, pushIndex)
			files[fmt.Sprintf("p%d/f%d.md", pushIndex, fileIndex)] = &content
		}
		push(files)
	}
	return pushCount, fileCount
}

// Every file repoIndexPastBounds made has a name.
func repoIndexCheckNames(t *testing.T, names map[string]*sidecar.FileName, pushCount int, fileCount int) {
	t.Helper()
	missing := []string{}
	for pushIndex := range pushCount {
		for fileIndex := range fileCount {
			if path := fmt.Sprintf("p%d/f%d.md", pushIndex, fileIndex); names[path] == nil || names[path].FileId == (sidecar.Id{}) {
				missing = append(missing, path)
			}
		}
	}
	if len(missing) != 0 {
		t.Errorf("%d of %d files have no name, the first %s", len(missing), pushCount*fileCount, missing[0])
	}
}

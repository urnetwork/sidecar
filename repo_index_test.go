//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar_test

// A repo's index kept up with its pushes and git moves (repo_index.go).

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/evsgit"
)

// A format 2 world and its first device; the index host of the bundled git's device; and what commits files on that
// device's clone of main, which holds README.md, a nil content removing its path, and pushes them.
func newRepoIndexWorld(t *testing.T, desktop bool) (*evsgit.World, *evsgit.Device, *sidecar.RepoIndexForTest, func(files map[string]*string)) {
	t.Helper()
	settings := gitTestWorldSettings(t)
	world := evsgit.NewWorld(t, settings)
	writer, index, push := newRepoIndexOf(t, world, desktop)
	return world, writer, index, push
}

// newRepoIndexWorld's device, index host and pushes, in a world of the test's own.
func newRepoIndexOf(t *testing.T, world *evsgit.World, desktop bool) (*evsgit.Device, *sidecar.RepoIndexForTest, func(files map[string]*string)) {
	t.Helper()
	writer, bundled := world.Device("writer", nil), world.Device("bundled", nil)
	dir := writer.Clone()
	readme := "# Handbook\n"
	writer.Commit(dir, "Begin", map[string]*string{"README.md": &readme})
	if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatal(out)
	}
	index := sidecar.NewRepoIndexForTest(t, bundled.Client, bundled.SidecarId, world.RepoId(), desktop)
	repository, _, _, _ := gitWorldClone(t, world, bundled, "main", "")
	return writer, index, func(files map[string]*string) {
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

// FILE-5. A tap on a mention of a file that a git push moved, before the index took the push in, says that the newest
// changes are being indexed: the push took the file's name away and made another, which may be its own. A name that went
// in a push that made none is a file that was deleted, and once the index holds the move the card shows the file there.
func TestFileMentionWaitsForAMoveToBeIndexed(t *testing.T) {
	device := sidecar.NewFileMentionDeviceForTest(t)
	settings := gitTestWorldSettings(t)
	world := evsgit.NewMemberRepoWorld(t, settings, device.NetworkId, device.MemberId, device.RepoId)
	writer, index, push := newRepoIndexOf(t, world, false)
	reader := world.MemberDevice("reader", &evsgit.DeviceSettings{NoLocalTier: true}, device.ClientId,
		&sidecartest.FakeGkmSigner{SidecarId: device.SidecarId, PrivateKey: device.PrivateKey})
	device.Attach(reader.Client)
	moved, gone := "# Tasting guide\n\nPour the darker roast second.\n", "Rinse between cups.\n"
	push(map[string]*string{"docs/a.md": &moved, "docs/gone.md": &gone})
	if err := index.Companion(t.Context()); err != nil {
		t.Fatal(err)
	}
	names, found := repoIndexNames(t, writer, world.RepoId(), true)
	link := func(path string) *protocol.FileLink {
		t.Helper()
		if names[path] == nil {
			t.Fatalf("no file %s", path)
		}
		return &protocol.FileLink{Kind: 1, Who: 1, Where: 1, RepoId: device.RepoId.Bytes(), RefId: found.RefId.Bytes(),
			FileId: names[path].FileId.Bytes(), Written: path, Path: path}
	}
	movedLink, goneLink := link("docs/a.md"), link("docs/gone.md")

	push(map[string]*string{"docs/gone.md": nil})
	if card, err := device.Card(t, goneLink); err != nil || card.DeletedSeconds == 0 {
		t.Fatalf("a file a push removed: %+v, %v", card, err)
	}
	push(map[string]*string{"docs/a.md": nil, "docs/guide.md": &moved})
	if card, err := device.Card(t, movedLink); card != nil || !errors.Is(err, sidecar.ErrFileNamesIndexing) {
		t.Fatalf("a file whose move is not indexed yet: %+v, %v", card, err)
	}
	if err := index.Companion(t.Context()); err != nil {
		t.Fatal(err)
	}
	card, err := device.Card(t, movedLink)
	if err != nil || card.DeletedSeconds != 0 || !strings.HasSuffix(card.Path, "/docs/guide.md") {
		t.Fatalf("a file whose move is indexed: %+v, %v", card, err)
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
	reads := repoIndexReads(world, func() {
		if err := index.Upkeep(t.Context()); err != nil {
			t.Fatal(err)
		}
	})
	if files := pushCount * fileCount; files/4 < reads {
		t.Errorf("the upkeep took %d files in with %d reads, and small files are read together", files, reads)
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

// FILE-1: evs takes a push planned before another device's landed where the two share no path, and a phone's carries no
// names. A find has what the phone made and not what it removed, whether that landed under a writer's push or under a
// rebuild, and the next writer folds it in.
func TestIndexNamesKeepAPushThatLandedUnderTheirWriters(t *testing.T) {
	settings := gitTestWorldSettings(t)
	world := evsgit.NewWorld(t, settings)
	writer, phone, reader := world.Device("writer", nil), world.Device("phone", nil), world.Device("reader", nil)
	write := func(device *evsgit.Device, files map[string]*string) uint64 {
		t.Helper()
		writes := []*sidecar.EvsPathWrite{}
		for path, content := range files {
			if content == nil {
				writes = append(writes, &sidecar.EvsPathWrite{Path: path, Remove: true})
			} else {
				writes = append(writes, &sidecar.EvsPathWrite{Path: path, Content: strings.NewReader(*content)})
			}
		}
		result, err := device.Client.Repo(world.RepoId()).WritePaths(t.Context(), &sidecar.EvsWritePathsArgs{Writes: writes})
		if err != nil {
			t.Fatal(err)
		}
		return result.Version
	}
	// has the phone's files land as the count-th push from now reaches evs, which its writer planned without them
	landed, pushCount := uint64(0), 0
	landUnder := func(count int, files map[string]*string) {
		landed, pushCount = 0, 0
		phones := false
		world.SetIntercept(func(request *http.Request) (*http.Response, error) {
			if phones || !strings.HasSuffix(request.URL.Path, "/push") {
				return nil, nil
			}
			if pushCount += 1; pushCount == count {
				phones = true
				landed = write(phone, files)
				phones = false
			}
			return nil, nil
		}, nil)
	}
	check := func(when string, has []string, lacks ...string) {
		t.Helper()
		names, found := repoIndexNames(t, reader, world.RepoId(), false)
		for _, path := range has {
			if names[path] == nil {
				t.Errorf("%s: a find has no %s", when, path)
			}
		}
		for _, path := range lacks {
			if names[path] != nil {
				t.Errorf("%s: a find still has %s", when, path)
			}
		}
		if found.Coverage != "" {
			t.Errorf("%s: coverage %q", when, found.Coverage)
		}
	}
	index := sidecar.NewRepoIndexForTest(t, writer.Client, writer.SidecarId, world.RepoId(), true)
	index.InstallWriter(t)
	text := "Rest the beans a day.\n"
	write(writer, map[string]*string{"docs/rest.md": &text, "prices/old.txt": &text})

	landUnder(1, map[string]*string{"notes/x.md": &text, "prices/old.txt": nil})
	if version := write(writer, map[string]*string{"src/big.txt": &text}); landed == 0 || version != landed+1 || pushCount != 1 {
		t.Fatalf("the writer's push is version %d, its %d. try, the phone's %d", version, pushCount, landed)
	}
	world.SetIntercept(nil, nil)
	if through, _ := index.Indexed(t, sidecar.EvsMainRefName, false); through != landed-1 {
		t.Errorf("the names reach %d, with the phone's push at %d", through, landed)
	}
	check("after the writer's push", []string{"docs/rest.md", "notes/x.md", "src/big.txt"}, "prices/old.txt")
	next := write(writer, map[string]*string{"src/next.txt": &text})
	if through, _ := index.Indexed(t, sidecar.EvsMainRefName, false); through != next {
		t.Errorf("the next writer's names reach %d of %d", through, next)
	}
	check("after the next push", []string{"docs/rest.md", "notes/x.md", "src/big.txt", "src/next.txt"}, "prices/old.txt")

	// a rebuild's first push takes its lock, its second is the index
	landUnder(2, map[string]*string{"notes/y.md": &text, "notes/x.md": nil})
	if _, err := index.Repo().IndexRebuild(t.Context(), nil); err != nil || landed == 0 {
		t.Fatalf("a rebuild with the phone's push at %d: %v", landed, err)
	}
	world.SetIntercept(nil, nil)
	check("after the rebuild", []string{"docs/rest.md", "notes/y.md", "src/big.txt", "src/next.txt"}, "notes/x.md", "prices/old.txt")
	if _, live := index.Indexed(t, sidecar.EvsMainRefName, false, "docs/rest.md", "notes/x.md", "notes/y.md"); !slices.Equal(live, []string{"docs/rest.md", "notes/y.md"}) {
		t.Errorf("the rebuild holds the text of %v", live)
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

// How many reads of evs run makes, by every device.
func repoIndexReads(world *evsgit.World, run func()) int {
	count := atomic.Int64{}
	world.SetIntercept(func(request *http.Request) (*http.Response, error) {
		if strings.HasSuffix(request.URL.Path, "/read") {
			count.Add(1)
		}
		return nil, nil
	}, nil)
	defer world.SetIntercept(nil, nil)
	run()
	return int(count.Load())
}

// FILE-1: a builder that says which files it takes in next has several of them read at once, and each is what a read of
// it alone gives: small files of several pushes, an empty one, a small binary and a large one, one too large to be read
// with others, one that a later push wrote over, one that is gone, and one that never was.
func TestRepoIndexReadsAheadWhatAReadAloneGives(t *testing.T) {
	world := evsgit.NewWorld(t, gitTestWorldSettings(t))
	writer := world.Device("writer", nil)
	index := sidecar.NewRepoIndexForTest(t, writer.Client, writer.SidecarId, world.RepoId(), true)
	const pushCount, fileCount = 3, 40
	paths := []string{}
	random := make([]byte, 60*1024)
	for at := range random {
		random[at] = byte(at*at>>3 ^ at*31)
	}
	push := func(writes ...*sidecar.EvsPathWrite) {
		if _, err := index.Repo().WritePaths(t.Context(), &sidecar.EvsWritePathsArgs{Writes: writes}); err != nil {
			t.Fatal(err)
		}
	}
	for day := range pushCount {
		writes := []*sidecar.EvsPathWrite{}
		for page := range fileCount {
			path := fmt.Sprintf("day-%d/page-%02d.md", day, page)
			paths = append(paths, path)
			writes = append(writes, &sidecar.EvsPathWrite{Path: path, Content: strings.NewReader(fmt.Sprintf("Page %d of day %d.\n", page, day))})
		}
		push(writes...)
	}
	odd := map[string]string{
		"empty.md": "", "icon.png": "\x89PNG\x00\x01" + strings.Repeat("\x00\x02", 200), "blank.bin": strings.Repeat("\x00", 200*1024),
		"photo.jpg": string(random), "long.md": strings.Repeat("The same line, and one more word.\n", 4096) + string(bytes.ToValidUTF8(random, []byte("?"))),
	}
	writes := []*sidecar.EvsPathWrite{}
	for _, path := range slices.Sorted(maps.Keys(odd)) {
		writes = append(writes, &sidecar.EvsPathWrite{Path: path, Content: strings.NewReader(odd[path])})
		paths = append(paths, path)
	}
	push(writes...)
	push(&sidecar.EvsPathWrite{Path: "day-0/page-01.md", Content: strings.NewReader("Page 1, again.\n")}, &sidecar.EvsPathWrite{Path: "day-1/page-02.md", Remove: true})
	paths = append(paths, "never.md")
	slices.Sort(paths)

	alone, ahead := []string{}, []string{}
	aloneReads := repoIndexReads(world, func() { alone = index.States(t, sidecar.EvsMainRefName, false, paths...) })
	aheadReads := repoIndexReads(world, func() { ahead = index.States(t, sidecar.EvsMainRefName, true, paths...) })
	if !slices.Equal(alone, ahead) {
		for at := range alone {
			if alone[at] != ahead[at] {
				t.Errorf("ahead %q, alone %q", ahead[at], alone[at])
			}
		}
	}
	if aloneReads < len(paths) || len(paths)/2 < aheadReads {
		t.Errorf("%d files took %d reads alone and %d ahead", len(paths), aloneReads, aheadReads)
	}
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

// `ur evs index rebuild` (§11.14's settings and rebuild rows): a device that reads a git repo builds ur/index whole from
// every branch, though no push was ever indexed, and what was removed or moved since is not in it. A find then says
// nothing is left to index.
func TestIndexRebuildOfAGitRepo(t *testing.T) {
	world, writer, index, push := newRepoIndexWorld(t, false)
	index.Deafen()
	kept, moved, gone := "# Roasting\n\nRest the beans a day.\n", "Pour the darker roast second.\n", "An old price list.\n"
	push(map[string]*string{"docs/roasting.md": &kept, "docs/pour.md": &moved, "prices.txt": &gone})
	push(map[string]*string{"docs/pour.md": nil, "docs/pouring.md": &moved, "prices.txt": nil})
	paths := []string{"README.md", "docs/roasting.md", "docs/pour.md", "docs/pouring.md", "prices.txt"}
	if horizon, live := index.Indexed(t, sidecar.EvsMainRefName, true, paths...); horizon != 0 || len(live) != 0 {
		t.Fatalf("before the rebuild ur/index reaches %d and holds %v", horizon, live)
	}

	result, err := index.Repo().IndexRebuild(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.Version == 0 || result.Skipped != "" || result.EntryCount != 3 {
		t.Fatalf("the rebuild wrote %d documents at version %d, skipped %q", result.EntryCount, result.Version, result.Skipped)
	}
	horizon, live := index.Indexed(t, sidecar.EvsMainRefName, true, paths...)
	if horizon != 3 || !slices.Equal(live, []string{"README.md", "docs/roasting.md", "docs/pouring.md"}) {
		t.Fatalf("after the rebuild ur/index reaches %d and holds %v", horizon, live)
	}
	names, found := repoIndexNames(t, writer, world.RepoId(), true)
	if found.Coverage != "" || names["docs/pouring.md"] == nil || names["docs/pour.md"] != nil || names["prices.txt"] != nil {
		t.Fatalf("a find after the rebuild: %q, %v", found.Coverage, slices.Sorted(maps.Keys(names)))
	}
	status, err := index.Repo().IndexStatus(t.Context(), &sidecar.EvsIndexStatusArgs{Coverage: true})
	if err != nil {
		t.Fatal(err)
	}
	covered := []*sidecar.EvsIndexCoverage{}
	for _, root := range status.Roots {
		covered = append(covered, root.Coverage...)
	}
	if len(covered) != 1 || covered[0].Through != 3 || covered[0].IndexedThrough != 3 || covered[0].UnindexedCount != 0 {
		t.Fatalf("the status after the rebuild says %+v", covered)
	}
	// asked for by the branch's name or as the companion it is the same index, and no other ref has one here
	for _, args := range []*sidecar.EvsIndexRebuildArgs{{RefName: sidecar.EvsMainRefName}, {Companion: true}} {
		again, err := index.Repo().IndexRebuild(t.Context(), args)
		if err != nil || again.RefId != result.RefId || again.EntryCount != 3 {
			t.Fatalf("the rebuild asked with %+v: %+v, %v", args, again, err)
		}
	}
	// ur/index and ur/lfs are refs of files too, and neither has an index of its own to build
	for _, name := range [][]byte{sidecar.EvsIndexRefName, sidecar.EvsLfsRefName} {
		if built, err := index.Repo().IndexRebuild(t.Context(), &sidecar.EvsIndexRebuildArgs{RefName: name}); !errors.Is(err, sidecar.ErrEvsIndexNoRef) {
			t.Fatalf("a rebuild of %s's own index: %+v, %v", name, built, err)
		}
	}
}

// The same of a repo of plain folders, whose main keeps its own index: files pushed by a device that wrote none are
// found by their words after it, and ur/index, which covers git refs alone, has nothing to build.
func TestIndexRebuildOfPlainFolders(t *testing.T) {
	settings := gitTestWorldSettings(t)
	world := evsgit.NewWorld(t, settings)
	writer := world.Device("writer", nil)
	index := sidecar.NewRepoIndexForTest(t, writer.Client, writer.SidecarId, world.RepoId(), true)
	for _, writes := range [][]*sidecar.EvsPathWrite{
		{{Path: "notes/rest.md", Content: strings.NewReader("Rest the beans a day.\n")}, {Path: "prices.txt", Content: strings.NewReader("An old price list.\n")}},
		{{Path: "prices.txt", Remove: true}},
	} {
		if _, err := index.Repo().WritePaths(t.Context(), &sidecar.EvsWritePathsArgs{Writes: writes}); err != nil {
			t.Fatal(err)
		}
	}
	result, err := index.Repo().IndexRebuild(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, live := index.Indexed(t, sidecar.EvsMainRefName, false, "notes/rest.md", "prices.txt"); result.Version == 0 || !slices.Equal(live, []string{"notes/rest.md"}) {
		t.Fatalf("the rebuild at version %d left %v", result.Version, live)
	}
	if _, err := index.Repo().IndexRebuild(t.Context(), &sidecar.EvsIndexRebuildArgs{Companion: true}); !errors.Is(err, sidecar.ErrEvsIndexNoRef) {
		t.Fatalf("a rebuild of ur/index of plain folders: %v", err)
	}
}

// A git push's documents are searchable on the device that made it from its commit on (§11.14's companion row, "its own
// device searches the journal meanwhile"): each changed file, a tombstone for each file that went, nothing the push left
// alone, and none of it once the index a search holds covers the push.
func TestRepoIndexKeepsAGitPushsDocumentsForLocalSearches(t *testing.T) {
	_, _, index, push := newRepoIndexWorld(t, false)
	kept, first, second := "Rest the beans a day.\n", "Pour the darker roast second.\n", "Pour the darker roast first.\n"
	push(map[string]*string{"rest.md": &kept, "pour.md": &first, "old.md": &first})
	local := index.KeepLocal()
	push(map[string]*string{"pour.md": &second, "old.md": nil})
	if held := local(t, sidecar.EvsMainRefName, 0, "README.md", "rest.md", "pour.md", "old.md"); !slices.Equal(held, []string{"pour.md", "-old.md"}) {
		t.Fatalf("the push's documents: %v", held)
	}
	if err := index.Companion(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, live := index.Indexed(t, sidecar.EvsMainRefName, true, "rest.md", "pour.md", "old.md"); !slices.Equal(live, []string{"rest.md", "pour.md"}) {
		t.Fatalf("ur/index holds %v", live)
	}
	// the first push came before both of these
	if held := local(t, sidecar.EvsMainRefName, 3, "pour.md", "old.md"); held != nil {
		t.Fatalf("past version 3: %v", held)
	}
}

// The host that a Sidecar binds to its own client hands each push it commits to that Sidecar's searches.
func TestASidecarsSearchesHoldTheGitPushesItMakes(t *testing.T) {
	_, _, index, push := newRepoIndexWorld(t, false)
	local := index.KeepLocalOfASidecar(t)
	text := "Pour the darker roast second.\n"
	push(map[string]*string{"pour.md": &text})
	if held := local(t, sidecar.EvsMainRefName, 0, "README.md", "pour.md"); !slices.Equal(held, []string{"pour.md"}) {
		t.Fatalf("the Sidecar's searches hold %v of its own push", held)
	}
}

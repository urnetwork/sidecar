//go:build !js && !ios_extension && !sidecar_http

// What a device that holds a part of its network's names keeps, puts away and says it did not search.
package sidecar

import (
	"context"
	"crypto/sha256"
	"slices"
	"strings"
	"testing"
	"time"
)

// One partition of byteCount bytes in store, answering its key.
func writeTestFileNames(t *testing.T, store SidecarStore, byteCount int) string {
	t.Helper()
	key := fileNamesCacheKey(NewId(), NewId())
	if err := evsCacheWriteBytes(store, key, make([]byte, byteCount)); err != nil {
		t.Fatal(err)
	}
	return key
}

// The partitions store holds.
func readTestFileNames(t *testing.T, store SidecarStore) []string {
	t.Helper()
	entries, err := store.List("")
	if err != nil {
		t.Fatal(err)
	}
	keys := []string{}
	for _, entry := range entries {
		if len(entry.Name) == sha256.Size*2 {
			keys = append(keys, entry.Name)
		}
	}
	return keys
}

// A full cache keeps the repos opened or searched most recently and puts the rest away, however often a find of every
// repo fetched them. One that is used again comes back in, and the least recent goes.
func TestFileNamesCacheKeepsTheMostRecentRepos(t *testing.T) {
	store := newEvsTestStore(t)
	oldest, searched, opened := writeTestFileNames(t, store, 4000), writeTestFileNames(t, store, 4000), writeTestFileNames(t, store, 4000)
	entries, err := store.List("")
	if err != nil {
		t.Fatal(err)
	}
	room := 2 * entries[0].ByteCount
	if err := evsCacheWriteJson(store, fileNamesShelfName, &fileNamesShelf{SearchedMs: map[string]int64{searched: 200}}); err != nil {
		t.Fatal(err)
	}
	openedMs := map[string]int64{oldest: 100, opened: 300}
	trimFileNamesCache(store, openedMs, room, 400)
	keys := readTestFileNames(t, store)
	shelf := readFileNamesShelf(store)
	if len(keys) != 2 || !slices.Contains(keys, searched) || !slices.Contains(keys, opened) || len(shelf.AwayMs) != 1 || shelf.AwayMs[oldest] != 400 {
		t.Fatalf("the cache kept %v and put away %v", keys, shelf.AwayMs)
	}

	// the person opens the oldest again, and a find fetches it
	openedMs[oldest] = 500
	if err := evsCacheWriteBytes(store, oldest, make([]byte, 4000)); err != nil {
		t.Fatal(err)
	}
	trimFileNamesCache(store, openedMs, room, 600)
	keys, shelf = readTestFileNames(t, store), readFileNamesShelf(store)
	if len(keys) != 2 || !slices.Contains(keys, oldest) || !slices.Contains(keys, opened) || len(shelf.AwayMs) != 1 || shelf.AwayMs[searched] != 600 {
		t.Fatalf("after the oldest was opened the cache kept %v and put away %v", keys, shelf.AwayMs)
	}
}

// What a full cache puts away leaves the memory too: a find of it reads the names again, which gives them their place
// back and puts another repo's away.
func TestFileNamesCachePutsNamesAwayFromMemoryToo(t *testing.T) {
	store, settings := newEvsTestStore(t), DefaultEvsSettings()
	settings.NamesCacheByteCount = 1024 * 1024
	client := &EvsClient{args: &EvsClientArgs{Store: store}, settings: settings, pins: NewEvsPinStore(store, settings), clock: newTestConfigClock()}
	refId, indexId, head, auth := NewId(), NewId(), &indexRefHead{version: 1}, []byte("a policy")
	repos := []*EvsRepo{}
	for index := range 3 {
		repo := &EvsRepo{client: client, repoId: NewId()}
		repos = append(repos, repo)
		read := &EvsReadRecord{RefId: refId, Path: "notes/plan.md", EntryVersion: 1, PinVersion: 1, UsedAt: time.UnixMilli(int64(100 + index))}
		if err := client.pins.RaiseReadRecords(repo.repoId, []*EvsReadRecord{read}); err != nil {
			t.Fatal(err)
		}
	}
	held := func(when string, want ...bool) {
		t.Helper()
		for index, repo := range repos {
			if names := repo.heldNamesAt(refId, head, indexId, head, auth); (names != nil) != want[index] {
				t.Errorf("%s the memory holds the names of repo %d: %t, want %t", when, index, names != nil, want[index])
			}
		}
	}
	for _, repo := range repos {
		repo.cacheFileNames(&FileNames{HeadVersion: 1, RepoId: repo.repoId, RefId: refId}, head, indexId, head, auth)
	}
	held("with room for all", true, true, true)

	shelf, err := store.Directory("file-names", "search")
	if err != nil {
		t.Fatal(err)
	}
	entries, err := shelf.List(fileNamesCacheKey(repos[0].repoId, refId))
	if err != nil || len(entries) != 1 {
		t.Fatalf("the first repo's names are %d entries, %v", len(entries), err)
	}
	settings.NamesCacheByteCount = entries[0].ByteCount * 5 / 2
	last := repos[2]
	last.cacheFileNames(&FileNames{HeadVersion: 1, RepoId: last.repoId, RefId: refId}, head, indexId, head, auth)
	held("with room for two", false, true, true)
}

// A find lists and reads the index of every repo, and only a read of a file of the person's says they opened the repo.
func TestFileNamesCacheCountsNoIndexReadAsAnOpening(t *testing.T) {
	repoId, listedId, refId := NewId(), NewId(), NewId()
	pins := NewEvsPinStore(newEvsTestStore(t), DefaultEvsSettings())
	read := func(id Id, path string, ms int64) {
		t.Helper()
		if err := pins.RaiseReadRecords(id, []*EvsReadRecord{{RefId: refId, Path: path, EntryVersion: 1, PinVersion: 1, UsedAt: time.UnixMilli(ms)}}); err != nil {
			t.Fatal(err)
		}
	}
	read(repoId, "notes/plan.md", 100)
	for _, id := range []Id{repoId, listedId} {
		read(id, "", 150)
		read(id, ".ur-index", 200)
		read(id, ".ur-index/manifest", 300)
	}
	opened, err := pins.openedNames()
	if err != nil || len(opened) != 1 || opened[fileNamesCacheKey(repoId, refId)] != 100 {
		t.Fatalf("the repos count as opened at %v, %v", opened, err)
	}
}

// A phone and a browser keep 32 MiB of names and say which device lacks the rest. Every other device keeps them all.
func TestNamesCacheSettings(t *testing.T) {
	if settings := DefaultEvsSettings(); settings.NamesCacheByteCount != 0 || settings.NamesCacheWhere != "" {
		t.Fatalf("a daemon keeps %d bytes of names %q", settings.NamesCacheByteCount, settings.NamesCacheWhere)
	}
	for where, apply := range map[string]func(*EvsSettings){"on this phone": ApplyMobileEvsSettings, "in this browser": ApplyWorkerEvsSettings} {
		settings := DefaultEvsSettings()
		apply(settings)
		if settings.NamesCacheByteCount != 32*1024*1024 || settings.NamesCacheWhere != where || DefaultEvsSettings().NamesHeldCount <= settings.NamesHeldCount {
			t.Fatalf("a device keeps %d bytes of names %q, want 32 MiB %s", settings.NamesCacheByteCount, settings.NamesCacheWhere, where)
		}
	}
}

// A find of every repo passes over the names this device put away and says so in one line. Search more, or naming the
// repo, reads them, and notes the repo as searched first.
func TestFileFindSaysWhatItDidNotSearch(t *testing.T) {
	heldUrl, awayUrl := (&GitRemoteUrl{Network: "acme", RepoId: NewId()}).String(), (&GitRemoteUrl{Network: "acme", RepoId: NewId()}).String()
	var calls []string
	repo := func(url, name string, away bool) *FileFindRepo {
		return &FileFindRepo{Remote: EvsRepoRemote{Url: url}, Allow: func(string) bool { return true },
			Names: func(context.Context, []byte, bool) (*FileNames, error) {
				calls = append(calls, "read "+name)
				return &FileNames{Files: []*FileName{{Path: name, Kind: "file"}}}, nil
			},
			Away: func(context.Context, []byte) string {
				if away {
					return "on this phone"
				}
				return ""
			},
			Searched: func(context.Context, []byte) { calls = append(calls, "searched "+name) }}
	}
	repos := []*FileFindRepo{repo(heldUrl, "held.md", false), repo(awayUrl, "away.md", true), repo((&GitRemoteUrl{Network: "acme", RepoId: NewId()}).String(), "other.md", true)}
	find := func(args FileFindArgs) (paths []string, coverage string) {
		t.Helper()
		calls = nil
		out, err := FindRepoFiles(t.Context(), args, repos, time.Unix(0, 0), false)
		if err != nil {
			t.Fatal(err)
		}
		if (out.Away == nil) != (len(out.Coverage) == 0) || out.Away != nil && (out.Away.Count != 2 || !slices.Contains(out.Coverage, out.Away.Line)) {
			t.Errorf("a find of %+v says of the names put away %+v, and in all %q", args, out.Away, out.Coverage)
		}
		for _, file := range out.Files {
			paths = append(paths, file.Path)
		}
		return paths, strings.Join(out.Coverage, "\n")
	}
	if paths, coverage := find(FileFindArgs{Pattern: "*.md"}); !slices.Equal(paths, []string{heldUrl + "/held.md"}) || coverage != "2 repos not searched on this phone: Search more" || !slices.Equal(calls, []string{"read held.md"}) {
		t.Fatalf("a find gave %v, %q after %v", paths, coverage, calls)
	}
	if paths, coverage := find(FileFindArgs{Pattern: "*.md", More: true}); len(paths) != 3 || coverage != "" ||
		!slices.Equal(calls, []string{"read held.md", "searched away.md", "read away.md", "searched other.md", "read other.md"}) {
		t.Fatalf("Search more gave %v, %q after %v", paths, coverage, calls)
	}
	if paths, coverage := find(FileFindArgs{Pattern: "*.md", Path: awayUrl}); !slices.Equal(paths, []string{awayUrl + "/away.md"}) || coverage != "" || !slices.Equal(calls, []string{"searched away.md", "read away.md"}) {
		t.Fatalf("a find in the repo gave %v, %q after %v", paths, coverage, calls)
	}
}

// A person's own search, at the shell and in a session, says of how many repos the names were put away, and reads them too
// once the person presses Search more (DESIGN-COMPUTE §39.5, §39.20).
func TestFileCardsSearchMore(t *testing.T) {
	device := NewFileMentionDeviceForTest(t)
	writer := newEvsTestWriterOf(t, newEvsTestWorldOf(t, device.RepoId))
	if _, err := writer.write(t, "notes/plan.md", []byte("one\n")); err != nil {
		t.Fatal(err)
	}
	func() {
		writer.world.config.stateLock.Lock()
		defer writer.world.config.stateLock.Unlock()
		writer.world.config.readers = append(writer.world.config.readers, device.SidecarId)
	}()
	client := writer.test.client
	client.settings.NamesCacheByteCount, client.settings.NamesCacheWhere = 1024*1024, "on this phone"
	device.Attach(client)
	_, agentId := newTestFileAgent(t, device.core)
	shelf, key, err := writer.repo.namesShelf(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, from := range []struct{ what, agentId string }{{what: "the shell"}, {what: "a session", agentId: agentId.String()}} {
		// put away, and nobody asked for the repo since
		away := &fileNamesShelf{AwayMs: map[string]int64{key: client.clock.Now().UnixMilli()}}
		if err := evsCacheWriteJson(shelf, fileNamesShelfName, away); err != nil {
			t.Fatal(err)
		}
		for _, more := range []bool{false, true} {
			found, err := device.core.FileCards(t.Context(), FileOpenArgs{AgentId: from.agentId, Query: "plan", NamesOnly: true, More: more})
			if err != nil {
				t.Fatalf("%s, more %t: %v", from.what, more, err)
			}
			if more {
				if len(found.Cards) != 1 || !strings.HasSuffix(found.Cards[0].Path, "/notes/plan.md") || found.Away != nil {
					t.Errorf("%s with Search more shows %d files, and says %+v and %q", from.what, len(found.Cards), found.Away, found.Coverage)
				}
			} else if len(found.Cards) != 0 || found.Away == nil || found.Away.Count != 1 || !slices.Contains(found.Coverage, found.Away.Line) {
				t.Errorf("%s shows %d files, and says of the repo that was put away %+v and %q", from.what, len(found.Cards), found.Away, found.Coverage)
			}
		}
	}
}

// Search more asks for the repos that were away when it began. A device with room for two puts one away to read the third,
// and must not take that one for a repo the person asked for.
func TestFileFindSearchesMoreOnlyWhatWasAway(t *testing.T) {
	room, held, searched := 2, []string{"app.md", "docs.md"}, []string{}
	repos := []*FileFindRepo{}
	for _, name := range []string{"archive.md", "app.md", "docs.md"} {
		repos = append(repos, &FileFindRepo{Remote: EvsRepoRemote{Url: (&GitRemoteUrl{Network: "acme", RepoId: NewId()}).String()}, Allow: func(string) bool { return true },
			Names: func(context.Context, []byte, bool) (*FileNames, error) {
				if !slices.Contains(held, name) {
					// the one it read last goes first
					held = append([]string{name}, held...)[:room]
				}
				return &FileNames{Files: []*FileName{{Path: name, Kind: "file"}}}, nil
			},
			Away: func(context.Context, []byte) string {
				if slices.Contains(held, name) {
					return ""
				}
				return "on this phone"
			},
			Searched: func(context.Context, []byte) { searched = append(searched, name) }})
	}
	out, err := FindRepoFiles(t.Context(), FileFindArgs{Pattern: "*.md", More: true}, repos, time.Unix(0, 0), false)
	if err != nil || len(out.Files) != 3 || len(out.Coverage) != 0 || !slices.Equal(searched, []string{"archive.md"}) {
		t.Fatalf("Search more gave %+v after it asked for %v: %v", out, searched, err)
	}
}

// Offline, one line says when each repo's names were last known current, and which hosts were not asked. The find waits
// for the store once, and takes the other repos' names from the device.
func TestFileFindOfflineLine(t *testing.T) {
	now := time.Date(2026, 12, 14, 15, 30, 0, 0, time.UTC)
	repos, asked := []*FileFindRepo{}, 0
	for _, held := range []struct{ name, since string }{{name: "notes", since: "09:10"}, {name: "app", since: "14:02"}} {
		names := func() (*FileNames, error) {
			return &FileNames{Files: []*FileName{{Path: "report.md", Kind: "file"}}, Coverage: "offline, last pin 3 (1h28m0s old)", OfflineSince: held.since}, nil
		}
		repos = append(repos, &FileFindRepo{Remote: EvsRepoRemote{Url: "ur://acme/" + held.name}, Allow: func(string) bool { return true },
			Names: func(context.Context, []byte, bool) (*FileNames, error) {
				asked++
				return names()
			},
			Held: func(context.Context, []byte) (*FileNames, error) { return names() }})
	}
	out, err := FindRepoFiles(t.Context(), FileFindArgs{Query: "report"}, repos, now, false)
	if err != nil || len(out.Files) != 2 || asked != 1 {
		t.Fatalf("offline %+v, %v after the store was asked %d times", out, err, asked)
	}
	const line = "Offline: ur://acme/app as of 14:02, ur://acme/notes as of 09:10"
	if !slices.Equal(out.Coverage, []string{line}) {
		t.Fatalf("offline the find says %q", out.Coverage)
	}
	if coverage := fileHostsCoverage(out.Coverage, []string{"build1"}); !slices.Equal(coverage, []string{line + "; build1 not searched"}) || !slices.Equal(out.Coverage, []string{line}) {
		t.Fatalf("offline with a host the find says %q", coverage)
	}
	if coverage := fileHostsCoverage(nil, []string{"build1", "build2"}); !slices.Equal(coverage, []string{"build1, build2 not searched"}) {
		t.Fatalf("online with hosts the find says %q", coverage)
	}
	for _, moment := range []struct {
		at   time.Time
		want string
	}{
		{at: now.Add(-88 * time.Minute), want: "14:02"}, {at: now.AddDate(0, 0, -1), want: "Dec 13 15:30"}, {at: now.AddDate(-1, 0, 0), want: "Dec 14, 2025 15:30"},
	} {
		if text := fileAsOf(moment.at, now); text != moment.want {
			t.Fatalf("%v reads as %q, want %q", moment.at, text, moment.want)
		}
	}
	for withheld, want := range []string{"", "1 file from an untrusted writer withheld", "2 files from untrusted writers withheld"} {
		if text := (&FileFindResult{Withheld: withheld}).WithheldLine(); text != want {
			t.Fatalf("%d withheld files read as %q", withheld, text)
		}
	}
}

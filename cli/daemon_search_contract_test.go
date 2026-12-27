//go:build sidecar_e2e

package cli

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

type searchContractFile struct {
	repoId, refId  sidecar.Id
	path, content  string
	writer, reader *sidecar.EvsRepo
	commit         *sidecar.EvsWriteResult
	signedTime     time.Time
	docKey         string
}

// §16.10 and FS-80: ordinary grants and signed writes put two repositories in
// scope. Compare time-only listing, cache rebuild and per-repo reasons with the
// independently verified file commits and the admin's actual index setting.
func TestDaemonSearchReportsTimeBoundsAndPartialScope(t *testing.T) {
	testDaemonSearchReportsTimeBoundsAndPartialScope(t, false)
}

// The same fixture's time bounds alone, with no path prefix, as a test of its own, as its subtest was: the scopes the
// test above goes on to compare are checked whatever this one finds.
func TestDaemonSearchReportsTimeBoundsAlone(t *testing.T) {
	testDaemonSearchReportsTimeBoundsAndPartialScope(t, true)
}

// The fixture both tests above share, through the path-and-time query, then the time bounds alone where
// timeBoundsAlone says, and the cache rebuild and per-repo reasons where it does not.
func testDaemonSearchReportsTimeBoundsAndPartialScope(t *testing.T, timeBoundsAlone bool) {
	world, engines, devices := newDaemonSearchReaderWorld(t, 1, true)
	pair := devices[0]
	const term = "sanderling"
	files := []*searchContractFile{
		{path: "morning-sanderling.txt", content: "Sanderling count at sunrise.\n"},
		{path: "evening-sanderling.txt", content: "Sanderling count near dusk.\n"},
	}
	keys, err := urDaemonGkmClient(pair.writer)
	if err != nil {
		t.Fatal(err)
	}
	writerEvs, err := urDaemonEvsClient(pair.writer)
	if err != nil {
		t.Fatal(err)
	}
	waitDaemonSearchReaderFormat2(t, world, writerEvs)
	for _, f := range files {
		f.repoId, err = engines.CreateRepo(world.ctx, &enginenet.CreateRepoArgs{
			Sidecar: pair.writer, Gkm: keys, Kind: protocol.RepoKind_REPO_KIND_GENERAL,
		})
		if err != nil {
			t.Fatal(err)
		}
		f.writer = writerEvs.Repo(f.repoId)
		f.commit, err = f.writer.Write(world.ctx, &sidecar.EvsWriteArgs{
			Path: f.path, Content: strings.NewReader(f.content), Size: int64(len(f.content)),
		})
		if err != nil || f.commit == nil || f.commit.Version == 0 || f.commit.PathVersion == 0 || f.commit.PushId == (sidecar.Id{}) {
			t.Fatalf("writing %s: %+v, %v", f.path, f.commit, err)
		}
		f.refId, err = f.writer.RefIdOf(world.ctx, sidecar.EvsMainRefName)
		if err != nil || f.refId == (sidecar.Id{}) {
			t.Fatalf("finding %s's ref: %v", f.path, err)
		}
		f.reader = testDaemonGitReader(t, world, engines, pair.writer, pair.reader, f.repoId).Repo(f.repoId)
		history, err := f.reader.History(world.ctx, &sidecar.EvsReadArgs{RefId: &f.refId, Path: f.path, Fresh: true})
		if err != nil || history == nil || history.RefId != f.refId || len(history.Versions) != 1 || history.Versions[0] == nil {
			t.Fatalf("reading verified history for %s: %+v, %v", f.path, history, err)
		}
		head := history.Versions[0]
		if head.Time.IsZero() || head.Removed || head.Ignored || head.Version != f.commit.PathVersion ||
			head.CommitVersion != f.commit.Version || head.PushId != f.commit.PushId ||
			head.SignerSidecarId != pair.writer.Identity().SidecarId {
			t.Fatalf("the reader verified another commit for %s: %+v", f.path, head)
		}
		f.signedTime = head.Time.UTC().Truncate(time.Second)
		world.net.Clock().Advance(5 * time.Second)
	}
	morning, evening := files[0], files[1]
	if morning.repoId == evening.repoId || !morning.signedTime.Before(evening.signedTime) {
		t.Fatal("the fixture needs distinct signed commits in distinct repositories")
	}

	client := dialDaemonSearchReaders(t, world, devices)
	defer client.Close()
	for _, f := range files {
		syncDaemonReaderRepo(t, world, client, pair.networkId, f.repoId)
	}
	network := pair.networkId.String()
	query := func(t *testing.T, text string, filters *sidecar.SearchToolFilters, named *searchContractFile) *sidecar.SearchToolResult {
		t.Helper()
		request := &urSearchParams{Network: network, SearchToolArgs: sidecar.SearchToolArgs{
			Query: text, Scope: "network", Verify: "local", Filters: filters,
		}}
		if named != nil {
			request.Scope = "repo"
			request.Repos = []string{"id:" + named.repoId.String()}
		}
		result := &sidecar.SearchToolResult{}
		if err := client.Call(world.ctx, sidecar.DaemonMethodSearch, request, false, result); err != nil {
			t.Fatalf("ordinary search %s: %v", request.Scope, err)
		}
		if !result.Status.Complete || result.Status.TooBroad || result.Status.NextCursor != "" || result.Status.Tainted {
			t.Fatalf("ordinary search did not finish cleanly: %+v", result.Status)
		}
		for _, row := range result.Coverage {
			if row != nil && row.Uncovered != nil && *row.Uncovered != 0 {
				t.Fatalf("the index covers every change, and the search gives %d not yet searchable", *row.Uncovered)
			}
		}
		return result
	}
	coverage := func(t *testing.T, result *sidecar.SearchToolResult, f *searchContractFile, state string) {
		t.Helper()
		var count int
		for _, row := range result.Coverage {
			if row == nil || row.RepoId != f.repoId.String() {
				continue
			}
			count++
			if row.RefId != f.refId.String() || row.State != state {
				t.Fatalf("%s coverage, want %s: %+v", f.path, state, row)
			}
		}
		if count != 1 {
			t.Fatalf("%s appeared in %d coverage rows, want one", f.path, count)
		}
	}
	indexedHits := func(t *testing.T, result *sidecar.SearchToolResult, want ...*searchContractFile) {
		t.Helper()
		if len(result.Hits) != len(want) {
			t.Fatalf("search returned %d hits, want %d", len(result.Hits), len(want))
		}
		for _, f := range want {
			index := slices.IndexFunc(result.Hits, func(hit *sidecar.SearchToolHit) bool {
				return hit != nil && hit.RepoId == f.repoId.String()
			})
			if index < 0 {
				t.Fatalf("verified indexed file %s is missing", f.path)
			}
			hit := result.Hits[index]
			key := checkDaemonSearchFileHit(t, hit, network, f.repoId, f.refId, f.path, f.commit.PathVersion)
			if hit.Time != f.signedTime.Format(time.RFC3339) || (f.docKey != "" && key != f.docKey) {
				t.Fatalf("hit for %s changed its signed time or document identity", f.path)
			}
			f.docKey = key
		}
	}
	namedStatus := func(f *searchContractFile, on bool) {
		t.Helper()
		request := &urSearchStatusParams{Network: network, Scope: "network",
			SearchStatusToolArgs: sidecar.SearchStatusToolArgs{Repos: []string{"id:" + f.repoId.String()}},
		}
		var status sidecar.SearchStatusToolResult
		if err := client.Call(world.ctx, sidecar.DaemonMethodSearchStatus, request, false, &status); err != nil {
			t.Fatal(err)
		}
		if len(status.Repos) != 1 || status.Repos[0] == nil || status.Repos[0].RepoId != f.repoId.String() ||
			status.Repos[0].IndexOn != on || !status.Repos[0].FormatSupported {
			t.Fatalf("named status for %s, expected index on=%t: %+v", f.path, on, status)
		}
		if uncovered := status.Repos[0].Uncovered; uncovered != nil && *uncovered != 0 {
			t.Fatalf("the index covers every change of %s, and the status gives %d not yet searchable", f.path, *uncovered)
		}
		if on {
			if len(status.Excluded) != 0 {
				t.Fatalf("named status excluded indexed %s: %+v", f.path, status.Excluded)
			}
			return
		}
		want := sidecar.SearchToolExclusion{RepoId: f.repoId.String(), RefId: f.refId.String(), Reason: sidecar.SearchExcludedIndexOff}
		if len(status.Excluded) != 1 || status.Excluded[0] == nil || *status.Excluded[0] != want {
			t.Fatalf("named status omitted the disabled ref of %s: %+v", f.path, status.Excluded)
		}
	}

	initial := query(t, term, nil, nil)
	indexedHits(t, initial, morning, evening)
	if morning.docKey == evening.docKey {
		t.Fatal("the two committed files shared a document identity")
	}
	for _, f := range files {
		coverage(t, initial, f, "searched")
		namedStatus(f, true)
	}
	bound := evening.signedTime.Format(time.RFC3339)
	filters := &sidecar.SearchToolFilters{PathPrefix: "evening-", Since: bound, Until: bound}
	indexedHits(t, query(t, "", filters, nil), evening)
	timed := query(t, "", &sidecar.SearchToolFilters{Since: bound, Until: bound}, nil)
	indexedHits(t, timed, evening)
	coverage(t, timed, morning, "searched")
	coverage(t, timed, evening, "searched")
	if timeBoundsAlone {
		return
	}

	cache, err := pair.reader.SearchCache()
	if err != nil {
		t.Fatal(err)
	}
	if err := pair.reader.DropSearchCache(&evening.repoId); err != nil {
		t.Fatal(err)
	}
	if held, err := cache.Ref(evening.repoId, evening.refId); err != nil || held != nil {
		t.Fatalf("the requested local cache was not evicted: %+v, %v", held, err)
	}
	if held, err := cache.Ref(morning.repoId, morning.refId); err != nil || held == nil ||
		held.RefVersion != morning.commit.Version {
		t.Fatalf("the other repository's verified cache changed during scoped eviction: %+v, %v", held, err)
	}
	syncDaemonReaderRepo(t, world, client, pair.networkId, evening.repoId)
	rebuilt := query(t, term, nil, nil)
	indexedHits(t, rebuilt, morning, evening)
	for _, f := range files {
		coverage(t, rebuilt, f, "searched")
		namedStatus(f, true)
	}

	off, err := morning.writer.IndexSettings(world.ctx, &sidecar.EvsIndexSettingsArgs{Action: sidecar.EvsIndexOff})
	if err != nil || off == nil || len(off.Roots) != 1 || off.Roots[0] == nil {
		t.Fatalf("turning off the morning index: %+v, %v", off, err)
	}
	root := off.Roots[0]
	if root.RefId != morning.refId || root.Companion || !root.Off || root.Waiting || root.Version == 0 || root.RemovedCount == 0 {
		t.Fatalf("the admin did not commit off and remove the populated index: %+v", root)
	}
	held, err := morning.reader.IndexStatus(world.ctx, nil)
	if err != nil || held == nil || !slices.ContainsFunc(held.Roots, func(status *sidecar.EvsIndexRootStatus) bool {
		return status != nil && status.RefId == morning.refId && !status.Companion &&
			status.State == sidecar.EvsIndexStateOff && status.SettingsVersion == root.Version
	}) {
		t.Fatalf("the granted reader did not verify the signed off setting: %+v, %v", held, err)
	}
	syncDaemonReaderRepo(t, world, client, pair.networkId, morning.repoId)

	partial := query(t, term, nil, nil)
	indexedHits(t, partial, evening)
	coverage(t, partial, evening, "searched")
	coverage(t, partial, morning, sidecar.SearchExcludedIndexOff)
	namedStatus(evening, true)
	namedStatus(morning, false)
	t.Log("the indexed repository stayed searchable while the disabled repository was excluded with its exact reason")

	var content strings.Builder
	file, err := morning.reader.ReadHead(world.ctx, &sidecar.EvsReadArgs{
		RefId: &morning.refId, Path: morning.path, Fresh: true, Provenance: true,
	}, &content)
	if err != nil || file == nil || file.RefId != morning.refId || file.HeadVersion <= morning.commit.Version ||
		file.Version != morning.commit.PathVersion || file.SignerSidecarId != pair.writer.Identity().SidecarId ||
		file.PushId != morning.commit.PushId || content.String() != morning.content {
		t.Fatalf("verifying the file at the newer off head: %+v, %v", file, err)
	}
	named := query(t, term, nil, morning)
	coverage(t, named, morning, sidecar.SearchExcludedIndexOff)
	if len(named.Coverage) != 1 || len(named.Hits) != 1 || named.Hits[0] == nil {
		t.Fatal("the named scan did not return exactly the disabled repository's file")
	}
	hit := named.Hits[0]
	if hit.RepoId != morning.repoId.String() || hit.Ref != morning.refId.String() || hit.Network != network ||
		hit.Doc.Type != "file" || hit.Doc.Key != morning.docKey || hit.Source != "content" || hit.Match != "confirmed" ||
		hit.Version != morning.commit.PathVersion || hit.Open == nil || hit.Open.Tool != "evs_read" ||
		hit.Open.Arguments["repo"] != morning.repoId.String() || hit.Open.Arguments["path"] != morning.path ||
		hit.Open.Arguments["version"] != float64(file.Version) {
		t.Fatalf("the named scan lost the original signed file's identity or open action: %+v", hit)
	}

	var status sidecar.SearchStatusToolResult
	request := &urSearchStatusParams{Network: network, Scope: "network"}
	if err := client.Call(world.ctx, sidecar.DaemonMethodSearchStatus, request, false, &status); err != nil {
		t.Fatal(err)
	}
	if len(status.Repos) != 1 || status.Repos[0] == nil || !status.Repos[0].IndexOn {
		t.Fatalf("network status did not report the remaining index: %+v", status.Repos)
	}
	want := sidecar.SearchToolExclusion{RepoId: morning.repoId.String(), RefId: morning.refId.String(), Reason: sidecar.SearchExcludedIndexOff}
	excluded := 0
	for _, row := range status.Excluded {
		if row != nil && (row.RepoId == morning.repoId.String() || row.RepoId == evening.repoId.String()) {
			if *row != want {
				t.Fatalf("network status has an incorrect exclusion: %+v", row)
			}
			excluded++
		}
	}
	if excluded != 1 {
		t.Fatalf("network status reported %d exclusions for the fixture, want one", excluded)
	}
}

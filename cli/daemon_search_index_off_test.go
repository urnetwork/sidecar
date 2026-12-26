package main

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// FS-80 and §11.14: the granted reader can search the names it has verified
// by naming the repository, even after its admin turns the index off.
func TestDaemonSearchNamedRepoScansGrantedFileWithIndexOff(t *testing.T) {
	world, engines, devices := newDaemonSearchReaderWorld(t, 1, true)
	pair := devices[0]
	writer, reader := pair.writer, pair.reader
	keys, err := urDaemonGkmClient(writer)
	if err != nil {
		t.Fatal(err)
	}
	repoId, err := engines.CreateRepo(world.ctx, &enginenet.CreateRepoArgs{
		Sidecar: writer, Gkm: keys, Kind: protocol.RepoKind_REPO_KIND_GENERAL,
	})
	if err != nil {
		t.Fatal(err)
	}
	writerEvs, err := urDaemonEvsClient(writer)
	if err != nil {
		t.Fatal(err)
	}
	waitDaemonSearchReaderFormat2(t, world, writerEvs)
	writerRepo := writerEvs.Repo(repoId)

	const path, nameTerm, indexedTerm = "sanderling-survey.txt", "sanderling", "sandbar"
	const content = "Sandbar survey at the eastern bank.\n"
	commit, err := writerRepo.Write(world.ctx, &sidecar.EvsWriteArgs{
		Path: path, Content: strings.NewReader(content), Size: int64(len(content)),
	})
	if err != nil || commit == nil || commit.Version == 0 || commit.PathVersion == 0 || commit.PushId == (sidecar.Id{}) {
		t.Fatalf("ordinary file commit in repo %s: %+v, %v", repoId, commit, err)
	}
	refId, err := writerRepo.RefIdOf(world.ctx, sidecar.EvsMainRefName)
	if err != nil || refId == (sidecar.Id{}) {
		t.Fatalf("main ref in repo %s: %s, %v", repoId, refId, err)
	}
	readerEvs := testDaemonGitReader(t, world, engines, writer, reader, repoId)
	readerRepo := readerEvs.Repo(repoId)
	listing, err := readerRepo.List(world.ctx, &sidecar.EvsReadArgs{RefName: sidecar.EvsMainRefName, Fresh: true})
	if err != nil || listing == nil || listing.RefId != refId || listing.HeadVersion != commit.Version ||
		!slices.ContainsFunc(listing.Entries, func(entry *sidecar.EvsListEntry) bool { return string(entry.Name) == path }) {
		t.Fatalf("granted reader's listing for repo %s: %+v, %v", repoId, listing, err)
	}

	client := dialDaemonSearchReaders(t, world, devices)
	defer client.Close()
	syncDaemonReaderRepo(t, world, client, pair.networkId, repoId)
	network := pair.networkId.String()
	query := func(term, scope, wantState string) *sidecar.SearchToolResult {
		t.Helper()
		params := &urSearchParams{Network: network, SearchToolArgs: sidecar.SearchToolArgs{
			Query: term, Scope: scope, Verify: "local",
		}}
		if scope == "repo" {
			params.Repos = []string{"id:" + repoId.String()}
		}
		result := &sidecar.SearchToolResult{}
		if err := client.Call(world.ctx, sidecar.DaemonMethodSearch, params, false, result); err != nil {
			t.Fatal(err)
		}
		if !result.Status.Complete || result.Status.TooBroad || result.Status.NextCursor != "" {
			t.Fatalf("%s search for %q did not complete: %+v", scope, term, result.Status)
		}
		var count int
		for _, row := range result.Coverage {
			if row.RepoId != repoId.String() {
				continue
			}
			count++
			if row.RefId != refId.String() || row.State != wantState {
				t.Fatalf("%s search coverage for %s, want %q: %+v", scope, repoId, wantState, row)
			}
		}
		if count != 1 || (scope == "repo" && len(result.Coverage) != 1) {
			t.Fatalf("%s search did not report the selected ref exactly once: %+v", scope, result.Coverage)
		}
		return result
	}
	indexed := query(indexedTerm, "network", "searched")
	if len(indexed.Hits) != 1 {
		t.Fatalf("indexed query returned %d hits, want the written file", len(indexed.Hits))
	}
	docKey := checkDaemonSearchFileHit(t, indexed.Hits[0], network, repoId, refId, path, commit.PathVersion)

	// `ur evs index <repo> status` says how far each ref is searchable, a line under its root
	methods := urEvsIndexMethods(&testUrEvsTarget{client: readerEvs})
	statusOf := slices.IndexFunc(methods, func(method *sidecar.DaemonMethod) bool { return method.Name == urMethodEvsIndexStatus })
	if statusOf < 0 {
		t.Fatal("the daemon serves no index status")
	}
	encoded, err := json.Marshal(&urEvsIndexParams{RepoId: repoId.String()})
	if err != nil {
		t.Fatal(err)
	}
	shown, err := methods[statusOf].Handler(world.ctx, &sidecar.DaemonCall{Params: encoded})
	if err != nil {
		t.Fatal(err)
	}
	covered := "  ref " + refId.String() + ": searchable through version "
	if lines := shown.(*urEvsRepoReply).Lines; !slices.ContainsFunc(lines, func(line string) bool {
		return strings.HasPrefix(line, covered) && strings.HasSuffix(line, ", 0 change(s) not yet searchable")
	}) {
		t.Fatalf("the status of a searched repo does not say how far it is searchable: %q", lines)
	}

	off, err := writerRepo.IndexSettings(world.ctx, &sidecar.EvsIndexSettingsArgs{Action: sidecar.EvsIndexOff})
	if err != nil || off == nil || len(off.Roots) != 1 || off.Roots[0] == nil {
		t.Fatalf("admin turning off the repo index: %+v, %v", off, err)
	}
	root := off.Roots[0]
	if root.RefId != refId || root.Companion || !root.Off || root.Waiting || root.Version == 0 || root.RemovedCount == 0 {
		t.Fatalf("admin did not commit off and remove the populated index: %+v", root)
	}
	// evs sends the off push's hint and raises its head cache in step 8, after the push's reply (§11.9's cache row),
	// so until the reader hears of the push its reads may still be served the head before it: its status would read
	// the index as it stood before the off, or find the head moving under its walk. As a hint sends the reader's next
	// read past the cache, it reads main's head fresh first, which holds each read of the status at or past the off.
	offListing, err := readerRepo.List(world.ctx, &sidecar.EvsReadArgs{RefName: sidecar.EvsMainRefName, Fresh: true})
	if err != nil || offListing == nil || offListing.RefId != refId || offListing.HeadVersion <= commit.Version ||
		!slices.ContainsFunc(offListing.Entries, func(entry *sidecar.EvsListEntry) bool { return string(entry.Name) == path }) {
		t.Fatalf("granted reader's fresh listing of repo %s after the off: %+v, %v", repoId, offListing, err)
	}
	status, err := readerRepo.IndexStatus(world.ctx, nil)
	if err != nil || status == nil || !slices.ContainsFunc(status.Roots, func(s *sidecar.EvsIndexRootStatus) bool {
		return s != nil && s.RefId == refId && !s.Companion && s.RootNumber == root.RootNumber &&
			s.State == sidecar.EvsIndexStateOff && s.SettingsVersion == root.Version
	}) {
		t.Fatalf("granted reader did not verify the admin's off settings: %+v, %v", status, err)
	}
	// what `rg --files` and a find print: without a names partition the pushes hold every name
	names, err := readerRepo.FileNames(world.ctx, sidecar.EvsMainRefName, false)
	if err != nil || names.Coverage != "" || names.HeadVersion != offListing.HeadVersion ||
		!slices.ContainsFunc(names.Files, func(file *sidecar.FileName) bool { return file.Path == path && file.Version == commit.PathVersion }) {
		t.Fatalf("granted reader's file names with the index off: %+v, %v", names, err)
	}
	syncDaemonReaderRepo(t, world, client, pair.networkId, repoId)

	// The ordinary head read records the verified name at the new ref pin.
	// Its signed provenance makes the main-ref open action available.
	var read strings.Builder
	file, err := readerRepo.ReadHead(world.ctx, &sidecar.EvsReadArgs{
		RefName: sidecar.EvsMainRefName, Path: path, Fresh: true, Provenance: true,
	}, &read)
	if err != nil || file == nil || file.Path != path || file.RefId != refId || file.HeadVersion <= commit.Version ||
		file.Version != commit.PathVersion || file.CommitVersion != commit.Version || file.PushId != commit.PushId ||
		file.SignerSidecarId != writer.Identity().SidecarId || file.Time.IsZero() || file.Provenance == nil ||
		file.Provenance.Tainted || file.Provenance.Imported || read.String() != content {
		t.Fatalf("granted head read did not verify the original file at the off head: %+v, %v", file, err)
	}

	if broad := query(nameTerm, "network", sidecar.SearchExcludedIndexOff); len(broad.Hits) != 0 {
		t.Fatalf("network search returned %d hits with the index off, want zero", len(broad.Hits))
	}
	named := query(nameTerm, "repo", sidecar.SearchExcludedIndexOff)
	if len(named.Hits) != 1 || named.Counts.Repos != 1 || named.Counts.Excluded != 0 {
		t.Fatalf("named-repo search did not scan the verified name: %+v", named)
	}
	hit := named.Hits[0]
	// by text and not by field: the read above left this device the file's newest version, and the scan checks that
	if hit == nil || hit.Network != network || hit.RepoId != repoId.String() || hit.Ref != refId.String() ||
		hit.Doc.Type != "file" || hit.Doc.Key != docKey || hit.Version != file.Version ||
		hit.Time != file.Time.UTC().Format(time.RFC3339) || hit.Source != "content" || hit.Partition != "current" ||
		hit.Match != "confirmed" || hit.By != "text" || hit.Stub || hit.Indexer != "" {
		t.Fatalf("named scan did not identify the verified file: %+v", hit)
	}
	if hit.Open == nil || hit.Open.Tool != "evs_read" || hit.Open.Arguments["repo"] != repoId.String() ||
		hit.Open.Arguments["path"] != path || hit.Open.Arguments["version"] != float64(file.Version) {
		t.Fatalf("named scan did not give the verified file's open action: %+v", hit.Open)
	}
}

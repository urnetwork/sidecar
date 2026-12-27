//go:build !ios_extension && !sidecar_http

// The real file tools and the repo boundary share one ordered find.
package sidecar

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A word match can be filtered by glob. A glob alone keeps depth-first order.
func TestFileFindWorkspaceWriteAndRank(t *testing.T) {
	workspace, err := newHarnessWorkspace(&harnessWorkspaceArgs{CapByteCount: 1024 * 1024})
	if err != nil {
		t.Fatal(err)
	}
	defer workspace.Remove()
	for _, name := range []string{"finance/Q3-budget.md", "finance/.old-Q3-budget.md", "finance/a.md", "finance.md"} {
		if _, err := workspace.WriteFile(name, []byte("body")); err != nil {
			t.Fatal(err)
		}
	}
	names := []*fileNameSet{workspace.names.findSet(DefaultFileFindSettings())}
	out, err := findFileNames(context.Background(), FileFindArgs{Pattern: "*.md", Query: "q3 budget", Limit: 1}, DefaultFileFindSettings(), time.Unix(0, 0), names, &fileFindAccess{})
	if err != nil || len(out.Files) != 1 || out.Files[0].Path != "finance/Q3-budget.md" || out.Remaining != 1 {
		t.Fatalf("rank %+v, %v", out, err)
	}
	out, err = findFileNames(context.Background(), FileFindArgs{Pattern: "*.md"}, DefaultFileFindSettings(), time.Unix(0, 0), names, &fileFindAccess{})
	if err != nil || len(out.Files) != 4 || out.Files[3].Path != "finance.md" {
		t.Fatalf("glob %+v, %v", out, err)
	}
}

// OPEN-6. One device knows the network's label and another only its id: a path one of them showed finds the file on the
// other, under the name it was asked by. Another network's id or label finds nothing.
func TestFileFindByTheNetworksIdOrLabel(t *testing.T) {
	identity, repoId := &SidecarIdentity{NetworkId: NewId()}, NewId()
	labeled, canonical := (&GitRemoteUrl{Network: "amber-river", RepoId: repoId}).String(), EvsRepoIdUrl(identity, repoId)
	repo := &FileFindRepo{Remote: EvsRepoRemote{Url: labeled}, IdUrl: canonical, Allow: func(string) bool { return true },
		Names: func(context.Context, []byte, bool) (*FileNames, error) {
			return &FileNames{RepoId: repoId, Files: []*FileName{{Path: "notes/123.md", Kind: "file"}, {Path: "other.md", Kind: "file"}}}, nil
		}}
	find := func(path string) (*FileFindResult, error) {
		return FindRepoFiles(t.Context(), FileFindArgs{Path: path, Pattern: "*"}, []*FileFindRepo{repo}, time.Unix(0, 0), false)
	}
	for _, root := range []string{labeled, canonical, labeled + "@main", canonical + "@main"} {
		out, err := find(root + "/notes/123.md")
		if err != nil || len(out.Files) != 1 || out.Files[0].Path != root+"/notes/123.md" {
			t.Errorf("the file by %s is %+v, %v", root, out, err)
		}
	}
	for _, other := range []string{EvsRepoIdUrl(&SidecarIdentity{NetworkId: NewId()}, repoId), EvsRepoIdUrl(identity, NewId()), "ur://other/id:" + repoId.String()} {
		if out, err := find(other + "/notes/123.md"); !errors.Is(err, errHarnessDesignNotAllowed) {
			t.Errorf("%s answers %+v, %v", other, out, err)
		}
	}
	if EvsRepoIdUrl(nil, repoId) != "" || EvsRepoIdUrl(&SidecarIdentity{}, repoId) != "" {
		t.Error("a device before enrollment names a repo")
	}
}

// An offline pin can contribute names only after both access checks. The
// ref is selected by its full authority and the guard can revoke one path.
func TestFileFindOfflineGuardAndTaint(t *testing.T) {
	ctx := context.Background()
	remote := (&GitRemoteUrl{Network: "example", RepoId: NewId()}).String()
	calls := 0
	repo := &FileFindRepo{Remote: EvsRepoRemote{Url: remote}, Allow: func(name string) bool { return name != "restricted.md" }, Names: func(context.Context, []byte, bool) (*FileNames, error) {
		calls++
		return &FileNames{Files: []*FileName{{Path: "visible.md", Kind: "file"}, {Path: "restricted.md", Kind: "file"}, {Path: "foreign.md", Kind: "file", Tainted: true}}, Coverage: "offline"}, nil
	}}
	args := FileFindArgs{Path: remote, Pattern: "*.md"}
	run := func(tainted bool) (*FileFindResult, error) {
		return FindRepoFiles(ctx, args, []*FileFindRepo{repo}, time.Unix(0, 0), tainted)
	}
	out, err := run(false)
	if err != nil || len(out.Files) != 1 || out.Files[0].Path != remote+"/visible.md" || out.Withheld != 1 || len(out.Coverage) != 1 {
		t.Fatalf("offline %+v, %v", out, err)
	}
	args.Untrusted = "include"
	if _, err := run(false); err == nil {
		t.Fatal("untrusted result without taint")
	}
	if out, err := run(true); err != nil || len(out.Files) != 2 {
		t.Fatalf("included %+v, %v", out, err)
	}
	before := calls
	args.Path += "suffix"
	if _, err := run(true); err == nil || calls != before {
		t.Fatal("confused repo authorities")
	}
}

// A renamed path resolves by identity. A later creation at the old spelling
// and a reader without access to the moved file get no history hit.
func TestFileFindHistoryFollowsOnlyTheOriginal(t *testing.T) {
	now := time.Date(2026, 12, 4, 14, 0, 0, 0, time.UTC)
	id, device := NewId(), NewId()
	scope := fileScope{where: 2, deviceId: device}
	turns := []*fileTurn{{user: "quarterly forecast", seconds: now.AddDate(0, 0, -1).Unix(), links: []*protocol.FileLink{{Kind: 1, Who: 1, Where: 2, SidecarId: device.Bytes(), FileId: id.Bytes(), Path: "old.md"}}}}
	moved := newFileNameSet(scope, "", &fileCandidate{file: &FileName{Path: "new.md", FileId: id}})
	other := newFileNameSet(fileScope{}, "", &fileCandidate{file: &FileName{Path: "old.md", FileId: NewId()}})
	names := []*fileNameSet{moved, other}
	args := FileFindArgs{Query: "quarterly forecast yesterday"}
	run := func() (*FileFindResult, error) {
		return findFileNames(context.Background(), args, DefaultFileFindSettings(), now, names, &fileFindAccess{turns: turns})
	}
	out, err := run()
	if err != nil || len(out.Files) != 1 || out.Files[0].Path != "new.md" || strings.Contains(out.Files[0].Why, "old.md") {
		t.Fatalf("rename %+v, %v", out, err)
	}
	names = names[1:]
	if out, err := run(); err != nil || len(out.Files) != 0 {
		t.Fatalf("access %+v, %v", out, err)
	}
}

// The normalizer turns separators into spaces. Keep title and extension
// boundaries available when an exact stem beats a shorter prefix.
func TestFileFindRankBoundaries(t *testing.T) {
	for _, item := range []struct {
		name  string
		query string
		tier  int
	}{
		{name: "Finance/Q3-notes.md", query: "finance/Q3-notes.md", tier: 6},
		{name: "Finance/Q3-notes.md", query: "Q3-notes.md", tier: 5},
		{name: "Finance/Q3-notes.md", query: "Q3-notes", tier: 5},
		{name: "Finance/Q3-notes.md", query: "Q3", tier: 4},
		{name: "Finance/Q3-notes.md", query: "fin note", tier: 3},
		{name: "Finance/Q3-notes.md", query: "inance", tier: 2},
		{name: "Finance/Q3-notes.md", query: "fncq3", tier: 1},
	} {
		tier, _ := fileNameRank(item.name, fileFoldName(item.name), newFileQuery(fileFold(item.query)))
		if tier != item.tier {
			t.Fatalf("query %q ranked %d, want %d", item.query, tier, item.tier)
		}
	}
}

// An offline ref is valid only under the full binding. A new chain at the
// same height, a companion update or a new policy invalidates the cache.
func TestFileFindCachePins(t *testing.T) {
	repo, ref, companion := NewId(), NewId(), NewId()
	pin := &EvsPin{RepoId: repo, RefId: ref, Version: 8}
	index := &EvsPin{RepoId: repo, RefId: companion, Version: 12}
	auth := []byte("verified auth")
	cache := &fileNamesCache{Names: &FileNames{RepoId: repo, RefId: ref, HeadVersion: 8}, Auth: auth, IndexId: companion, IndexVersion: 12}
	if !cache.matches(pin, index, auth) || cache.matches(pin, index, nil) || cache.matches(pin, index, []byte("other")) {
		t.Fatal("authority binding")
	}
	index.Chain[0]++
	if cache.matches(pin, index, auth) {
		t.Fatal("forked index")
	}
	index.Chain[0]--
	pin.Version++
	if cache.matches(pin, index, auth) {
		t.Fatal("stale pin")
	}
}

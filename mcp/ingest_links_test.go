//go:build !js && !ios && !android && !sdk_mobile_bind

// A folder snapshot, the subsequent scans and an unverified hook claim.
package mcp

import (
	"bytes"
	"crypto/sha256"
	"path/filepath"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Only verified files in this run's own directory can resolve a link.
// A later scan supersedes the opening state and an edit claim cannot
// introduce another path outside the verified snapshot.
func TestFileLinkIngestSnapshot(t *testing.T) {
	root := t.TempDir()
	sum := sha256.Sum256([]byte("verified"))
	file := &RestoreFileState{Kind: RestoreKindFile, Sha256: sum[:]}
	point := &RestorePoint{root: root, cwd: filepath.Join(root, "work"), ledger: newRestoreLedgerState(), manifest: &restoreManifest{
		Files: map[string]*RestoreBaseFile{"work/keep.md": {State: file}, "work/gone.md": {State: file}, "other/name.md": {State: file}, "work/.git/config": {State: file}},
	}}
	point.ledger.Paths["work/gone.md"] = []*RestoreObservation{{Kind: RestoreObservationScan}}
	point.ledger.Paths["work/new.md"] = []*RestoreObservation{{Kind: RestoreObservationScan, After: file}}
	point.ledger.Paths["work/claimed.md"] = []*RestoreObservation{{Kind: RestoreObservationEdit, After: file}}
	got := point.linkPaths()
	slices.Sort(got)
	if !slices.Equal(got, []string{"keep.md", "new.md"}) {
		t.Fatalf("verified links %q", got)
	}
	watched := map[string]sidecar.Id{"clean.md": sidecar.NewId(), "gone.md": sidecar.NewId(), "../outside": sidecar.NewId(), ".git/secret": sidecar.NewId(), "unknown.md": {}}
	digests := map[string][]byte{}
	got = point.linkPathsWithWatch(watched, digests)
	if len(digests) != 2 || !bytes.Equal(digests["keep.md"], sum[:]) || !bytes.Equal(digests["new.md"], sum[:]) {
		t.Fatalf("verified digests %v", digests)
	}
	point.ledger.Paths["work/keep.md"] = []*RestoreObservation{{Kind: RestoreObservationEdit, After: file}}
	digests = map[string][]byte{}
	point.linkPathsWithWatch(watched, digests)
	if len(digests) != 1 || !bytes.Equal(digests["new.md"], sum[:]) {
		t.Fatal("pending edit retained stale digest")
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"clean.md", "keep.md", "new.md"}) {
		t.Fatalf("clean or removed watched file %q", got)
	}
	point.cwd = filepath.Dir(root)
	if len(point.linkPathsWithWatch(watched, nil)) != 0 {
		t.Fatal("watched path escaped the restore root")
	}
	if got := point.linkPaths(); len(got) != 0 {
		t.Fatalf("crossed root %q", got)
	}
}

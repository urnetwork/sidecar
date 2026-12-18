//go:build !js && !ios && !android && !sdk_mobile_bind

// Registration and lookup must use the same verified spelling.
package mcp

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// An exact-spelling watch isolates what ingest registered and queried.
type testIngestFolderWatch struct {
	*fakeMcpToolNetwork
	watched string
	id      sidecar.Id
}

// Remember the argument, independently of what the host later resolves.
func (self *testIngestFolderWatch) WatchCheckedFilePaths(folder, home, canonical string, expected os.FileInfo, watch func(string, func(string)) (func(), error)) error {
	resolved, err := os.Lstat(canonical)
	if err != nil || !os.SameFile(expected, resolved) {
		return os.ErrPermission
	}
	self.watched = folder
	return nil
}

// A different path cannot borrow this watch's file identity.
func (self *testIngestFolderWatch) FileFolderIds(folder string) map[string]sidecar.Id {
	if self.watched != folder {
		return nil
	}
	return map[string]sidecar.Id{"notes.md": self.id}
}

// A common symlinked parent is allowed, a symlink at the selected leaf
// is refused before registration, and ingest keeps the host's exact id.
func TestFileLinkIngestParentAlias(t *testing.T) {
	env := newIngestTestEnv(t)
	host := &testIngestFolderWatch{fakeMcpToolNetwork: newFakeMcpToolNetwork(env.network), id: sidecar.NewId()}
	host.identity.NetworkId = env.networkId
	root := filepath.Join(env.cwd, "root")
	if err := os.MkdirAll(filepath.Join(root, "work"), 0700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(env.cwd, "alias")
	if err := os.Symlink(root, alias); err != nil {
		t.Fatal(err)
	}
	key := restorePointKey{networkId: env.networkId, runId: sidecar.NewId()}
	point := &RestorePoint{root: alias, cwd: filepath.Join(alias, "work"), ledger: newRestoreLedgerState(), manifest: &restoreManifest{Files: map[string]*RestoreBaseFile{"work/notes.md": {State: &RestoreFileState{Kind: RestoreKindFile}}}}}
	env.ingest.restore = &RestorePoints{points: map[restorePointKey]*RestorePoint{key: point}}
	env.ingest.home = env.cwd
	env.ingest.fileWatch = func(string, int, *IngestFileWatchSink) (func(), error) { return func() {}, nil }
	run := &ingestRun{network: host, networkId: key.networkId, runId: key.runId, state: &ingestRunState{}}
	env.ingest.watchFolderWithLock(run)
	env.ingest.linkEntryWithLock(run, &protocol.TranscriptBody{})
	if host.watched != point.cwd || run.fileIds["notes.md"] != host.id {
		t.Error("watch and link lookup used different spellings")
	}
	leaf := filepath.Join(root, "leaf")
	if err := os.Symlink(filepath.Join(root, "work"), leaf); err != nil {
		t.Fatal(err)
	}
	point.cwd = leaf
	host.watched = ""
	env.ingest.watchFolderWithLock(run)
	if host.watched != "" {
		t.Error("ingest followed a symlink leaf")
	}
}

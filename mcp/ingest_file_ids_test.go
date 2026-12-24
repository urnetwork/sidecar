//go:build !js && !ios && !android && !sdk_mobile_bind

// A large but ordinary restore tree must never prevent a transcript
// from resuming after a restart.
package mcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The same 5,000 verified files exceed the old inline state limit but
// fit the bounded manifest. Check the old failure, restart, identity
// continuity and a torn update of the auxiliary map.
func TestFileLinkIngestLargeRestart(t *testing.T) {
	env := newIngestTestEnv(t)
	network := newFakeMcpToolNetwork(env.network)
	network.identity.NetworkId = env.networkId
	runId := sidecar.NewId()
	load := func() *ingestRun {
		t.Helper()
		run, err := env.ingest.runFor(t.Context(), network, env.networkId, runId)
		if err != nil {
			t.Fatal(err)
		}
		return run
	}
	run := load()
	key := restorePointKey{networkId: env.networkId, runId: runId}
	point := &RestorePoint{root: env.cwd, cwd: env.cwd, ledger: newRestoreLedgerState(), manifest: &restoreManifest{Files: map[string]*RestoreBaseFile{}}}
	for i := range 5000 {
		name := fmt.Sprintf("notes/%04d-%s.md", i, strings.Repeat("x", 185))
		point.manifest.Files[name] = &RestoreBaseFile{State: &RestoreFileState{Kind: RestoreKindFile}}
	}
	env.ingest.restore = &RestorePoints{points: map[restorePointKey]*RestorePoint{key: point}}
	settings := env.ingest.settings
	manifest, err := json.Marshal(point.manifest)
	if err != nil || int64(len(manifest)) >= settings.RestoreManifestByteCount {
		t.Fatalf("manifest size %d, %v", len(manifest), err)
	}
	run.runLock.Lock()
	run.state.TranscriptAt, run.state.TranscriptLine, run.state.Covered = 927, 15, true
	run.state.ThreadFolder = env.cwd
	env.ingest.linkEntryWithLock(run, &protocol.TranscriptBody{})
	env.ingest.saveRunWithLock(run)
	run.runLock.Unlock()
	if len(run.fileIds) != len(point.manifest.Files) || run.dirty {
		t.Fatalf("captured %d file identities", len(run.fileIds))
	}
	store, err := env.ingest.store(network)
	if err != nil {
		t.Fatal(err)
	}
	prior := *run.state
	prior.FileIdsSha256 = nil
	legacy := struct {
		*ingestRunState
		FileIds map[string]sidecar.Id `json:"file_ids"`
	}{&prior, run.fileIds}
	encoded, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("paths %d, manifest %d bytes, prior inline checkpoint %d bytes, reader limit %d bytes", len(run.fileIds), len(manifest), len(encoded), settings.IngestStateByteCount)
	if err := writeRestoreJson(store, "legacy", legacy); err != nil {
		t.Fatal(err)
	}
	if _, err := readRestoreJson(store, "legacy", &ingestRunState{}, settings.IngestStateByteCount); !errors.Is(err, sidecar.ErrSidecarStoreFailed) {
		t.Fatalf("old inline state should exceed its actual read limit, got %v", err)
	}
	ids := maps.Clone(run.fileIds)
	checkRestart := func() *ingestRun {
		t.Helper()
		env.restartIngest()
		restored := load()
		if restored.state.TranscriptAt != 927 || restored.state.TranscriptLine != 15 || !restored.state.Covered {
			t.Fatal("lost transcript progress")
		}
		if restored.state.ThreadFolder != env.cwd {
			t.Fatal("lost the session's starting folder")
		}
		return restored
	}
	restored := checkRestart()
	if !maps.Equal(ids, restored.fileIds) {
		t.Fatalf("restart restored %d of %d identities", len(restored.fileIds), len(ids))
	}
	if err := writeRestoreJson(store, run.fileIdsName(), map[string]sidecar.Id{"unverified.md": sidecar.NewId()}); err != nil {
		t.Fatal(err)
	}
	if len(checkRestart().fileIds) != 0 {
		t.Fatal("used a map from another checkpoint")
	}
	if err := store.Remove(run.fileIdsName()); err != nil {
		t.Fatal(err)
	}
	if len(checkRestart().fileIds) != 0 {
		t.Fatal("reused an absent map")
	}
}

// Files at the exact checkpoint budget can still resume. An oversized
// identity map, or an unreferenced one, cannot be used on restart.
func TestFileLinkIngestSeparateBudgets(t *testing.T) {
	env := newIngestTestEnv(t)
	store, err := env.ingest.store(env.network)
	if err != nil {
		t.Fatal(err)
	}
	state := &ingestRunState{Version: ingestStateVersion, TranscriptLine: 45, Covered: true}
	core, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	run := &ingestRun{runId: sidecar.NewId(), state: state, fileIds: map[string]sidecar.Id{"inside.md": sidecar.NewId()}, fileIdsDirty: true}
	limit := int64(len(core))
	if err := run.saveWithLock(store, env.ingest.settings.RestoreManifestByteCount, limit); err != nil {
		t.Fatal(err)
	}
	if len(state.FileIdsSha256) == 0 {
		t.Fatal("missing map digest")
	}
	var read ingestRunState
	if found, err := readRestoreJson(store, run.runId.String(), &read, limit); !found || err != nil || read.TranscriptLine != state.TranscriptLine || len(read.FileIdsSha256) != 0 {
		t.Fatalf("exact-limit checkpoint %+v, %v", read, err)
	}
	reopened := &ingestRun{runId: run.runId, state: state}
	reopened.loadFileIds(store, 1)
	if reopened.fileIds != nil {
		t.Fatal("loaded a map above the read limit")
	}
	run.fileIdsDirty = true
	if err := run.saveWithLock(store, 1, limit); err != nil || len(state.FileIdsSha256) != 0 {
		t.Fatalf("referred to an oversized map: %v", err)
	}
	run.dirty = true
	if err := run.saveWithLock(store, 1, limit-1); !errors.Is(err, sidecar.ErrSidecarStoreFailed) || !run.dirty {
		t.Fatal("wrote an unreadable core")
	}
}

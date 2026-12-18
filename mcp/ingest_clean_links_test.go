//go:build !js && !ios && !android && !sdk_mobile_bind

// A clean tracked file belongs to the watched names, even though
// the opening restore manifest records only dirty paths.
package mcp

import (
	"bytes"
	"crypto/sha256"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The current watch may lose coverage or be revoked between entries.
type testCleanFolderIds struct {
	*fakeMcpToolNetwork
	folder string
	files  map[string]sidecar.Id
}

// Only the exact watched working directory can supply the snapshot.
func (self *testCleanFolderIds) FileFolderIds(folder string) map[string]sidecar.Id {
	if folder != self.folder {
		return nil
	}
	return self.files
}

// The actual committed fixture is clean at SessionStart. A sealed Read
// and a later transcript use the same checked file, never guessed names.
func TestFileLinkIngestCleanWatched(t *testing.T) {
	repo := newRestoreTestEnv(t)
	env := newIngestTestEnv(t)
	env.cwd = repo.dir
	env.restore = NewRestorePoints(&RestorePointsArgs{Clock: env.clock, Ingest: env.server.settings.Ingest})
	env.install()
	name := "committed.txt"
	id := sidecar.NewId()
	host := &testCleanFolderIds{fakeMcpToolNetwork: newFakeMcpToolNetwork(env.network), folder: env.cwd, files: map[string]sidecar.Id{name: id, ".git/HEAD": sidecar.NewId(), ".ur-index/private": sidecar.NewId(), "../outside": sidecar.NewId(), ingestTestSecret: sidecar.NewId()}}
	host.identity.NetworkId = env.networkId
	harness := sidecartest.NewFakeHarness(env.table, env.terminal.Identity.Pid, sidecartest.FakeHarnessClaudeCode, env.cwd, func(hello *sidecar.DaemonHello, payload []byte) error {
		return env.server.HandleHook(t.Context(), hello, env.networkId, host, &HookEventParams{Payload: payload, ByteCount: int64(len(payload))})
	})
	if err := harness.SessionStart("s1", "startup"); err != nil {
		t.Fatal(err)
	}
	runId := env.runOf("claude", "s1")
	point, ok := env.restore.Point(env.networkId, runId)
	if !ok || point.HeadCommit() == "" || len(point.linkPaths()) != 0 {
		t.Fatal("expected a clean repository")
	}
	if err := harness.ToolCall("s1", false, "Read", map[string]any{"file_path": filepath.Join(env.cwd, name)}); err != nil {
		t.Fatal(err)
	}
	calls := env.writer.of(sidecar.RecordKindToolCall)
	if len(calls) != 1 {
		t.Fatal("missing recorded tool")
	}
	check := func(links []*protocol.FileLink, kind, who uint32) {
		t.Helper()
		if len(links) != 1 || links[0].Kind != kind || links[0].Who != who || links[0].Where != 3 || links[0].Path != name || sidecar.Id(links[0].FileId) != id {
			t.Errorf("missing checked file link for kind %d, count %d", kind, len(links))
		}
	}
	check(calls[0].Body.(*protocol.ToolCallBody).Links, 2, 3)
	long := strings.Repeat("x", sidecar.DefaultRecordBodySettings().FileLinkPathByteCount+1)
	if err := harness.ToolCall("s1", false, "Read", map[string]any{"file_path": filepath.Join(env.cwd, long)}); err != nil {
		t.Fatal(err)
	}
	calls = env.writer.of(sidecar.RecordKindToolCall)
	if len(calls) != 2 || len(calls[1].Body.(*protocol.ToolCallBody).Paths) != 0 {
		t.Fatal("unbounded path retained")
	}
	run, err := env.ingest.runFor(t.Context(), host, env.networkId, runId)
	if err != nil {
		t.Fatal(err)
	}
	run.runLock.Lock()
	defer run.runLock.Unlock()
	transcript := &protocol.TranscriptBody{Lines: []byte(`{"role":"assistant","content":"committed.txt .git/HEAD .ur-index/private ../outside @` + ingestTestSecret + `"}`)}
	env.ingest.linkEntryWithLock(run, transcript)
	check(transcript.Links, 1, 3)
	if len(transcript.Links) == 1 && (len(transcript.Links[0].Sha256) != 0 || transcript.Links[0].Version != 0) {
		t.Fatal("watch invented a digest or EVS version")
	}
	if len(run.fileIds) != 1 || run.fileIds[name] != id {
		t.Fatal("hidden or redacted names entered the sealed map")
	}
	host.files[ingestTestSecret+"/committed.txt"] = sidecar.NewId()
	env.ingest.linkEntryWithLock(run, transcript)
	if len(transcript.Links) != 0 || len(run.fileIds) != 1 {
		t.Fatal("a filtered duplicate selected another file by basename")
	}
	host.files = nil
	env.ingest.linkEntryWithLock(run, transcript)
	if len(transcript.Links) != 0 || len(run.fileIds) != 0 {
		t.Fatal("a revoked watch supplied stale names")
	}
	// A later independent scan knows a digest, even without a watch.
	sum := sha256.Sum256([]byte("scanned"))
	point.stateLock.Lock()
	point.ledger.Paths[name] = []*RestoreObservation{{Kind: RestoreObservationScan, After: &RestoreFileState{Kind: RestoreKindFile, Sha256: sum[:]}}}
	point.stateLock.Unlock()
	env.ingest.linkEntryWithLock(run, transcript)
	if len(transcript.Links) != 1 || !bytes.Equal(transcript.Links[0].Sha256, sum[:]) || transcript.Links[0].Version != 0 {
		t.Fatal("verified digest lost or EVS version invented")
	}
}

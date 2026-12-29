//go:build !ios_extension && !sidecar_http

// WriteAtTip with no local tier under every build that runs the bundled git, head mode's among them (GIT-M13-03;
// Appendix D's §11.11 row): on the in-package evs stand-in, a client with no mount registry, and under the mobile and
// wasm tags evs_local_none.go's WriteAtTip, commits its path through the bundled git, its provenance the run's; a write
// that changes nothing, and one over a moved path, are refused; and the commit is confirmed by its version's sealed
// oid, none of the file fetched back (owner decision 815). git_push_test.go's TestWriteAtTipWithoutLocalTier holds the
// same write end to end against evsservice and stock git on a desktop.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

func TestWriteAtTipWithoutLocalTierInHeadMode(t *testing.T) {
	writer := newEvsTestWriter(t)
	writer.world.mode = protocol.EvsRefMode_EVS_REF_GIT
	writer.server.know("notes/a.md", "notes/b.md")
	ctx := context.Background()
	agentId := evsTestId("head mode agent")
	first, err := writer.repo.WriteAtTip(ctx, &EvsWriteAtTipArgs{
		Path: "notes/a.md", Content: strings.NewReader("first\n"), AgentLabel: "agent one", Tainted: true, AgentId: &agentId,
	})
	if err != nil {
		t.Fatalf("the first write: %v", err)
	}
	if first.PathVersion != 1 || first.Version != 1 {
		t.Fatalf("the first write committed %+v", first)
	}
	second, err := writer.repo.WriteAtTip(ctx, &EvsWriteAtTipArgs{
		Path: "notes/b.md", Content: strings.NewReader("second\n"), AgentLabel: "agent one",
	})
	if err != nil || second.Version != 2 {
		t.Fatalf("a write on the first's tip: %+v, %v", second, err)
	}
	provenance, err := writer.repo.Provenance(ctx, &EvsReadArgs{Path: "notes/a.md", Fresh: true})
	if err != nil || !provenance.Tainted || provenance.AgentId == nil || *provenance.AgentId != agentId {
		t.Fatalf("the first write's provenance: %+v, %v", provenance, err)
	}
	if _, err := writer.repo.WriteAtTip(ctx, &EvsWriteAtTipArgs{Path: "notes/a.md", BaseVersion: 1, Content: strings.NewReader("first\n"), AgentLabel: "agent one"}); !errors.Is(err, ErrEvsGitWriteUnchanged) || !harnessEvsGitUnchanged(err) {
		t.Fatalf("a write that changes nothing: %v", err)
	}
	if _, err := writer.repo.WriteAtTip(ctx, &EvsWriteAtTipArgs{Path: "notes/a.md", BaseVersion: 0, Content: strings.NewReader("x\n"), AgentLabel: "agent one"}); !errors.Is(err, ErrEvsPathMoved) {
		t.Fatalf("a write over a moved path: %v", err)
	}
	if _, err := writer.repo.WriteAtTip(ctx, &EvsWriteAtTipArgs{Path: "notes/b.md", BaseVersion: 2, BasePushId: &first.PushId, Remove: true, AgentLabel: "agent one"}); !errors.Is(err, ErrEvsPathMoved) {
		t.Fatalf("a removal of another push's version: %v", err)
	}
	removed, err := writer.repo.WriteAtTip(ctx, &EvsWriteAtTipArgs{Path: "notes/b.md", BaseVersion: 2, BasePushId: &second.PushId, Remove: true, AgentLabel: "agent one"})
	if err != nil || removed.Version != 3 {
		t.Fatalf("a removal: %+v, %v", removed, err)
	}
	if _, err := writer.repo.WriteAtTip(ctx, &EvsWriteAtTipArgs{Path: "notes/a.md", Content: strings.NewReader("x\n"), AgentLabel: "bad <label>"}); !errors.Is(err, ErrEvsWriteInvalid) {
		t.Fatalf("a label git takes as no name: %v", err)
	}
}

// WriteAtTip confirms its commit by the oid in its version's authenticated sealed fields, with none of the file it
// wrote fetched back (owner decision 815): the write asks evs for no range of the file, where a read of it asks for all
// of it.
func TestWriteAtTipConfirmsItsCommitUnread(t *testing.T) {
	writer := newEvsTestWriter(t)
	writer.world.mode = protocol.EvsRefMode_EVS_REF_GIT
	writer.server.know("notes/a.md")
	asked := writer.countRangesAsked(t)
	// past what a push carries inline or stages, so the file is in a segment a read must ask for
	content := evsReadWorkingSetContent("write at tip confirmed by its sealed oid", 256*1024)
	ctx := context.Background()
	written, err := writer.repo.WriteAtTip(ctx, &EvsWriteAtTipArgs{Path: "notes/a.md", Content: bytes.NewReader(content), AgentLabel: "agent one"})
	if err != nil || written.PathVersion != 1 {
		t.Fatalf("the write: %+v, %v", written, err)
	}
	if took := asked.asked.Load(); took != 0 {
		t.Errorf("confirming the commit asked evs for %d bytes of the file", took)
	}
	whole := &bytes.Buffer{}
	if _, err := writer.repo.ReadHead(ctx, &EvsReadArgs{Path: "notes/a.md", Fresh: true}, whole); err != nil || !bytes.Equal(whole.Bytes(), content) {
		t.Fatalf("reading the file back: %v", err)
	}
	if took := asked.asked.Load(); took < int64(len(content)) {
		t.Fatalf("a read of the file asked for %d bytes of its %d", took, len(content))
	}
}

// An app whose system has no temporary directory that it may write, as Android's is, writes at a tip all the same: the
// scratch repository is made in the client's own directory and is gone after the write. A page has no directory at all, and
// its memory holds the scratch.
func TestWriteAtTipMakesItsScratchInTheClientsDirectory(t *testing.T) {
	own := t.TempDir()
	missing := filepath.Join(t.TempDir(), "none")
	writer := newEvsTestWriter(t)
	writer.world.mode = protocol.EvsRefMode_EVS_REF_GIT
	writer.server.know("notes/a.md")
	t.Setenv("TMPDIR", missing)
	if os.TempDir() != missing {
		t.Skip("this system's temporary directory isn't TMPDIR's")
	}
	write := func() error {
		_, err := writer.repo.WriteAtTip(context.Background(), &EvsWriteAtTipArgs{Path: "notes/a.md", Content: strings.NewReader("first\n"), AgentLabel: "agent one"})
		return err
	}
	if gitScratchInMemory {
		writer.repo.client.args.TemporaryDirectory = missing
		if err := write(); err != nil {
			t.Fatalf("a page's write, which has no directory: %v", err)
		}
		return
	}
	if err := write(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("CONTROL FAILED: a write with no temporary directory: %v", err)
	}
	writer.repo.client.args.TemporaryDirectory = own
	if err := write(); err != nil {
		t.Fatalf("a write with one of its own: %v", err)
	}
	if left, err := os.ReadDir(own); err != nil || len(left) != 0 {
		t.Fatalf("the write left %d entries, %v", len(left), err)
	}
}

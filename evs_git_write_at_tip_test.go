//go:build !ios_extension && !sidecar_http

// WriteAtTip with no local tier under every build that runs the bundled git, head mode's among them (GIT-M13-03;
// Appendix D's §11.11 row): on the in-package evs stand-in, a client with no mount registry, and under the mobile and
// wasm tags evs_local_none.go's WriteAtTip, commits its path through the bundled git, its provenance the run's; a write
// that changes nothing, and one over a moved path, are refused. git_push_test.go's TestWriteAtTipWithoutLocalTier
// holds the same write end to end against evsservice and stock git on a desktop.

package sidecar

import (
	"context"
	"errors"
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
		Path: "notes/a.md", Content: []byte("first\n"), AgentLabel: "agent one", Tainted: true, AgentId: &agentId,
	})
	if err != nil {
		t.Fatalf("the first write: %v", err)
	}
	if first.PathVersion != 1 || first.Version != 1 {
		t.Fatalf("the first write committed %+v", first)
	}
	second, err := writer.repo.WriteAtTip(ctx, &EvsWriteAtTipArgs{
		Path: "notes/b.md", Content: []byte("second\n"), AgentLabel: "agent one",
	})
	if err != nil || second.Version != 2 {
		t.Fatalf("a write on the first's tip: %+v, %v", second, err)
	}
	provenance, err := writer.repo.Provenance(ctx, &EvsReadArgs{Path: "notes/a.md", Fresh: true})
	if err != nil || !provenance.Tainted || provenance.AgentId == nil || *provenance.AgentId != agentId {
		t.Fatalf("the first write's provenance: %+v, %v", provenance, err)
	}
	if _, err := writer.repo.WriteAtTip(ctx, &EvsWriteAtTipArgs{Path: "notes/a.md", BaseVersion: 1, Content: []byte("first\n"), AgentLabel: "agent one"}); !errors.Is(err, ErrEvsGitWriteUnchanged) || !harnessEvsGitUnchanged(err) {
		t.Fatalf("a write that changes nothing: %v", err)
	}
	if _, err := writer.repo.WriteAtTip(ctx, &EvsWriteAtTipArgs{Path: "notes/a.md", BaseVersion: 0, Content: []byte("x\n"), AgentLabel: "agent one"}); !errors.Is(err, ErrEvsPathMoved) {
		t.Fatalf("a write over a moved path: %v", err)
	}
	removed, err := writer.repo.WriteAtTip(ctx, &EvsWriteAtTipArgs{Path: "notes/b.md", BaseVersion: 2, Remove: true, AgentLabel: "agent one"})
	if err != nil || removed.Version != 3 {
		t.Fatalf("a removal: %+v, %v", removed, err)
	}
	if _, err := writer.repo.WriteAtTip(ctx, &EvsWriteAtTipArgs{Path: "notes/a.md", Content: []byte("x\n"), AgentLabel: "bad <label>"}); !errors.Is(err, ErrEvsWriteInvalid) {
		t.Fatalf("a label git takes as no name: %v", err)
	}
}

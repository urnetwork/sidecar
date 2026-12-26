//go:build !ios_extension && !sidecar_http && !js && !windows

package sidecar

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The approval world's gate as it is now, over its reopening.
type testGitHostApprovals struct {
	world *testApprovalWorld
}

func (self *testGitHostApprovals) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	return self.world.gate.Authorize(ctx, action, decision)
}

// A push at §16.6's own gate rather than a person who answers at once: it files one request and the host hears of
// nothing; the person's yes, given after the process ended, lets exactly that push go, once; their no never lets one go.
func TestGitPushWaitsAtTheApprovalGate(t *testing.T) {
	world, person, _ := newTestGitHostTool(t)
	approvals := newTestApprovalWorld(t)
	approvals.lookups[SidecarActionGitPush] = func(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
		return &SidecarOutcome{State: ApprovalOutcomeUncertain}, nil
	}
	world.run = newHarnessTestRun(t, approvals.runs, &HarnessRunArgs{Gate: &testGitHostApprovals{world: approvals}})
	onHost := func() string {
		t.Helper()
		return strings.TrimSpace(gitStock(t, filepath.Join(person.world.server.root, "acme/app.git"), "log", "-1", "--format=%s", "main"))
	}
	commit := func(text string) {
		t.Helper()
		world.write("app/README.md", text+"\n")
		if said, details := world.git("-C", "app", "commit", "-am", text); details.ExitCode != 0 {
			t.Fatal(said)
		}
	}
	// one push that must not get through, answered with the requests filed so far
	held := func(before string) []*StoredApprovalRequest {
		t.Helper()
		if said, details := world.git("-C", "app", "push"); details.ExitCode == 0 || onHost() != before {
			t.Fatalf("a push went without the person: %q, the host has %q", said, onHost())
		}
		approvals.log.stateLock.Lock()
		defer approvals.log.stateLock.Unlock()
		return append([]*StoredApprovalRequest{}, approvals.log.filed...)
	}
	answer := func(request *StoredApprovalRequest, verdict protocol.ApprovalVerdict) {
		t.Helper()
		// the process ended between the request and the answer
		approvals.open()
		approvals.log.putDecision(request.ApprovalId(), approvals.decision(request, approvals.spend.phone,
			protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, verdict, 1))
		if err := approvals.inbox.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
	}

	if said, details := world.git("clone", "git@code.example:acme/app.git"); details.ExitCode != 0 {
		t.Fatal(said)
	}
	commit("Second")
	filed := held("First")
	if again := held("First"); len(filed) != 1 || len(again) != 1 || SidecarActionKind(filed[0].Action.Action.GetKind()) != SidecarActionGitPush {
		t.Fatalf("one push filed %d requests, then %d", len(filed), len(again))
	}
	answer(filed[0], protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE)
	if said, details := world.git("-C", "app", "push"); details.ExitCode != 0 || onHost() != "Second" {
		t.Fatalf("the approved push: %q, the host has %q", said, onHost())
	}

	commit("Third")
	if filed = held("Second"); len(filed) != 2 {
		t.Fatalf("another push took the approval: %d requests", len(filed))
	}
	answer(filed[1], protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY)
	for range 2 {
		filed = held("Second")
		approvals.open()
	}
	if len(filed) != 2 {
		t.Fatalf("a refused push asked again: %d requests", len(filed))
	}
}

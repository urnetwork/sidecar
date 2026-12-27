//go:build !ios_extension && !sidecar_http

// On every leg that runs an agent (DESIGN-THIRD-PASS.md entry 6, §57; CO-191): what the person allowed, what a session
// has opened and what they answered are where no tool of the agent's reaches.

package sidecar

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestGitHostSetupOutOfAnAgentsReach(t *testing.T) {
	refused := func(what string, target harnessGuardTarget) {
		t.Helper()
		if err := harnessGuard([]harnessGuardTarget{target}); !errors.Is(err, ErrHarnessGuardRefused) {
			t.Errorf("%s: %v", what, err)
		}
	}
	// the list, the confirmed hosts, the name and the keys: files of the person's secret repos
	for _, name := range []string{
		gitHostMarkFileName, gitHostPersonFileName, gitHostKeyFileName, gitHostRepositoryDirectory, gitHostConfirmedDirectory,
		gitHostRowPath(gitHostRepositoryDirectory, "code.example/acme/app"), gitHostRowPath(gitHostConfirmedDirectory, "git.own.example"),
	} {
		for _, operation := range []harnessRepoOperation{harnessRepoName, harnessRepoList, harnessRepoRead, harnessRepoWrite, harnessRepoDelete, harnessRepoSearch} {
			refused(name, harnessGuardTarget{Kind: harnessTargetRepo, RepoKind: protocol.RepoKind_REPO_KIND_SECRET, Operation: operation, Path: name, Ref: "main"})
		}
	}
	// the answers: neither filed as a statement nor written into the record
	for _, signedType := range []bridge.SignedType{bridge.SignedType_SIGNED_APPROVAL_DECISION, bridge.SignedType_SIGNED_APPROVAL_CANCEL} {
		refused(signedType.String(), harnessGuardTarget{Kind: harnessTargetStatement, SignedType: signedType, OwnResource: true})
	}
	for _, kind := range []RecordKind{RecordKindApproval, RecordKindApprovalDecision, RecordKindApprovalCancel, RecordKindApprovalUse} {
		refused("a record entry", harnessGuardTarget{Kind: harnessTargetRecordAppend, RecordKind: kind})
	}
	// the session's repositories: the run's file, beside the agent's workspace and never in it
	for _, name := range []string{"../" + runDirectoryName, "/" + runDirectoryName, "app/../../" + runDirectoryName, "..\\" + runDirectoryName, "~/" + runDirectoryName} {
		if _, err := harnessWorkspacePath(name); !errors.Is(err, ErrHarnessWorkspacePath) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// what a worktree says of itself is an agent's to write, and decides nothing: a remote written into it by hand is
	// asked about like any other (TestGitToolOutsideHostRemoteChanged), and no file tool names a .git at all
	if _, err := harnessWorkspacePath("app/.git/ur/state"); !errors.Is(err, ErrHarnessWorkspacePath) {
		t.Errorf("a worktree's own state: %v", err)
	}
}

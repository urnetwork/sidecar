//go:build linux && ur_enclave && !sidecar_testhooks && !ios_extension && !sidecar_http && !android && !sdk_mobile_bind

package sidecar

// The workspace of a container with no measured role (harness_tool_files_roleless.go).

import (
	"errors"
	"os"
	"testing"
)

// A release enclave's agents work in its container's own files or not at all: a container without the measured role
// gets no workspace, and leaves nothing on the daemon's own disk. The sidecar_testhooks build gives a test's container
// one, so only this leg, which make check runs on Linux, holds the refusal.
func TestHarnessEnclaveWorkspaceNeedsMeasuredRole(t *testing.T) {
	harness := &Harness{settings: DefaultHarnessSettings(), clock: RealClock{}, container: newTestHarnessBashContainer(),
		workspaceParent: t.TempDir(), workspaceCap: 1024}
	workspace, err := harness.agentWorkspace(t.Context())
	if workspace != nil || !errors.Is(err, ErrHarnessContainerUnavailable) {
		t.Fatalf("a container without the role gave a workspace %v, %v", workspace, err)
	}
	if entries, err := os.ReadDir(harness.workspaceParent); err != nil || len(entries) != 0 {
		t.Fatalf("a refused agent left %v on the daemon's disk, %v", entries, err)
	}
}

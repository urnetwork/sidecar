//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The network that the tests of the git tool and of the shell share: one with a Git repository beside one of files.

package sidecar

import (
	"context"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A network with a Git repository, lantern, which writer's evs holds, and a repository of files, house.
func newGitTestFolderNetwork(t *testing.T) (*evsTestWriter, *testHarnessNamedNetwork) {
	t.Helper()
	writer := newEvsTestWriter(t)
	writer.world.mode = protocol.EvsRefMode_EVS_REF_GIT
	network := newTestHarnessNamedNetwork("house")
	network.repoKinds[writer.world.repoId] = protocol.RepoKind_REPO_KIND_GENERAL
	network.repos[writer.world.repoId] = newHarnessTestEvsRepo(writer.world.repoId)
	network.names[writer.world.repoId] = "lantern"
	network.identity.ClientId = NewId()
	return writer, network
}

// The registered git tool but for its way to evs, which is writer's.
func testGitFolderSpec(writer *evsTestWriter) *HarnessToolSpec {
	spec := *harnessToolSpecs[HarnessToolGit]
	spec.New = func(harness *Harness) (HarnessTool, error) {
		tool := NewGitTool(harness, nil)
		tool.evsOf = func(context.Context, *HarnessCall, *GitRemoteUrl) (*EvsClient, error) { return writer.test.client, nil }
		return tool, nil
	}
	return &spec
}

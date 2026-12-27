//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// A weak writer child's work reaches its branch as a strong one's does (DESIGN-COMPUTE §34.8, §42.7; THR-5).

package sidecar

import (
	"context"
	"testing"
)

// A weak harness starts without git and leaves it to be loaded, so its model may never have it. The Harness saves the
// child's files on its branch all the same, unless the child was launched without git.
func TestHarnessWeakWriterSavesItsBranch(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.SmallToolNames = []string{harnessToolUr, "read"}
	clientId := NewId()
	// the registered tool is off without a network, which this Harness has none of; it commits by this client
	git := *harnessToolSpecs[HarnessToolGit]
	git.New = func(harness *Harness) (HarnessTool, error) {
		tool := NewGitTool(harness, nil)
		tool.clientOf = func() *Id { return &clientId }
		return tool, nil
	}
	world := newHarnessStrengthTestWorldWith(t, settings, map[string]*HarnessToolSpec{
		harnessToolUr: harnessToolSpecs[harnessToolUr], HarnessToolGit: &git})
	for _, row := range []struct {
		name  string
		tools []string
		files int
		says  string
	}{
		{name: "every tool", tools: nil, files: 0, says: "push failed"},
		{name: "git among its tools", tools: []string{"read", "write", HarnessToolGit}, files: 0, says: "push failed"},
		{name: "launched without git", tools: []string{"read", "write"}, files: 1, says: "git unavailable"},
	} {
		child := world.agent(t, harnessStrengthTestWeakModel)
		child.spec.Tools = row.tools
		if _, _, declared := child.toolSet.tool(HarnessToolGit); declared {
			t.Fatal("a weak child declares git from the start")
		}
		repo := newGitTestToolWorld(t, nil)
		repo.run, repo.workspace = child.run, child.workspace
		repo.git("-C", "repo", "init")
		repo.write("repo/hours.md", "nine to five")
		repo.git("add", "-A")
		repo.git("commit", "-m", "initial")
		repo.git("switch", "-c", "ur/lead/writer")
		repo.write("repo/hours.md", "ten to six")

		// the repository has no remote, so the save ends at the push
		branch := harnessChildBranch{directory: "repo", name: "ur/lead/writer", remote: ""}
		if says := child.publishBranch(context.Background(), branch); says != row.says {
			t.Errorf("%s: the branch is %q, not %q", row.name, says, row.says)
		}
		if _, details := repo.git("status", "-s"); details.Status == nil || len(details.Status.Files) != row.files {
			t.Errorf("%s: the child's folder holds %+v", row.name, details.Status)
		}
		// the save lends the model nothing
		if result := child.invokeCall(context.Background(), child.run, &HarnessPiToolCall{Id: "own", Name: HarnessToolGit}, []byte(`{"args":["status"]}`), nil); !result.isError {
			t.Errorf("%s: the model's own git call ran: %s", row.name, result.text)
		}
	}
}

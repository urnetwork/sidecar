//go:build js && !ios_extension && !sidecar_http && sidecar_page

package sidecar

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// The registered page tool and the file editor share the same workspace.
// A local command must never ask for a remote. The normal tool call path
// also checks the agent's call and returns structured details.
func TestGitPageToolSharesAgentFiles(t *testing.T) {
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	run := newHarnessTestRun(t, runs, nil)
	capBytes := harnessLegWorkspaceByteCount(DefaultHarnessSettings())
	workspace, err := newHarnessWorkspace(&harnessWorkspaceArgs{CapByteCount: capBytes})
	if err != nil {
		t.Fatal(err)
	}
	defer workspace.Remove()
	client := NewId()
	tool := &GitTool{
		settings: DefaultGitSettings(),
		clientOf: func() *Id { return &client },
		evsOf: func(context.Context, *HarnessCall, *GitRemoteUrl) (*EvsClient, error) {
			t.Error("local operation requested a remote")
			return nil, errGitToolRepoUnlisted
		},
	}
	tool.settings.Clock = newHarnessTestClock()
	use := func(args ...string) string {
		t.Helper()
		spec := harnessToolSpecs[HarnessToolGit]
		if spec == nil {
			t.Fatal("page tool not registered")
		}
		call := NewHarnessCall(&HarnessCallArgs{Run: run, AgentName: "author", Profile: HarnessProfileLocal, ToolCallId: "local", ToolName: HarnessToolGit, Workspace: workspace})
		input, err := json.Marshal(map[string][]string{"args": args})
		if err != nil {
			t.Fatal(err)
		}
		result, err := harnessRunToolCall(t.Context(), call, spec, tool, input, nil)
		if err != nil {
			t.Fatal(args, err)
		}
		var details GitToolDetails
		if json.Unmarshal(result.result.Details, &details) != nil || details.ExitCode != 0 {
			t.Fatal(args, result.result.Text)
		}
		return result.result.Text
	}
	use("-C", "work", "init")
	if _, err := workspace.WriteFile("work/report.txt", []byte("ready\n")); err != nil {
		t.Fatal(err)
	}
	use("add", "-A")
	use("commit", "-m", "save the report")
	if _, err := workspace.WriteFile("work/report.txt", []byte("updated\n")); err != nil {
		t.Fatal(err)
	}
	if diff := use("diff"); !strings.Contains(diff, "+updated") {
		t.Fatal(diff)
	}
}

//go:build js && !ios_extension && !sidecar_http && sidecar_page

// A Worker Git command must use the very same memory workspace as the editor.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
)

// The registered page tool and the file editor share the same workspace.
// A local command must never ask for a remote. The normal tool call path
// also checks the agent's call and returns structured details.
func TestGitPageToolSharesAgentFiles(t *testing.T) {
	instance := newInstanceOn(t, NewSidecarMemoryBackend(), NewSidecarMemoryKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	networkId := NewId()
	enrollTestNetwork(t, instance, networkId)
	clock := newHarnessTestClock()
	runs, err := NewRunStore(instance.Store(&networkId), defaultSidecarMcpSettings(), clock)
	if err != nil {
		t.Fatal(err)
	}
	run, err := NewHarnessRun(t.Context(), &HarnessRunArgs{Runs: runs, RunId: NewId(), AgentId: NewId()})
	if err != nil {
		t.Fatal(err)
	}
	capBytes := harnessLegWorkspaceByteCount(DefaultHarnessSettings())
	workspace, err := newHarnessWorkspace(&harnessWorkspaceArgs{CapByteCount: capBytes, Clock: clock})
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
	tool.settings.Clock = clock
	workspace.names.setDevice(client)
	var previous *fileCallActivity
	var key fileActivityKey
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
		previous = result.files
		key = call.fileActivityKey()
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

	use("add", "-A")
	use("commit", "-m", "updated")
	before := workspace.names.snapshot()
	row := before.paths["work/report.txt"]
	if row == nil || row.file.ChangedSeconds != clock.Now().Unix() {
		t.Fatal("missing file identity or wrong publication clock")
	}
	use("mv", "report.txt", "renamed.txt")
	moved := previous
	after := workspace.names.snapshot()
	renamed := after.paths["work/renamed.txt"]
	if renamed == nil || after.paths["work/report.txt"] != nil || renamed.file.FileId != row.file.FileId {
		t.Fatal("move did not retain the original identity")
	}
	use("rm", "-f", "renamed.txt")
	removed := previous
	if workspace.names.snapshot().paths["work/renamed.txt"] != nil || before.paths["work/report.txt"] != row || after.paths["work/renamed.txt"] != renamed {
		t.Fatal("deletion did not replace the snapshot atomically")
	}
	// Both commands carried the same caller-chosen id. Each execution
	// must retain its own verified evidence, consumed at most once.
	check := func(activity *fileCallActivity, kind uint32, source string) {
		t.Helper()
		links := activity.take(&workspace.names, key)
		if len(links) != 1 || len(activity.take(&workspace.names, key)) != 0 {
			t.Fatal("missing or repeated Git activity", kind)
		}
		link := links[0]
		sum := sha256.Sum256([]byte("updated\n"))
		if link.Kind != kind || link.Who != 2 || link.Where != 2 || link.Written != source || link.Path != "work/renamed.txt" ||
			!bytes.Equal(link.SidecarId, client[:]) || !bytes.Equal(link.AgentId, run.AgentId().Bytes()) || !bytes.Equal(link.FileId, row.file.FileId.Bytes()) || !bytes.Equal(link.Sha256, sum[:]) {
			t.Fatal("wrong Git mutation link", link)
		}
	}
	check(removed, 6, "work/renamed.txt")
	check(moved, 5, "work/report.txt")
}

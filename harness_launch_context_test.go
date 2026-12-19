//go:build !ios_extension && !sidecar_http && !js

// Both implicit readers and explicit shares retain the workspace across parent cleanup.

package sidecar

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// Both implicit readers and explicit shares retain the workspace across parent cleanup.
func TestHarnessLaunchSharedWorkspace(t *testing.T) {
	world := newHarnessLaunchTestWorld(t, newHarnessScriptedRouter(t), nil)
	parent := world.agent(t, &HarnessAgentSpec{Name: "lead"}).(*harnessAgent)
	launch := func(name, workspace string, tools []string) *harnessAgent {
		child, err := world.harness.launch(context.Background(), parent.id, &HarnessLaunchSpec{Name: name, Model: harnessTestModel, Workspace: workspace, Tools: tools})
		if err != nil {
			t.Fatal(err)
		}
		return child
	}
	shared := launch("shared", "shared", nil)
	reader := launch("read", "", []string{HarnessToolAgentWait})
	independent := launch("writer", "", []string{HarnessToolAgentLaunch})
	if shared.workspace != parent.workspace || reader.workspace != parent.workspace || independent.workspace == parent.workspace {
		t.Fatal("wrong workspace scope")
	}
	if _, err := shared.workspace.WriteFile("notes", []byte("draft")); err != nil {
		t.Fatal(err)
	}
	shared.Close()
	parent.Close()
	data, _, err := reader.workspace.ReadFile("notes", 100)
	if err != nil || string(data) != "draft" {
		t.Fatalf("lost the reader's workspace %s: %v", data, err)
	}
	reader.Close()
	if _, _, err := reader.workspace.ReadFile("notes", 100); err == nil {
		t.Fatal("last close kept the directory")
	}
}

// Share intent and overlapping paths without disclosing a sibling's instructions.
func TestHarnessLaunchContext(t *testing.T) {
	world := newHarnessLaunchTestWorld(t, newHarnessScriptedRouter(t), nil)
	parent := world.agent(t, &HarnessAgentSpec{Name: "lead"}).(*harnessAgent)
	launch := func(name string, paths []string) *harnessAgent {
		child, err := world.harness.launch(context.Background(), parent.id, &HarnessLaunchSpec{Name: name, Model: harnessTestModel, Paths: paths})
		if err != nil {
			t.Fatal(err)
		}
		return child
	}
	first := launch("api", []string{"pkg/api/a.go"})
	other := launch("docs", []string{"docs"})
	paths := []string{"pkg/api/b.go"}
	second := launch("client", paths)
	paths[0] = "docs"
	if !slices.Equal(second.paths, []string{"pkg/api/b.go"}) {
		t.Fatal("child retained caller's path storage")
	}
	steering, _ := first.queues()
	unrelated, _ := other.queues()
	if len(steering) != 1 || !strings.Contains(steering[0], second.name) || len(unrelated) != 0 {
		t.Fatalf("path notices %v, unrelated %v", steering, unrelated)
	}
	info, err := parent.launchContext(&HarnessLaunchSpec{Intent: json.RawMessage(`{"ask":"release","done":"tagged"}`)})
	if err != nil || info.Intent.Done != "tagged" {
		t.Fatalf("context %v, %v", info, err)
	}
	if _, err := parent.launchContext(&HarnessLaunchSpec{Intent: json.RawMessage(`{"approved":true}`)}); err == nil {
		t.Fatal("accepted invented authority")
	}
}

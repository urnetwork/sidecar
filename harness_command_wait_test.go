//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// A terminal may wait for one agent without holding a parent agent slot.
package sidecar

import (
	"encoding/json"
	"testing"
)

// A terminal with no caller still reads the settled result. With bound
// runs, every ancestor must receive the answer's marks and taint.
func TestHarnessUrTerminalWaitMarkedAnswer(t *testing.T) {
	ctx := t.Context()
	router := newHarnessScriptedRouter(t)
	world := newHarnessLaunchTestWorld(t, router, nil)
	target := world.agent(t, &HarnessAgentSpec{Name: "reporter"})
	first := world.agent(t, &HarnessAgentSpec{Name: "inner"}).Run()
	second := world.agent(t, &HarnessAgentSpec{Name: "outer"}).Run()
	router.script(harnessTextCall("Ready."))
	if err := target.Prompt(ctx, "Report.", nil); err != nil {
		t.Fatal(err)
	}
	if err := target.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	if err := target.Run().Taint(ctx, RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	if err := target.Run().Mark(ctx, HarnessMarkPrivate); err != nil {
		t.Fatal(err)
	}
	params := &HarnessCommandParams{Words: []string{"agents", "wait", "reporter"}}
	for _, files := range [][]*RunFile{nil, {{RunId: first.Id()}, {RunId: second.Id()}}} {
		reply, err := world.harness.terminalCommand(ctx, params, files, nil)
		if err != nil || reply == nil || reply.Trust != HarnessToolUntrusted {
			t.Fatalf("terminal wait returned %+v, %v", reply, err)
		}
		var answer harnessAgentOut
		if json.Unmarshal([]byte(reply.Text), &answer) != nil || answer.Agent != target.Id().String() ||
			answer.Status != "settled" || answer.Message != "Ready." {
			t.Fatalf("terminal answer %q", reply.Text)
		}
		for _, run := range []*HarnessRun{first, second} {
			marks, err := run.Marks()
			want := len(files) != 0
			if err != nil || (marks&HarnessMarkPrivate != 0) != want || run.Tainted() != want {
				t.Fatalf("bound %t, marks %v, tainted %t, %v", want, marks, run.Tainted(), err)
			}
		}
	}
}

//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

// The desktop legs of the Harness's affinity tests (harness_cache_affinity_test.go): a child's head in the bytes the
// Chat Completions half sends, through the Sidecar's router and the session journal, and the daemon's model switch.

import (
	"bytes"
	"slices"
	"testing"
)

// CACHE-7's automatic leg on the device, in the bytes the Chat Completions half sends (bytes, not shapes): a child
// launched on its parent's TEE model, naming two of its parent's tools in the other order (ls, grep), sends its parent's system
// message byte for byte, the salt's line included, and then those two tools' blocks as its parent sent them, in its
// parent's order, so an automatic cache serves the parent's prefix up to the first tool the child lacks.
func TestHarnessChildSharesItsParentsHeadOnAnAutomaticCache(t *testing.T) {
	world := newHarnessStrengthTestWorld(t)
	script := newHarnessToolsLoadScript(world)
	world.check.tee.script = world.check.direct.script
	parent := harnessPrefixAgent(t, world, "Map the repository.")
	script.push("Mapped.")
	world.prompt(t, parent, "Start.")
	parentCall := world.check.tee.called()[0]
	parentBlocks, parentHead := harnessPrefixBlocks(t, parentCall.Request, "")
	tools := parent.toolSet.names
	if !slices.Contains(tools, "grep") || !slices.Contains(tools, "ls") || slices.Index(tools, "ls") < slices.Index(tools, "grep") {
		t.Fatalf("the fixture's tools are not in the order this test reads: %v", tools)
	}

	script.push("Found.", "Child answer received.")
	child, err := world.harness.Launch(t.Context(), parent.id, &HarnessLaunchSpec{Model: harnessStrengthTestStrongModel,
		Tools: []string{"ls", "grep"}, Instructions: "Find the fixtures."})
	if err != nil {
		t.Fatal(err)
	}
	harnessAwaitFamily(t, child, parent)
	calls := world.check.tee.called()
	if len(calls) != 3 || calls[1].Request.AgentId == nil || *calls[1].Request.AgentId != child.Id() ||
		calls[2].Request.AgentId == nil || *calls[2].Request.AgentId != parent.Id() {
		t.Fatalf("expected the parent, child and parent follow-up, got %d calls", len(calls))
	}
	childCall := calls[1]
	childBlocks, childHead := harnessPrefixBlocks(t, childCall.Request, "")
	if !bytes.Equal(childBlocks[0], parentBlocks[0]) {
		t.Fatalf("the child's system message is not its parent's:\n%s\n%s", childBlocks[0], parentBlocks[0])
	}
	want := [][]byte{}
	for _, block := range parentBlocks[1:parentHead] {
		if bytes.Contains(block, []byte(`"name":"ls"`)) || bytes.Contains(block, []byte(`"name":"grep"`)) {
			want = append(want, block)
		}
	}
	if childHead != 1+len(want) || len(want) != 2 {
		t.Fatalf("the child's head is %d blocks, %d of its parent's tools", childHead, len(want))
	}
	for i, block := range want {
		if !bytes.Equal(childBlocks[1+i], block) {
			t.Fatalf("the child's tool %d is not its parent's, in its parent's order:\n%s\n%s", i+1, childBlocks[1+i], block)
		}
	}
	if childCall.Request.cacheAffinity().RunId != parent.run.Id() {
		t.Fatal("the child's call does not name its parent's affinity")
	}
}

// harness.model_switch (D-CACHE-29): without confirm it answers what the switch costs and changes nothing; confirmed,
// the person's alone, it takes the model at the next call.
func TestHarnessDaemonModelSwitchShowsItsCostFirst(t *testing.T) {
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelNone, InferEffortHigh),
		testInferRemoteEntry("chutes", "kimi-3", ComputeLabelNone, InferEffortHigh))
	world := newHarnessTestWorld(t, router, nil, nil)
	agent := world.agent(t, &HarnessAgentSpec{Name: "switched"})
	router.script(harnessTextCall("hello"))
	harnessPromptIdle(t, agent, "hello")
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	methods := newTestHarnessDaemonMethods(world, map[int64]bool{})
	person := &testHarnessCaller{pid: 4242, confirmed: true}
	unconfirmed := &testHarnessCaller{pid: 4242}
	params := &HarnessModelSwitchParams{Agent: agent.Id().String(), Model: "chutes-kimi-3-high"}
	reply := &HarnessModelSwitchReply{}
	if err := unconfirmed.call(methods[HarnessDaemonMethodModelSwitch], params, reply); err != nil {
		t.Fatal(err)
	}
	if reply.Switched || reply.Cost == nil || reply.Cost.To != "chutes-kimi-3-high" || reply.Cost.ContextTokens <= 0 {
		t.Fatalf("the cost: %+v", reply)
	}
	if pending := agent.(*harnessAgent).pendingModel; pending != "" {
		t.Fatalf("showing the cost took %q", pending)
	}
	params.Confirm = true
	if err := unconfirmed.call(methods[HarnessDaemonMethodModelSwitch], params, nil); err != ErrHarnessPersonOnly {
		t.Fatalf("an unconfirmed switch: %v", err)
	}
	reply = &HarnessModelSwitchReply{}
	if err := person.call(methods[HarnessDaemonMethodModelSwitch], params, reply); err != nil || !reply.Switched {
		t.Fatalf("the confirmed switch: %+v, %v", reply, err)
	}
	if pending := agent.(*harnessAgent).pendingModel; pending != "chutes-kimi-3-high" {
		t.Fatalf("the confirmed switch left %q pending", pending)
	}
}

//go:build !ios_extension && !sidecar_http && !js && !android && !ios && !sdk_mobile_bind

// Later items at once on a device, whose files are copied rather than cloned (DESIGN-COMPUTE §35.7).
package sidecar

import (
	"slices"
	"testing"
)

// DUE-5. Items that ended together are kept one at a time. Two that wrote files of their own are both in the delivery,
// one that wrote the first's file as well is only tried, and one whose child stopped is never checked. Their results
// stand in the order they ended, whatever the agreed order was.
func TestHarnessDeadlineLaterItemsOnDevice(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	ctx := t.Context()
	agent.startDeadline(&harnessInput{requested: world.clock.Now()})
	agent.startAmplifier()
	if _, err := agent.workspace.WriteFile("out.json", []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if err := agent.freezeChecks(ctx); err != nil {
		t.Fatal(err)
	}
	d, state := &agent.delivery, &agent.deadline
	d.checkpoint = "first"
	named := func(names ...string) []agentWorkLaterItem {
		var items []agentWorkLaterItem
		for _, name := range names {
			items = append(items, agentWorkLaterItem{Text: name, Kind: agentWorkIntentDo})
		}
		return items
	}
	state.lock.Lock()
	state.scope = &agentWorkIntent{Later: named("Sort", "Index", "Again", "Archive", "Stopped")}
	state.lock.Unlock()
	var workspaces []*harnessWorkspace
	for _, item := range []struct{ name, file, text string }{
		{name: "Index", file: "index.json", text: "[]"}, {name: "Archive", file: "archive.json", text: "{}"},
		{name: "Again", file: "index.json", text: "[1]"}, {name: "Stopped", file: "half.json", text: "{}"},
	} {
		files, digests, err := agent.copyWorkspace(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := files.WriteFile(item.file, []byte(item.text)); err != nil {
			t.Fatal(err)
		}
		child := world.agent(t, nil).(*harnessAgent)
		child.amplifier.files = map[string]bool{item.file: true}
		workspaces = append(workspaces, files)
		d.beside = append(d.beside, &harnessLaterItem{item: named(item.name)[0], step: AgentWorkStep{Id: item.name, Title: item.name, Makes: []string{item.file}},
			launch: item.name, child: child, copied: harnessLaterCopy{files: &harnessWorkspaceRef{workspace: files, owners: 1}, nameDigests: digests}})
	}
	for _, name := range []string{"Index", "Archive", "Again", "Stopped"} {
		receipt := &harnessStepReceipt{Step: name, Launch: name, State: AgentWorkDoing}
		d.endLaterItem(receipt)
		result := AgentWorkDone
		if name == "Stopped" {
			result = AgentWorkFailed
		}
		d.endLaterItem(receipt.finish(result))
	}
	if len(d.beside) != 0 || len(d.ended) != 4 {
		t.Fatalf("%d items are open and %d ended", len(d.beside), len(d.ended))
	}
	if err := agent.settleLaterItems(ctx); err != nil {
		t.Fatal(err)
	}
	var stages, order []string
	for i, result := range d.results {
		if result.Index != i+1 {
			t.Fatalf("result %d has the place %d", i+1, result.Index)
		}
		stages = append(stages, result.Stage)
	}
	for _, item := range state.scope.Later {
		order = append(order, item.Text)
	}
	if !slices.Equal(stages, []string{"kept", "kept", "tried, not kept", "tried, not kept"}) || d.results[2].Detail != harnessLaterConflict {
		t.Fatalf("the items came to %+v", d.results)
	}
	if !slices.Equal(order, []string{"Index", "Archive", "Again", "Stopped", "Sort"}) || state.laterTaken != 4 {
		t.Fatalf("the order is %v with %d taken", order, state.laterTaken)
	}
	for name, want := range map[string]string{"out.json": "{}", "index.json": "[]", "archive.json": "{}"} {
		if data, _, err := agent.workspace.ReadFile(name, agent.workspace.CapByteCount()); err != nil || string(data) != want {
			t.Fatalf("%s holds %q, %v", name, data, err)
		}
	}
	if _, _, err := agent.workspace.ReadFile("half.json", agent.workspace.CapByteCount()); err == nil {
		t.Fatal("the stopped item's file is in the delivery")
	}
	for i, files := range workspaces {
		if files.usable() == nil {
			t.Fatalf("copy %d is still there", i+1)
		}
	}
	// an item that builds on one that was not kept has nothing to start from
	if !d.dropped["Again"] || d.dropped["Index"] {
		t.Fatalf("the items not kept are %v", d.dropped)
	}
}

// DUE-5. At most LaterItemCount items are under way, the agent's own among them, and a step waits for the one it
// builds on, which no checkpoint holds yet.
func TestHarnessDeadlineLaterItemPlaces(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	agent.startDeadline(&harnessInput{requested: world.clock.Now()})
	d := &agent.delivery
	d.checkpoint = "first"
	agent.deadline.lock.Lock()
	agent.deadline.scope = &agentWorkIntent{}
	agent.deadline.lock.Unlock()
	launch := &AgentWorkLaunch{Model: harnessTestModel, Instructions: "Do it"}
	step := AgentWorkStep{Id: "docs", Pass: AgentWorkLater, Agent: launch}
	after := AgentWorkStep{Id: "site", Pass: AgentWorkLater, Agent: launch, After: []string{"guide"}}
	held := func(count int, step AgentWorkStep) bool {
		world.harness.settings.Deadline.LaterItemCount = count
		return agent.holdsLaterStep(step)
	}
	if held(1, step) || held(0, step) || held(1, after) {
		t.Fatal("a step waits with nothing under way")
	}
	guide := &harnessLaterItem{step: AgentWorkStep{Id: "guide"}}
	d.beside = []*harnessLaterItem{guide}
	if !held(1, step) || held(2, step) || !held(2, after) {
		t.Fatal("an open item leaves the wrong places")
	}
	d.laterActive = 1
	if !held(2, step) || held(3, step) {
		t.Fatal("the agent's own item takes no place")
	}
	d.beside, d.ended, d.laterActive = nil, []*harnessLaterItem{guide}, 0
	if !held(1, step) || !held(2, after) {
		t.Fatal("an item that waits to be kept takes no place")
	}
	d.ended = nil
	// a child that only reads shares its parent's files, and a first-pass step was never an item
	reader := AgentWorkStep{Id: "docs", Pass: AgentWorkLater, Agent: &AgentWorkLaunch{Model: harnessTestModel, Tools: []string{"read"}}}
	first := AgentWorkStep{Id: "docs", Agent: launch}
	agent.toolSet.add("read", &harnessTestTool{name: "read", tier: HarnessToolTierRead}, &HarnessToolSpec{Name: "read"})
	if !agent.separatesStep(step) || agent.separatesStep(reader) || agent.separatesStep(first) {
		t.Fatal("the wrong steps get a copy of their own")
	}
}

//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// What an open first pass delivers when its time ends.
package sidecar

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

// DUE-10. A run stopped by its deadline, by its grace's end or by the person
// delivers the steps whose checks pass and names the others. A step whose
// output broke after it passed is missing again.
func TestHarnessDeadlineDeliversPartialFirstPass(t *testing.T) {
	const plan = `{"goal":"Prepare the report","done":"Every part parses","first_pass":["a","b","c"],"estimate":9,"deadline":"20 minutes","steps":[{"id":"a","title":"Totals","state":"doing","makes":["a.json"],"estimate":3},{"id":"b","title":"Charts","state":"doing","makes":["b.json"],"estimate":3},{"id":"c","title":"%s","state":"todo","makes":["c.json"],"estimate":30}]}`
	for _, stop := range []string{"deadline", "person"} {
		world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{
			"write": harnessToolSpecs["write"], AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan],
		}, nil)
		t.Cleanup(func() { world.clock.Advance(time.Second) })
		agent := world.agent(t, nil).(*harnessAgent)
		log := harnessCollect(t, agent)
		first := fmt.Sprintf(plan, "Summary")
		world.router.script(
			harnessToolsCall([3]string{"plan", AgentToolWorkPlan, first}),
			harnessToolsCall([3]string{"write-a", "write", `{"path":"a.json","content":"{}"}`}, [3]string{"write-b", "write", `{"path":"b.json","content":"[]"}`}),
			harnessToolsCall([3]string{"two", AgentToolWorkPlan, strings.ReplaceAll(first, `"state":"doing"`, `"state":"done"`)}),
			harnessTextCall("Two parts are ready."),
		)
		harnessPromptIdle(t, agent, "Prepare the report in 20 minutes")
		log.until(t, HarnessEventAgentSettled)
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		if len(agent.delivery.results) != 0 {
			t.Fatalf("a run inside its time delivered %+v", agent.delivery.results)
		}
		// the person's own edit breaks a part that passed
		if _, err := agent.workspace.WriteFile("b.json", []byte("[")); err != nil {
			t.Fatal(err)
		}
		if stop == "deadline" {
			world.clock.Advance(20 * time.Minute)
			if agent.deadlineBoundary(t.Context()) == nil {
				t.Fatal("the run went on past its deadline")
			}
		} else {
			reading := agent.deadlineSnapshot(world.clock.Now())
			if _, err := world.harness.ChangeDeadline(t.Context(), agent.id, agent.run.Id(), HarnessDeadlineChange{Revision: reading.Revision, Stop: true}); err != nil {
				t.Fatal(err)
			}
		}
		for range 2 {
			// the boundary, the settle after it and a second stop deliver once
			if err := agent.deliverPartial(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		if len(agent.delivery.results) != 1 {
			t.Fatalf("%s: %d deliveries", stop, len(agent.delivery.results))
		}
		result := agent.delivery.results[0]
		if result.Stage != harnessPassPartial || result.Checks != "passed" || result.Notice || !slices.Equal(result.Missing, []string{"Charts", "Summary"}) {
			t.Fatalf("%s delivered %+v", stop, result)
		}
		node := world.journal.node(agent.run.Id(), result.Checkpoint)
		if node == nil {
			t.Fatalf("%s: no checkpoint %q", stop, result.Checkpoint)
		}
		var held harnessCheckedFiles
		if err := json.Unmarshal(node.Entry.Field("data"), &held); err != nil || len(held.Files) != 1 || string(held.Files["a.json"]) != "{}" || held.Branch != result.Branch {
			t.Fatalf("%s checkpointed %+v, %v", stop, held, err)
		}
		reading := agent.deadlineSnapshot(world.clock.Now())
		if !reading.StoppedAt.Equal(world.clock.Now()) || !reading.FirstReady.IsZero() {
			t.Fatalf("%s stopped at %v, first pass ready %v", stop, reading.StoppedAt, reading.FirstReady)
		}
		if events := log.until(t, HarnessEventFirstPass); !strings.Contains(string(events[len(events)-1].Field("stage")), harnessPassPartial) {
			t.Fatalf("%s announced %s", stop, events[len(events)-1].Field("stage"))
		}
	}
}

// The device's own journal takes a checkpoint of any number of checked files, and all of them read back. It keeps an
// entry past 16 KiB only by setting its largest strings apart, 64 at most, so a run that wrote more files than that
// ended with an error in place of its delivery, and so did one of a few whose names are long, which no entry sets apart.
// It keeps a string past 64 MiB by its hash alone, so the bytes are in parts, here of 1000.
func TestHarnessRecordsManyCheckedFiles(t *testing.T) {
	for _, each := range []struct {
		count, partByteCount int
		folder               string
		whole                bool
	}{
		{count: 2, folder: "site", whole: true}, {count: 32, folder: "site", whole: true}, {count: 33, folder: "site"}, {count: 700, folder: "site"},
		{count: 30, folder: strings.Repeat("quarterly results by region/", 20)},
		{count: 33, folder: "site", partByteCount: 1000}, {count: 8, folder: "site", partByteCount: 40},
	} {
		count := each.count
		world := newHarnessRecordTestWorld(t, nil, nil)
		if each.partByteCount != 0 {
			world.harness.settings.Deadline.CheckedPartByteCount = each.partByteCount
		}
		agent := world.agent(t, nil).(*harnessAgent)
		world.router.script(harnessTextCall("Ready."))
		harnessPromptIdle(t, agent, "Prepare the report.")
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		files := map[string][]byte{}
		for i := range count {
			files[fmt.Sprintf("%s/pages/\"chapter\" %03d.json", each.folder, i)] = fmt.Appendf(nil, "{\"chapter\": %d, \"text\": %q}", i, strings.Repeat("words ", i))
		}
		id, err := agent.checkpointOutputs(t.Context(), agent.passBranch("first-pass"), files)
		if err != nil {
			t.Fatalf("%d files: %v", count, err)
		}
		var held *harnessCheckedFiles
		for _, node := range testPinsRecordedNodes(t, world) {
			if node.Entry.Id() == id {
				if err := json.Unmarshal(node.Entry.Field("data"), &held); err != nil {
					t.Fatal(err)
				}
			}
		}
		if held == nil || held.Branch != agent.passBranch("first-pass") || (len(held.Files) == count) != each.whole {
			t.Fatalf("%d files: the journal holds %+v", count, held)
		}
		if each.partByteCount != 0 && (len(held.Bytes) < 2 || each.partByteCount < len(held.Bytes[0])) {
			t.Fatalf("%d files: their bytes are in %d parts", count, len(held.Bytes))
		}
		read, rest := held.Files, bytes.Join(held.Bytes, nil)
		if held.Names != "" {
			read = map[string][]byte{}
			for line := range strings.Lines(held.Names) {
				size, name := 0, ""
				if _, err := fmt.Sscanf(line, "%d %q", &size, &name); err != nil || len(rest) < size {
					t.Fatalf("%d files: %q with %d bytes left, %v", count, line, len(rest), err)
				}
				read[name], rest = rest[:size], rest[size:]
			}
		}
		if len(rest) != 0 || !maps.EqualFunc(read, files, bytes.Equal) {
			t.Fatalf("%d files: %d read back, with %d bytes left", count, len(read), len(rest))
		}
	}
}

// DUE-10. A plan's first pass can miss a hundred steps, whose titles are each too short for the device's journal to set
// apart from an entry past 16 KiB. The run that delivers without them records them all, and a reopened one reads them back.
// It ended with an error in place of its delivery.
func TestHarnessRecordsManyMissingSteps(t *testing.T) {
	for _, count := range []int{1, 100} {
		world := newHarnessRecordTestWorld(t, nil, nil)
		agent := world.agent(t, nil).(*harnessAgent)
		world.router.script(harnessTextCall("Ready."))
		harnessPromptIdle(t, agent, "Prepare the report.")
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		missing := []string{}
		for i := range count {
			missing = append(missing, fmt.Sprintf("第%d章 %s", i, strings.Repeat("売上", 55)))
		}
		at := world.clock.Now()
		agent.deadline.current = HarnessDeadline{Requested: at.Add(-time.Minute)}
		if err := agent.recordPass(t.Context(), HarnessPassResult{At: at, Stage: harnessPassPartial, Checks: "passed", Checkpoint: "kept", Missing: missing}); err != nil {
			t.Fatalf("%d missing steps: %v", count, err)
		}
		agent.delivery.results = nil
		for _, node := range testPinsRecordedNodes(t, world) {
			var kind string
			if node.Entry.Type() != HarnessPiEntryCustom || !node.Entry.object.decode("customType", &kind) || kind != harnessPassResultEntry {
				continue
			}
			var record harnessRecordedPass
			if err := json.Unmarshal(node.Entry.Field("data"), &record); err != nil || (record.Missing == "") != (count == 1) {
				t.Fatalf("%d missing steps are recorded as %+v, %v", count, record, err)
			}
			if err := agent.restorePass(node); err != nil {
				t.Fatalf("%d missing steps: %v", count, err)
			}
		}
		if got := agent.delivery.results; len(got) != 1 || !slices.Equal(got[0].Missing, missing) {
			t.Fatalf("%d missing steps read back as %+v", count, got)
		}
	}
}

// DUE-10. Known work that fits goes on in the grace. What works is delivered as
// the grace opens, and again at its end with the step that passed in it.
func TestHarnessDeadlinePartialAroundGrace(t *testing.T) {
	const plan = `{"goal":"Prepare the report","done":"Every part parses","first_pass":["a","b","c"],"estimate":9,"deadline":"40 minutes","steps":[{"id":"a","title":"Totals","state":"doing","makes":["a.json"],"estimate":3},{"id":"b","title":"Charts","state":"todo","makes":["b.json"],"estimate":3},{"id":"c","title":"Summary","state":"todo","makes":["c.json"],"estimate":3}]}`
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{
		"write": harnessToolSpecs["write"], AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan],
	}, nil)
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	agent := world.agent(t, nil).(*harnessAgent)
	step := func(id string) {
		t.Helper()
		if _, err := agent.workspace.WriteFile(id+".json", []byte("{}")); err != nil {
			t.Fatal(err)
		}
		agent.amplifier.files[id+".json"] = true
		work := &agent.run.work
		work.stateLock.Lock()
		for i := range work.current.steps {
			if work.current.steps[i].step.Id == id {
				work.current.steps[i].step.State = AgentWorkDone
			}
		}
		work.stateLock.Unlock()
		current, _ := work.deadlinePlan()
		agent.checkStepOutputs(current.Steps)
	}
	world.router.script(harnessToolsCall([3]string{"plan", AgentToolWorkPlan, plan}), harnessTextCall("The plan stands."))
	harnessPromptIdle(t, agent, "Prepare the report in 40 minutes")
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	step("a")
	world.clock.Advance(40 * time.Minute)
	for range 2 {
		if agent.deadlineBoundary(t.Context()) != nil {
			t.Fatal("known work that fits got no grace")
		}
	}
	step("b")
	world.clock.Advance(5 * time.Minute)
	if agent.deadlineBoundary(t.Context()) != nil {
		t.Fatal("the grace ended early")
	}
	if got := agent.delivery.results; len(got) != 1 || !slices.Equal(got[0].Missing, []string{"Charts", "Summary"}) {
		t.Fatalf("the grace opened on %+v", got)
	}
	world.clock.Advance(5 * time.Minute)
	if agent.deadlineBoundary(t.Context()) == nil {
		t.Fatal("the grace never ended")
	}
	if got := agent.delivery.results; len(got) != 2 || !slices.Equal(got[1].Missing, []string{"Summary"}) || got[1].Checkpoint == got[0].Checkpoint {
		t.Fatalf("the grace ended on %+v", got)
	}
}

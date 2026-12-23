//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The native registry, a run, and a clock advanced only by the test.
type testAgentWorkHarness struct {
	world    *harnessTestWorld
	run      *HarnessRun
	settings *AgentWorkSettings
}

func newTestAgentWorkHarness(t *testing.T) *testAgentWorkHarness {
	t.Helper()
	settings := DefaultHarnessSettings()
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{
		AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan], AgentToolWorkItems: harnessToolSpecs[AgentToolWorkItems],
	}, &HarnessArgs{Settings: settings})
	return &testAgentWorkHarness{world: world, run: newHarnessTestRun(t, world.runs, nil), settings: settings.Work}
}

func (self *testAgentWorkHarness) call(ctx context.Context, run *HarnessRun, name string, callId string, args string) (*HarnessToolResult, error) {
	tool, spec, ok := self.world.harness.tools.Tool(name, HarnessProfileLocal)
	if !ok {
		return nil, fmt.Errorf("no native tool %s", name)
	}
	call := NewHarnessCall(&HarnessCallArgs{Run: run, Profile: HarnessProfileLocal, ToolName: name, ToolCallId: callId})
	result, err := harnessRunToolCall(ctx, call, spec, tool, []byte(args), nil)
	if err != nil {
		return nil, err
	}
	return result.result, nil
}

func (self *testAgentWorkHarness) accept(t *testing.T, name string, callId string, args string) *HarnessToolResult {
	t.Helper()
	result, err := self.call(context.Background(), self.run, name, callId, args)
	if err != nil {
		t.Fatalf("%s %s: %v", name, callId, err)
	}
	return result
}

func (self *testAgentWorkHarness) refuse(t *testing.T, name string, callId string, args string) {
	t.Helper()
	if _, err := self.call(context.Background(), self.run, name, callId, args); !errors.Is(err, ErrAgentToolArguments) {
		t.Fatalf("%s %s: expected an argument refusal, got %v", name, callId, err)
	}
}

func (self *testAgentWorkHarness) snapshot() *agentWorkSnapshot {
	return self.run.work.snapshot(self.world.clock.Now(), self.settings)
}

func testAgentWorkJson(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestAgentWorkPlanLimitsAndRefusals(t *testing.T) {
	test := newTestAgentWorkHarness(t)
	if test.snapshot() != nil {
		t.Fatal("a run without work has a plan")
	}
	title := strings.Repeat("界", 120)
	note := strings.Repeat("✱", 200)
	plan := &AgentWorkPlan{Goal: title}
	for i := range 100 {
		plan.Steps = append(plan.Steps, AgentWorkStep{Id: fmt.Sprintf("step-%d", i), Title: title, Note: note, State: "pending"})
	}
	plan.Steps[0].State, plan.Steps[1].State, plan.Steps[2].State = "in_progress", "completed", AgentWorkBlocked
	plan.Steps[0].Count = &AgentWorkCount{Done: 10001, Total: 20000, Unit: "units"}
	test.accept(t, AgentToolWorkPlan, "plan", testAgentWorkJson(t, plan))
	before := test.snapshot()
	if len(before.Steps) != 100 || before.Counts != (agentWorkCounts{Todo: 97, Doing: 1, Done: 1, Blocked: 1}) ||
		before.Steps[0].Count.Total != 20000 || before.Steps[2].Note != note || before.Goal != title {
		t.Fatal("the report lost text, a batch or canonical states")
	}
	plan.Steps = append(plan.Steps, AgentWorkStep{Id: "extra", Title: title, State: AgentWorkTodo})
	test.refuse(t, AgentToolWorkPlan, "extra", testAgentWorkJson(t, plan))

	plan.Steps = plan.Steps[:1]
	plan.Goal += "界"
	test.refuse(t, AgentToolWorkPlan, "goal", testAgentWorkJson(t, plan))
	plan.Goal = title
	plan.Steps[0].Title += "界"
	test.refuse(t, AgentToolWorkPlan, "title", testAgentWorkJson(t, plan))
	plan.Steps[0].Title = title
	plan.Steps[0].Note += "✱"
	test.refuse(t, AgentToolWorkPlan, "note", testAgentWorkJson(t, plan))

	invalidReports := []string{
		`null`,
		`{"steps":[]}`,
		`{"goal":"Test goal","steps":null}`,
		`{"Goal":"Test goal","steps":[]}`,
		`{"goal":"Test goal","goal":null,"steps":[]}`,
		`{"goal":"Test goal","steps":[]} {}`,
		`{"goal":"Test goal","steps":[],"run_id":"other"}`,
		`{"goal":"Test goal","steps":[],"busy":true}`,
		`{"goal":"Test goal","steps":[],"percentage":60}`,
		`{"goal":"","steps":[]}`,
		`{"goal":"Test goal","steps":[{"id":"bad id","title":"Title","state":"todo"}]}`,
		`{"goal":"Test goal","steps":[{"id":"one","title":"Title","state":"todo"},{"id":"one","title":"Other","state":"done"}]}`,
		`{"goal":"Test goal","steps":[{"id":"one","title":"First\nSecond","state":"todo"}]}`,
		`{"goal":"Test goal","steps":[{"id":"one","title":"Title","state":"pending","state":"done"}]}`,
		`{"goal":"Test goal","steps":[{"id":"one","title":"Title","state":"maybe"}]}`,
		`{"goal":"Test goal","steps":[{"id":"one","title":"Title","state":"blocked","note":" "}]}`,
		`{"goal":"Test goal","steps":[{"id":"one","title":"Title","state":"todo","count":{"total":1}}]}`,
		`{"goal":"Test goal","steps":[{"id":"one","title":"Title","state":"todo","count":{"done":-1,"total":1}}]}`,
		`{"goal":"Test goal","steps":[{"id":"one","title":"Title","state":"todo","count":{"done":0,"total":0}}]}`,
		`{"goal":"Test goal","steps":[{"id":"one","title":"Title","state":"todo","count":{"done":2,"total":1}}]}`,
		`{"goal":"Test goal","steps":[{"id":"one","title":"Title","state":"todo","count":{"done":0,"total":1.5}}]}`,
		`{"goal":"Test goal","steps":[{"id":"one","title":"Title","state":"todo","count":{"done":0,"total":9223372036854775808}}]}`,
		`{"goal":null,"open_ended":true}`,
		`{"goal":null,"steps":[{"id":"one","title":"Title","state":"done"}]}`,
	}
	for i, args := range invalidReports {
		test.refuse(t, AgentToolWorkPlan, fmt.Sprintf("invalid-%d", i), args)
	}
	if after := test.snapshot(); !reflect.DeepEqual(before, after) || len(test.run.work.history(0, test.settings)) != 0 {
		t.Fatal("a refused whole plan changed the run or its history")
	}
	test.accept(t, AgentToolWorkPlan, "open-empty", `{"goal":"Handle mail","open_ended":true}`)
	if open := test.snapshot(); !open.OpenEnded || len(open.Steps) != 0 || *open.Done24h != 0 {
		t.Fatalf("an ongoing goal can start with no reported steps: %+v", open)
	}
}

func TestAgentWorkDeclaredPlanValidationSharesRules(t *testing.T) {
	settings := DefaultAgentWorkSettings()
	plan := &AgentWorkPlan{Goal: "A defined goal", Steps: []AgentWorkStep{
		{Id: "step", Title: "Count the batch", State: "pending", Count: &AgentWorkCount{Done: 0, Total: 5}},
	}}
	got, err := ValidateAgentWorkPlan(plan, settings)
	if err != nil || got.Steps[0].State != AgentWorkTodo || plan.Steps[0].State != "pending" {
		t.Fatalf("a declared plan: %+v, %v", got, err)
	}
	got.Steps[0].Count.Total = 6
	if plan.Steps[0].Count.Total != 5 {
		t.Fatal("validation returned a mutable part of its input")
	}
	plan.Steps = append(plan.Steps, plan.Steps[0])
	if _, err := ValidateAgentWorkPlan(plan, settings); !errors.Is(err, ErrAgentToolArguments) {
		t.Fatalf("duplicate declaration id: %v", err)
	}
}

func TestAgentWorkGoalHistoryAndStableSteps(t *testing.T) {
	test := newTestAgentWorkHarness(t)
	test.accept(t, AgentToolWorkPlan, "first", `{"goal":"Goal one","steps":[{"id":"step","title":"Batch","state":"todo"},{"id":"removed","title":"Other","state":"todo"}]}`)
	test.accept(t, AgentToolWorkItems, "batch", `{"step":"step","total":3,"items":[{"id":"item","name":"Item","state":"completed"}]}`)
	test.accept(t, AgentToolWorkItems, "removed-items", `{"step":"removed","items":[{"id":"item","name":"Other item","state":"todo"}]}`)
	test.accept(t, AgentToolWorkPlan, "same", `{"goal":"Goal one","steps":[{"id":"step","title":"New batch title","state":"doing"},{"id":"renamed","title":"Other","state":"todo"}]}`)
	before := test.snapshot()
	if before.GoalRevision != 1 || before.Steps[0].Items.Total != 3 || before.Steps[0].Items.Counts.Done != 1 ||
		before.Steps[1].Items != nil || before.Added != 0 {
		t.Fatalf("same-goal replacement: %+v", before)
	}
	test.accept(t, AgentToolWorkPlan, "grow", `{"goal":"Goal one","steps":[{"id":"step","title":"New batch title","state":"doing"},{"id":"renamed","title":"Other","state":"todo"},{"id":"added","title":"Added","state":"todo"}]}`)
	before = test.snapshot()
	if before.Added != 1 {
		t.Fatalf("growth of the finite plan's total: %+v", before)
	}
	test.refuse(t, AgentToolWorkPlan, "count-conflict", `{"goal":"Goal one","steps":[{"id":"step","title":"Counted","state":"doing","count":{"done":1,"total":3}}]}`)
	test.refuse(t, AgentToolWorkItems, "removed", `{"step":"removed","total":3}`)
	if !reflect.DeepEqual(before, test.snapshot()) {
		t.Fatal("conflicting count or a removed step changed the plan")
	}

	test.world.clock.Advance(time.Minute)
	test.accept(t, AgentToolWorkPlan, "next", `{"goal":"Goal two","steps":[{"id":"step","title":"Next batch","state":"failed","count":{"done":1,"total":4}}]}`)
	if next := test.snapshot(); next.GoalRevision == before.GoalRevision || next.Steps[0].Items != nil || next.Steps[0].Count.Total != 4 {
		t.Fatalf("new goal inherited prior work: %+v", next)
	}
	test.refuse(t, AgentToolWorkItems, "counted", `{"step":"step","total":4}`)
	closedAt := test.world.clock.Now()
	test.world.clock.Advance(time.Minute)
	test.accept(t, AgentToolWorkPlan, "clear", `{"goal":null}`)
	if test.snapshot() != nil {
		t.Fatal("clearing left a current plan")
	}
	test.accept(t, AgentToolWorkPlan, "clear", `{"steps":[],"goal":null,"open_ended":false}`)
	test.settings.EarlierGoalPageCount = 1
	recent := test.run.work.history(0, test.settings)
	if len(recent) != 1 || recent[0].Goal != "Goal two" || recent[0].Counts.Failed != 1 ||
		recent[0].Steps[0].Count.Total != 4 || recent[0].ClosedAt != test.world.clock.Now() {
		t.Fatalf("last goal was not frozen: %+v", recent)
	}
	older := test.run.work.history(recent[0].GoalRevision, test.settings)
	if len(older) != 1 || older[0].Goal != "Goal one" || older[0].ClosedAt != closedAt ||
		older[0].Counts.Doing != 1 || older[0].Steps[0].Items.Counts.Done != 1 {
		t.Fatalf("first goal was not frozen at rollover: %+v", older)
	}
	older[0].Steps[0].Items.Counts.Done = 0
	if test.run.work.history(recent[0].GoalRevision, test.settings)[0].Steps[0].Items.Counts.Done != 1 ||
		len(test.run.work.history(older[0].GoalRevision, test.settings)) != 0 {
		t.Fatal("mutating or traversing a history page changed frozen history")
	}
}

func TestAgentWorkOpenEndedStepsAgeWithoutLosingCounts(t *testing.T) {
	test := newTestAgentWorkHarness(t)
	start := `{"goal":"Answer mail","open_ended":true,"steps":[{"id":"old","title":"Old","state":"done"},{"id":"fail","title":"Failed","state":"failed"},{"id":"new","title":"New","state":"doing"}]}`
	test.accept(t, AgentToolWorkPlan, "initial", start)
	test.accept(t, AgentToolWorkItems, "finished-items", `{"step":"fail","items":[{"id":"item","name":"Item","state":"blocked"}]}`)
	query := agentWorkItemQuery{Step: "fail"}
	test.world.clock.Advance(23 * time.Hour)
	test.accept(t, AgentToolWorkPlan, "repeat", start)
	withoutOld := `{"goal":"Answer mail","open_ended":true,"steps":[{"id":"fail","title":"Failed","state":"failed"},{"id":"new","title":"New","state":"doing"}]}`
	test.accept(t, AgentToolWorkPlan, "omit", withoutOld)
	if snapshot := test.snapshot(); *snapshot.Done24h != 1 || snapshot.Counts.Done != 1 || len(snapshot.Steps) != 2 {
		t.Fatalf("omitting a finished step lost its history: %+v", snapshot)
	}
	if page, err := test.run.workItemPage(query, test.world.clock.Now(), test.settings); err != nil ||
		len(page.Items) != 1 || page.Items[0].State != AgentWorkBlocked || page.Items[0].Note != "" {
		t.Fatalf("a retained step lost its item list or a blocked item required a note: %+v, %v", page, err)
	}
	test.world.clock.Advance(time.Hour)
	test.refuse(t, AgentToolWorkItems, "expired-items", `{"step":"fail","total":10}`)
	if _, err := test.run.workItemPage(query, test.world.clock.Now(), test.settings); !errors.Is(err, ErrAgentToolArguments) {
		t.Fatalf("an expired step still served an active item list: %v", err)
	}
	aged := test.snapshot()
	if len(aged.Steps) != 1 || aged.Steps[0].Id != "new" || *aged.Done24h != 0 ||
		aged.Counts != (agentWorkCounts{Doing: 1, Done: 1, Failed: 1}) {
		t.Fatalf("the 24-hour boundary refreshed or lost finishes: %+v", aged)
	}
	test.accept(t, AgentToolWorkPlan, "repeat-omitted", start)
	if snapshot := test.snapshot(); !reflect.DeepEqual(snapshot.Counts, aged.Counts) || len(snapshot.Steps) != 1 || *snapshot.Done24h != 0 {
		t.Fatalf("resending a finished id double-counted or refreshed it: %+v", snapshot)
	}
	if _, err := test.run.workItemPage(query, test.world.clock.Now(), test.settings); !errors.Is(err, ErrAgentToolArguments) {
		t.Fatalf("resending an expired id brought its items back: %v", err)
	}
	test.accept(t, AgentToolWorkPlan, "reopen", `{"goal":"Answer mail","open_ended":true,"steps":[{"id":"old","title":"Old","state":"doing"}]}`)
	if reopened := test.snapshot(); len(reopened.Steps) != 1 || reopened.Counts.Done != 0 || reopened.Counts.Failed != 1 || reopened.Counts.Doing != 1 {
		t.Fatalf("reopening retained the wrong finish: %+v", reopened)
	}
}

func TestAgentWorkItemLimitsAndRejectedUpserts(t *testing.T) {
	test := newTestAgentWorkHarness(t)
	test.accept(t, AgentToolWorkPlan, "plan", `{"goal":"Batch work","steps":[{"id":"step","title":"Batch","state":"doing"}]}`)
	test.accept(t, AgentToolWorkItems, "declare", `{"step":"step","total":10000}`)
	for batch := range 20 {
		items := make([]AgentWorkItem, 500)
		for i := range items {
			items[i] = AgentWorkItem{Id: fmt.Sprintf("item-%05d", batch*500+i), Name: "Batch item", State: AgentWorkTodo}
		}
		if batch == 0 {
			tooMany := append(items, AgentWorkItem{Id: "extra", Name: "Extra", State: AgentWorkTodo})
			test.refuse(t, AgentToolWorkItems, "batch-0", testAgentWorkJson(t, &agentWorkItemUpdate{Step: "step", Items: tooMany}))
		}
		test.accept(t, AgentToolWorkItems, fmt.Sprintf("batch-%d", batch), testAgentWorkJson(t, &agentWorkItemUpdate{Step: "step", Items: items}))
	}
	before := test.snapshot()
	if summary := before.Steps[0].Items; summary.Total != 10000 || summary.Known != 10000 || summary.Counts.Todo != 10000 {
		t.Fatalf("the item limit or counts are wrong: %+v", summary)
	}
	invalid := []string{
		`{"step":"step","total":10001}`,
		`{"step":"step","total":9999}`,
		`{"step":"step","total":0}`,
		`{"step":"step","total":null,"items":[{"id":"item-00000","name":"Batch item","state":"done"}]}`,
		`{"step":"step","total":10000.5}`,
		`{"step":"step","items":[{"id":"item-00000","name":"Batch item","state":"done"},{"id":"extra","name":"Extra","state":"done"}]}`,
		`{"step":"step","items":[{"id":"item-00000","name":"Batch item","state":"done"},{"id":"item-00000","name":"Repeat","state":"doing"}]}`,
		`{"step":"step","items":[{"id":"item-00000","name":"Batch item","state":"todo","step":"extra"}]}`,
	}
	for i, args := range invalid {
		test.refuse(t, AgentToolWorkItems, fmt.Sprintf("bad-%d", i), args)
	}
	test.refuse(t, AgentToolWorkItems, "long-name", testAgentWorkJson(t, &agentWorkItemUpdate{Step: "step",
		Items: []AgentWorkItem{{Id: "item-00000", Name: strings.Repeat("界", 121), State: AgentWorkTodo}}}))
	test.refuse(t, AgentToolWorkItems, "long-note", testAgentWorkJson(t, &agentWorkItemUpdate{Step: "step",
		Items: []AgentWorkItem{{Id: "item-00000", Name: "Batch item", Note: strings.Repeat("✱", 201), State: AgentWorkTodo}}}))
	if !reflect.DeepEqual(before, test.snapshot()) {
		t.Fatal("a refused item report changed the list or the counts")
	}
	test.accept(t, AgentToolWorkItems, "valid-upsert", `{"step":"step","items":[{"id":"item-00000","name":"Renamed","state":"completed"}]}`)
	if summary := test.snapshot().Steps[0].Items; summary.Known != 10000 || summary.Total != 10000 ||
		summary.Counts != (agentWorkCounts{Todo: 9999, Done: 1}) {
		t.Fatalf("an upsert counted a repeat as a new item: %+v", summary)
	}
}

func TestAgentWorkCallRetriesAndConcurrentUpserts(t *testing.T) {
	test := newTestAgentWorkHarness(t)
	oldPlan := `{"goal":"First","steps":[{"id":"step","title":"Batch","state":"todo"}]}`
	first := test.accept(t, AgentToolWorkPlan, "plan", oldPlan)
	test.accept(t, AgentToolWorkPlan, "next", `{"goal":"Next","steps":[{"id":"step","title":"Batch","state":"todo"}]}`)
	retry := test.accept(t, AgentToolWorkPlan, "plan", `{"goal":"First", "steps":[{"id":"step","title":"Batch","state":"pending"}]}`)
	if string(first.Details) != string(retry.Details) || test.snapshot().Goal != "Next" ||
		len(test.run.work.history(0, test.settings)) != 1 {
		t.Fatal("retrying an accepted report changed state or returned a different receipt")
	}
	test.refuse(t, AgentToolWorkPlan, "plan", `{"goal":"Conflicting goal","steps":[]}`)
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := test.call(canceled, test.run, AgentToolWorkPlan, "canceled", `{"goal":null}`); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled update: %v", err)
	}

	type request struct {
		id, args string
	}
	requests := []request{
		{id: "one", args: `{"step":"step","items":[{"id":"a","name":"A","state":"done"}]}`},
		{id: "two", args: `{"step":"step","items":[{"id":"b","name":"B","state":"failed"}]}`},
	}
	requests = append(requests, requests[0])
	start := make(chan struct{})
	var group sync.WaitGroup
	results := make([]*HarnessToolResult, len(requests))
	errs := make([]error, len(requests))
	for i, request := range requests {
		group.Go(func() {
			<-start
			results[i], errs[i] = test.call(context.Background(), test.run, AgentToolWorkItems, request.id, request.args)
		})
	}
	close(start)
	group.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	snapshot := test.snapshot()
	if snapshot.Revision != 4 || snapshot.Steps[0].Items.Counts != (agentWorkCounts{Done: 1, Failed: 1}) ||
		string(results[0].Details) != string(results[2].Details) || string(results[0].Details) == string(results[1].Details) {
		t.Fatalf("concurrent calls lost a write or applied a retry twice: %+v", snapshot)
	}
}

func TestAgentWorkItemPagesAreScopedAndFiltered(t *testing.T) {
	test := newTestAgentWorkHarness(t)
	test.settings.ItemPageCount = 2
	plan := `{"goal":"Review bills","steps":[{"id":"review","title":"Review","state":"doing"}]}`
	items := `{"step":"review","total":8,"items":[{"id":"d","name":"Bill 4","state":"done"},{"id":"b","name":"Bill 2","state":"done"},{"id":"c","name":"Bill 3","state":"failed"},{"id":"a","name":"Bill 1","state":"done"},{"id":"e","name":"Other","state":"done"}]}`
	test.accept(t, AgentToolWorkPlan, "plan", plan)
	test.accept(t, AgentToolWorkItems, "items", items)
	query := agentWorkItemQuery{Step: "review", State: "completed", Search: " BILL "}
	now := test.world.clock.Now()
	page, err := test.run.workItemPage(query, now, test.settings)
	if err != nil || len(page.Items) != 2 || page.Items[0].Id != "a" || page.Items[1].Id != "b" || page.Cursor == "" ||
		page.Summary.Total != 8 || page.Summary.Counts != (agentWorkCounts{Done: 4, Failed: 1}) {
		t.Fatalf("first item page: %+v, %v", page, err)
	}
	query.Cursor = page.Cursor
	next, err := test.run.workItemPage(query, now, test.settings)
	if err != nil || len(next.Items) != 1 || next.Items[0].Id != "d" || next.Cursor != "" {
		t.Fatalf("second item page: %+v, %v", next, err)
	}
	other := newHarnessTestRun(t, test.world.runs, &HarnessRunArgs{AgentId: test.run.AgentId()})
	for _, entry := range [][2]string{{AgentToolWorkPlan, plan}, {AgentToolWorkItems, items}} {
		if _, err := test.call(context.Background(), other, entry[0], entry[0], entry[1]); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := other.workItemPage(query, now, test.settings); !errors.Is(err, errAgentWorkCursor) {
		t.Fatalf("a cursor crossed runs: %v", err)
	}
	different := query
	different.State = AgentWorkFailed
	if _, err := test.run.workItemPage(different, now, test.settings); !errors.Is(err, errAgentWorkCursor) {
		t.Fatalf("a cursor crossed filters: %v", err)
	}
	test.accept(t, AgentToolWorkPlan, "rename", `{"goal":"Review bills","steps":[{"id":"review","title":"Review again","state":"doing"}]}`)
	if _, err := test.run.workItemPage(query, now, test.settings); err != nil {
		t.Fatalf("a plan update invalidated a cursor for an unchanged list: %v", err)
	}
	test.accept(t, AgentToolWorkItems, "update", `{"step":"review","items":[{"id":"d","name":"Bill 4","state":"failed"}]}`)
	if _, err := test.run.workItemPage(query, now, test.settings); !errors.Is(err, errAgentWorkCursor) {
		t.Fatalf("a cursor survived a list update: %v", err)
	}
}

// The cells are the whole of the matching items in id order, each with its most urgent state and the page it opens.
func TestAgentWorkItemCellsCoverTheMatchingItems(t *testing.T) {
	test := newTestAgentWorkHarness(t)
	test.settings.ItemPageCount = 4
	test.accept(t, AgentToolWorkPlan, "plan", `{"goal":"Review bills","steps":[{"id":"review","title":"Review","state":"doing"}]}`)
	test.accept(t, AgentToolWorkItems, "items", `{"step":"review","total":20,"items":[
		{"id":"a","name":"Bill 1","state":"done"},{"id":"b","name":"Bill 2","state":"done"},{"id":"c","name":"Bill 3","state":"skipped"},
		{"id":"d","name":"Bill 4","state":"done"},{"id":"e","name":"Bill 5","state":"doing"},{"id":"f","name":"Bill 6","state":"blocked"},
		{"id":"g","name":"Bill 7","state":"todo"},{"id":"h","name":"Bill 8","state":"failed"},{"id":"i","name":"Bill 9","state":"blocked"}]}`)
	now := test.world.clock.Now()
	type cell struct {
		state AgentWorkState
		ids   string
	}
	// opens each cell's page and reads its items there
	cellsOf := func(query agentWorkItemQuery) []cell {
		t.Helper()
		page, err := test.run.workItemPage(query, now, test.settings)
		if err != nil {
			t.Fatal(err)
		}
		cells := []cell{}
		for _, one := range page.Cells {
			opened := query
			opened.Cells, opened.Cursor = 0, one.Cursor
			items, err := test.run.workItemPage(opened, now, test.settings)
			if err != nil || len(items.Items) < one.Count || items.Cells != nil {
				t.Fatalf("the page of cell %+v: %+v, %v", one, items, err)
			}
			ids := ""
			for _, item := range items.Items[:one.Count] {
				ids += item.Id
			}
			cells = append(cells, cell{state: one.State, ids: ids})
		}
		return cells
	}
	for _, test := range []struct {
		name  string
		query agentWorkItemQuery
		cells []cell
	}{
		{name: "none asked for", query: agentWorkItemQuery{}, cells: []cell{}},
		{name: "groups", query: agentWorkItemQuery{Cells: 3}, cells: []cell{{state: AgentWorkDone, ids: "abc"}, {state: AgentWorkBlocked, ids: "def"}, {state: AgentWorkFailed, ids: "ghi"}}},
		{name: "uneven groups", query: agentWorkItemQuery{Cells: 4}, cells: []cell{{state: AgentWorkDone, ids: "ab"}, {state: AgentWorkDone, ids: "cd"}, {state: AgentWorkBlocked, ids: "ef"}, {state: AgentWorkFailed, ids: "ghi"}}},
		{name: "no more than a page has items", query: agentWorkItemQuery{Cells: 1000}, cells: []cell{{state: AgentWorkDone, ids: "ab"}, {state: AgentWorkDone, ids: "cd"}, {state: AgentWorkBlocked, ids: "ef"}, {state: AgentWorkFailed, ids: "ghi"}}},
		{name: "one for each item", query: agentWorkItemQuery{Cells: 4, State: AgentWorkBlocked}, cells: []cell{{state: AgentWorkBlocked, ids: "f"}, {state: AgentWorkBlocked, ids: "i"}}},
		{name: "a search", query: agentWorkItemQuery{Cells: 4, Search: "bill 8"}, cells: []cell{{state: AgentWorkFailed, ids: "h"}}},
		{name: "nothing matches", query: agentWorkItemQuery{Cells: 4, Search: "receipt"}, cells: []cell{}},
	} {
		test.query.Step = "review"
		if cells := cellsOf(test.query); !slices.Equal(cells, test.cells) {
			t.Errorf("%s: %v, not %v", test.name, cells, test.cells)
		}
	}
	// a later page has the same cells: they are of the list, not of the page
	first, err := test.run.workItemPage(agentWorkItemQuery{Step: "review", Cells: 3}, now, test.settings)
	if err != nil {
		t.Fatal(err)
	}
	later, err := test.run.workItemPage(agentWorkItemQuery{Step: "review", Cells: 3, Cursor: first.Cursor}, now, test.settings)
	if err != nil || !slices.Equal(first.Cells, later.Cells) {
		t.Fatalf("a later page's cells: %+v, %v", later, err)
	}
}

func TestAgentWorkStatusFitsItsEncodedSizeBudget(t *testing.T) {
	test := newTestAgentWorkHarness(t)
	if snapshot, err := test.run.work.status(test.world.clock.Now(), test.settings); snapshot != nil || err != nil {
		t.Fatalf("no-plan status: %+v, %v", snapshot, err)
	}
	plan := &AgentWorkPlan{Goal: "Large plan"}
	for i := range 100 {
		plan.Steps = append(plan.Steps, AgentWorkStep{Id: fmt.Sprintf("step-%0115d", i),
			Title: strings.Repeat("<", 120), Note: strings.Repeat("&", 200), State: AgentWorkBlocked})
	}
	test.accept(t, AgentToolWorkPlan, "plan", testAgentWorkJson(t, plan))
	items := []AgentWorkItem{{Id: "blocked", Name: "Blocked", State: AgentWorkBlocked, Note: "Needs approval"}}
	for i := range 21 {
		items = append(items, AgentWorkItem{Id: fmt.Sprintf("fail-%02d", i), Name: "Failed", State: AgentWorkFailed})
	}
	test.accept(t, AgentToolWorkItems, "items", testAgentWorkJson(t, &agentWorkItemUpdate{Step: plan.Steps[0].Id, Items: items}))
	full := test.snapshot()
	preview := full.Steps[0].Items.ProblemItems
	if len(preview) != 20 || preview[0].Id != "fail-00" || preview[19].Id != "fail-19" ||
		full.Steps[0].Items.Counts != (agentWorkCounts{Failed: 21, Blocked: 1}) {
		t.Fatalf("exception preview or list counts: %+v", full.Steps[0].Items)
	}
	status, err := test.run.work.status(test.world.clock.Now(), test.settings)
	if err != nil || !status.Truncated || len(status.Steps) != 100 || status.Counts.Blocked != 100 ||
		status.OmittedSteps != 0 || status.Steps[0].Items.Counts != full.Steps[0].Items.Counts {
		t.Fatalf("bounded status lost step references or numeric totals: %v", err)
	}
	if data := testAgentWorkJson(t, status); len(data) > 32*1024 {
		t.Fatalf("work status encoded to %d bytes", len(data))
	}
	if after := test.snapshot(); !reflect.DeepEqual(full, after) {
		t.Fatal("trimming status altered the live plan")
	}
}

//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// Auto considers only the task's permitted offers and never trusts a
// different spelling of the same family. A named selection still needs
// approval for a lower privacy level and cannot defeat the network floor.
func TestHarnessReviewSelection(t *testing.T) {
	worker := testHarnessReviewModel("first", "qwen", InferCatalogKindTee)
	mentor := testHarnessReviewModel("second", "grok", "plan")
	other := testHarnessReviewModel("third", "gemma", InferCatalogKindTee)
	sibling := testHarnessReviewModel("fourth", "qwen", InferCatalogKindTee)
	local := testHarnessReviewModel("fifth", "kimi", InferCatalogKindLocal)
	unknown := testHarnessReviewModel("sixth", "", InferCatalogKindTee)
	attached := testHarnessReviewModel("seventh", "different", "harness")
	remote := testHarnessReviewModel("eighth", "gpt", InferCatalogKindDirect)
	offers := []harnessReviewOffer{{selection: worker, success: .65}, {selection: sibling, success: .97}, {selection: mentor, success: .98, disclosed: true},
		{selection: other, success: .87}, {selection: local, success: .86}, {selection: attached, success: 1}, {selection: unknown, success: .95}, {selection: remote, success: 1}}
	workers := []*InferCatalogResolution{worker}
	check := func(model string, want *InferCatalogResolution, same bool, failure error) {
		t.Helper()
		pick, err := harnessPickReviewer(model, workers, mentor, offers)
		if !errors.Is(err, failure) || want == nil && pick != nil || want != nil && (pick == nil || pick.selection != want || pick.sameFamily != same) {
			t.Fatalf("%s: pick %+v, err %v", model, pick, err)
		}
	}
	check("auto", other, false, nil)
	check(sibling.Name, sibling, true, nil)
	check(remote.Name, nil, false, ErrHarnessReviewAcknowledgment)
	offers[len(offers)-1].acknowledged = true
	check(remote.Name, remote, false, nil)
	remote.Entry.Unavailable = "network requires TEE"
	check(remote.Name, nil, false, ErrHarnessReviewUnavailable)
	check(attached.Name, nil, false, ErrHarnessReviewUnavailable)
	workers = append(workers, local)
	check("auto", local, true, nil)
	workers = workers[:1]
	local.Entry.Unavailable = "removed from allow"
	other.Entry.Unavailable = "not offered"
	check("auto", sibling, true, nil)
	workers = []*InferCatalogResolution{mentor}
	remote.Entry.Unavailable = ""
	check("auto", sibling, false, nil)
	offers[len(offers)-1].disclosed = true
	check("auto", remote, false, nil)
}

// An available device model must survive the picker filter, including
// when it is the only eligible local fallback under the privacy ceiling.
func TestHarnessReviewDeviceModel(t *testing.T) {
	model := &InferModelsEntry{Name: "local-gemma-4-e4b-off", Kind: InferCatalogKindLocal, Label: ComputeLabelLocal, Signed: true}
	listing := &InferModelsListing{Entries: []*InferModelsEntry{model}, deviceModel: model.Name}
	view, err := BuildInferPicker(listing, nil, PickerChat, true, "")
	if err != nil || len(view.Rows) != 1 {
		t.Fatalf("device picker: %v", err)
	}
	device := view.Rows[0]
	if !device.Own || !harnessReviewCandidate(device, PickerChat) || harnessReviewCandidate(device, PickerHardBug) {
		t.Fatal("device preference displaced the current task")
	}
	for _, refuse := range []func(*InferPickerRow){
		func(row *InferPickerRow) { row.Worker.Signed = false },
		func(row *InferPickerRow) { row.Worker.Unavailable = "not allowed" },
		func(row *InferPickerRow) { row.Disabled = "policy" },
		func(row *InferPickerRow) { row.Tag.Disabled = true },
		func(row *InferPickerRow) { row.Mentor = model },
		func(row *InferPickerRow) { row.WholeTask = true },
		func(row *InferPickerRow) { row.Worker.Kind = "harness" },
	} {
		row, entry := *device, *model
		row.Worker = &entry
		refuse(&row)
		if harnessReviewCandidate(&row, PickerChat) {
			t.Fatal("device preference bypassed independent eligibility")
		}
	}
}

// The member's choice wins for an owned program. A launch does not let
// an agent turn review off. The off and chat paths make no call.
func TestHarnessReviewDefaults(t *testing.T) {
	off := &HarnessReviewer{On: false, Model: "auto"}
	on := &HarnessReviewer{On: true, Model: "specific"}
	for _, setup := range []harnessReviewSetup{{program: true}, {launched: true, choice: off}, {standing: true}, {longRun: true}, {schedule: true}} {
		if pick := setup.reviewer(); !pick.On || pick.Model != "auto" {
			t.Fatalf("missing default: %+v", setup)
		}
	}
	for _, setup := range []harnessReviewSetup{{}, {chat: true, choice: on}, {program: true, choice: off}, {schedule: true, defaultChoice: off}} {
		if setup.reviewer().On {
			t.Fatalf("unexpected opt-in: %+v", setup)
		}
	}
	if choice := (&harnessReviewSetup{program: true, choice: on, defaultChoice: off}).reviewer(); choice != *on {
		t.Fatal("member choice lost")
	}
}

// The model receives only the typed projection, never a worker journal
// rendering. All previews and whole files survive evidence clipping.
func TestHarnessReviewProjection(t *testing.T) {
	model := testHarnessReviewModel("example", "qwen", InferCatalogKindTee)
	model.Entry.ContextWindow = model.Entry.MaxOutput + 512
	input := harnessReviewInput{}
	input.Task.Request = "Repair the fixture"
	input.Result.Files = []harnessReviewFile{{Name: "sample", Content: "entire file"}}
	input.Evidence.Previews = []string{"to a.example", "to b.example"}
	input.Evidence.Checks = []harnessReviewEvidence{{Command: "test", Output: strings.Repeat("X", 64*1024)}}
	request, err := input.request(model, DefaultHarnessSettings())
	if err != nil || request.ToolChoice != "none" || len(request.Tools) != 0 || !request.cacheOneShot || len(request.Messages) != 2 || request.Messages[0].Role != InferRoleSystem || request.Messages[1].Role != InferRoleUser {
		t.Fatalf("review request: %+v, %v", request, err)
	}
	text := request.Messages[1].Text()
	for _, part := range []string{"Repair the fixture", "entire file", "to a.example", "to b.example", "Omitted for context length"} {
		if !strings.Contains(text, part) {
			t.Fatalf("missing %q in %q", part, text)
		}
	}
	input.Evidence.Previews[0] = strings.Repeat("Z", 64*1024)
	if _, err := input.request(model, DefaultHarnessSettings()); !errors.Is(err, ErrHarnessReviewUnavailable) {
		t.Fatal("clipped an action preview")
	}
}

// §49.5. A sub-agent's file can be longer than the reviewer's context, where the delivering turns' own work fits well. The
// run is then judged without that file, which is named, and with all else. A file of those turns is never left out.
func TestHarnessReviewNamesAnothersFilePastTheContext(t *testing.T) {
	model, settings := testHarnessReviewModel("example", "qwen", InferCatalogKindTee), DefaultHarnessSettings()
	model.Entry.ContextWindow = model.Entry.MaxOutput + 1024
	input := harnessReviewInput{}
	input.Task.Request = "Prepare the report"
	input.Result.Files = []harnessReviewFile{{Name: "a.txt", Content: "the totals", others: true}, {Name: "b.csv", Content: strings.Repeat("7", 64*1024), others: true},
		{Name: "report.txt", Content: "the report"}}
	input.Evidence.Cut = "Not shown: chart.png"
	input.Evidence.Checks = []harnessReviewEvidence{{Command: "make test", Output: "ok"}}
	request, err := input.request(model, settings)
	if err != nil {
		t.Fatalf("a sub-agent's long file ends the run without a verdict: %v", err)
	}
	text := request.Messages[1].Text()
	for _, part := range []string{"the totals", "the report", "make test", "Not shown: chart.png", "Omitted for context length: b.csv"} {
		if !strings.Contains(text, part) {
			t.Errorf("missing %q in %q", part, text)
		}
	}
	if len(input.Result.Files) != 3 || input.Result.Files[1].Name != "b.csv" || input.Evidence.Cut != "Not shown: chart.png" {
		t.Errorf("the delivery itself lost a file: %+v", input)
	}
	input.Result.Files[2].Content = strings.Repeat("7", 64*1024)
	if _, err := input.request(model, settings); !errors.Is(err, ErrHarnessReviewUnavailable) {
		t.Errorf("the delivering turns' own file was left out: %v", err)
	}
}

// A new file's diff is as long as the file, so the diff of one that is left out goes with it. The checks' output and the
// other files' diffs still reach the reviewer, who can fail a delivery for the evidence it misses.
func TestHarnessReviewLeavesOutAnothersDiffWithItsFile(t *testing.T) {
	model, settings := testHarnessReviewModel("example", "qwen", InferCatalogKindTee), DefaultHarnessSettings()
	model.Entry.ContextWindow = model.Entry.MaxOutput + 2048
	base := newHarnessReviewBase(1024 * 1024)
	input := harnessReviewInput{}
	input.Task.Request = "Prepare the report"
	input.Result.Files = []harnessReviewFile{{Name: "a.txt", Content: "the totals\n", others: true},
		{Name: "b.csv", Content: strings.Repeat("7\n", 32*1024), others: true}, {Name: "report.txt", Content: "the report\n"}}
	for _, file := range input.Result.Files {
		base.files[file.Name] = &harnessReviewBefore{}
	}
	diff, omitted := base.diff(input.Result.Files)
	if len(omitted) != 0 {
		t.Fatalf("no diff of %q", omitted)
	}
	input.Evidence.Diff = diff
	input.Evidence.Checks = []harnessReviewEvidence{{Command: "make test", Output: "all 12 passed"}}
	request, err := input.request(model, settings)
	if err != nil {
		t.Fatal(err)
	}
	seen := harnessReviewInput{}
	if err := json.Unmarshal([]byte(request.Messages[1].Text()), &seen); err != nil {
		t.Fatal(err)
	}
	if len(seen.Evidence.Checks) != 1 || seen.Evidence.Checks[0].Output != "all 12 passed" {
		t.Errorf("the reviewer reads the checks %+v", seen.Evidence.Checks)
	}
	for _, part := range []string{"+++ b/a.txt\n@@ -0,0 +1 @@\n+the totals\n", "+++ b/report.txt\n@@ -0,0 +1 @@\n+the report\n"} {
		if !strings.Contains(seen.Evidence.Diff, part) {
			t.Errorf("the diff %q lacks %q", seen.Evidence.Diff, part)
		}
	}
	if strings.Contains(seen.Evidence.Diff, "b.csv") || !strings.HasPrefix(seen.Evidence.Cut, "Omitted for context length: b.csv") || input.Evidence.Diff != diff {
		t.Errorf("the reviewer reads the diff %q and the cut %q", seen.Evidence.Diff, seen.Evidence.Cut)
	}
}

// A plan's company can list a context window and no output limit, which its
// catalog row holds as an output of the whole window. Such a model can still
// judge a delivery, and never an incomplete view of one (IREV-7).
func TestHarnessReviewSharedWindow(t *testing.T) {
	settings := DefaultHarnessSettings()
	model := testHarnessReviewModel("grok", "judge", InferCatalogKindPlan)
	for _, window := range []int64{8192, 65536, 1048576} {
		model.Entry.ContextWindow, model.Entry.MaxOutput = window, window
		input := harnessReviewInput{}
		input.Task.Request = "Repair the fixture"
		input.Result.Answer = "The fixture is repaired."
		request, err := input.request(model, settings)
		if err != nil || !strings.Contains(request.Messages[1].Text(), input.Result.Answer) {
			t.Fatalf("a window of %d tokens has no room for a delivery: %v", window, err)
		}
		input.Evidence.Previews = []string{strings.Repeat("Z", int(window)*settings.TokenEstimateByteCount)}
		if _, err := input.request(model, settings); !errors.Is(err, ErrHarnessReviewUnavailable) {
			t.Fatalf("a preview as long as the window of %d tokens was sent: %v", window, err)
		}
	}
}

// Count actual calls through the same ScriptedModel and real ledger used by
// Harness run-budget tests. The two malformed-answer cases never produce a
// verdict or release a send, and the second hold stays untouched.
func TestHarnessReviewLedger(t *testing.T) {
	const valid = `{"pass":true,"severity":"none","criteria":["Correct?"],"reasons":[]}`
	const failed = `{"pass":false,"severity":"major","criteria":["Correct?"],"reasons":[{"criterion":"Correct?","finding":"wrong","evidence":"line 2"}]}`
	const charge = harnessRunBudgetTestCharge
	const worst = harnessRunBudgetTestWorstCase
	for _, tc := range []struct {
		name    string
		cap     uint64
		replies []string
		err     error
	}{
		{name: "own two holds", cap: 2 * worst, replies: []string{failed}},
		{name: "replacement", cap: 2*worst + charge, replies: []string{"malformed", valid}},
		{name: "no headroom", cap: 2 * worst, replies: []string{"malformed"}, err: ErrBudgetExceeded},
		{name: "twice malformed", cap: 2*worst + charge, replies: []string{"malformed", "also malformed"}, err: ErrHarnessReviewInvalid},
	} {
		t.Log(tc.name)
		func() {
			world := newHarnessTestWorld(t, nil, nil, nil)
			agent := world.agent(t, &HarnessAgentSpec{Budget: &HarnessBudget{Id: NewId(), RunNanoUsd: tc.cap, DayNanoUsd: 2*worst - 1}}).(*harnessAgent)
			ledger := world.runBudgets
			selection, err := agent.harness.modelEntry(t.Context(), agent.currentModel())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := agent.reserveReview(selection); !errors.Is(err, ErrBudgetExceeded) || ledger.holds() != 0 {
				t.Fatalf("short day: %v, %d holds", err, ledger.holds())
			}
			agent.spec.Budget.DayNanoUsd = tc.cap
			budget, err := agent.reserveReview(selection)
			if err != nil || ledger.holds() != 2 || ledger.room(agent.run.Id(), tc.cap) != tc.cap-2*worst {
				t.Fatalf("at start: %v, %d holds", err, ledger.holds())
			}
			review := &harnessDeliveryReviewer{agent: agent, model: selection, budget: budget,
				dispatch: func(ctx context.Context, request *InferRequest, expected *InferCatalogResolution, receive func(*InferEvent)) error {
					if expected != selection || request.RunId == nil || *request.RunId != agent.run.Id() || request.AgentId == nil || *request.AgentId != agent.id || request.Budget == nil || request.Budget.Id != agent.spec.Budget.Id {
						t.Fatal("lost billing identity")
					}
					events, err := world.router.Infer(ctx, request)
					if err != nil {
						return err
					}
					for event := range events {
						receive(event)
					}
					return nil
				}}
			input := harnessReviewInput{}
			input.Task.Request = "summarize the version"
			input.Result.Answer = "v1"
			for _, raw := range tc.replies {
				world.router.script(harnessRunBudgetTextCall(raw, charge))
			}
			verdict, err := review.check(t.Context(), input, 1)
			if !errors.Is(err, tc.err) || (err != nil) != (verdict == nil) || ledger.holds() != 1 {
				t.Fatalf("first check: %+v, %v, %d holds", verdict, err, ledger.holds())
			}
			if got := len(world.router.made()); got != len(tc.replies) {
				t.Fatalf("unexpected provider count %d", got)
			}
			spent := uint64(len(tc.replies)) * charge
			if budget.cost != spent || budget.calls != len(tc.replies) || !strings.Contains(budget.line(), "reviewer 1 check") || ledger.room(agent.run.Id(), tc.cap) != tc.cap-worst-spent {
				t.Fatalf("wrong reviewer charge: %+v", budget)
			}
			if err == nil {
				if same, err := review.check(t.Context(), input, 1); err != nil || same != verdict || len(world.router.made()) != len(tc.replies) {
					t.Fatal("unchanged work bought another verdict")
				}
				world.router.script(harnessRunBudgetTextCall(valid, charge))
				if next, err := review.check(t.Context(), input, 2); err != nil || !next.Verdict.Pass {
					t.Fatalf("second hold: %+v %v", next, err)
				}
				spent += charge
				if _, err := review.check(t.Context(), input, 3); !errors.Is(err, errHarnessReviewSpent) || review.blocked {
					t.Fatal("accepted an unreserved third check")
				}
			} else if _, err := review.check(t.Context(), input, 2); !errors.Is(err, ErrHarnessReviewUnavailable) {
				t.Fatal("malformed answer authorized a work retry")
			}
			budget.close()
			if ledger.holds() != 0 || ledger.room(agent.run.Id(), tc.cap) != tc.cap-spent || agent.runCharge() != spent {
				t.Fatal("unreleased or double-counted review charge")
			}
		}()
	}
}

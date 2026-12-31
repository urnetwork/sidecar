// Exercise the command’s disclosure and confirmation paths against a synthetic catalog.
package cli

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Show and set select the identical host row. Only a confirmed terminal
// gesture writes the task key, and neither command starts a run.
func TestUrModelsPickerShowAndSet(t *testing.T) {
	const id = "local-gemma-4-e4b-off"
	listing := testUrModelsListing()
	var err error
	listing.Picker, err = sidecar.BuildInferPicker(listing, nil, sidecar.PickerFiles, true, "")
	if err != nil {
		t.Fatal(err)
	}
	stand := &testUrModelsStand{replies: map[string][]any{
		sidecar.DaemonMethodModelsList:     {listing},
		sidecar.DaemonMethodModelsSettings: {&sidecar.InferModelsSettings{}},
		sidecar.DaemonMethodModelsSet:      {&sidecar.InferModelsSettings{Picks: map[string]string{"files": id}}},
	}}
	cli, output, _ := testUrModelsCli(t, stand)
	if code := cli.main(t.Context(), []string{"ur", "models", "show", id, "--task", "files", "--json"}); code != urExitOk {
		t.Fatalf("show %d, %v", code, output.stderr)
	}
	var row sidecar.InferPickerRow
	if json.Unmarshal([]byte(output.stdout.String()), &row) != nil || row.Id != id || !row.Own || !row.Free || row.Tag.Task != sidecar.PickerFiles {
		t.Fatalf("CLI lost host picker fields %v", output.stdout)
	}
	args := []string{"ur", "models", "set", "--task=files", "--pick=" + id}
	if code := cli.main(t.Context(), args); code == urExitOk {
		t.Fatal("saved a pick without a terminal")
	}
	if calls, _, _ := stand.recorded(); slices.Contains(calls, sidecar.DaemonMethodModelsSet) {
		t.Fatal("sent the choice before confirmation")
	}
	cli, output, tty := testUrModelsCli(t, stand, "yes")
	if code := cli.main(t.Context(), args); code != urExitOk {
		t.Fatalf("set %d %v", code, output.stderr)
	}
	calls, confirmed, params := stand.recorded()
	last := len(calls) - 1
	var write sidecar.DaemonModelsSetParams
	if last < 0 || calls[last] != sidecar.DaemonMethodModelsSet || !confirmed[last] || json.Unmarshal(params[last], &write) != nil ||
		write.Picks["files"] != id || len(write.Picks) != 1 || write.Default != nil || !strings.Contains(tty.written.String(), "Local · free") ||
		slices.Contains(calls, sidecar.DaemonMethodInferRun) {
		t.Fatalf("wrong pick or missing consent %v %v", calls, confirmed)
	}
}

// The independent reviewer has a line of its own under the recommendations, with its figure and its cost a check, and no
// row of the list holds one.
func TestUrModelsPickerShowsTheReviewerBeside(t *testing.T) {
	view := &sidecar.InferPicker{Task: sidecar.PickerFiles, Title: "Recommended for Files", Recommendations: []string{"writer"},
		Rows: []*sidecar.InferPickerRow{{Id: "writer", Name: "writer", Group: "On this device", Price: "Free", Privacy: "Local", Why: "Most private"}}}
	line := "Independent review: off · judge, another family · Best 1.4x · Up to $0.15 a check"
	if slices.Contains(urPickerLines(view), line) {
		t.Fatal("a reviewer the host did not name")
	}
	view.Reviewer = &sidecar.InferPickerReviewer{Combination: "writer", Model: "judge", Text: "Independent review: off · judge, another family",
		Figure: "Best 1.4x", Cost: "Up to $0.15 a check"}
	lines := urPickerLines(view)
	if index := slices.Index(lines, line); index < 1 || slices.Index(lines, "On this device") != index+1 {
		t.Fatalf("the picker's lines %q", lines)
	}
}

// A pair named for this run is confirmed against its actual host row. It
// changes neither the worker's normal default nor the member's saved pick.
func TestUrHarnessPickerCombination(t *testing.T) {
	listing := testUrModelsListing()
	worker, mentor := listing.Entries[0], listing.Entries[1]
	listing.Picker = &sidecar.InferPicker{Task: sidecar.PickerFiles}
	for _, role := range []string{"mentor", "fallback"} {
		id := worker.Name + "+" + role + ":" + mentor.Name
		listing.Picker.Rows = append(listing.Picker.Rows, &sidecar.InferPickerRow{
			Id: id, Name: id, Worker: worker, Mentor: mentor, Role: role, Acknowledge: true,
		})
	}
	stand := &testUrModelsStand{replies: map[string][]any{sidecar.DaemonMethodModelsList: {listing}}}
	cli, _, tty := testUrModelsCli(t, stand, "no", "yes", "yes")
	if _, err := cli.harnessCombination(t.Context(), "", "files", listing.Picker.Rows[0].Id); err == nil {
		t.Fatal("the declined mentor was used")
	}
	if _, err := cli.harnessCombination(t.Context(), "", "chat", listing.Picker.Rows[0].Id); err == nil {
		t.Fatal("chat accepted a pair")
	}
	for _, row := range listing.Picker.Rows {
		choice, err := cli.harnessCombination(t.Context(), "", "files", row.Id)
		if err != nil {
			t.Fatal(err)
		}
		args := &sidecar.HarnessAgentParams{Model: row.Id}
		choice.apply(args)
		if args.Model != worker.Name || (row.Role == "mentor") != args.MentorLabelAcknowledged || (args.Mentor == mentor.Name) != (row.Role == "mentor") || (args.Fallback == mentor.Name) != (row.Role == "fallback") {
			t.Fatalf("wrong worker or companion %+v", args)
		}
	}
	if !strings.Contains(tty.written.String(), mentor.DisclosureLine) {
		t.Fatalf("missing mentor disclosure %q", tty.written.String())
	}
	calls, _, _ := stand.recorded()
	if !slices.Equal(calls, []string{sidecar.DaemonMethodModelsList, sidecar.DaemonMethodModelsList, sidecar.DaemonMethodModelsList}) {
		t.Fatalf("received %v", calls)
	}
}

// The person may name a pair that can't do the task type, which the picker hides, once they read that it can't. A pair
// with a member out of reach stays refused.
func TestUrHarnessCombinationPickerHides(t *testing.T) {
	const cant = "Can't do big builds"
	listing := testUrModelsListing()
	worker, mentor := *listing.Entries[0], *listing.Entries[1]
	worker.Unavailable, mentor.Unavailable = "", ""
	id := worker.Name + "+mentor:" + mentor.Name
	row := &sidecar.InferPickerRow{Id: id, Name: id, Worker: &worker, Mentor: &mentor, Role: "mentor", Disabled: cant,
		Tag: sidecar.PickerTag{Task: sidecar.PickerBuild, Combination: id, Disabled: true, Status: cant}}
	listing.Picker = &sidecar.InferPicker{Task: sidecar.PickerBuild, Rows: []*sidecar.InferPickerRow{row}}
	stand := &testUrModelsStand{replies: map[string][]any{sidecar.DaemonMethodModelsList: {listing}}}
	cli, _, tty := testUrModelsCli(t, stand, "yes")
	if choice, err := cli.harnessCombination(t.Context(), "", "build", id); err != nil || choice.pair.Mentor != mentor.Name ||
		!strings.Contains(tty.written.String(), cant) {
		t.Fatalf("the named pair: %+v, %v\n%s", choice, err, tty.written.String())
	}
	_, _, params := stand.recorded()
	var request sidecar.DaemonModelsListParams
	if len(params) != 1 || json.Unmarshal(params[0], &request) != nil || !request.All {
		t.Fatalf("the hidden rows were not asked for: %s", params)
	}
	mentor.Unavailable = "Your team doesn't allow it"
	if _, err := cli.harnessCombination(t.Context(), "", "build", id); err == nil {
		t.Fatal("a pair with a refused mentor was used")
	}
}

// A bare list requests Chat. A legacy daemon without picker data can
// still answer the older catalog form.
func TestUrModelsPickerStartsOnChat(t *testing.T) {
	listing := testUrModelsListing()
	var err error
	listing.Picker, err = sidecar.BuildInferPicker(listing, nil, sidecar.PickerChat, false, "")
	if err != nil {
		t.Fatal(err)
	}
	stand := &testUrModelsStand{replies: map[string][]any{sidecar.DaemonMethodModelsList: {listing}}}
	cli, output, _ := testUrModelsCli(t, stand)
	if code := cli.main(t.Context(), []string{"ur", "models"}); code != urExitOk {
		t.Fatalf("list %d %s", code, output.stderr)
	}
	_, _, params := stand.recorded()
	var read sidecar.DaemonModelsListParams
	if len(params) != 1 || json.Unmarshal(params[0], &read) != nil || read.Task != "chat" || !strings.Contains(output.stdout.String(), "Local · free") {
		t.Fatalf("lost task or local pricing %s", output.stdout)
	}
	cli, output, _ = testUrModelsCli(t, stand)
	if code := cli.main(t.Context(), []string{"ur", "models", "--json"}); code != urExitOk {
		t.Fatalf("catalog %d %s", code, output.stderr)
	}
	var catalog sidecar.InferModelsListing
	if json.Unmarshal([]byte(output.stdout.String()), &catalog) != nil || len(catalog.Entries) != len(listing.Entries) || catalog.Picker == nil || catalog.Picker.Task != sidecar.PickerChat || len(catalog.Picker.Rows) == 0 || !catalog.Picker.Rows[0].Free {
		t.Fatalf("missing catalog entries or ranked chat rows %s", output.stdout)
	}
}

// A list whose limits leave no remote model says so under the ranked rows, as the plain catalog does. One model's
// details and the JSON form carry no such line.
func TestUrModelsPickerSaysWhyNoRemoteModel(t *testing.T) {
	const id, line = "local-gemma-4-e4b-off", "no remote model: your network allows only models in a TEE\n"
	listing := testUrModelsListing()
	listing.Entries, listing.RemoteUnavailable = listing.Entries[:1], "your network allows only models in a TEE"
	var err error
	listing.Picker, err = sidecar.BuildInferPicker(listing, nil, sidecar.PickerChat, false, "")
	if err != nil {
		t.Fatal(err)
	}
	stand := &testUrModelsStand{replies: map[string][]any{sidecar.DaemonMethodModelsList: {listing}}}
	for _, given := range []struct {
		args []string
		says bool
	}{
		{[]string{"ur", "models"}, true},
		{[]string{"ur", "models", "--task", "chat"}, true},
		{[]string{"ur", "models", "show", id}, false},
		{[]string{"ur", "models", "--task", "chat", "--json"}, false},
	} {
		cli, output, _ := testUrModelsCli(t, stand)
		if code := cli.main(t.Context(), given.args); code != urExitOk {
			t.Fatalf("%v: %d %s", given.args, code, output.stderr)
		}
		if printed := output.stdout.String(); strings.HasSuffix(printed, line) != given.says {
			t.Fatalf("%v printed %s", given.args, printed)
		}
	}
}

// A session catalog stays unranked unless the person requests a task or all picker rows.
func TestUrModelsAttachedPickerOptIn(t *testing.T) {
	session := &sidecar.AttachedModelChoice{Model: "Opus", Harness: "Claude Code", Device: "laptop", Project: "project"}
	entry := &sidecar.InferModelsEntry{Kind: sidecar.InferCatalogKindAttached, Name: "harness/claude/opus", Attached: session}
	listing := &sidecar.InferModelsListing{Entries: []*sidecar.InferModelsEntry{entry}}
	for _, test := range []struct {
		flags []string
		task  string
		all   bool
	}{
		{},
		{flags: []string{"--json"}},
		{flags: []string{"--all"}, task: "chat", all: true},
		{flags: []string{"--task=files"}, task: "files"},
	} {
		stand := &testUrModelsStand{replies: map[string][]any{sidecar.DaemonMethodModelsList: {listing}}}
		cli, output, _ := testUrModelsCli(t, stand)
		args := append([]string{"ur", "models", "--harness"}, test.flags...)
		if code := cli.main(t.Context(), args); code != urExitOk {
			t.Fatalf("%v exited %d, %s", args, code, output.stderr)
		}
		_, _, params := stand.recorded()
		var read sidecar.DaemonModelsListParams
		if len(params) != 1 || json.Unmarshal(params[0], &read) != nil || !read.Harness || read.Task != test.task || read.All != test.all {
			t.Fatalf("%v sent %s", args, params)
		}
		if slices.Contains(test.flags, "--json") {
			var catalog sidecar.InferModelsListing
			if json.Unmarshal([]byte(output.stdout.String()), &catalog) != nil || len(catalog.Entries) != 1 || catalog.Entries[0].Name != entry.Name {
				t.Fatalf("missing attached catalog %s", output.stdout)
			}
		} else if !strings.Contains(output.stdout.String(), session.Display()) {
			t.Fatalf("%v lost the session display %s", args, output.stdout)
		}
	}
}

// Show all prints a greyed row's reason, and the command that lifts it where one does. A detail says how many of the
// tasks each finishes, in words, and the day of its prices.
func TestUrModelsPickerSaysTheFixAndTheShare(t *testing.T) {
	row := &sidecar.InferPickerRow{Id: "chatgpt-gpt-6-luna-high", Name: "chatgpt-gpt-6-luna-high", Price: "On your ChatGPT plan", Privacy: "OpenAI sees it",
		Worker: &sidecar.InferModelsEntry{Name: "chatgpt-gpt-6-luna-high", Signed: true}, Disabled: "Sign in to ChatGPT to use it", Connect: sidecar.PlanIdChatGpt,
		Tag: sidecar.PickerTag{Task: sidecar.PickerHardBug, Source: "fixture", Baseline: "Opus 5.5", PriceDate: "2026-12-08", Projected: true,
			Worker: sidecar.PickerMetrics{Success: 0.26}, Reference: sidecar.PickerMetrics{Success: 0.70}}}
	if line := urPickerRowLine(row); !strings.HasSuffix(line, " · Sign in to ChatGPT to use it · ur plan connect chatgpt") {
		t.Errorf("the greyed row reads %q", line)
	}
	if lines := strings.Join(urPickerDetail(row), "\n"); !strings.Contains(lines, "Prices of Dec 8 · Source fixture\nFinishes 26% of hard bugs, against 70% for Opus 5.5 alone · ") {
		t.Errorf("the detail reads %q", lines)
	}
	row.Disabled, row.Connect = "", ""
	if line := urPickerRowLine(row); strings.Contains(line, "ur plan connect") {
		t.Errorf("a usable row reads %q", line)
	}
}

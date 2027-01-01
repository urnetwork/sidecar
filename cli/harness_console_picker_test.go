// Keep both member disclosures and the projection label visible in narrow terminals.
package cli

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Navigation never submits the waiting draft. A disabled row cannot issue a
// choice and the host's own model remains labeled even on a short terminal.
func TestUrHarnessConsolePicker(t *testing.T) {
	pill := urHarnessConsoleChoiceId{subject: "model", choice: "open"}
	lifetime := &urHarnessConsoleInputLifetime{}
	input := &urHarnessConsoleInputView{lifetime: lifetime, frame: urHarnessConsoleFrame{draft: "keep this"}, focus: urHarnessFocusTakeover,
		pills: []urHarnessConsoleChoice{{id: pill}}, activePill: pill}
	listing := &sidecar.InferModelsListing{Recommended: "local-fixture-off", Entries: []*sidecar.InferModelsEntry{
		{Name: "local-fixture-off", Provider: "local", Kind: sidecar.InferCatalogKindLocal, Signed: true, HarnessStrength: sidecar.HarnessStrengthStrong},
		{Name: "engy-fixture-high", Provider: "engy", Kind: sidecar.InferCatalogKindDirect, Signed: true, Unavailable: "policy"},
	}}
	view, err := sidecar.BuildInferPicker(listing, nil, sidecar.PickerChat, true, "")
	if err != nil {
		t.Fatal(err)
	}
	input.installPicker(view, true)
	key := func(code urHarnessConsoleKey) urHarnessConsoleIntent {
		event := &urHarnessConsoleInputEvent{lifetime: lifetime, key: code}
		lifetime.delivery = event
		return input.apply(event)
	}
	screen := input.frame.layout(urHarnessConsoleSize{columns: 120, rows: 12}, "").screen()
	if !strings.Contains(screen, "Local · free") || !strings.Contains(screen, "strong harness") {
		t.Fatalf("picker %s", screen)
	}
	if intent := key(urHarnessKeyRight); intent.target.choice != "quick_fix" || intent.kind != urHarnessIntentChoose {
		t.Fatalf("next type %+v", intent)
	}
	if intent := key(urHarnessKeyEnter); intent.target.choice != "local-fixture-off" || intent.kind != urHarnessIntentChoose {
		t.Fatalf("pick %+v", intent)
	}
	key(urHarnessKeyDown)
	if intent := key(urHarnessKeyEnter); intent.kind != urHarnessIntentNone {
		t.Fatalf("disabled row %+v", intent)
	}
	key(urHarnessKeyDown)
	if intent := key(urHarnessKeyEnter); intent.target.choice != "show_all" {
		t.Fatalf("show all %+v", intent)
	}
	key(urHarnessKeyEscape)
	if input.frame.picker != nil || input.focus != urHarnessFocusPrompt || input.frame.draft != "keep this" {
		t.Fatal("lost draft")
	}
}

// Confirmation is specific to the current row and a view large enough to
// present both disclosures. It reveals no saved draft.
func TestUrHarnessConsolePickerDisclosure(t *testing.T) {
	row := &sidecar.InferPickerRow{Id: "worker+mentor:expert", Name: "worker, mentored by expert", Acknowledge: true,
		Worker: &sidecar.InferModelsEntry{Name: "worker", Signed: true, DisclosureLine: "Worker privacy"},
		Mentor: &sidecar.InferModelsEntry{Name: "expert", Signed: true, DisclosureLine: "Mentor privacy"}}
	view := &sidecar.InferPicker{Task: sidecar.PickerFiles, Rows: []*sidecar.InferPickerRow{row}}
	input := &urHarnessConsoleInputView{}
	input.frame.draft = "do not send"
	input.installPicker(view, false)
	input.frame.picker.confirm = row.Id
	input.pickerLayout(urHarnessConsoleSize{columns: 10, rows: 2})
	if input.frame.picker.presented {
		t.Fatal("clipped disclosure accepted")
	}
	frame := input.pickerLayout(urHarnessConsoleSize{columns: 80, rows: 16}).screen()
	if !input.frame.picker.presented || !strings.Contains(frame, "Worker privacy") || !strings.Contains(frame, "Mentor privacy") || strings.Contains(frame, "do not send") {
		t.Fatalf("wrong disclosure %q", frame)
	}
	input.pickerLayout(urHarnessConsoleSize{columns: 10, rows: 2})
	if input.frame.picker.presented {
		t.Fatal("resized disclosure retained consent")
	}
}

// A lost pick admits exactly one confirmed change, or none on Escape. Input
// following Enter belongs to the old decoder, never to a waiting prompt.
func TestUrHarnessConsolePickBeforeRun(t *testing.T) {
	missing := &sidecar.DaemonRpcError{Message: sidecar.ErrInferPickRequired.Error() + ": disconnected"}
	if !urHarnessConsoleNeedsPick(&sidecar.HarnessAgentParams{}, missing) ||
		urHarnessConsoleNeedsPick(&sidecar.HarnessAgentParams{Agent: "existing"}, missing) ||
		urHarnessConsoleNeedsPick(&sidecar.HarnessAgentParams{Model: "explicit"}, missing) ||
		urHarnessConsoleNeedsPick(&sidecar.HarnessAgentParams{}, sidecar.ErrHarnessPersonOnly) {
		t.Fatal("unrelated launch error redirected")
	}
	view := testUrModelsListing()
	var err error
	view.Picker, err = sidecar.BuildInferPicker(view, nil, sidecar.PickerChat, false, "")
	if err != nil {
		t.Fatal(err)
	}
	stand := &testUrModelsStand{replies: map[string][]any{sidecar.DaemonMethodModelsList: {view}}}
	cli, _, _ := testUrModelsCli(t, stand)
	output := &strings.Builder{}
	terminal := &urHarnessConsoleTerminal{output: output}
	size := &urHarnessConsoleSize{columns: 120, rows: 16}
	input := make(chan []byte, 1)
	input <- []byte("\x1b")
	task, err := cli.pickBeforeRun(t.Context(), terminal, size, input, "", "", 0)
	if err != nil || task != "" || !strings.Contains(output.String(), sidecar.ErrInferPickRequired.Error()) {
		t.Fatalf("Escape while choosing %q: %v", task, err)
	}
	input <- []byte("\runtrusted follow-on\r")
	task, err = cli.pickBeforeRun(t.Context(), terminal, size, input, "", "", 0)
	if err != nil || task != sidecar.PickerChat {
		t.Fatalf("picked %q: %v", task, err)
	}
	calls, confirmed, _ := stand.recorded()
	if len(calls) != 3 || calls[0] != sidecar.DaemonMethodModelsList || calls[1] != sidecar.DaemonMethodModelsList ||
		calls[2] != sidecar.DaemonMethodModelsSet || !confirmed[2] {
		t.Fatalf("calls %v, confirmed %v", calls, confirmed)
	}
}

// A new session that only waits for a pick says why there is no model and names the ways to one, where the person has none
// to pick. Any other refusal stays as it is, and so does this one while the models can't be read.
func TestUrHarnessSaysWhyThereIsNoModel(t *testing.T) {
	missing := &sidecar.DaemonRpcError{Message: sidecar.ErrInferPickRequired.Error()}
	other := &sidecar.DaemonRpcError{Message: sidecar.ErrHarnessPersonOnly.Error()}
	none := &sidecar.InferModelsListing{NoModel: &sidecar.InferNoModel{Why: sidecar.InferNoModelNoneYet, Ways: []*sidecar.InferNoModelWay{{Way: sidecar.InferNoModelWayPlans}}}}
	for _, c := range []struct {
		name    string
		params  *sidecar.HarnessAgentParams
		err     error
		listing any
		calls   int
		says    bool
	}{
		{name: "no model", params: &sidecar.HarnessAgentParams{}, err: missing, listing: none, calls: 1, says: true},
		{name: "a model to pick", params: &sidecar.HarnessAgentParams{}, err: missing, listing: testUrModelsListing(), calls: 1},
		{name: "a list that fails", params: &sidecar.HarnessAgentParams{}, err: missing, listing: errors.New("synthetic outage"), calls: 1},
		{name: "a named model", params: &sidecar.HarnessAgentParams{Model: "local-fixture-off"}, err: missing, listing: none},
		{name: "another refusal", params: &sidecar.HarnessAgentParams{}, err: other, listing: none},
	} {
		t.Log(c.name)
		stand := &testUrModelsStand{replies: map[string][]any{sidecar.DaemonMethodModelsList: {c.listing}}}
		cli, _, _ := testUrModelsCli(t, stand)
		err := cli.orNoModel(t.Context(), c.params, c.err)
		if calls, _, _ := stand.recorded(); len(calls) != c.calls {
			t.Errorf("calls %v", calls)
		}
		if !c.says {
			if err != c.err {
				t.Errorf("the refusal became %v", err)
			}
			continue
		}
		if err == nil || !strings.HasPrefix(err.Error(), "there is no model to start with\nURnetwork offers no models of its own right now.") || !strings.Contains(err.Error(), "ur plan connect") {
			t.Errorf("no model says %v", err)
		}
	}
}

// Recommended entries retain their original catalog identity and price. Moving
// down to the same model in its group does not leave two indistinguishable choices.
func TestUrHarnessConsolePickerRecommendation(t *testing.T) {
	view := &sidecar.InferPicker{Task: sidecar.PickerChat, Recommendations: []string{"best"}, Rows: []*sidecar.InferPickerRow{
		{Id: "device", Name: "device", Group: "On this device", Local: true},
		{Id: "best", Name: "best", Group: "In verified hardware", Price: "per token", Why: "Most work for your money and time"},
	}}
	pill := urHarnessConsoleChoiceId{subject: "run", choice: "Model"}
	input := &urHarnessConsoleInputView{activePill: pill, pills: []urHarnessConsoleChoice{{id: pill}}, focus: urHarnessFocusTakeover}
	input.installPicker(view, false)
	rows := input.activeTakeoverRows()
	if len(rows) != 4 || input.selection != rows[0].id || rows[0].id == rows[2].id || rows[0].id.choice != "best" || rows[1].id.choice != "device" || rows[2].id.choice != "best" {
		t.Fatalf("ambiguous rows %+v", rows)
	}
	if view.Rows[1].Group != "In verified hardware" || !strings.Contains(input.pickerLayout(urHarnessConsoleSize{columns: 128, rows: 12}).screen(), "Most work for your money and time") {
		t.Fatal("missing recommendation or modified source")
	}
}

// The console lists the rows ur models does, by their privacy tier, each with its tier once and none of a tier that is off.
// The source view keeps its own order and groups for the listing's other readers.
func TestUrHarnessConsolePickerTiers(t *testing.T) {
	row := func(id string, group string, tier sidecar.ModelTier, refusedBy sidecar.ComputeModelRule) *sidecar.InferPickerRow {
		return &sidecar.InferPickerRow{Id: id, Name: id, Group: group, Tier: tier, Price: "a price", Privacy: "a holder",
			Worker: &sidecar.InferModelsEntry{Name: id, Signed: true, Tier: tier, RefusedBy: refusedBy}}
	}
	view := &sidecar.InferPicker{Task: sidecar.PickerFiles, Recommendations: []string{"plan"}, Rows: []*sidecar.InferPickerRow{
		row("plan", "Your plans", sidecar.ModelTierNotPrivate, ""),
		row("device", "On this device", sidecar.ModelTierEnterprise, ""),
		row("off", "In verified hardware", sidecar.ModelTierLight, sidecar.ComputeModelRuleTier),
		row("tee", "In verified hardware", sidecar.ModelTierLight, ""),
	}}
	pill := urHarnessConsoleChoiceId{subject: "run", choice: "Model"}
	input := &urHarnessConsoleInputView{activePill: pill, pills: []urHarnessConsoleChoice{{id: pill}}, focus: urHarnessFocusTakeover}
	input.installPicker(view, true)
	want := []string{
		"› Recommended · plan · Not private · a price · a holder",
		"  Enterprise privacy · device · a price · a holder",
		"  Privacy light · tee · a price · a holder",
		"  Not private · plan · a price · a holder",
		"  Show all · true",
	}
	if shown := input.pickerLayout(urHarnessConsoleSize{columns: 128, rows: 12}).rows[2 : 2+len(want)]; !slices.Equal(shown, want) {
		t.Fatalf("the console lists\n%s\nwant\n%s", strings.Join(shown, "\n"), strings.Join(want, "\n"))
	}
	if rows := input.activeTakeoverRows(); len(rows) != len(want) || rows[1].id.choice != "device" || rows[2].id.choice != "tee" || rows[3].id.choice != "plan" {
		t.Fatalf("the highlight walks %+v", rows)
	}
	if view.Rows[0].Group != "Your plans" || view.Rows[1].Group != "On this device" {
		t.Fatal("the source view was changed")
	}
}

// The signed rating must keep its qualifier on narrow consoles even when a
// combination has long names and a full price. Never clip it to a bare number.
func TestUrHarnessConsolePickerNarrow(t *testing.T) {
	row := &sidecar.InferPickerRow{
		Id: "device", Name: "device", Group: "On this device", Price: "Local · free", Privacy: "on this device",
		Local: true, Free: true, Worker: &sidecar.InferModelsEntry{Name: "device", Signed: true},
		Tag: sidecar.PickerTag{Display: "14× · projected", Projected: true},
	}
	view := &urHarnessConsolePicker{view: &sidecar.InferPicker{Task: sidecar.PickerFiles, Rows: []*sidecar.InferPickerRow{row}}}
	for columns := 8; columns <= 100; columns++ {
		line := view.layout(urHarnessConsoleSize{columns: columns, rows: 8}).rows[2]
		if strings.Contains(line, "14×") != strings.Contains(line, "14× · projected") ||
			columns >= 34 && (!strings.Contains(line, "14× · projected") || !strings.Contains(line, "Local · free")) {
			t.Fatalf("wrong width %d: %q", columns, line)
		}
	}
	row.Disabled = "No longer available"
	if line := view.layout(urHarnessConsoleSize{columns: 72, rows: 8}).rows[2]; strings.Contains(line, "14×") {
		t.Fatalf("unavailable row still has a rating %q", line)
	}
	// why a row is greyed stands in the list where the window has room for its name and the reason
	row.Name, row.Tier, row.Disabled = "local-gemma-4-26b-a4b-off", sidecar.ModelTierEnterprise, "Needs 48 GiB of memory; this laptop has 16"
	for columns, want := range map[int]string{
		100: "On this device · local-gemma-4-26b-a4b-off · Needs 48 GiB of memory; this laptop has 16 · ",
		200: "On this device · local-gemma-4-26b-a4b-off · Enterprise privacy · Local · free · on this device",
	} {
		if line := view.layout(urHarnessConsoleSize{columns: columns, rows: 8}).rows[2]; !strings.Contains(line, want) || !strings.Contains(line, row.Disabled) {
			t.Fatalf("a greyed row in %d columns reads %q", columns, line)
		}
	}
	row.Disabled, row.Connect = "Sign in to ChatGPT to use it", sidecar.PlanIdChatGpt
	if line := view.layout(urHarnessConsoleSize{columns: 110, rows: 8}).rows[2]; !strings.Contains(line, "-off · Sign in to ChatGPT to use it · ur plan connect chatgpt · ") {
		t.Fatalf("a greyed row's fix is off the edge: %q", line)
	}
}

// A detail longer than the window is wide goes on under itself, so the console never shows a row's multiple and hides how
// little it finishes. The list keeps its rows as the highlight moves.
func TestUrHarnessConsolePickerFoot(t *testing.T) {
	const detail = "Mostly price: the worker local and free, about 1/158 the cost per finished task; finishes fewer, 72% against 91%, and takes about 4 times as long. On your ChatGPT plan, no charge per task within its limits."
	const evidence = "Measured Dec 20 · 8 tasks, 3 rounds each"
	member := &sidecar.InferModelsEntry{Name: "device", HarnessStrength: "weak"}
	view := &urHarnessConsolePicker{view: &sidecar.InferPicker{Task: sidecar.PickerFiles, Rows: []*sidecar.InferPickerRow{
		{Id: "pair", Name: "pair", Group: "Your plans", Worker: member, Tag: sidecar.PickerTag{Display: "36×", Detail: detail, Evidence: evidence}},
		{Id: "device", Name: "device", Group: "On this device", Local: true, Worker: member, Tag: sidecar.PickerTag{Detail: "Free: no charge, electricity only."}},
		{Id: "greyed", Name: "greyed", Group: "Your plans", Disabled: "Your team doesn't allow Grok", Tag: sidecar.PickerTag{Detail: detail}},
	}}}
	size := urHarnessConsoleSize{columns: 80, rows: 24}
	foot := func(index int) (string, []string) {
		view.index = index
		rows := view.layout(size).rows
		return strings.Join(rows[size.rows-5:size.rows-1], ""), rows
	}
	text, rows := foot(0)
	if text != detail+evidence || !strings.Contains(rows[size.rows-1], "weak harness") {
		t.Fatalf("the foot of 80 columns reads %q over %q", text, rows[size.rows-1])
	}
	for index, want := range []string{detail + evidence, "Free: no charge, electricity only.", "Your team doesn't allow Grok", ""} {
		text, moved := foot(index)
		if text != want {
			t.Errorf("row %d's foot reads %q, want %q", index, text, want)
		}
		for line := 2; line < 6; line++ {
			if strings.Trim(moved[line], "\x1b[1;360m›  ") == "" {
				t.Errorf("row %d moved the list: line %d is empty", index, line)
			}
		}
	}
	size.rows = 8
	view.index = 0
	if rows := view.layout(size).rows; !strings.HasPrefix(rows[size.rows-2], "Mostly price") || rows[2] == "" || rows[4] == "" {
		t.Fatalf("a short window lost its list: %q", rows)
	}
}

// A type with no remote model to pick says why above the device's own.
func TestUrHarnessConsolePickerSaysWhyNoRemoteModel(t *testing.T) {
	const why = "your network allows only models in a TEE"
	view := &urHarnessConsolePicker{view: &sidecar.InferPicker{Task: sidecar.PickerFiles, Title: "Recommended for Files and data", RemoteUnavailable: why,
		Rows: []*sidecar.InferPickerRow{{Id: "device", Name: "device", Group: "On this device", Price: "Local · free", Local: true, Free: true}}}}
	rows := view.layout(urHarnessConsoleSize{columns: 160, rows: 12}).rows
	if rows[1] != "Recommended for Files and data · no remote model: "+why || !strings.Contains(rows[2], "Local · free") {
		t.Fatalf("the picker reads %q over %q", rows[1], rows[2])
	}
}

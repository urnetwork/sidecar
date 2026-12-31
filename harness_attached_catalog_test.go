//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"slices"
	"testing"
	"time"
)

// Two efforts on one session make one task row. A stale session or a
// rejected provider stays present for display only.
func TestAttachedModelListing(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	vault := testAttachedVault(t, env.phone)
	offer := &attachedOffer{hostId: env.world.laptop, agentId: env.fix.AgentId, device: "laptop", updated: env.world.clock.Now(), session: testAttachedSession()}
	notices := &ComputeDisclosureList{Disclosures: []*ComputeDisclosureView{{Id: "harness:claude", Version: 1, Revision: 2, Locale: "en", Label: ComputeLabelNone, Asks: true, Summary: "terms", Exposed: []string{"tools"}, Private: []string{"local"}}}}
	rows := func(selector string, refused bool) []*InferModelsEntry {
		t.Helper()
		choices, err := attachedChoices(vault, testConfigId("network"), 1, []*attachedOffer{offer}, notices)
		if err != nil {
			t.Fatal(err)
		}
		return attachedModelRows(choices, selector, func(binary string) error {
			if refused || binary != "claude" {
				return errors.New("denied")
			}
			return nil
		})
	}
	current := rows("", false)
	if len(current) != 1 || len(rows("harness:codex", false)) != 0 {
		t.Fatal("filter or grouping")
	}
	row := current[0]
	if row.Kind != InferCatalogKindAttached || row.Provider != "harness:claude" || row.Label != ComputeLabelNone || row.Signed ||
		row.Unavailable != "" || row.DefaultEffort != "max" || !slices.Equal(row.Efforts, []InferEffort{"low", "max"}) ||
		row.Attached == nil || row.Attached.Display() != "Opus 5.5 · Claude Code · project on laptop" || row.Attached.Id == "" || row.DisclosureLine != "terms" {
		t.Fatalf("unexpected task row: %+v", row)
	}
	if rows("harness:claude", true)[0].Unavailable != "model_refused" {
		t.Fatal("lost policy refusal")
	}
	testAttachedPicker(t, row)
	choices, err := attachedChoices(vault, testConfigId("network"), 1, []*attachedOffer{offer}, notices)
	if err != nil {
		t.Fatal(err)
	}
	for rule, want := range map[ComputeModelRule]string{
		ComputeModelRuleFloor:    "Your team allows models in a TEE or on your device",
		ComputeModelRuleTier:     "Not private is off",
		ComputeModelRuleProvider: "Your team doesn't allow Claude Code",
		ComputeModelRuleAllow:    "Check your allowed models",
	} {
		refused := attachedModelRows(choices, "", func(string) error {
			return &ComputeModelRefusedError{Rule: rule}
		})
		hidden := testAttachedView(t, false, refused...)
		full := testAttachedView(t, true, refused...)
		if len(hidden.Rows) != 0 || len(full.Rows) != 1 || full.Rows[0].Disabled != want || full.Rows[0].Worker.RefusedBy != rule {
			t.Fatalf("wrong attached task presentation for %s", rule)
		}
	}
	offer.stale = true
	refused := rows("", true)
	if refused[0].Unavailable != "model_refused" {
		t.Fatal("a closed session hid a policy refusal")
	}
	if hidden := testAttachedView(t, false, refused...); len(hidden.Rows) != 0 {
		t.Fatal("a closed session bypassed the policy filter")
	}
	closedChoices, err := attachedChoices(vault, testConfigId("network"), 1, []*attachedOffer{offer}, notices)
	if err != nil {
		t.Fatal(err)
	}
	network := DefaultComputeNetworkModels()
	network.Floor = ComputeLabelAp
	gate := NewComputeModelGate(network, &HarnessModelsKeyRead{Key: &HarnessModelsKey{TeeOnly: true}}, nil)
	refused = attachedModelRows(closedChoices, "", gate.allowsAttached)
	if full := testAttachedView(t, true, refused...); len(full.Rows) != 1 || full.Rows[0].Disabled != "Your team allows models in a TEE or on your device" {
		t.Fatal("a closed session hid the team floor under Show all")
	}
	closed := rows("", false)
	if closed[0].Unavailable != "session closed" {
		t.Fatal("revived stale offer")
	}
	grey := testAttachedView(t, false, closed...)
	if len(grey.Rows) != 1 || grey.Rows[0].Disabled != "Session closed" {
		t.Fatal("a closed session must stay visible and disabled")
	}
}

func testAttachedView(t *testing.T, all bool, entries ...*InferModelsEntry) *InferPicker {
	t.Helper()
	view, err := BuildInferPicker(&InferModelsListing{Entries: entries}, nil, PickerChat, all, "")
	if err != nil {
		t.Fatal(err)
	}
	return view
}

// The same real session can be opened from a personal picker only as a separately reviewed task.
func testAttachedPicker(t *testing.T, row *InferModelsEntry) {
	t.Helper()
	view := testAttachedView(t, false, row)
	id := "attached+" + row.Attached.Id
	task := view.Entry(id)
	if len(view.Rows) != 1 || len(view.Recommendations) != 0 || task == nil || !task.WholeTask ||
		task.Worker != row || task.Name != row.Attached.Display() || task.Group != "In your harnesses" || task.Disabled != "" || task.Tag.Recommended ||
		task.Mentor != nil || task.SuggestedMentor != nil || task.Free || task.Own || task.Acknowledge {
		t.Fatalf("not a distinct reviewed task: %+v", task)
	}
	if _, ok := ParsePickerCombination(id); ok {
		t.Fatal("read a session review as a worker")
	}
	listing := &InferModelsListing{Picker: view, Entries: []*InferModelsEntry{row}}
	for _, pick := range []string{id, row.Name, "worker+review:" + row.Name} {
		picks := map[string]string{string(PickerChat): pick}
		if err := (&InferModelsChange{Picks: picks}).checkPicks(); !errors.Is(err, ErrModelsKeyInvalid) {
			t.Fatalf("accepted a saved pick %s: %v", pick, err)
		}
		if _, err := inferTaskSpec(&HarnessAgentSpec{}, &InferModelsSettings{Picks: picks}, listing); !errors.Is(err, ErrInferPickRequired) {
			t.Fatalf("resolved a saved pick %s: %v", pick, err)
		}
	}
	if _, err := inferTaskSpec(&HarnessAgentSpec{}, &InferModelsSettings{Default: row.Name}, listing); !errors.Is(err, ErrInferPickRequired) {
		t.Fatalf("resolved the attached session as a default: %v", err)
	}
	if len(testAttachedView(t, true, row, row).Rows) != 0 {
		t.Fatal("a duplicate offer could open a task")
	}
	other := *row
	other.Provider = "harness:codex"
	if len(testAttachedView(t, true, &other).Rows) != 0 {
		t.Fatal("accepted a changed host binary")
	}
	other = *row
	choice := *row.Attached
	choice.Disclosure = nil
	other.Attached = &choice
	if len(testAttachedView(t, false, &other).Rows) != 0 || testAttachedView(t, true, &other).Rows[0].Disabled == "" {
		t.Fatal("accepted a session without current disclosure evidence")
	}
}

// A changed personal busy preference invalidates the selection even
// when the offer file and the current relay are unchanged.
func TestAttachedBusyDefaults(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	vault := testAttachedVault(t, env.phone)
	offer := &attachedOffer{hostId: env.world.laptop, agentId: env.fix.AgentId, device: "laptop", updated: env.world.clock.Now(), session: testAttachedSession()}
	choices := func(busy HarnessWhenBusy) *AttachedModelChoice {
		result, err := attachedChoicesWithDefault(vault, testConfigId("network"), 1, []*attachedOffer{offer}, nil, busy)
		if err != nil || len(result) == 0 {
			t.Fatal(err)
		}
		return result[0]
	}
	automatic, queued := choices(HarnessWhenBusyAuto), choices(HarnessWhenBusyQueue)
	if automatic.Id == queued.Id || queued.busyChoice("") != "queue" || queued.busyChoice("auto") != "auto" {
		t.Fatal("stored choice not bound")
	}
}

// A session that only takes its next task by another path is the one that was
// listed. With any other change beside it, it isn't.
func TestAttachedChoiceMovedPath(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	vault := testAttachedVault(t, env.phone)
	list := func(change func(*attachedSession)) *AttachedModelChoice {
		session := testAttachedSession()
		change(session)
		offer := &attachedOffer{hostId: env.world.laptop, agentId: env.fix.AgentId, device: "laptop", updated: env.world.clock.Now(), session: session}
		choices, err := attachedChoices(vault, testConfigId("network"), 1, []*attachedOffer{offer}, nil)
		if err != nil || len(choices) == 0 {
			t.Fatalf("list the session: %v, %v", choices, err)
		}
		return choices[0]
	}
	listed := list(func(*attachedSession) {})
	review, err := listed.switchReview(testConfigId("network"), 1, vault.place)
	if err != nil {
		t.Fatal(err)
	}
	moves := func(change func(*attachedSession)) bool {
		return list(change).movedPath(listed, review, testConfigId("network"), 1, vault.place)
	}
	if !moves(func(session *attachedSession) { session.Path = "acp" }) {
		t.Error("another path alone reads as another session")
	}
	for name, change := range map[string]func(*attachedSession){
		"nothing":                 func(*attachedSession) {},
		"another permission mode": func(session *attachedSession) { session.Path, session.Permissions = "acp", "yolo" },
		"another project":         func(session *attachedSession) { session.Path, session.Label = "acp", "other" },
		"another release":         func(session *attachedSession) { session.Path, session.Version = "acp", "9.9.9" },
	} {
		if moves(change) {
			t.Errorf("%s reads as another path alone", name)
		}
	}
	if !errors.Is(errAttachedMoved, errAttachedStale) || errAttachedMoved.Error() != errAttachedStale.Error() {
		t.Error("a moved path tells its caller more than a stale choice")
	}
}

// A person's pick outlives a turn of the session, a task that waits there
// and the device's next refresh, since the task then waits its turn. What
// the person agreed to still binds it (D-HARN-21, D-HARN-24).
func TestAttachedChoiceOutlivesTurn(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	vault := testAttachedVault(t, env.phone)
	updated := env.world.clock.Now()
	list := func(change func(*attachedOffer)) []*AttachedModelChoice {
		offer := &attachedOffer{hostId: env.world.laptop, agentId: env.fix.AgentId, device: "laptop", updated: updated, session: testAttachedSession()}
		change(offer)
		choices, err := attachedChoices(vault, testConfigId("network"), 1, []*attachedOffer{offer}, nil)
		if err != nil || len(choices) == 0 {
			t.Fatalf("list the session: %v, %v", choices, err)
		}
		return choices
	}
	picked := list(func(*attachedOffer) {})[0]
	start := &attachedStart{Offer: picked.Id}
	for name, change := range map[string]func(*attachedOffer){
		"a turn":         func(offer *attachedOffer) { offer.session.Idle = false },
		"a waiting task": func(offer *attachedOffer) { offer.session.Queued = 1 },
		"a refresh":      func(offer *attachedOffer) { offer.updated = updated.Add(30 * time.Minute) },
	} {
		current := list(change)
		if matches, err := start.match(current); err != nil || len(matches) != 1 || matches[0] != current[0] {
			t.Errorf("%s voided the person's pick: %v", name, err)
		}
	}
	for name, change := range map[string]func(*attachedOffer){
		"another permission mode": func(offer *attachedOffer) { offer.session.Permissions = "yolo" },
		"another path":            func(offer *attachedOffer) { offer.session.Path = "acp" },
		"another project":         func(offer *attachedOffer) { offer.session.Label = "other" },
		"a closed session":        func(offer *attachedOffer) { offer.stale = true },
	} {
		if matches, err := start.match(list(change)); matches != nil || !errors.Is(err, errAttachedStale) {
			t.Errorf("%s kept the person's pick: %v, %v", name, matches, err)
		}
	}
}

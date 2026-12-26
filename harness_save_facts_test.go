//go:build !ios_extension && !sidecar_http && !js

package sidecar

// What a browser's sheet says of a save (harness_save_facts.go; decision 1463): the values that are written, whatever
// the page showed, and no question without them. Synthetic values only.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

func testHarnessSaveFacts(text string) []*ApprovalLine {
	return harnessSaveFact(func(facts *harnessSaveFacts) { facts.whole(HarnessSaveFactInstructions, text) })
}

// The lines as text, each value on its own: "2 role: role_admin" of the second thing.
func testFactTexts(facts []*ApprovalLine) []string {
	texts := []string{}
	for _, line := range facts {
		values := []string{}
		for _, value := range line.Values {
			switch value.Kind {
			case ApprovalValueWord:
				values = append(values, value.Id)
			case ApprovalValueCount, ApprovalValueTime, ApprovalValueAmount:
				values = append(values, fmt.Sprint(value.Number))
			default:
				values = append(values, value.Text)
			}
		}
		text := line.Id + ": " + strings.Join(values, " | ")
		if line.Entry != 0 {
			text = fmt.Sprintf("%d %s", line.Entry, text)
		}
		texts = append(texts, text)
	}
	return texts
}

// No kind of save, one of a later version neither, is asked for without a line that says what it does.
func TestHarnessSaveWithoutFactsAsksNobody(t *testing.T) {
	world, _, saver := newTestHarnessSaver(t, `{"version":1}`)
	saves := testApprovalConstants(t, "harness_save.go", "HarnessSave")
	if len(saves) < 21 {
		t.Fatalf("%d kinds of save were read", len(saves))
	}
	saves["Later"] = "a later one"
	for name, save := range saves {
		for _, facts := range [][]*ApprovalLine{nil, {}, {nil}, {{Id: HarnessSaveFactAct}}} {
			err := world.core.checkHarnessSavePresence(t.Context(), world.vault.repoId, &harnessSaving{save: HarnessSave(save), content: []byte("text"), facts: facts})
			if !errors.Is(err, ErrHarnessConfigRefused) || len(saver.asked) != 0 {
				t.Errorf("%s with %v: %v, asked for %v", name, facts, err, saver.asked)
			}
		}
	}
}

// The sheet gets what is written, to its last character, and what the person reads there is what the key signs over.
func TestHarnessSaveFactsAreWhatIsWritten(t *testing.T) {
	text := "Never mail anybody.\nAsk before you \u202espend."
	parallel, deadline := HarnessParallelDefaults{Hedge: HarnessHedgeOn, WhenBusy: HarnessWhenBusyNew}, HarnessDeadlineDefaults{DefaultMinutes: 240, ProposalCapMinutes: 600}
	longer, model := HarnessCacheLongerOff, "deepseek-r2"
	for name, current := range map[string]struct {
		save func(core *Sidecar, vaultId Id) error
		want []string
	}{
		"instructions": {save: func(core *Sidecar, vaultId Id) error {
			return core.SetHarnessInstructions(t.Context(), testMemberConfigConfirmed, vaultId, "", text)
		}, want: []string{"agent: all_agents", "instructions: " + strings.Join(ApprovalUntrustedLines(text), "\n")}},
		"more beside each other": {save: func(core *Sidecar, vaultId Id) error {
			return core.SetHarnessParallelDefaults(t.Context(), testMemberConfigConfirmed, vaultId, HarnessParallelDefaults{Hedge: HarnessHedgeAuto, WhenBusy: HarnessWhenBusyAuto}, parallel)
		}, want: []string{"agent: all_agents", "hedge: on", "when_busy: new"}},
		"more time": {save: func(core *Sidecar, vaultId Id) error {
			return core.SetHarnessDeadlineDefaults(t.Context(), testMemberConfigConfirmed, vaultId,
				HarnessDeadlineDefaults{DefaultMinutes: 60, ProposalCapMinutes: 240, NotifyFirstPass: true}, deadline)
		}, want: []string{"agent: all_agents", "minutes: 240", "minutes_asked: 600"}},
		"another cache": {save: func(core *Sidecar, vaultId Id) error {
			return core.SetHarnessCacheLonger(t.Context(), longer, testMemberConfigConfirmed)
		}, want: []string{"setting: " + harnessCacheLongerKey + ` | "` + longer + `"`}},
		"a setting left open": {save: func(core *Sidecar, vaultId Id) error {
			_, err := core.ConfirmMemberSettings(t.Context(), testMemberConfigConfirmed, []MemberSettingAnswer{{Name: "models.tee_only", Value: json.RawMessage(`true`)}})
			return err
		}, want: []string{"setting: models.tee_only | true"}},
	} {
		world, _, saver := newTestHarnessSaver(t, `{"version":1}`)
		if err := current.save(world.core, world.vault.repoId); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if len(saver.facts) != 1 || !slices.Equal(testFactTexts(saver.facts[0]), current.want) {
			t.Errorf("%s: the sheet says %q, not %q", name, saver.facts, current.want)
		}
	}
	if got := testFactTexts(inferModelsFacts(&InferModelsChange{Default: &model, Alternates: map[string][]string{model: {}}})); !slices.Equal(got,
		[]string{`setting: alternates | {"deepseek-r2":[]}`, `setting: default | "deepseek-r2"`}) {
		t.Errorf("the models: %q", got)
	}
}

// The settings that a person keeps are named each with what counts from now on: a default as one, the text that agents
// follow as a text, and automatic approvals by what they are.
func TestMemberSettingsFactsNameEachSetting(t *testing.T) {
	got := testFactTexts(memberSettingsFacts([]MemberSettingAnswer{
		{Name: harnessApprovalsKey, Value: json.RawMessage(` {"mode":"auto"}`)}, {Name: harnessDeadlineDefaultsKey}, {Name: "models.allow", Value: json.RawMessage(`null`)},
		{Name: harnessInstructionsKey, Value: json.RawMessage(`"Ask first.\nThen go."`)},
	}))
	want := []string{`setting: approvals | {"mode":"auto"}`, "setting: " + harnessDeadlineDefaultsKey + " | none", "setting: models.allow | none",
		"instructions: Ask first.\nThen go.", "1 act: automatic_approvals", "1 agent: all_agents"}
	if !slices.Equal(got, want) {
		t.Errorf("the settings say %q, not %q", got, want)
	}
	for _, still := range []string{`{"mode":"ask"}`, `null`, `7`} {
		if got := testFactTexts(memberSettingsFacts([]MemberSettingAnswer{{Name: harnessApprovalsKey, Value: json.RawMessage(still)}})); len(got) != 1 {
			t.Errorf("%s: %q", still, got)
		}
	}
}

// Two questions that a page has open at once have their own lines, by the bytes that each key signs. An answered one has
// none any more, so nothing of it can stand over the next.
func TestHarnessSaveFactsAreOfTheirOwnQuestion(t *testing.T) {
	world, _, saver := newTestHarnessSaver(t, `{"version":1}`)
	of := func(text string) *harnessSaving {
		return &harnessSaving{save: HarnessSaveInstructions, content: []byte(text), facts: testHarnessSaveFacts(text)}
	}
	saver.open = func(ctx context.Context) {
		saver.open = nil
		if err := world.core.checkHarnessSavePresence(ctx, world.vault.repoId, of("second")); err != nil {
			t.Errorf("the second question: %v", err)
		}
		if facts := testFactTexts(world.core.presenceSigns.factsOf(saver.seen[0])); !slices.Equal(facts, []string{"instructions: first"}) {
			t.Errorf("the first question says %q once the second was answered", facts)
		}
		if facts := world.core.presenceSigns.factsOf(saver.seen[1]); facts != nil {
			t.Errorf("the answered question still says %q", testFactTexts(facts))
		}
	}
	if err := world.core.checkHarnessSavePresence(t.Context(), world.vault.repoId, of("first")); err != nil {
		t.Fatal(err)
	}
	if len(saver.facts) != 2 || !slices.Equal(testFactTexts(saver.facts[0]), []string{"instructions: first"}) || !slices.Equal(testFactTexts(saver.facts[1]), []string{"instructions: second"}) {
		t.Errorf("the sheets said %q", saver.facts)
	}
}

// A policy's change is there by its rules, by whom a name stands for and by its lines: a person who moves from one group to
// another is in no rule, and the lines have it.
func TestAclPolicyFactsHoldTheWholeChange(t *testing.T) {
	before := "{\n  \"groups\": {\n    \"group:dev\": [\n      \"dana@team.example\"\n    ],\n    \"group:ops\": [\n    ]\n  },\n  \"grants\": [\n" +
		"    {\"src\": [\"group:dev\"], \"dst\": [\"tag:web\"], \"allow\": [\"connect\"]}\n  ]\n}"
	after := "{\n  \"groups\": {\n    \"group:dev\": [\n    ],\n    \"group:ops\": [\n      \"dana@team.example\"\n    ]\n  },\n  \"grants\": [\n" +
		"    {\"src\": [\"group:ops\"], \"dst\": [\"tag:db\"], \"allow\": [\"connect\"], \"ports\": [\"tcp:5432\"]}\n  ]\n}"
	lines := aclPolicyChangedLines(before, after)
	for _, line := range []string{"-       \"dana@team.example\"", "+       \"dana@team.example\"", "+     {\"src\": [\"group:ops\"], \"dst\": [\"tag:db\"], \"allow\": [\"connect\"], \"ports\": [\"tcp:5432\"]}"} {
		if !slices.Contains(strings.Split(lines, "\n"), line) {
			t.Errorf("the lines have no %q:\n%s", line, lines)
		}
	}
	if text := aclPolicyChangedLines(before, before); text != "" {
		t.Errorf("no change has the lines %q", text)
	}
	if text := aclPolicyChangedLines("", "a\nb"); text != "+ a\n+ b" {
		t.Errorf("a first document has the lines %q", text)
	}
	if text := aclPolicyChangedLines("a\n1\n2\n3\n4\n5\n6\n7\n8\nb", "A\n1\n2\n3\n4\n5\n6\n7\n8\nB"); text != "- a\n+ A\n  1\n  2\n  3\n…\n  6\n  7\n  8\n- b\n+ B" {
		t.Errorf("two changes far apart have the lines %q", text)
	}

	memberId := NewId()
	facts := testFactTexts(aclPolicyFacts([]byte(before), []byte(after), []AclSaveResolution{{Kind: "user", Text: "sam@team.example", Id: memberId}}))
	for _, text := range []string{
		"1 act: rule_added", "1 connects_from: group:ops", "1 reaches: tag:db", "1 allows: connect", "1 until: no_end",
		"2 act: rule_removed", "2 connects_from: group:dev", "2 reaches: tag:web",
		"3 act: policy_changed", "3 stands_for: sam@team.example | " + memberId.String(),
	} {
		if !slices.Contains(facts, text) {
			t.Errorf("the sheet doesn't say %q: %q", text, facts)
		}
	}
}

// Somebody else's words can't turn or hide the sheet's own, and one that is cut says so.
func TestApprovalFactTextIsEscapedAndSaysWhatItLacks(t *testing.T) {
	if values := approvalFactText("go_app", "notes\u202e\n\x07"); len(values) != 1 || ApprovalUntrustedHidden(values[0].Text) || strings.Contains(values[0].Text, "\n") {
		t.Errorf("a name: %q", values[0].Text)
	}
	long := strings.Repeat("ä", harnessSaveNameMaxCount) + "end"
	values := approvalFactText("go_app", long)
	if len(values) != 2 || !strings.HasSuffix(values[0].Text, "end") || !strings.Contains(values[0].Text, "…") || values[1].Id != HarnessSaveFactCut || values[1].Number != 3 {
		t.Errorf("a long name: %+v", values)
	}
	whole := strings.Repeat("a line\n", 4096)
	if values := approvalFactWhole("instructions", whole); len(values) != 1 || values[0].Text != whole {
		t.Error("a text that agents follow isn't there whole")
	}
	if values := approvalFactWhole("instructions", strings.Repeat("a", harnessSaveTextMaxCount+7)); len(values) != 2 || !strings.HasSuffix(values[0].Text, "…") || values[1].Number != 7 {
		t.Error("a text past the bound doesn't say what is missing")
	}
}

// A statement that this device can't read against the signed state is no fact: the sheet then refuses a change of the Team.
func TestSignedActFactsWithoutTheNetworksPolicy(t *testing.T) {
	world, _, _ := newTestHarnessSaver(t, `{"version":1}`)
	if facts := world.core.signedActFacts([]*sidecarActStatement{{signedType: bridge.SignedType_SIGNED_MEMBER_ADMIT, purpose: bridge.SignedPurposeAuthority, body: []byte{0xff}}}); facts != nil {
		t.Errorf("a statement that doesn't read says %q", testFactTexts(facts))
	}
}

// A Go app's address says for whom, where and how long, each by itself, and more money says how much.
func TestGoAppFactsNameWhoWhereAndHowLong(t *testing.T) {
	deviceId := NewId()
	facts := testFactTexts(goAppPublishFacts("notes", map[Id]string{deviceId: "studio"}, []*GoAppPermission{
		{Area: goAppAreaTls, Thing: "tls/443/notes", Audience: TlsPublishAudiencePublic, DeviceId: &deviceId, ExpiresMillis: 1000},
		{Area: "mail", Thing: "dana@team.example"},
		{Area: goAppAreaTls, Thing: "tls/443/wiki", Audience: "later"},
	}))
	want := []string{
		"1 go_app: notes", "1 public_name: tls/443/notes", "1 audience: everyone", "1 device: studio | " + deviceId.String(), "1 until: 1000",
		"2 go_app: notes", "2 public_name: tls/443/wiki", "2 audience: later", "2 until: no_end",
	}
	if !slices.Equal(facts, want) {
		t.Errorf("the sheet says %q", facts)
	}
	if facts := testFactTexts(goAppBudgetFacts("notes", 5_000_000_000)); !slices.Equal(facts, []string{"go_app: notes", "budget: 5000000000", "budget_period: per_day"}) {
		t.Errorf("the sheet says %q", facts)
	}
}

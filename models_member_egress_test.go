//go:build !ios_extension && !sidecar_http && !js

// How model calls leave the person's devices, where a removed device had set it (models_member_unconfirmed.go): the
// narrower way counts, two that can't be held against each other wait for the person, and what limits nothing is named
// as not used any more.

package sidecar

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestStricterEgress(t *testing.T) {
	for _, c := range []struct {
		a, b, want string
		isUnclear  bool
	}{
		{},
		{a: `{"default":"auto"}`, b: `{"default":"auto"}`, want: `{"default":"auto"}`},
		{a: `{"default":"auto"}`, b: `{"default":"auto:de"}`, want: `{"default":"auto:de"}`},
		{a: `{"default":"auto:de"}`, b: `{"default":"auto"}`, want: `{"default":"auto:de"}`},
		{a: `{"default":"auto:de"}`, b: `{"default":"auto:fr"}`, want: `{"default":"auto:de"}`, isUnclear: true},
		{a: `{"default":"auto"}`, b: `{"default":"device"}`, want: `{"default":"auto"}`, isUnclear: true},
		{a: `{"default":"auto:de"}`, b: `{"default":"exit:home"}`, want: `{"default":"auto:de"}`, isUnclear: true},
		// one left out is the default of the call, which is another way for a plan's than for a direct one
		{b: `{"default":"auto:de"}`, isUnclear: true},
		{a: `{"default":"auto"}`, want: `{"default":"auto"}`, isUnclear: true},
		// a provider's own choice against the other's default
		{a: `{"default":"auto"}`, b: `{"default":"auto","openai":"auto:de"}`, want: `{"default":"auto","openai":"auto:de"}`},
		{a: `{"default":"auto:de"}`, b: `{"default":"auto:de","openai":"auto"}`, want: `{"default":"auto:de"}`},
		{a: `{"default":"auto:de","openai":"auto"}`, b: `{"default":"auto","openai":"auto:fr"}`, want: `{"default":"auto:de","openai":"auto:fr"}`},
		{a: `{"openai":"auto"}`, b: `{"mistral":"auto:de"}`, want: `{"openai":"auto"}`, isUnclear: true},
	} {
		value := func(text string) json.RawMessage {
			if text == "" {
				return nil
			}
			return json.RawMessage(text)
		}
		got, comparable, err := stricterEgress(value(c.a), value(c.b))
		if err != nil || comparable == c.isUnclear || !harnessJsonSame(got, value(c.want)) && !testEgressSame(t, got, c.want) {
			t.Errorf("%s and %s: %s, %t, %v", c.a, c.b, got, comparable, err)
		}
	}
	if got, _, err := stricterEgress(json.RawMessage(`{"default":"auto:de"}`), json.RawMessage(`{"default":7}`)); err == nil || string(got) != `{"default":"auto:de"}` {
		t.Errorf("one that doesn't read: %s, %v", got, err)
	}
}

// Whether raw chooses for every provider what want does, one that its default covers being the same as one left out.
func testEgressSame(t *testing.T, raw json.RawMessage, want string) bool {
	t.Helper()
	a, err := harnessModelsFieldOf(harnessModelsFieldEgress, raw)
	if err != nil {
		t.Fatal(err)
	}
	b, err := harnessModelsFieldOf(harnessModelsFieldEgress, json.RawMessage(want))
	if err != nil {
		t.Fatal(err)
	}
	return !slices.ContainsFunc([]string{"openai", "mistral", "another"}, func(provider string) bool {
		return a.modelEgressOverride(provider) != b.modelEgressOverride(provider)
	})
}

// The phone had narrowed the way out to one country, and the thief opened it again over that: the country counts.
func TestMemberEgressStaysNarrowUnderAWiderVersion(t *testing.T) {
	world := newTestRemovedPhoneWorld(t, `{"version":1,"models":{"egress":{"default":"auto"}}}`, `{"version":1,"models":{"egress":{"default":"auto:de"}}}`, 1)
	world.vault.put(world.phone, []byte(`{"version":1,"models":{"egress":{"default":"auto"}}}`))
	read := world.models(t)
	entry := read.Config.unconfirmed("models.egress")
	if read.Unreadable || read.Key.ModelEgressFor("openai", false) != "auto:de" || entry == nil || entry.Ask || entry.Reason != MemberSettingWritten {
		t.Fatalf("%+v, %+v, %+v", read, read.Key, entry)
	}
}

// The phone's way out is another one than the laptop's: no text leaves for a model until the person says which, a model
// on the laptop runs, and the question shows both ways, over a write of something else too. The answer ends it.
func TestMemberEgressWaitsBetweenTwoWays(t *testing.T) {
	world := newTestRemovedPhoneWorld(t, `{"version":1,"models":{"egress":{"default":"auto:de"}}}`, `{"version":1,"models":{"egress":{"default":"auto:fr"}}}`, 1)
	wantOpen := func(label string) {
		t.Helper()
		read := world.models(t)
		entry := read.Config.unconfirmed("models.egress")
		if !read.Unreadable || !read.ToConfirm || !read.LocalRuns || entry == nil || !entry.Ask || entry.Reason != MemberSettingUnclear ||
			string(entry.Value) != `{"default":"auto:de"}` || string(entry.Theirs) != `{"default":"auto:fr"}` || entry.SidecarId == nil || *entry.SidecarId != world.phone {
			t.Fatalf("%s: %+v, %+v", label, read, entry)
		}
		gate := NewComputeModelGate(nil, read, world.infer)
		if err := gate.Allows("local-gemma-4-e4b-off", ComputeLabelLocal); err != nil {
			t.Errorf("%s: a model on this device: %v", label, err)
		}
		refused := &ComputeModelRefusedError{}
		if err := gate.Allows("openai-gpt-5", ComputeLabelNone); !errors.As(err, &refused) || refused.Rule != ComputeModelRuleToConfirm || !strings.Contains(refused.Reason, "leave your devices") {
			t.Errorf("%s: a model elsewhere: %v", label, err)
		}
	}
	wantOpen("after the removal")
	if _, err := world.store.Update(t.Context(), testMemberConfigConfirmed, safetyApprovalModeChange(safetyApprovalModeAsk, world.store.turnsApprovalsOn)); err != nil {
		t.Fatal(err)
	}
	world.store = world.storeOf(t, world.laptop)
	wantOpen("after another setting's write")
	change, err := memberSettingsAnswerChange([]MemberSettingAnswer{{Name: "models.egress", Value: json.RawMessage(`{"default":"auto:fr"}`)}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.store.Update(t.Context(), testMemberConfigConfirmed, change); err != nil {
		t.Fatal(err)
	}
	world.store = world.storeOf(t, world.laptop)
	if read := world.models(t); read.Unreadable || read.ToConfirm || read.Key.ModelEgressFor("openai", false) != "auto:fr" || read.Config.unconfirmed("models.egress") != nil {
		t.Fatalf("after the answer: %+v, %+v", read, read.Key)
	}
}

// Taste isn't kept: the phone's default model, its picks and its shell keys are named as not used any more, beside the
// settings that hold, until the person writes next.
func TestMemberSettingsNameWhatIsNotUsedAnyMore(t *testing.T) {
	world := newTestRemovedPhoneWorld(t, `{"version":1,"models":{"default":"local-gemma-4-e2b-off"},"harness":{"theme":"dark"}}`,
		`{"version":1,"models":{"default":"local-gemma-4-e4b-off","tee_only":true},"harness":{"theme":"dark"},"later":{"on":true}}`, 1)
	read, err := world.store.Read(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	review := read.review()
	names := []string{}
	for _, choice := range review.NotUsed {
		names = append(names, choice.Name+" "+string(choice.Value))
		if choice.SidecarId != world.phone || choice.TimeMillis == 0 {
			t.Errorf("%s names %s at %d", choice.Name, choice.SidecarId, choice.TimeMillis)
		}
	}
	if !slices.Equal(names, []string{`later {"on":true}`, `models.default "local-gemma-4-e4b-off"`}) {
		t.Fatalf("not used any more: %v", names)
	}
	if read.unconfirmed("models.default") != nil || read.unconfirmed("models.tee_only") == nil {
		t.Errorf("to confirm: %v", testMemberUnconfirmedNames(read))
	}
	written, err := world.store.Update(t.Context(), testMemberConfigConfirmed, safetyApprovalModeChange(safetyApprovalModeAsk, world.store.turnsApprovalsOn))
	if err != nil || len(written.NotUsed) != 0 {
		t.Fatalf("after a write: %+v, %v", written.NotUsed, err)
	}
}

// Each question says why it comes, also where the removed phone never touched the setting.
func TestMemberSettingSaysWhyItIsAsked(t *testing.T) {
	world := newTestRemovedPhoneWorld(t, `{"version":1,"approvals":{"mode":"auto"},"models":{"sign_in_mail":"allow"}}`,
		`{"version":1,"approvals":{"mode":"auto"},"models":{"sign_in_mail":"allow","tee_only":true}}`, 1)
	read, err := world.store.Read(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	reasons := map[string]MemberSettingReason{}
	for _, entry := range read.Unconfirmed {
		reasons[entry.Name] = entry.Reason
	}
	want := map[string]MemberSettingReason{
		"approvals": MemberSettingReset, "harness.cache_longer": MemberSettingReset, "models.sign_in_mail": MemberSettingReset, "models.tee_only": MemberSettingWritten,
	}
	for name, reason := range want {
		if reasons[name] != reason {
			t.Errorf("%s: %q", name, reasons[name])
		}
	}
	lines := strings.Join(MemberSettingsLines(read.Unconfirmed, &world.phone), "\n")
	if strings.Count(lines, "even if it wasn't changed there") != 1 || !strings.Contains(lines, world.phone.String()) {
		t.Errorf("in words: %s", lines)
	}
	for reason := range map[MemberSettingReason]bool{MemberSettingWritten: true, MemberSettingReset: true, MemberSettingUnread: true, MemberSettingUnclear: true, MemberSettingOther: true} {
		if reason.Why("the phone") == "" {
			t.Errorf("%s has no sentence", reason)
		}
	}
}

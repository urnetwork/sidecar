//go:build !ios_extension && !sidecar_http && !js

// The support texts as the policy's builder makes them from the signed list (DESIGN-COMPUTE §28.13). A device's half is
// support_disclosure_test.go's.
package sidecar

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// The design's two fences are the forms, byte for byte, and neither names a company.
func TestSupportFormsAreTheDesigns(t *testing.T) {
	design, err := os.ReadFile("DESIGN-COMPUTE.md")
	if err != nil {
		t.Fatal(err)
	}
	forms := testSupportForms(t)
	found := 0
	for _, fence := range testDisclosureDesignFences(t, string(design), "### 28.13 ") {
		if !strings.Contains(fence, "\nCould be exposed\n") {
			continue
		}
		found += 1
		form := forms.Own
		if strings.Contains(fence, supportFormCompany) {
			form = forms.Companies
		}
		texts, _ := testDisclosureDesignParse(t, fence)
		want := texts[SupportDisclosureId]
		if len(form) != 1 || want == nil || form[0].Summary != want.summary || !slices.Equal(form[0].Exposed, want.exposed) || !slices.Equal(form[0].Private, want.private) {
			t.Errorf("a form differs from §28.13's: %+v, %+v", form, want)
		}
	}
	if found != 2 {
		t.Fatalf("§28.13 holds %d forms, want 2", found)
	}
}

// The signed list alone chooses the form, and only a list that grew, or keeps longer, asks people again.
func TestSupportDisclosureFollowsTheSignedList(t *testing.T) {
	builder, _, clock := newTestAttestBuilder(t, false, testAttestNow)
	forms := testSupportForms(t)
	first := testAttestFirstChanges()
	first.Disclosures = first.Disclosures[:1]
	var previous *ComputePolicy
	acknowledged := uint32(0)
	for _, step := range []struct {
		name      string
		companies map[string]string
		version   uint32
		asks      bool
	}{
		{name: "our own models", version: 1, asks: true},
		{name: "one company", companies: map[string]string{"First Company": "30 days"}, version: 2, asks: true},
		{name: "the same list", companies: map[string]string{"First Company": "30 days"}, version: 2},
		{name: "a second company", companies: map[string]string{"First Company": "30 days", "Second Company": "7 days"}, version: 3, asks: true},
		{name: "kept longer", companies: map[string]string{"First Company": "31 days", "Second Company": "7 days"}, version: 4, asks: true},
		{name: "kept shorter", companies: map[string]string{"First Company": "10 days", "Second Company": "7 days"}, version: 4},
		{name: "one left", companies: map[string]string{"Second Company": "7 days"}, version: 4},
		{name: "our own models again", version: 4},
	} {
		changes := first
		if previous != nil {
			changes = &ComputePolicyChangeSet{}
		}
		changes.Support, changes.SupportForms = testSupportLineOf(t, step.companies), forms
		built, err := builder.Build(&ComputePolicyBuildArgs{Previous: previous, Changes: changes})
		if err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		previous = built.Policy
		clock.Set(clock.Now().Add(1e9))
		shown, err := newTestDisclosureRegistry(t, &testDisclosureSource{policy: built.Policy}).Disclosure(SupportDisclosureId)
		if err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if shown.Version() != step.version || shown.Entry.GraceDays != 0 || !shown.Asks {
			t.Fatalf("%s: version %d, grace %d", step.name, shown.Version(), shown.Entry.GraceDays)
		}
		state := SupportDisclosureState{Current: shown.Version(), Acknowledged: acknowledged}
		if (state.approvedVersion() == 0) != step.asks {
			t.Fatalf("%s: asks again %v", step.name, !step.asks)
		}
		acknowledged = state.Current

		text := shown.Text("en")
		all := strings.Join(slices.Concat([]string{text.Summary}, text.Exposed, text.Private), "\n")
		if own := strings.Contains(all, "No other company reads it for us."); own != (len(step.companies) == 0) {
			t.Fatalf("%s: the own form %v", step.name, own)
		}
		for _, name := range []string{"First Company", "Second Company"} {
			retention, listed := step.companies[name]
			if strings.Contains(all, name) != listed || listed && !strings.Contains(all, name+" keeps it for up to "+retention) {
				t.Fatalf("%s: %s in the text of %s", step.name, name, all)
			}
		}
	}
}

// The builder signs no text that the list contradicts, however it came into the change set.
func TestSupportDisclosureHeldToTheList(t *testing.T) {
	builder, _, _ := newTestAttestBuilder(t, false, testAttestNow)
	forms := testSupportForms(t)
	build := func(previous *ComputePolicy, changes *ComputePolicyChangeSet) error {
		_, err := builder.Build(&ComputePolicyBuildArgs{Previous: previous, Changes: changes})
		return err
	}
	first := testAttestFirstChanges()
	first.Disclosures = first.Disclosures[:1]
	first.Support, first.SupportForms = testSupportLineOf(t, map[string]string{"First Company": "30 days"}), forms
	built, err := builder.Build(&ComputePolicyBuildArgs{Changes: first})
	if err != nil {
		t.Fatal(err)
	}
	testAttestWantBuildRefused(t, "a company more without its text", build(built.Policy, &ComputePolicyChangeSet{
		Support: testSupportLineOf(t, map[string]string{"First Company": "30 days", "Second Company": "7 days"}),
	}), errComputePolicyBuildDisclosure)
	testAttestWantBuildRefused(t, "a company gone and still named", build(built.Policy, &ComputePolicyChangeSet{
		Support: testSupportLineOf(t, nil),
	}), errComputePolicyBuildDisclosure)
	testAttestWantBuildRefused(t, "a longer retention as a change of words", build(built.Policy, &ComputePolicyChangeSet{
		Support: testSupportLineOf(t, map[string]string{"First Company": "31 days"}),
		Disclosures: []*ComputePolicyDisclosureChange{{Change: ComputePolicyDisclosureWords,
			Disclosure: testAttestBuildDisclosure(SupportDisclosureId, 1, 1, 0, "First Company keeps it 31 days")}},
	}), errComputePolicyBuildDisclosure)
	unlined := testAttestFirstChanges()
	unlined.Support, unlined.Disclosures[1].Disclosure = nil, testAttestBuildDisclosure(SupportDisclosureId, 1, 0, 0, "no company")
	alone, err := builder.Build(&ComputePolicyBuildArgs{Changes: unlined})
	if err != nil {
		t.Fatal(err)
	}
	testAttestWantBuildRefused(t, "a first company as a change of words", build(alone.Policy, &ComputePolicyChangeSet{
		Support: testSupportLineOf(t, map[string]string{"First Company": "30 days"}),
		Disclosures: []*ComputePolicyDisclosureChange{{Change: ComputePolicyDisclosureWords,
			Disclosure: testAttestBuildDisclosure(SupportDisclosureId, 1, 1, 0, "First Company keeps it 30 days")}},
	}), errComputePolicyBuildDisclosure)
	testAttestWantBuildRefused(t, "the forms and a text of its own", build(built.Policy, &ComputePolicyChangeSet{
		SupportForms: forms,
		Disclosures: []*ComputePolicyDisclosureChange{{Change: ComputePolicyDisclosureFact,
			Disclosure: testAttestBuildDisclosure(SupportDisclosureId, 2, 0, 0, "First Company keeps it 30 days")}},
	}), errComputePolicyBuildChange)
	testAttestWantBuildRefused(t, "only the own form for a company", build(built.Policy, &ComputePolicyChangeSet{
		SupportForms: &ComputePolicySupportForms{Own: forms.Own},
	}), errComputePolicyBuildDisclosure)
	testAttestWantBuildRefused(t, "an unfilled form", build(built.Policy, &ComputePolicyChangeSet{
		Support: testSupportLineOf(t, nil), SupportForms: &ComputePolicySupportForms{Own: forms.Companies},
	}), errComputePolicyBuildDisclosure)
}

//go:build !ios_extension && !sidecar_http

// What a device shows and asks of who reads support, from the signed policy alone (DESIGN-COMPUTE §28.13). ur.io shows
// it too, so these run on the page's leg; the builder's half is support_disclosure_build_test.go's.
package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The two forms as a change set carries them.
func testSupportForms(t testing.TB) *ComputePolicySupportForms {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "disclosure", "support_forms.json"))
	if err != nil {
		t.Fatal(err)
	}
	forms := &ComputePolicySupportForms{}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(forms); err != nil {
		t.Fatal(err)
	}
	return forms
}

// A support line with companies, each "name keeps days".
func testSupportLineOf(t testing.TB, companies map[string]string) json.RawMessage {
	t.Helper()
	line := &SupportPolicyLine{Host: "feedback.test.example", Subprocessors: []*SupportSubprocessor{}}
	for name, retention := range companies {
		line.Subprocessors = append(line.Subprocessors, &SupportSubprocessor{Name: name, Purpose: "synthetic triage", Retention: retention, Hosts: []string{"model.test.example"}})
	}
	slices.SortFunc(line.Subprocessors, func(a, b *SupportSubprocessor) int { return strings.Compare(a.Name, b.Name) })
	raw, err := json.Marshal(line)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A device shows support's text only beside the list it fits, and never an unfilled form.
func TestSupportDisclosureShownOnlyWithItsList(t *testing.T) {
	forms := testSupportForms(t)
	filled, err := forms.texts(&SupportPolicyLine{Host: "feedback.test.example", Subprocessors: []*SupportSubprocessor{
		{Name: "First Company", Purpose: "synthetic triage", Retention: "30 days", Hosts: []string{"model.test.example"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	company := testSupportLineOf(t, map[string]string{"First Company": "30 days"})
	for _, c := range []struct {
		name  string
		line  json.RawMessage
		texts []*ComputePolicyDisclosureText
		shown bool
	}{
		{name: "the own form with an empty list", line: testSupportLineOf(t, nil), texts: forms.Own, shown: true},
		{name: "a company named with its days", line: company, texts: filled, shown: true},
		{name: "the own form with a company", line: company, texts: forms.Own},
		{name: "other days", line: testSupportLineOf(t, map[string]string{"First Company": "300 days"}), texts: filled},
		{name: "another company", line: testSupportLineOf(t, map[string]string{"Second Company": "30 days"}), texts: filled},
		{name: "an unfilled form with a company", line: company, texts: forms.Companies},
		{name: "an unfilled form with an empty list", line: testSupportLineOf(t, nil), texts: forms.Companies},
		{name: "a line that does not read", line: json.RawMessage(`{"host":"feedback.test.example","other":1}`), texts: forms.Own},
		{name: "an unfilled form and no line", texts: forms.Companies},
	} {
		policy := testDisclosurePolicy(t)
		policy.Support = c.line
		policy.Disclosures = []*ComputePolicyDisclosure{{Id: SupportDisclosureId, Version: 1, Locales: c.texts}}
		_, err := newTestDisclosureRegistry(t, &testDisclosureSource{policy: policy}).Disclosure(SupportDisclosureId)
		if c.shown && err != nil || !c.shown && !errors.Is(err, ErrComputeDisclosureRefused) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// a translation that leaves a company out shows English, whole
	german := &ComputePolicyDisclosureText{Locale: "de", Summary: "Kurz", Exposed: []string{"Ohne Firma."}, Private: []string{}}
	policy := testDisclosurePolicy(t)
	policy.Support = company
	policy.Disclosures = []*ComputePolicyDisclosure{{Id: SupportDisclosureId, Version: 1, Locales: append(slices.Clone(filled), german)}}
	shown, err := newTestDisclosureRegistry(t, &testDisclosureSource{policy: policy}).Disclosure(SupportDisclosureId)
	if err != nil || shown.Text("de").Locale != "en" {
		t.Fatalf("a translation without the company: %+v, %v", shown, err)
	}
}

// A device asks again when the version it shows is higher than the one the person read, and never for other words alone.
func TestSupportDisclosureAsksAgainOnlyForAHigherVersion(t *testing.T) {
	forms := testSupportForms(t)
	company := testSupportLineOf(t, map[string]string{"First Company": "30 days"})
	line, err := ParseSupportPolicyLine(company)
	if err != nil {
		t.Fatal(err)
	}
	filled, err := forms.texts(line)
	if err != nil {
		t.Fatal(err)
	}
	acknowledged := uint32(0)
	for _, step := range []struct {
		name     string
		line     json.RawMessage
		texts    []*ComputePolicyDisclosureText
		version  uint32
		revision uint32
		asks     bool
	}{
		{name: "never asked", line: testSupportLineOf(t, nil), texts: forms.Own, version: 1, asks: true},
		{name: "nothing changed", line: testSupportLineOf(t, nil), texts: forms.Own, version: 1},
		{name: "a company more", line: company, texts: filled, version: 2, asks: true},
		{name: "the company gone", line: testSupportLineOf(t, nil), texts: forms.Own, version: 2, revision: 1},
	} {
		policy := testDisclosurePolicy(t)
		policy.Support = step.line
		policy.Disclosures = []*ComputePolicyDisclosure{{Id: SupportDisclosureId, Version: step.version, Revision: step.revision, Locales: step.texts}}
		shown, err := newTestDisclosureRegistry(t, &testDisclosureSource{policy: policy}).Disclosure(SupportDisclosureId)
		if err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		state := SupportDisclosureState{Current: shown.Version(), Acknowledged: acknowledged}
		if (state.approvedVersion() == 0) != step.asks {
			t.Fatalf("%s: asks again %v", step.name, !step.asks)
		}
		acknowledged = state.Current
	}
}

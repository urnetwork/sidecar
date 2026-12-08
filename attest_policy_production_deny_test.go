//go:build !ios_extension && !sidecar_http && !js

// The production policy check on neutral synthetic text, without signing or publishing a policy.

package sidecar

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// Checks a classified refusal without logging an error that might carry the test identifier.
func testAttestWantProductionDeny(t *testing.T, scenario string, err error, reason error, identifier string) {
	t.Helper()
	if !errors.Is(err, ErrComputePolicyBuildRefused) || !errors.Is(err, reason) {
		t.Errorf("%s: expected a classified policy refusal", scenario)
	}
	if err != nil && strings.Contains(strings.ToLower(err.Error()), strings.ToLower(identifier)) {
		t.Errorf("%s: policy refusal reflected an identifier", scenario)
	}
}

// A configured production builder rejects protected text in a valid translation. Existing builders and staging
// still check the documented policy and lifetime without applying the production list.
func TestPolicyBuilderProductionDenySignableScope(t *testing.T) {
	const identifier = "FixtureOnlyAlias"
	clock := newTestAttestClock(testAttestNow)
	production := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{
		Clock:                     clock,
		ProductionDenyIdentifiers: []string{identifier},
	})
	legacy := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{Clock: clock})
	staging := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{
		Clock:                     clock,
		Staging:                   true,
		ProductionDenyIdentifiers: []string{identifier},
	})
	clean := testAttestBuildFirst(t, legacy)
	if _, err := production.CheckSignable(clean.Document); err != nil {
		t.Fatal("a production policy without a match was refused")
	}

	changes := testAttestFirstChanges()
	disclosure := changes.Disclosures[0].Disclosure
	disclosure.Locales = append(disclosure.Locales, &ComputePolicyDisclosureText{
		Locale:  "es",
		Summary: "Synthetic translated text " + strings.ToUpper(identifier),
		Exposed: []string{"Synthetic exposed text."},
		Private: []string{"Synthetic private text."},
	})
	withMatch, err := legacy.Build(&ComputePolicyBuildArgs{
		Changes:  changes,
		NotAfter: testAttestNow.Add(time.Hour),
	})
	if err != nil {
		t.Fatal("the synthetic policy did not build")
	}
	policy, err := production.CheckSignable(withMatch.Document)
	if policy != nil {
		t.Error("the production builder returned a policy after refusing its text")
	}
	testAttestWantProductionDeny(t, "translation", err, errComputePolicyProductionDenyText, identifier)
	if _, err := staging.CheckSignable(withMatch.Document); err != nil {
		t.Error("the staging builder did not accept the same text")
	}
	if _, err := legacy.CheckSignable(withMatch.Document); err != nil {
		t.Error("the builder without a list did not accept the same text")
	}
}

// Escapes, nested member names and duplicate occurrences are checked before the typed parser.
func TestPolicyBuilderProductionDenyChecksDecodedStrings(t *testing.T) {
	const identifier = "FixtureOnlyAlias"
	builder := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{
		ProductionDenyIdentifiers: []string{identifier},
	})
	cases := []struct {
		name     string
		document string
	}{
		{name: "provider id", document: `{"providers":[{"id":"FIXTUREONLYALIAS"}]}`},
		{name: "escaped text", document: `{"support":{"note":"before \u0046ixtureOnlyAlias after"}}`},
		{name: "escaped raw member name", document: `{"services":{"nested":{"\u0046ixtureOnlyAlias":"clean"}}}`},
		{name: "duplicate value before clean value", document: `{"support":{"note":"FixtureOnlyAlias","note":"clean"}}`},
	}
	for _, test := range cases {
		_, err := builder.CheckSignable([]byte(test.document))
		testAttestWantProductionDeny(t, test.name, err, errComputePolicyProductionDenyText, identifier)
	}
}

// An invalid document still produces a generic format refusal, including when a token after it contains a match.
func TestPolicyBuilderProductionDenyRefusesMalformedDocuments(t *testing.T) {
	const identifier = "FixtureOnlyAlias"
	settings := DefaultComputePolicyBuildSettings()
	settings.Attest.PolicyMaxByteCount = 128
	builder := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{
		Settings:                  settings,
		ProductionDenyIdentifiers: []string{identifier},
	})
	cases := []struct {
		name     string
		document string
	}{
		{name: "unterminated document", document: `{"support":{"note":"FixtureOnlyAlias"}`},
		{name: "trailing document", document: `{"version":1}{"note":"FixtureOnlyAlias"}`},
		{name: "oversize document", document: `{"support":{"note":"` + strings.Repeat("x", 128) + identifier + `"}}`},
		{name: "duplicate clean fields", document: `{"version":1,"version":2}`},
	}
	for _, test := range cases {
		_, err := builder.CheckSignable([]byte(test.document))
		testAttestWantProductionDeny(t, test.name, err, errComputePolicyBuildFormat, identifier)
	}
}

// The builder owns its list, and an explicitly invalid configuration cannot make production text signable.
func TestPolicyBuilderProductionDenyCopiesAndValidatesList(t *testing.T) {
	const identifier = "FixtureOnlyAlias"
	input := []string{identifier}
	builder := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{ProductionDenyIdentifiers: input})
	input[0] = "other"
	err := builder.CheckProductionPolicyText([]byte(`{"support":{"note":"FixtureOnlyAlias"}}`))
	testAttestWantProductionDeny(t, "caller changed its list", err, errComputePolicyProductionDenyText, identifier)

	cases := []struct {
		name  string
		input []string
	}{
		{name: "explicit empty list", input: []string{}},
		{name: "blank entry", input: []string{" "}},
		{name: "untrimmed entry", input: []string{identifier + " "}},
		{name: "duplicate normalized entries", input: []string{identifier, strings.ToLower(identifier)}},
	}
	for _, test := range cases {
		builder := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{ProductionDenyIdentifiers: test.input})
		err := builder.CheckProductionPolicyText([]byte(`{"version":1}`))
		testAttestWantProductionDeny(t, test.name, err, errComputePolicyProductionDenyConfig, identifier)
	}
}

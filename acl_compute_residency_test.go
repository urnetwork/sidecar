package sidecar

import (
	"testing"

	"golang.org/x/text/language"
	"google.golang.org/protobuf/proto"
)

// QD-2126. Only residence leaves the device. The owner exceptions stay
// local. The two orderings have just one signed projection.
func TestComputeBlockResidency(t *testing.T) {
	const expected = `{"allow":["EU/EEA","US"]}`
	policy := `{"compute":{"residency":{"allow":["US","EU/EEA"]},"anonymous_private":true,"anonymous_eu":true}}`
	block := testComputeBlockParsed(t, policy)
	if block.AnonymousPrivate == nil || !*block.AnonymousPrivate || block.AnonymousEu == nil || !*block.AnonymousEu {
		t.Fatal("device-only switches lost")
	}
	rows, err := CompileAcl(testComputeBlockInput(newTestComputeBlockWorld(t, policy)))
	if err != nil {
		t.Fatal(err)
	}
	other, err := CompileAcl(testComputeBlockInput(newTestComputeBlockWorld(t, `{"compute":{"residency":`+expected+`}}`)))
	if err != nil || !proto.Equal(rows.GetComputeRows(), other.GetComputeRows()) || rows.GetComputeRows().GetResidency() != expected {
		t.Fatalf("residency row %v %v", rows.GetComputeRows(), err)
	}
	if _, err := ParseComputeResidencyProjection(`{"allow":["US","EU/EEA"]}`); err == nil {
		t.Fatal("accepted a noncanonical signed row")
	}
	for _, invalid := range []string{`null`, `"EU"`, `{}`, `"world"`, `{"allow":[]}`, `{"allow":["DE"],"allow":["US"]}`, `{"allow":["DE"],"deny":["AT"]}`, `{"allow":["DE","DE"]}`, `{"deny":["ZZ"]}`, `{"allow":["eu/eea"]}`} {
		if _, err := ParseAclPolicy([]byte(`{"compute":{"residency":` + invalid + `}}`)); err == nil {
			t.Fatalf("accepted %s", invalid)
		}
	}
}

// The codes a restriction may name are the ones x/text calls countries, no more and no fewer, in capitals alone.
func TestComputeResidencyCountries(t *testing.T) {
	count := 0
	for first := 'A'; first <= 'Z'; first += 1 {
		for second := 'A'; second <= 'Z'; second += 1 {
			text := string(first) + string(second)
			parsed, err := language.ParseRegion(text)
			want := err == nil && parsed.IsCountry() && parsed.String() == text
			if computeResidencyCountry(text) != want {
				t.Errorf("%s is a country here: %v, and to x/text: %v", text, !want, want)
			}
			if want {
				count += 1
			}
		}
	}
	if count < 249 || 2*count != len(computeResidencyCountries) {
		t.Errorf("%d countries, listed in %d letters", count, len(computeResidencyCountries))
	}
	for _, text := range []string{"", "D", "de", "De", "DEU", "ED EU", "276"} {
		if computeResidencyCountry(text) {
			t.Errorf("%q is a country", text)
		}
	}
}

package sidecar

import (
	"fmt"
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

// Whether text is a country as golang.org/x/text/language says it, which decided this until the codes got a table of
// their own.
func testComputeResidencyLibraryCountry(text string) bool {
	if len(text) != 2 {
		return false
	}
	parsed, err := language.ParseRegion(text)
	return err == nil && parsed.IsCountry() && parsed.String() == text
}

// §16.4. The table takes and refuses what the language package did: every text of two bytes, and codes made longer or
// shorter.
func TestComputeResidencyCountriesAreTheLibrarys(t *testing.T) {
	countryCount := 0
	for number := range 1 << 16 {
		text := string([]byte{byte(number >> 8), byte(number)})
		country := testComputeResidencyLibraryCountry(text)
		if computeResidencyCountry(text) != country {
			t.Errorf("%q: the table says %v, the library %v", text, !country, country)
		}
		if country {
			countryCount += 1
		}
	}
	if countryCount != 285 {
		t.Errorf("the library has %d countries, not the 285 the table was made from", countryCount)
	}
	for _, text := range []string{"", "D", "DEU", "276", "DE ", " DE", "DE\x00", "DE-BY", "EU/EEA", "\uff24\uff25"} {
		if computeResidencyCountry(text) || testComputeResidencyLibraryCountry(text) {
			t.Errorf("%q is a country", text)
		}
	}
}

// Every two capital letters, in a signed rule and as a custodian's country: a country is read and compared as written,
// anything else refuses the rule and satisfies none.
func TestComputeResidencyRulesOverEveryCode(t *testing.T) {
	for number := range 26 * 26 {
		text := string([]byte{byte('A' + number/26), byte('A' + number%26)})
		country := testComputeResidencyLibraryCountry(text)
		for _, rule := range []string{"allow", "deny"} {
			value := fmt.Sprintf(`{"%s":["%s"]}`, rule, text)
			residency, err := ParseComputeResidencyProjection(value)
			if (err == nil) != country {
				t.Errorf("%s: %v", value, err)
				continue
			}
			if country && residency.AllowsCustodian(text, false) != (rule == "allow") {
				t.Errorf("%s does not hold for a custodian in %s", value, text)
			}
		}
		// a rule of another country, which a text that is no country cannot satisfy either
		if text != "DE" && ComputeResidency(`{"deny":["DE"]}`).AllowsCustodian(text, false) != country {
			t.Errorf("a rule against DE takes a custodian in %s: %v", text, !country)
		}
	}
}

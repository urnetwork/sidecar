package sidecar

import (
	"fmt"
	"slices"
	"testing"

	"golang.org/x/text/language"
	"google.golang.org/protobuf/proto"
)

// DESIGN-UI T62. The places an app offers are the 249 countries of ISO 3166-1
// and Kosovo, each once and in order, and a rule accepts every one.
func TestComputeResidencyCountries(t *testing.T) {
	countries := ComputeResidencyCountries()
	offered := map[string]bool{}
	for i, country := range countries {
		if 0 < i && country <= countries[i-1] {
			t.Fatalf("%s stands after %s", country, countries[i-1])
		}
		if _, err := ParseComputeResidencyProjection(`{"allow":["` + country + `"]}`); err != nil {
			t.Fatalf("no rule can name %s", country)
		}
		offered[country] = true
	}
	if len(countries) != 250 {
		t.Fatalf("%d countries: %v", len(countries), countries)
	}
	for _, country := range []string{"DE", "GB", "NZ", "US", "XK"} {
		if !offered[country] {
			t.Fatalf("%s is missing", country)
		}
	}
	for _, code := range []string{"AN", "EU", "EZ", "IC", "SU", "UK", "UN", "YU", "ZZ"} {
		if offered[code] {
			t.Fatalf("%s is no country of today", code)
		}
	}
}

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

// Every two capital letters, in a signed rule and as a custodian's country: a country is read, a deny of it refuses a
// custodian there and an allow takes one, unless the code was split; anything else refuses the rule and satisfies none.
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
			split := len(computeResidencyCurrent(text)) != 1
			if country && residency.AllowsCustodian(text, false) != (rule == "allow" && !split) {
				t.Errorf("%s does not hold for a custodian in %s", value, text)
			}
		}
		// a rule on a country no old code stands for, which a text that is no country cannot satisfy either
		if text != "US" && ComputeResidency(`{"deny":["US"]}`).AllowsCustodian(text, false) != country {
			t.Errorf("a rule against US takes a custodian in %s: %v", text, !country)
		}
	}
}

// §16.4. A rule and a custodian's country are compared in the codes of today, whichever of them has the old one. A split
// code denies every country it became and allows none, and a custodian recorded under one may be in any of them. The
// signed value stays as it was written.
func TestComputeResidencyComparesTodaysCodes(t *testing.T) {
	for _, c := range []struct {
		value   string
		country string
		allowed bool
	}{
		// replaced by one code
		{value: `{"deny":["GB"]}`, country: "UK"},
		{value: `{"deny":["UK"]}`, country: "GB"},
		{value: `{"allow":["GB"]}`, country: "UK", allowed: true},
		{value: `{"allow":["UK"]}`, country: "GB", allowed: true},
		{value: `{"deny":["UK"]}`, country: "IE", allowed: true},
		{value: `{"allow":["UK"]}`, country: "IE"},
		{value: `{"deny":["DE"]}`, country: "DD"},
		{value: `{"deny":["DD"]}`, country: "DE"},
		{value: `{"allow":["DE"]}`, country: "DD", allowed: true},
		{value: `{"allow":["DD"]}`, country: "DE", allowed: true},
		// split into several
		{value: `{"deny":["SU"]}`, country: "RU"},
		{value: `{"deny":["SU"]}`, country: "LV"},
		{value: `{"deny":["SU"]}`, country: "SU"},
		{value: `{"deny":["SU"]}`, country: "FI", allowed: true},
		{value: `{"allow":["SU"]}`, country: "RU"},
		{value: `{"allow":["SU"]}`, country: "LV"},
		{value: `{"allow":["SU"]}`, country: "SU"},
		{value: `{"allow":["RU","SU"]}`, country: "RU", allowed: true},
		{value: `{"deny":["RU"]}`, country: "SU"},
		{value: `{"deny":["FI"]}`, country: "SU", allowed: true},
		{value: `{"allow":["RU"]}`, country: "SU"},
		// two split codes that share a country, and one that stood for two federations
		{value: `{"deny":["YU"]}`, country: "CS"},
		{value: `{"deny":["YU"]}`, country: "HR"},
		{value: `{"deny":["CS"]}`, country: "RS"},
		{value: `{"deny":["CS"]}`, country: "SK"},
		{value: `{"deny":["CS"]}`, country: "HR", allowed: true},
		{value: `{"deny":["AN"]}`, country: "CW"},
		{value: `{"deny":["AN"]}`, country: "AW"},
		{value: `{"deny":["AN"]}`, country: "NL", allowed: true},
		// evidence of the bloc and of any custodian counts as before
		{value: `{"allow":["EU/EEA"]}`, country: "DD"},
		{value: `"custodian"`, country: "SU", allowed: true},
	} {
		residency, err := ParseComputeResidencyProjection(c.value)
		if err != nil || string(residency) != c.value {
			t.Errorf("%s is read as %s: %v", c.value, residency, err)
			continue
		}
		if residency.AllowsCustodian(c.country, false) != c.allowed {
			t.Errorf("%s takes a custodian in %s: %v", c.value, c.country, !c.allowed)
		}
	}
}

// The codes of today for all 285: the one the language package gives where one code replaced another, several for the
// seven that ISO 3166-3 has as split, and itself for any other. What a code stands for is a code of today in turn.
func TestComputeResidencyCurrentCodes(t *testing.T) {
	splitCount := 0
	for number := range 26 * 26 {
		text := string([]byte{byte('A' + number/26), byte('A' + number%26)})
		if !computeResidencyCountry(text) {
			continue
		}
		current := computeResidencyCurrent(text)
		canonical := language.MustParseRegion(text).Canonicalize().String()
		switch {
		case len(current) == 1:
			if current[0] != canonical {
				t.Errorf("%s stands for %s, not the library's %s", text, current[0], canonical)
			}
		case canonical != text || slices.Contains(current, text):
			t.Errorf("%s was split into %v, and the library has %s", text, current, canonical)
		default:
			splitCount += 1
		}
		for _, code := range current {
			if !computeResidencyCountry(code) || !slices.Equal(computeResidencyCurrent(code), []string{code}) {
				t.Errorf("%s stands for %s, which is no code of today", text, code)
			}
		}
	}
	if splitCount != 7 {
		t.Errorf("%d codes were split, not 7", splitCount)
	}
}

// A rule on any code, asked about some countries, one of them recorded under an old code: where neither code is an old
// one the answer is that of the codes as written, and no rule both allows and denies a place.
func TestComputeResidencyRulesOfOneAnswer(t *testing.T) {
	for number := range 26 * 26 {
		place := string([]byte{byte('A' + number/26), byte('A' + number%26)})
		if !computeResidencyCountry(place) {
			continue
		}
		for _, country := range []string{"DE", "DD", "GB", "UK", "RU", "SU", "RS", "XK", "US", "IC"} {
			allowed := ComputeResidency(`{"allow":["`+place+`"]}`).AllowsCustodian(country, false)
			denied := !ComputeResidency(`{"deny":["`+place+`"]}`).AllowsCustodian(country, false)
			if allowed && !denied {
				t.Errorf("an allow and a deny of %s both take a custodian in %s", place, country)
			}
			old := !slices.Equal(computeResidencyCurrent(place), []string{place}) || !slices.Equal(computeResidencyCurrent(country), []string{country})
			if !old && (allowed != (place == country) || denied != allowed) {
				t.Errorf("a rule on %s, a custodian in %s: allowed %v, denied %v", place, country, allowed, denied)
			}
		}
	}
}

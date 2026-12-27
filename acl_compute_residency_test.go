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
	for _, text := range []string{"", "D", "de", "De", "DEU", "ED EU", "276", "DE ", " DE", "DE\x00", "DE-BY", "EU/EEA", "\uff24\uff25"} {
		if computeResidencyCountry(text) || testComputeResidencyLibraryCountry(text) {
			t.Errorf("%q is a country", text)
		}
	}
}

// Every two capital letters, in a signed rule and as a custodian's country: a country is read, a deny of it refuses a
// custodian there and an allow takes one, unless the code is not one country's today; anything else refuses the rule and
// satisfies none.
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
			allowed := rule == "allow" && len(computeResidencyCurrent(text)) == 1
			if country && residency.AllowsCustodian(text, false) != allowed {
				t.Errorf("%s does not hold for a custodian in %s", value, text)
			}
		}
		// a rule on a country no old code stands for, which a text that is no country cannot satisfy either
		allowed := country && text != "EZ" && text != "UN"
		if text != "US" && ComputeResidency(`{"deny":["US"]}`).AllowsCustodian(text, false) != allowed {
			t.Errorf("a rule against US takes a custodian in %s: %v", text, !allowed)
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
// seven that ISO 3166-3 has as split, none for the two that name no country, and itself for any other. What a code
// stands for is a code of today in turn.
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
		case text == "EZ" || text == "UN":
			if len(current) != 0 {
				t.Errorf("%s stands for %v", text, current)
			}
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

// A rule on any code, asked about some countries, some of them recorded under an old code or as a part of one: where
// both codes are countries of today the answer is that of the codes as written, and no custodian passes both an allow
// and a deny of one place.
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
			plain := slices.Equal(computeResidencyWhole(place), []string{place}) && slices.Equal(computeResidencyWhole(country), []string{country})
			if plain && (allowed != (place == country) || denied != allowed) {
				t.Errorf("a rule on %s, a custodian in %s: allowed %v, denied %v", place, country, allowed, denied)
			}
		}
	}
}

// §16.4. A deny reads a part of a country and the country as one place, whichever of the two it names. An allow takes
// the codes as they are written: Spain is not the Canary Islands, nor they all of Spain.
func TestComputeResidencyPartsOfACountry(t *testing.T) {
	for _, c := range []struct {
		part  string
		whole string
	}{
		{part: "AC", whole: "SH"}, {part: "CP", whole: "FR"}, {part: "CQ", whole: "GG"}, {part: "DG", whole: "IO"},
		{part: "EA", whole: "ES"}, {part: "IC", whole: "ES"}, {part: "TA", whole: "SH"},
	} {
		for _, pair := range [][2]string{{c.part, c.whole}, {c.whole, c.part}} {
			for _, rule := range []string{"allow", "deny"} {
				if ComputeResidency(`{"`+rule+`":["`+pair[0]+`"]}`).AllowsCustodian(pair[1], false) {
					t.Errorf("%s %s takes a custodian in %s", rule, pair[0], pair[1])
				}
			}
			if !ComputeResidency(`{"allow":["`+pair[0]+`"]}`).AllowsCustodian(pair[0], false) {
				t.Errorf("an allow of %s refuses a custodian there", pair[0])
			}
			if !ComputeResidency(`{"deny":["US"]}`).AllowsCustodian(pair[0], false) {
				t.Errorf("a deny of US refuses a custodian in %s", pair[0])
			}
		}
	}
}

// §16.4. EZ and UN name no country, so a custodian recorded under one is refused by a deny and an allow alike, of any
// place and whatever the evidence says of the bloc.
func TestComputeResidencyCustodianOfNoCountry(t *testing.T) {
	for _, country := range []string{"EZ", "UN"} {
		for _, value := range []string{
			`{"allow":["` + country + `"]}`, `{"deny":["` + country + `"]}`, `{"allow":["DE"]}`, `{"deny":["DE"]}`,
			`{"allow":["EU/EEA"]}`, `{"deny":["EU/EEA"]}`,
		} {
			for _, eea := range []bool{false, true} {
				if ComputeResidency(value).AllowsCustodian(country, eea) {
					t.Errorf("%s takes a custodian in %s, eea %v", value, country, eea)
				}
			}
		}
	}
}

// §16.4. A deny of EU/EEA refuses a custodian that may be in a member's territory, with evidence of the bloc or without.
// An allow of it needs the evidence.
func TestComputeResidencyDenyOfTheBloc(t *testing.T) {
	for _, c := range []struct {
		country string
		refused bool
	}{
		// split: a successor of each of the first three is a member
		{country: "SU", refused: true}, {country: "YU", refused: true}, {country: "CS", refused: true},
		{country: "AN"}, {country: "FQ"}, {country: "NT"}, {country: "PC"},
		// parts of a country
		{country: "IC", refused: true}, {country: "EA", refused: true}, {country: "CP", refused: true},
		{country: "AC"}, {country: "CQ"}, {country: "DG"}, {country: "TA"},
		// replaced, and as they are
		{country: "DD", refused: true}, {country: "FX", refused: true}, {country: "UK"}, {country: "ZR"},
		{country: "DE", refused: true}, {country: "NO", refused: true}, {country: "RE", refused: true},
		{country: "GB"}, {country: "CH"}, {country: "US"},
	} {
		deny := ComputeResidency(`{"deny":["EU/EEA"]}`)
		if deny.AllowsCustodian(c.country, false) == c.refused {
			t.Errorf("a deny of EU/EEA takes a custodian in %s without evidence of the bloc: %v", c.country, c.refused)
		}
		if deny.AllowsCustodian(c.country, true) {
			t.Errorf("a deny of EU/EEA takes a custodian in %s with evidence of the bloc", c.country)
		}
		allow := ComputeResidency(`{"allow":["EU/EEA"]}`)
		if allow.AllowsCustodian(c.country, false) || !allow.AllowsCustodian(c.country, true) {
			t.Errorf("an allow of EU/EEA does not go by the evidence for a custodian in %s", c.country)
		}
	}
}

// The members are the language package's list of the EU without GB, the three other states of the EEA, and the seven
// territories.
func TestComputeResidencyMembers(t *testing.T) {
	union := language.MustParseRegion("EU")
	others := []string{"IS", "LI", "NO", "AX", "GF", "GP", "MF", "MQ", "RE", "YT"}
	memberCount := 0
	for number := range 26 * 26 {
		text := string([]byte{byte('A' + number/26), byte('A' + number%26)})
		if !computeResidencyCountry(text) {
			continue
		}
		region := language.MustParseRegion(text)
		member := text != "GB" && region != union && region.Canonicalize() == region && union.Contains(region) || slices.Contains(others, text)
		if computeResidencyMember(text) != member {
			t.Errorf("%s is a member: %v", text, !member)
		}
		if member {
			memberCount += 1
		}
	}
	if memberCount != 37 {
		t.Errorf("%d members, not 37", memberCount)
	}
}

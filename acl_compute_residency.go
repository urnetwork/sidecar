// The signed residency restriction (§16.4). Its wire value is canonical
// JSON on the projection only. A device also applies the person's choice.
// Region names supplied by a seller are never inputs to the check.
package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
)

// Empty means anywhere. Nonempty values require evidence of a custodian
// and a place, including a deny list with no match.
type ComputeResidency string

// Fail closed on an unknown country, unsupported rule or ambiguous list.
var ErrComputeResidency = errors.New("a valid compute residency is required")

// A country is one of the 285 two-letter codes below, in capitals. EU/EEA
// is the one bloc named by the current policy. Neither is a provider's
// free-form region.
//
// The codes are those golang.org/x/text/language v0.44.0 (CLDR 32) calls
// countries. They stand here because that package put its language tables
// into the iOS extension, and a signed rule must not change its meaning
// with a library.
func computeResidencyCountry(text string) bool {
	switch text {
	// assigned by ISO 3166-1
	case "AD", "AE", "AF", "AG", "AI", "AL", "AM", "AO", "AQ", "AR", "AS", "AT", "AU",
		"AW", "AX", "AZ", "BA", "BB", "BD", "BE", "BF", "BG", "BH", "BI", "BJ", "BL",
		"BM", "BN", "BO", "BQ", "BR", "BS", "BT", "BV", "BW", "BY", "BZ", "CA", "CC",
		"CD", "CF", "CG", "CH", "CI", "CK", "CL", "CM", "CN", "CO", "CR", "CU", "CV",
		"CW", "CX", "CY", "CZ", "DE", "DJ", "DK", "DM", "DO", "DZ", "EC", "EE", "EG",
		"EH", "ER", "ES", "ET", "FI", "FJ", "FK", "FM", "FO", "FR", "GA", "GB", "GD",
		"GE", "GF", "GG", "GH", "GI", "GL", "GM", "GN", "GP", "GQ", "GR", "GS", "GT",
		"GU", "GW", "GY", "HK", "HM", "HN", "HR", "HT", "HU", "ID", "IE", "IL", "IM",
		"IN", "IO", "IQ", "IR", "IS", "IT", "JE", "JM", "JO", "JP", "KE", "KG", "KH",
		"KI", "KM", "KN", "KP", "KR", "KW", "KY", "KZ", "LA", "LB", "LC", "LI", "LK",
		"LR", "LS", "LT", "LU", "LV", "LY", "MA", "MC", "MD", "ME", "MF", "MG", "MH",
		"MK", "ML", "MM", "MN", "MO", "MP", "MQ", "MR", "MS", "MT", "MU", "MV", "MW",
		"MX", "MY", "MZ", "NA", "NC", "NE", "NF", "NG", "NI", "NL", "NO", "NP", "NR",
		"NU", "NZ", "OM", "PA", "PE", "PF", "PG", "PH", "PK", "PL", "PM", "PN", "PR",
		"PS", "PT", "PW", "PY", "QA", "RE", "RO", "RS", "RU", "RW", "SA", "SB", "SC",
		"SD", "SE", "SG", "SH", "SI", "SJ", "SK", "SL", "SM", "SN", "SO", "SR", "SS",
		"ST", "SV", "SX", "SY", "SZ", "TC", "TD", "TF", "TG", "TH", "TJ", "TK", "TL",
		"TM", "TN", "TO", "TR", "TT", "TV", "TW", "TZ", "UA", "UG", "UM", "US", "UY",
		"UZ", "VA", "VC", "VE", "VG", "VI", "VN", "VU", "WF", "WS", "YE", "YT", "ZA",
		"ZM", "ZW":
		return true
	// reserved or retired there, or user-assigned as XK is. A rule is asked
	// in the codes of today (computeResidencyCurrent).
	case "AC", "AN", "BU", "CP", "CQ", "CS", "CT", "DD", "DG", "DY", "EA", "EZ", "FQ",
		"FX", "HV", "IC", "JT", "MI", "NH", "NQ", "NT", "PC", "PU", "PZ", "RH", "SU",
		"TA", "TP", "UK", "UN", "VD", "WK", "XK", "YD", "YU", "ZR":
		return true
	}
	return false
}

// The codes of today a country's code stands for: itself, the one that
// replaced it, or each country its territory came to where it was split
// (ISO 3166-3). CS was Czechoslovakia, then Serbia and Montenegro.
func computeResidencyCurrent(country string) []string {
	switch country {
	case "BU":
		return []string{"MM"}
	case "CT":
		return []string{"KI"}
	case "DD":
		return []string{"DE"}
	case "DY":
		return []string{"BJ"}
	case "FX":
		return []string{"FR"}
	case "HV":
		return []string{"BF"}
	case "JT", "MI", "PU", "WK":
		return []string{"UM"}
	case "NH":
		return []string{"VU"}
	case "NQ":
		return []string{"AQ"}
	case "PZ":
		return []string{"PA"}
	case "RH":
		return []string{"ZW"}
	case "TP":
		return []string{"TL"}
	case "UK":
		return []string{"GB"}
	case "VD":
		return []string{"VN"}
	case "YD":
		return []string{"YE"}
	case "ZR":
		return []string{"CD"}
	case "AN":
		return []string{"AW", "BQ", "CW", "SX"}
	case "CS":
		return []string{"CZ", "ME", "RS", "SK", "XK"}
	case "FQ":
		return []string{"AQ", "TF"}
	case "NT":
		return []string{"IQ", "SA"}
	case "PC":
		return []string{"FM", "MH", "MP", "PW"}
	case "SU":
		return []string{"AM", "AZ", "BY", "EE", "GE", "KG", "KZ", "LT", "LV", "MD", "RU", "TJ", "TM", "UA", "UZ"}
	case "YU":
		return []string{"BA", "HR", "ME", "MK", "RS", "SI", "XK"}
	}
	return []string{country}
}

// Accept only a single nonempty list under allow or deny. A token reader
// catches duplicate keys before unmarshalling could erase one.
func readComputeResidency(raw []byte) (ComputeResidency, error) {
	if !json.Valid(raw) {
		return "", ErrComputeResidency
	}
	reader := json.NewDecoder(bytes.NewReader(raw))
	token, err := reader.Token()
	if err != nil {
		return "", ErrComputeResidency
	}
	switch token {
	case "anywhere":
		return "", nil
	case "custodian":
		return ComputeResidency(`"custodian"`), nil
	case json.Delim('{'):
	default:
		return "", ErrComputeResidency
	}
	key, err := reader.Token()
	if err != nil || key != "allow" && key != "deny" {
		return "", ErrComputeResidency
	}
	var places []string
	if reader.Decode(&places) != nil || len(places) == 0 || reader.More() {
		return "", ErrComputeResidency
	}
	slices.Sort(places)
	for i, place := range places {
		if place != "EU/EEA" && !computeResidencyCountry(place) || i > 0 && places[i-1] == place {
			return "", ErrComputeResidency
		}
	}
	text, err := json.Marshal(map[string][]string{key.(string): places})
	return ComputeResidency(text), err
}

// A projected row must already be canonical. Do not repair a projection
// after checking a signature over the original bytes.
func ParseComputeResidencyProjection(value string) (ComputeResidency, error) {
	if value == "" {
		return "", nil
	}
	parsed, err := readComputeResidency([]byte(value))
	if err != nil || string(parsed) != value {
		return "", ErrComputeResidency
	}
	return parsed, nil
}

// The countries of today, by code and in order, for an app that lets a person
// choose a rule's places. A rule accepts more codes, which are read but not
// offered: retired ones ("YU"), and ones reserved for a part of a country, a
// group or another code ("IC", "EZ", "UK"). EU/EEA is no country.
func ComputeResidencyCountries() []string {
	others := []string{
		"AC", "AN", "BU", "CP", "CQ", "CS", "CT", "DD", "DG", "DY", "EA", "EZ",
		"FQ", "FX", "HV", "IC", "JT", "MI", "NH", "NQ", "NT", "PC", "PU", "PZ",
		"RH", "SU", "TA", "TP", "UK", "UN", "VD", "WK", "YD", "YU", "ZR",
	}
	countries := []string{}
	for i := range 26 * 26 {
		code := string([]byte{'A' + byte(i/26), 'A' + byte(i%26)})
		if computeResidencyCountry(code) && !slices.Contains(others, code) {
			countries = append(countries, code)
		}
	}
	return countries
}

// Check a proved custodian's country and verified EU/EEA membership.
// A caller without current custody evidence cannot satisfy a restriction.
// Compare in the codes of today, whichever side has an old one: a deny
// holds for every country the two may share, an allow only where each
// stands for one country and it is the same. The signed value is not
// rewritten.
func (self ComputeResidency) AllowsCustodian(country string, eea bool) bool {
	if self == "" {
		return true
	}
	if !computeResidencyCountry(country) {
		return false
	}
	if self == ComputeResidency(`"custodian"`) {
		return true
	}
	if _, err := ParseComputeResidencyProjection(string(self)); err != nil {
		return false
	}
	var row map[string][]string
	if json.Unmarshal([]byte(self), &row) != nil {
		return false
	}
	current := computeResidencyCurrent(country)
	for rule, places := range row {
		matched := eea && slices.Contains(places, "EU/EEA")
		for _, place := range places {
			named := computeResidencyCurrent(place)
			if rule == "deny" {
				matched = matched || slices.ContainsFunc(named, func(code string) bool { return slices.Contains(current, code) })
			} else {
				matched = matched || len(named) == 1 && slices.Equal(named, current)
			}
		}
		return matched == (rule == "allow")
	}
	return false
}

// Keep the ACL reader on the immediately following field.
func (self *aclPolicyReader) readComputeResidency() (ComputeResidency, error) {
	var value json.RawMessage
	if self.decoder.Decode(&value) != nil {
		return "", self.refuse(aclPolicyRefusal("invalid residency"))
	}
	parsed, err := readComputeResidency(value)
	if err != nil {
		return "", self.refuse(aclPolicyRefusal("invalid residency"))
	}
	return parsed, nil
}

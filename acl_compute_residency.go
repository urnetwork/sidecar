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

// The two-letter country codes a restriction may name, one after another: those golang.org/x/text/language calls
// countries, withdrawn ones among them, since a policy signed before keeps its reading. They stand here so that the
// forwarding extension, which reads a policy too, does not link that package's tables (TestComputeResidencyCountries
// holds them to it).
const computeResidencyCountries = "" +
	"ACADAEAFAGAIALAMANAOAQARASATAUAWAXAZBABBBDBEBFBGBHBIBJBLBMBNBOBQBRBSBTBUBVBWBYBZCACCCDCFCGCHCICK" +
	"CLCMCNCOCPCQCRCSCTCUCVCWCXCYCZDDDEDGDJDKDMDODYDZEAECEEEGEHERESETEZFIFJFKFMFOFQFRFXGAGBGDGEGFGGGH" +
	"GIGLGMGNGPGQGRGSGTGUGWGYHKHMHNHRHTHUHVICIDIEILIMINIOIQIRISITJEJMJOJPJTKEKGKHKIKMKNKPKRKWKYKZLALB" +
	"LCLILKLRLSLTLULVLYMAMCMDMEMFMGMHMIMKMLMMMNMOMPMQMRMSMTMUMVMWMXMYMZNANCNENFNGNHNINLNONPNQNRNTNUNZ" +
	"OMPAPCPEPFPGPHPKPLPMPNPRPSPTPUPWPYPZQARERHRORSRURWSASBSCSDSESGSHSISJSKSLSMSNSOSRSSSTSUSVSXSYSZTA" +
	"TCTDTFTGTHTJTKTLTMTNTOTPTRTTTVTWTZUAUGUKUMUNUSUYUZVAVCVDVEVGVIVNVUWFWKWSXKYDYEYTYUZAZMZRZW"

// A country is a canonical ISO two-letter code. EU/EEA is the one bloc
// named by the current policy. Neither is a provider's free-form region.
func computeResidencyCountry(text string) bool {
	if len(text) != 2 {
		return false
	}
	for i := 0; i < len(computeResidencyCountries); i += 2 {
		if computeResidencyCountries[i:i+2] == text {
			return true
		}
	}
	return false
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

// Check a proved custodian's country and verified EU/EEA membership.
// A caller without current custody evidence cannot satisfy a restriction.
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
	for rule, places := range row {
		matched := slices.Contains(places, country) || eea && slices.Contains(places, "EU/EEA")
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

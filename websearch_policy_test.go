//go:build !ios_extension && !sidecar_http

package sidecar

// The policy's search line, decoded strictly, and the catalog's search section read into search endpoints (SRCH-M13-01,
// SRCH-M13-02).

import (
	"crypto/hpke"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A synthetic search line that names Parallel alone: a .example host, a test chain, addresses and a key drawn from
// labels.
func testWebSearchLine(t *testing.T) *WebSearchPolicyLine {
	t.Helper()
	seed := sha256.Sum256([]byte("test signer key"))
	key, err := hpke.MLKEM768X25519().DeriveKeyPair(seed[:])
	if err != nil {
		t.Fatal(err)
	}
	asset := sha256.Sum256([]byte("test usdc contract"))
	payer := sha256.Sum256([]byte("test payer"))
	line := &WebSearchPolicyLine{
		Network:      "eip155:84532",
		ChainId:      84532,
		AssetName:    "USD Coin",
		AssetVersion: "2",
		SignerKey:    key.PublicKey(),
		Engines:      []*WebSearchPolicyEngine{{Engine: WebSearchEngineParallel, Host: "parallelmpp.example", CeilingAmount: 15000}},
	}
	copy(line.Asset[:], asset[:])
	copy(line.Payer[:], payer[:])
	return line
}

// Brave's entry of a synthetic line, paid at one address of its own.
func testWebSearchBraveEntry() *WebSearchPolicyEngine {
	return &WebSearchPolicyEngine{Engine: WebSearchEngineBrave, Host: "search.agent.brave.example", CeilingAmount: 5000,
		Payees: []WebSearchAddress{{0xb0, 0x01}}}
}

// A line written as the signers would reads back to itself, with its engines in their order, payee_fresh absent as false
// and present as written, and the payees of the engine that is paid at addresses of its own (decision 1498).
func TestWebSearchPolicyLineRoundTrips(t *testing.T) {
	settings := DefaultWebSearchSettings()
	for _, fresh := range []bool{false, true} {
		line := testWebSearchLine(t)
		line.Engine(WebSearchEngineParallel).PayeeFresh = fresh
		line.Engines = append([]*WebSearchPolicyEngine{testWebSearchBraveEntry()}, line.Engines...)
		encoded, err := WebSearchPolicyLineJson(line)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := ParseWebSearchPolicyLine(encoded, settings)
		if err != nil {
			t.Fatal(err)
		}
		if parsed.Network != line.Network || parsed.ChainId != line.ChainId || !reflect.DeepEqual(parsed.Engines, line.Engines) ||
			parsed.Asset != line.Asset || parsed.AssetName != line.AssetName || parsed.AssetVersion != line.AssetVersion ||
			parsed.Payer != line.Payer || parsed.Engine(WebSearchEngineParallel).PayeeFresh != fresh ||
			hex.EncodeToString(parsed.SignerKey.Bytes()) != hex.EncodeToString(line.SignerKey.Bytes()) {
			t.Fatalf("parsed %+v, want %+v", parsed, line)
		}
		if domain := parsed.Domain(); domain.Name != "USD Coin" || domain.Version != "2" || domain.ChainId != 84532 || domain.VerifyingContract != line.Asset {
			t.Fatalf("the domain %+v", domain)
		}
	}
}

// Every way a line is not of its format is refused whole: an unknown member, one twice, a null, one missing, a value of
// another type, trailing data, an uppercase address, a host or network not of their forms, a key not X-Wing, a ceiling
// of nothing, a line past its size, the form of one engine alone that no release read (decision 1498), and of its
// engines none, one twice, none this build knows, and payees where they don't belong, none, one twice or not an address.
func TestWebSearchPolicyLineStrict(t *testing.T) {
	settings := DefaultWebSearchSettings()
	whole := testWebSearchLine(t)
	whole.Engines = append(whole.Engines, testWebSearchBraveEntry())
	encoded, err := WebSearchPolicyLineJson(whole)
	if err != nil {
		t.Fatal(err)
	}
	good := string(encoded)
	replace := func(old string, new string) string {
		if !strings.Contains(good, old) {
			t.Fatalf("the line holds no %q", old)
		}
		return strings.Replace(good, old, new, 1)
	}
	payee, many := whole.Engine(WebSearchEngineBrave).Payees[0].Hex(), []string{}
	for i := range settings.PolicyPayeeMaxCount + 1 {
		many = append(many, fmt.Sprintf(`"0x%040x"`, i+1))
	}
	planted := map[string]string{
		"unknown member":     replace(`"host":`, `"extra":1,"host":`),
		"unknown nested":     replace(`"name":`, `"decimals":6,"name":`),
		"member twice":       replace(`"host":"parallelmpp.example"`, `"host":"parallelmpp.example","host":"other.example"`),
		"nested twice":       replace(`"name":"USD Coin"`, `"name":"USD Coin","name":"Other"`),
		"null":               replace(`"host":"parallelmpp.example"`, `"host":null`),
		"fresh null":         replace(`"host":`, `"payee_fresh":null,"host":`),
		"missing ceiling":    replace(`,"ceiling_amount":15000`, ``),
		"ceiling as string":  replace(`"ceiling_amount":15000`, `"ceiling_amount":"15000"`),
		"ceiling of nothing": replace(`"ceiling_amount":15000`, `"ceiling_amount":0`),
		"negative ceiling":   replace(`"ceiling_amount":15000`, `"ceiling_amount":-1`),
		"trailing":           good + ` {}`,
		"two values":         good + good,
		"uppercase payer":    strings.Replace(good, `"payer":"0x`, `"payer":"0X`, 1),
		"uppercase host":     replace(`"parallelmpp.example"`, `"Parallelmpp.example"`),
		"host with port":     replace(`"parallelmpp.example"`, `"parallelmpp.example:443"`),
		"another network":    replace(`"eip155:84532"`, `"solana:84532"`),
		"empty asset name":   replace(`"name":"USD Coin"`, `"name":""`),
		"short key":          replace(`"signer_key":"`, `"signer_key":"00`),
		"array":              `[` + good + `]`,
		"empty":              ``,
		"past its size":      replace(`"host":`, `"host_pad":"`+strings.Repeat("a", settings.PolicyLineMaxByteCount)+`","host":`),
		"one engine alone":   replace(`"asset":`, `"host":"parallelmpp.example","asset":`),
		"no engines":         good[:strings.Index(good, `"engines":`)] + `"engines":[]}`,
		"an engine twice":    replace(`"engine":"brave"`, `"engine":"parallel"`),
		"no name":            replace(`"engine":"brave",`, ``),
		"none known":         strings.NewReplacer(`"engine":"brave"`, `"engine":"kagi"`, `"engine":"parallel"`, `"engine":"exa"`).Replace(good),
		"payees elsewhere":   replace(`"ceiling_amount":15000`, `"ceiling_amount":15000,"payees":["0x`+strings.Repeat("ab", 20)+`"]`),
		"fresh elsewhere":    replace(`"ceiling_amount":5000`, `"ceiling_amount":5000,"payee_fresh":true`),
		"no payees":          replace(`"payees":["`+payee+`"]`, `"payees":[]`),
		"payees missing":     replace(`,"payees":["`+payee+`"]`, ``),
		"a payee twice":      replace(`"payees":["`+payee+`"]`, `"payees":["`+payee+`","`+payee+`"]`),
		"a payee cut":        replace(`"payees":["`+payee+`"]`, `"payees":["`+payee[:20]+`"]`),
		"too many payees":    replace(`"payees":["`+payee+`"]`, `"payees":[`+strings.Join(many, ",")+`]`),
	}
	// an address in uppercase hex
	line := testWebSearchLine(t)
	planted["uppercase address"] = strings.Replace(good, line.Payer.Hex(), "0x"+strings.ToUpper(line.Payer.Hex()[2:]), 1)
	for name, raw := range planted {
		if _, err := ParseWebSearchPolicyLine([]byte(raw), settings); !errors.Is(err, ErrWebSearchPolicyLine) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// An engine, or a way to pay one, that a later list names is left out by a build that doesn't know it, whatever else its
// entry says, and the rest of the line holds.
func TestWebSearchPolicyLineSkipsWhatItDoesNotKnow(t *testing.T) {
	line := testWebSearchLine(t)
	line.Engines = append(line.Engines, testWebSearchBraveEntry())
	encoded, err := WebSearchPolicyLineJson(line)
	if err != nil {
		t.Fatal(err)
	}
	later := strings.Replace(string(encoded), `"engines":[`, `"engines":[{"engine":"kagi","account":7},{"engine":"brave","rail":"mpp","currency":"usd"},`, 1)
	parsed, err := ParseWebSearchPolicyLine([]byte(later), DefaultWebSearchSettings())
	if err != nil || !reflect.DeepEqual(parsed.Engines, line.Engines) {
		t.Fatalf("a later line: %+v, %v", parsed, err)
	}
	named := strings.Replace(string(encoded), `{"engine":"brave"`, `{"rail":"x402","engine":"brave"`, 1)
	if parsed, err = ParseWebSearchPolicyLine([]byte(named), DefaultWebSearchSettings()); err != nil || !reflect.DeepEqual(parsed.Engines, line.Engines) {
		t.Fatalf("a rail by its name: %+v, %v", parsed, err)
	}
	if parsed.Engine("kagi") != nil || !parsed.Engine(WebSearchEngineBrave).Pays(WebSearchAddress{0xb0, 0x01}) ||
		parsed.Engine(WebSearchEngineBrave).Pays(WebSearchAddress{0xb0, 0x02}) || !parsed.Engine(WebSearchEngineParallel).Pays(WebSearchAddress{0xb0, 0x02}) {
		t.Fatal("an engine takes a payee it shouldn't, or refuses its own")
	}
}

// The catalog's search section reads into search endpoints, search/<engine>/<mode> at their prices, an entry with no
// price or outside the id grammar left out; a body that does not read lists none.
func TestWebSearchCatalogSectionReads(t *testing.T) {
	settings := DefaultInferSettings()
	body, err := proto.Marshal(&protocol.WebSearchCatalogSection{Entries: []*protocol.WebSearchCatalogEntry{
		{Engine: WebSearchEngineParallel, Mode: WebSearchModeFast, NanoUsdPerSearch: 12_000_000},
		{Engine: WebSearchEngineParallel, Mode: WebSearchModeAdvanced, NanoUsdPerSearch: 12_000_000},
		{Engine: WebSearchEngineParallel, Mode: WebSearchModeTurbo, NanoUsdPerSearch: 0},
		{Engine: WebSearchEngineBrave, Mode: WebSearchKindContext, NanoUsdPerSearch: 12_000_000},
		{Engine: "Not An Engine", Mode: WebSearchModeFast, NanoUsdPerSearch: 12_000_000},
	}})
	if err != nil {
		t.Fatal(err)
	}
	entries, err := webSearchReadCatalogSection(body, settings)
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{}
	for _, entry := range entries {
		if entry.Kind != InferCatalogKindSearch || entry.Label != ComputeLabelNone || entry.Search.NanoUsdPerSearch != 12_000_000 {
			t.Errorf("entry %+v", entry)
		}
		ids = append(ids, entry.SearchId())
	}
	if strings.Join(ids, " ") != "search/parallel/fast search/parallel/advanced search/brave/context" {
		t.Errorf("the endpoints read %v", ids)
	}
	if _, err := webSearchReadCatalogSection([]byte{0xff, 0xff}, settings); err == nil {
		t.Error("a body that does not read listed endpoints")
	}
	if _, registered := inferCatalogSectionReaders[webSearchCatalogSection]; !registered {
		t.Error("the search section's reader is not registered")
	}
}

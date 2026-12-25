//go:build !ios_extension && !sidecar_http

// The address of a person's own service (DESIGN-THIRD-PASS §56.3; D-OWN-4, R-OWN-7): the one spelling kept, every other
// thing refused by its code, and every address that isn't public found in whatever spelling it hides.

package sidecar

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

// The network and the services the refusals name.
func testProviderKeyAddressArgs() *ProviderKeyAddressArgs {
	return &ProviderKeyAddressArgs{
		PrivateSuffixes: []string{"home1.sidecar.example.net", "acme-alias.example.com"},
		ServiceHosts:    []string{"api.service.example.net", "networks.example.net"},
	}
}

// What a person types becomes one spelling, which reads back as itself.
func TestProviderKeyAddressSpelling(t *testing.T) {
	for typed, want := range map[string]string{
		"https://models.example.com":                      "https://models.example.com",
		" https://models.example.com/v1/ \n":              "https://models.example.com/v1",
		"HTTPS://Models.Example.COM/V1":                   "https://models.example.com/V1",
		"https://models.example.com.":                     "https://models.example.com",
		"https://models.example.com:443/v1":               "https://models.example.com/v1",
		"https://models.example.com:8443/v1":              "https://models.example.com:8443/v1",
		"https://models.example.com/v1/chat/completions":  "https://models.example.com/v1",
		"https://models.example.com/chat/completions/":    "https://models.example.com",
		"https://models.example.com/a-b/c.d/e_f/~g/v1":    "https://models.example.com/a-b/c.d/e_f/~g/v1",
		"https://notanthropic.com/v1":                     "https://notanthropic.com/v1",
		"https://bringyour.com.models.example.com/openai": "https://bringyour.com.models.example.com/openai",
		"https://xn--mller-kva.example.com/v1":            "https://xn--mller-kva.example.com/v1",
		"https://eu.models.example.com/openai/v1":         "https://eu.models.example.com/openai/v1",
	} {
		address, err := ParseProviderKeyAddress(typed, testProviderKeyAddressArgs())
		if err != nil {
			t.Errorf("%q: %v", typed, err)
			continue
		}
		if address.String() != want {
			t.Errorf("%q is kept as %q, not %q", typed, address, want)
		}
		if again, err := readProviderKeyAddress(address.String()); err != nil || *again != *address {
			t.Errorf("%q doesn't read back: %v %v", address, again, err)
		}
	}
}

// Everything else is refused by its code, before any name is looked up, and no refusal repeats what was typed.
func TestProviderKeyAddressRefused(t *testing.T) {
	for typed, want := range map[string]ProviderKeyAddressCode{
		"":                                  ProviderKeyAddressCodeHttps,
		"models.example.com/v1":             ProviderKeyAddressCodeHttps,
		"http://models.example.com/v1":      ProviderKeyAddressCodeHttps,
		"file:///etc/passwd":                ProviderKeyAddressCodeHttps,
		"ws://models.example.com":           ProviderKeyAddressCodeHttps,
		"https:/models.example.com":         ProviderKeyAddressCodeHttps,
		"https://":                          ProviderKeyAddressCodeName,
		"https:///v1":                       ProviderKeyAddressCodeName,
		"https://person@models.example.com": ProviderKeyAddressCodeForm,
		"https://person:word@models.example.com/v1":    ProviderKeyAddressCodeForm,
		"https://models.example.com@evil.example.org":  ProviderKeyAddressCodeForm,
		"https://models.example.com/v1?key=1":          ProviderKeyAddressCodeForm,
		"https://models.example.com?key=1":             ProviderKeyAddressCodeForm,
		"https://models.example.com/v1#part":           ProviderKeyAddressCodeForm,
		"https://models.example.com#@evil.example.org": ProviderKeyAddressCodeForm,
		"https://models.example.com/%2e%2e/v1":         ProviderKeyAddressCodeForm,
		"https://models.example.com/a/../v1":           ProviderKeyAddressCodeForm,
		"https://models.example.com/./v1":              ProviderKeyAddressCodeForm,
		"https://models.example.com//v1":               ProviderKeyAddressCodeForm,
		"https://models.example.com/v 1":               ProviderKeyAddressCodeForm,
		"https://models.example.com/v1;x":              ProviderKeyAddressCodeForm,
		`https://models.example.com\@evil.example.org`: ProviderKeyAddressCodeForm,
		"https://models.example.com/v1\nHost: x":       ProviderKeyAddressCodeForm,
		"https://" + strings.Repeat("a", 600) + ".com": ProviderKeyAddressCodeForm,

		"https://models":                    ProviderKeyAddressCodeName,
		"https://10.0.0.1/v1":               ProviderKeyAddressCodeName,
		"https://203.0.113.9/v1":            ProviderKeyAddressCodeName,
		"https://127.1/v1":                  ProviderKeyAddressCodeName,
		"https://2130706433/v1":             ProviderKeyAddressCodeName,
		"https://0x7f000001/v1":             ProviderKeyAddressCodeName,
		"https://0x7f.1/v1":                 ProviderKeyAddressCodeName,
		"https://0177.0.0.1/v1":             ProviderKeyAddressCodeName,
		"https://192.0.2.0x4/v1":            ProviderKeyAddressCodeName,
		"https://[::1]/v1":                  ProviderKeyAddressCodeName,
		"https://[fd00::1]:8443/v1":         ProviderKeyAddressCodeName,
		"https://::1/v1":                    ProviderKeyAddressCodeName,
		"https://models.exa mple.com/v1":    ProviderKeyAddressCodeName,
		"https://-models.example.com":       ProviderKeyAddressCodeName,
		"https://m\u00fcller.example.com":   ProviderKeyAddressCodeName,
		"https://models\u3002x.example.com": ProviderKeyAddressCodeName,

		"https://localhost/v1":         ProviderKeyAddressCodeLocal,
		"https://localhost:8443/v1":    ProviderKeyAddressCodeLocal,
		"https://server.localhost/v1":  ProviderKeyAddressCodeLocal,
		"https://nas.local/v1":         ProviderKeyAddressCodeLocal,
		"https://NAS.LOCAL./v1":        ProviderKeyAddressCodeLocal,
		"https://gpu.lan/v1":           ProviderKeyAddressCodeLocal,
		"https://gpu.home.arpa/v1":     ProviderKeyAddressCodeLocal,
		"https://gpu.corp/v1":          ProviderKeyAddressCodeLocal,
		"https://metadata.internal/v1": ProviderKeyAddressCodeLocal,
		"https://service.onion/v1":     ProviderKeyAddressCodeLocal,

		"https://ur.io/v1":                          ProviderKeyAddressCodeOwn,
		"https://api.ur.network/v1":                 ProviderKeyAddressCodeOwn,
		"https://a.bringyour.com/v1":                ProviderKeyAddressCodeOwn,
		"https://host.home1.sidecar.example.net/v1": ProviderKeyAddressCodeOwn,
		"https://gpu.acme-alias.example.com/v1":     ProviderKeyAddressCodeOwn,
		"https://api.service.example.net/v1":        ProviderKeyAddressCodeOwn,
		"https://another.networks.example.net":      ProviderKeyAddressCodeOwn,

		"https://" + testProviderKeyAnthropicHost + "/v1":         ProviderKeyAddressCodeListed,
		"https://europe." + testProviderKeyOpenAiHost + "/v1":     ProviderKeyAddressCodeListed,
		"https://chatgpt.com/backend-api":                         ProviderKeyAddressCodeListed,
		"https://" + testProviderKeyGeminiHost + "/v1beta/openai": ProviderKeyAddressCodeListed,
		"https://" + testProviderKeyXaiHost + "/v1":               ProviderKeyAddressCodeListed,
		"https://api.x.ai/v1":                                     ProviderKeyAddressCodeListed,
		"https://" + testProviderKeyOpenRouterHost + "/api/v1":    ProviderKeyAddressCodeListed,

		"https://models.example.com:80/v1":    ProviderKeyAddressCodePort,
		"https://models.example.com:22/v1":    ProviderKeyAddressCodePort,
		"https://models.example.com:0/v1":     ProviderKeyAddressCodePort,
		"https://models.example.com:0443/v1":  ProviderKeyAddressCodePort,
		"https://models.example.com:+443/v1":  ProviderKeyAddressCodePort,
		"https://models.example.com:70000/v1": ProviderKeyAddressCodePort,
		"https://models.example.com:/v1":      ProviderKeyAddressCodePort,
	} {
		address, err := ParseProviderKeyAddress(typed, testProviderKeyAddressArgs())
		refusal := (*ProviderKeyAddressError)(nil)
		if !errors.As(err, &refusal) || !errors.Is(err, ErrProviderKeyAddress) {
			t.Errorf("%q: %v %v", typed, address, err)
			continue
		}
		if refusal.Code != want {
			t.Errorf("%q is refused as %s, not %s", typed, refusal.Code, want)
		}
		if (refusal.Code == ProviderKeyAddressCodeListed) != (refusal.Provider != "") {
			t.Errorf("%q names the provider %q", typed, refusal.Provider)
		}
		if host, _, _ := strings.Cut(strings.TrimPrefix(typed, "https://"), "/"); 12 < len(host) && !strings.Contains(host, "models.example.com") && strings.Contains(err.Error(), host) {
			t.Errorf("the refusal repeats %q", host)
		}
	}
}

// Every address that isn't a public host's is refused, in whichever spelling it is hidden, and one such address refuses
// the whole answer beside it.
func TestProviderKeyAddressMustBePublic(t *testing.T) {
	public := []string{"203.0.113.10", "198.51.100.8", "2606:4700:4700::1111", "2a00:1450:4001:82a::200e", "::ffff:198.51.100.8"}
	for _, text := range public {
		if checked, err := checkProviderKeyAddrs([]netip.Addr{netip.MustParseAddr(text)}, nil); err != nil || len(checked) != 1 {
			t.Errorf("%s: %v %v", text, checked, err)
		}
	}
	for _, text := range []string{
		"127.0.0.1", "127.255.255.254", "0.0.0.0", "0.1.2.3", "10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1",
		"100.64.0.1", "100.127.255.255", "169.254.169.254", "169.254.0.1",
		"192.0.0.1", "192.0.0.9", "192.0.0.10", "192.0.0.170", "192.31.196.1", "192.52.193.1", "192.88.99.1", "192.175.48.1", "198.18.0.1",
		"224.0.0.1", "239.255.255.250", "240.0.0.1", "255.255.255.255",
		"::", "::1", "fe80::1", "fec0::1", "fc00::1", "fd12:3456:789a::1", "ff02::1", "ff05::2",
		// IPv4-mapped and IPv4-compatible
		"::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254", "::ffff:100.64.0.1", "::ffff:192.0.0.9", "::ffff:0.0.0.0",
		"::127.0.0.1", "::10.0.0.1", "::198.51.100.8",
		// NAT64, by the well-known prefix and the local one
		"64:ff9b::10.0.0.1", "64:ff9b::127.0.0.1", "64:ff9b::198.51.100.8", "64:ff9b:1::10.0.0.1", "64:ff9b:1:ffff::1",
		// 6to4 and Teredo with an address inside
		"2002:0a00:0001::1", "2002:7f00:0001::", "2002:c0a8:0101::1", "2002:0808:0808::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "2001:0:a00:1::1",
		"2001:10::1", "2001:20::1", "2001:1::1", "2001:db8::1", "100::1",
	} {
		addr := netip.MustParseAddr(text)
		if checked, err := checkProviderKeyAddrs([]netip.Addr{addr}, nil); !errors.Is(err, ErrProviderKeyAddress) {
			t.Errorf("%s was taken: %v %v", text, checked, err)
		}
		if checked, err := checkProviderKeyAddrs([]netip.Addr{netip.MustParseAddr(public[0]), addr}, nil); !errors.Is(err, ErrProviderKeyAddress) {
			t.Errorf("%s beside a public address was taken: %v %v", text, checked, err)
		}
	}
	zoned := netip.MustParseAddr("fe80::1%eth0")
	if _, err := checkProviderKeyAddrs([]netip.Addr{zoned}, nil); !errors.Is(err, ErrProviderKeyAddress) {
		t.Errorf("a scoped address was taken: %v", err)
	}
	if _, err := checkProviderKeyAddrs(nil, nil); !errors.Is(err, ErrProviderKeyAddress) {
		t.Errorf("an answer of no address was taken: %v", err)
	}
	overlay := &EgressAddressCheck{NetworkPrefixes: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}}
	if _, err := checkProviderKeyAddrs([]netip.Addr{netip.MustParseAddr("203.0.113.10")}, overlay); !errors.Is(err, ErrProviderKeyAddress) {
		t.Errorf("an address the network routes was taken: %v", err)
	}
}

// A key's model is <slug>-<model>-<effort>, and who pays is read up to the first hyphen. So no slug holds one: not a
// listed provider's, not an address's by its label, typed or read from a file, and not the one that stands for all.
func TestProviderKeySlugHasNoHyphen(t *testing.T) {
	settings := DefaultProviderKeySettings()
	slugs := []string{computeRuleProvider("workkey"), (&ProviderKeySource{Provider: ProviderKeyCustom, Label: "work2"}).Slug()}
	for _, definition := range ProviderKeyDefinitions() {
		slugs = append(slugs, definition.RuleSlug(), definition.Slug("work"))
	}
	for _, slug := range slugs {
		if before, _, _ := strings.Cut(slug+"-claude-opus-5-5-high", "-"); before != slug || !ProviderKeySlug(before) {
			t.Errorf("%q is read as %q", slug, before)
		}
	}
	_, _, desktop, _ := newTestProviderKeyWorld(t, nil)
	digest := strings.Repeat("a", 64)
	for _, label := range []string{"-", "work-", "-work", "my-work", "anthropickey-claude", "anthropic-key", "work\u2010", "work\u2011a", "work\u2212"} {
		if ProviderKeyLabelValid(label, settings) {
			t.Errorf("an address may be named %q", label)
		}
		if _, err := desktop.keys.Save(t.Context(), testProviderKeySaveAddress(label, "https://models.acme-hosting.example.com/v1", testProviderKeyCanary)); !errors.Is(err, ErrProviderKeyInvalid) {
			t.Errorf("an address was saved as %q: %v", label, err)
		}
		content, err := json.Marshal(&ProviderKeySource{Format: providerKeyFormat, Provider: ProviderKeyCustom, Generation: 1, Label: label, Address: "https://models.acme-hosting.example.com/v1", KeySha256: digest, SavedMs: 1})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseProviderKeySource(content, settings); !errors.Is(err, ErrProviderKeyInvalid) {
			t.Errorf("a file with the name %q is read: %v", label, err)
		}
	}
}

// The slugs of keys are theirs alone, and each listed host lies under a name no address may have.
func TestProviderKeyDefinitions(t *testing.T) {
	settings := DefaultProviderKeySettings()
	seen := map[string]bool{}
	for _, definition := range ProviderKeyDefinitions() {
		slug := definition.Slug("work")
		if seen[slug] || !ProviderKeySlug(slug) || !ProviderKeySlug(definition.RuleSlug()) || !inferValidProvider(slug) {
			t.Errorf("%s has the slug %q", definition.Id, slug)
		}
		seen[slug] = true
		if ProviderKeyLabelValid(definition.Id, settings) {
			t.Errorf("an address may be named %s", definition.Id)
		}
		if definition.Id == ProviderKeyCustom {
			continue
		}
		if !EgressPrivateName(definition.Host, definition.Domains) || definition.Name == "" || !strings.HasPrefix(definition.KeyPageUrl, "https://") {
			t.Errorf("%s: %+v", definition.Id, definition)
		}
		if _, err := ParseProviderKeyAddress("https://"+definition.Host, nil); !errors.Is(err, ErrProviderKeyAddress) {
			t.Errorf("%s may be entered as an address: %v", definition.Host, err)
		}
	}
	for label, want := range map[string]bool{"work": true, "a1": true, "": false, "Work": false, "1a": false, "my-server": false, "waytoolongforalabel": false, "openrouter": false} {
		if ProviderKeyLabelValid(label, settings) != want {
			t.Errorf("the label %q: %v", label, !want)
		}
	}
}

//go:build !ios_extension && !sidecar_http

// What a verified policy takes away from a person's own provider keys, and that it stays away (DESIGN-THIRD-PASS §56.2;
// OWN-17), with the policy store's own test world and keys (attest_policy_store_test.go).

package sidecar

import (
	"testing"
)

// The line is held to its form before a device takes the document. A provider only a newer build knows is no fault.
func TestProviderKeyPolicyLine(t *testing.T) {
	document := func(line string) []byte {
		return testAttestPolicyEdit(t, "  \"custody\": [", "  \"provider_keys\": "+line+",\n  \"custody\": [")
	}
	for _, line := range []string{`{"off":[]}`, `{"off":["openrouter","custom","nextprovider"]}`} {
		if _, err := testAttestVerifyDocument(t, document(line)); err != nil {
			t.Errorf("%s: %v", line, err)
		}
	}
	for description, line := range map[string]string{
		"null":             `null`,
		"a list":           `["openrouter"]`,
		"no list":          `{}`,
		"a null list":      `{"off":null}`,
		"one twice":        `{"off":["openai","openai"]}`,
		"no provider's id": `{"off":["Open AI"]}`,
		"a host added":     `{"off":[],"hosts":["models.example.com"]}`,
		"another case":     `{"Off":[]}`,
	} {
		testAttestWantFormatRefusal(t, description, document(line))
	}
}

//go:build !ios_extension && !sidecar_http

// What a verified policy takes away from a person's own provider keys, and that it stays away (DESIGN-THIRD-PASS §56.2;
// OWN-17), with the policy store's own test world and keys (attest_policy_store_test.go).

package sidecar

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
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

// With no policy ever verified every provider is used. One that a policy turned off stays off after that policy's end,
// after a restart, and while nothing newer arrives; only a newer verified policy brings it back. A policy this build
// can't read any more stops every key.
func TestProviderKeyPolicyStaysAway(t *testing.T) {
	world := newTestAttestStoreWorld(t)
	store := world.open(t, 0)
	if err := store.ProviderKeyAllowed(ProviderKeyOpenRouter); err != nil {
		t.Fatalf("with no policy ever: %v", err)
	}
	settings := DefaultComputePolicyBuildSettings()
	args := &ComputePolicyBuilderArgs{Settings: settings, ReleaseKeys: []ssh.PublicKey{world.keys.release.PublicKey()}, Clock: world.clock}
	changes := testAttestFirstChanges()
	changes.ProviderKeys = json.RawMessage(`{"off":["openrouter"]}`)
	if _, err := NewComputePolicyBuilder(args).Build(&ComputePolicyBuildArgs{Changes: changes, NotAfter: testAttestNow.Add(24 * time.Hour)}); !errors.Is(err, errComputePolicyBuildProviderKeys) {
		t.Errorf("the line is built before every release reads it: %v", err)
	}
	settings.ProviderKeysSignable = true
	builder := NewComputePolicyBuilder(args)
	offer := func(changes *ComputePolicyChangeSet) {
		t.Helper()
		built, err := builder.Build(&ComputePolicyBuildArgs{Previous: store.Newest(), Changes: changes, NotAfter: testAttestNow.Add(24 * time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.Offer(built.Document, testAttestSign(t, world.keys.policy, ComputePolicyNamespace, built.Document)); err != nil {
			t.Fatal(err)
		}
	}
	want := func(when string, provider string, want error) {
		t.Helper()
		if err := store.ProviderKeyAllowed(provider); !errors.Is(err, want) {
			t.Errorf("%s, %s: %v", when, provider, err)
		}
	}
	offer(changes)
	want("turned off", ProviderKeyOpenRouter, ErrProviderKeyOff)
	want("turned off", ProviderKeyAnthropic, nil)
	world.clock.Set(testAttestNow.Add(400 * 24 * time.Hour))
	want("long past the policy's end", ProviderKeyOpenRouter, ErrProviderKeyOff)
	store = world.open(t, 0)
	want("after a restart", ProviderKeyOpenRouter, ErrProviderKeyOff)
	want("after a restart", ProviderKeyAnthropic, nil)

	// a build that verifies none of what the last one took still knows that there was one
	world.verifier = world.keys.verifier(true)
	store = world.open(t, 0)
	if store.Newest() != nil {
		t.Fatal("a staging build verifies the production policy")
	}
	want("a policy it can't verify", ProviderKeyAnthropic, ErrProviderKeyPolicyUnread)

	world.verifier = world.keys.verifier(false)
	world.clock.Set(testAttestNow)
	store = world.open(t, 0)
	offer(&ComputePolicyChangeSet{ProviderKeys: json.RawMessage(`{"off":[]}`)})
	want("brought back by a newer policy", ProviderKeyOpenRouter, nil)
}

//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

// Entry 25 §50.6 as QD-1921 reads it: the routing key is HKDF-SHA256 of the run's salt under
// "urnetwork-sidecar-v1/compute-cache-key", in hex, so every call that carries a run's salt line, its children's
// included, carries one key, and another run's salt gives another; a line that is no salt's gives none.
func TestCacheRoutingKeyDerivesFromTheRunsSaltAlone(t *testing.T) {
	saltHex := strings.Repeat("0f1e2d3c4b5a6978", 4)
	line := inferCacheSaltLinePrefix + saltHex + inferCacheSaltLineSuffix
	salt, err := hex.DecodeString(saltHex)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := hkdf.Key(sha256.New, salt, nil, "urnetwork-sidecar-v1/compute-cache-key", sha256.Size)
	if err != nil {
		t.Fatal(err)
	}
	key, err := InferCacheSaltRoutingKey(line)
	if err != nil {
		t.Fatal(err)
	}
	if key != hex.EncodeToString(expected) || len(key) != 64 {
		t.Fatalf("the key %q is not the salt's HKDF", key)
	}
	// a root run's children carry its salt line, and so its key
	if child, _ := InferCacheSaltRoutingKey(line); child != key {
		t.Fatal("one salt gave two keys")
	}
	other, err := NewInferCacheSalt(nil)
	if err != nil {
		t.Fatal(err)
	}
	if otherKey, _ := InferCacheSaltRoutingKey(other); otherKey == key || otherKey == "" {
		t.Fatal("another run's salt gave the same key, or none")
	}
	// the key shows nothing of the salt
	if strings.Contains(key, saltHex) {
		t.Fatal("the key carries the salt")
	}
	for _, notSalt := range []string{"", "[ur:zz]", line + "\nYou help.", "You help.", "[ur:" + saltHex[:30] + "]"} {
		if key, err := InferCacheSaltRoutingKey(notSalt); err == nil || key != "" {
			t.Fatalf("%q gave the key %q", notSalt, key)
		}
	}
}

// The OpenAI-shaped body carries the routing key the path gives as prompt_cache_key, after user and before
// reasoning_effort, and no key where the path gives none: compared as the bytes sent. A key of another form, such as a
// harness's own words, is refused before anything is written.
func TestOpenAiBodyCarriesTheRoutingKeyAsSent(t *testing.T) {
	half, err := inferProviderHalfFor("engy", DefaultInferSettings())
	if err != nil {
		t.Fatal(err)
	}
	salt := "[ur:" + strings.Repeat("ab", 32) + "]"
	key, err := InferCacheSaltRoutingKey(salt)
	if err != nil {
		t.Fatal(err)
	}
	caller := []byte("0123456789abcdef")
	call := func() *InferCall {
		return &InferCall{
			Request: &InferRequest{
				Model:    "engy-glm-5.2-high",
				Messages: []*InferMessage{{Role: InferRoleUser, Parts: []*InferPart{{Kind: InferPartText, Text: "hello"}}}},
			},
			Entry: &InferCatalogEntry{
				Provider: "engy", Model: "glm-5.2", Kind: InferCatalogKindDirect, Efforts: []InferEffort{InferEffortHigh},
				DefaultEffort: InferEffortHigh, ContextWindow: 262144, MaxOutput: 1000, Remote: &InferRemoteModel{},
			},
			Effort: InferEffortHigh,
			Name:   "engy-glm-5.2-high",
		}
	}
	build := func(routingKey string) ([]byte, error) {
		request, err := half.BuildRequest(&InferProviderRequestArgs{
			Call: call(), ProviderModelId: "glm-5.2", EffortParameter: "high", ZeroRetention: true,
			CacheSaltLine: salt, CacheRoutingKey: routingKey, CallerValue: caller,
		})
		if err != nil {
			return nil, err
		}
		return request.Body, nil
	}
	keyed, err := build(key)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte(`"user":"` + hex.EncodeToString(caller) + `","prompt_cache_key":"` + key + `","reasoning_effort":"high"`)
	if !bytes.Contains(keyed, want) {
		t.Fatalf("the body does not carry the key where it goes: %s", keyed)
	}
	plain, err := build("")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(plain, []byte("prompt_cache_key")) {
		t.Fatalf("a call given no key sent one: %s", plain)
	}
	if !bytes.Equal(bytes.Replace(keyed, []byte(`,"prompt_cache_key":"`+key+`"`), nil, 1), plain) {
		t.Fatal("the key changed more of the body than its own field")
	}
	for _, own := range []string{"codex-session-7", strings.ToUpper(key), key + "0"} {
		if body, err := build(own); InferErrorCodeOf(err) != InferErrorEngineFailed || body != nil {
			t.Fatalf("a key of another form, %q, was written", own)
		}
	}
}

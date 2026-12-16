//go:build !ios_extension && !sidecar_http

// The TEE prepare coverage check on synthetic instance lists and normalized records.
// A checked-in binding vector supplies an opaque key for the association test.

package sidecar

import (
	"math"
	"slices"
	"testing"
)

// Exactly half passes for even lists and an odd list needs the next whole instance.
func TestTeePrepareRequiresHalfCoverage(t *testing.T) {
	first := inferTeePreparedInstance{InstanceId: "test-a", E2ePublicKey: []byte{1}, Nonces: []string{"nonce-a"}}
	second := inferTeePreparedInstance{InstanceId: "test-b", E2ePublicKey: []byte{2}, Nonces: []string{"nonce-b"}}
	outside := inferTeePreparedInstance{InstanceId: "test-outside", E2ePublicKey: []byte{3}, Nonces: []string{"nonce-outside"}}

	cases := []struct {
		name     string
		listed   []string
		prepared []inferTeePreparedInstance
		want     []string
	}{
		{name: "one of one", listed: []string{"test-a"}, prepared: []inferTeePreparedInstance{first}, want: []string{"test-a"}},
		{name: "empty prepare", listed: []string{"test-a"}},
		{name: "zero of one", listed: []string{"test-a"}, prepared: []inferTeePreparedInstance{outside}},
		{name: "one of two", listed: []string{"test-a", "test-b"}, prepared: []inferTeePreparedInstance{first}, want: []string{"test-a"}},
		{name: "two of three", listed: []string{"test-a", "test-b", "test-c"}, prepared: []inferTeePreparedInstance{first, second, outside}, want: []string{"test-a", "test-b"}},
		{name: "one of three", listed: []string{"test-a", "test-b", "test-c"}, prepared: []inferTeePreparedInstance{first, outside}},
		{name: "two of four", listed: []string{"test-a", "test-b", "test-c", "test-d"}, prepared: []inferTeePreparedInstance{first, second}, want: []string{"test-a", "test-b"}},
	}
	for _, test := range cases {
		got, err := inferTeePrepareCandidates(test.listed, test.prepared)
		if test.want == nil {
			if got != nil || InferErrorCodeOf(err) != InferErrorTeeUnverified {
				t.Errorf("%s: expected refusal with no candidates, got %d candidates and %v", test.name, len(got), err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", test.name, err)
			continue
		}
		ids := make([]string, 0, len(got))
		for _, candidate := range got {
			ids = append(ids, candidate.InstanceId)
		}
		if !slices.Equal(ids, test.want) {
			t.Errorf("%s: ids %v, want %v", test.name, ids, test.want)
		}
	}
}

// The matching key, nonces and load stay together when prepare answers in another order.
func TestTeePrepareKeepsInstanceKeyAndNonces(t *testing.T) {
	vector := testAttestSchemeVectorsRead(t).ChutesE2e[0]
	key := testAttestHex(t, vector.E2ePublicKey)
	otherKey := []byte{0, 1, 2}
	nonces := []string{"nonce-first", "nonce-second"}
	listed := []string{"test-a", "test-b"}
	prepared := []inferTeePreparedInstance{
		{InstanceId: "test-b", E2ePublicKey: otherKey, Nonces: []string{"nonce-b"}, LoadHint: 6},
		{InstanceId: "test-a", E2ePublicKey: key, Nonces: nonces, LoadHint: 2},
	}
	expectedKey := slices.Clone(key)
	expectedNonces := slices.Clone(nonces)

	got, err := inferTeePrepareCandidates(listed, prepared)
	if err != nil || len(got) != 2 {
		t.Fatalf("expected two candidates, got %d and %v", len(got), err)
	}
	key[0] ^= 1
	nonces[0] = "replacement"
	if got[0].InstanceId != "test-a" || !slices.Equal(got[0].E2ePublicKey, expectedKey) ||
		!slices.Equal(got[0].Nonces, expectedNonces) || got[0].LoadHint != 2 {
		t.Error("test-a lost its prepare record or aliases the input slices")
	}
	if got[1].InstanceId != "test-b" || !slices.Equal(got[1].E2ePublicKey, otherKey) ||
		!slices.Equal(got[1].Nonces, []string{"nonce-b"}) || got[1].LoadHint != 6 {
		t.Error("test-b lost its prepare record")
	}
}

// Invalid records and ambiguous mappings refuse the entire prepare, including when other records would meet coverage.
func TestTeePrepareRejectsMalformedMappings(t *testing.T) {
	first := inferTeePreparedInstance{InstanceId: "test-a", E2ePublicKey: []byte{1}, Nonces: []string{"nonce-a"}}
	second := inferTeePreparedInstance{InstanceId: "test-b", E2ePublicKey: []byte{2}, Nonces: []string{"nonce-b"}}
	listed := []string{"test-a", "test-b"}

	listCases := []struct {
		name   string
		listed []string
	}{
		{name: "no listed instances"},
		{name: "duplicate device entry", listed: []string{"test-a", "test-b", "test-b"}},
		{name: "empty device entry", listed: []string{"test-a", ""}},
		{name: "invalid device entry", listed: []string{"test-a", " test-b"}},
	}
	for _, test := range listCases {
		got, err := inferTeePrepareCandidates(test.listed, []inferTeePreparedInstance{first, second})
		if got != nil || InferErrorCodeOf(err) != InferErrorTeeUnverified {
			t.Errorf("%s: expected refusal with no candidates, got %d candidates and %v", test.name, len(got), err)
		}
	}

	recordCases := []struct {
		name   string
		record inferTeePreparedInstance
	}{
		{name: "duplicate prepare entry", record: first},
		{name: "conflicting prepare key", record: inferTeePreparedInstance{InstanceId: "test-a", E2ePublicKey: []byte{2}, Nonces: []string{"nonce-other"}}},
		{name: "missing instance id", record: inferTeePreparedInstance{E2ePublicKey: []byte{2}, Nonces: []string{"nonce-b"}}},
		{name: "invalid instance id", record: inferTeePreparedInstance{InstanceId: "test-b\n", E2ePublicKey: []byte{2}, Nonces: []string{"nonce-b"}}},
		{name: "missing key", record: inferTeePreparedInstance{InstanceId: "test-b", Nonces: []string{"nonce-b"}}},
		{name: "missing nonces", record: inferTeePreparedInstance{InstanceId: "test-b", E2ePublicKey: []byte{2}}},
		{name: "empty nonce", record: inferTeePreparedInstance{InstanceId: "test-b", E2ePublicKey: []byte{2}, Nonces: []string{""}}},
		{name: "invalid nonce", record: inferTeePreparedInstance{InstanceId: "test-b", E2ePublicKey: []byte{2}, Nonces: []string{"nonce\nb"}}},
		{name: "repeated nonce", record: inferTeePreparedInstance{InstanceId: "test-b", E2ePublicKey: []byte{2}, Nonces: []string{"nonce-b", "nonce-b"}}},
		{name: "NaN load", record: inferTeePreparedInstance{InstanceId: "test-b", E2ePublicKey: []byte{2}, Nonces: []string{"nonce-b"}, LoadHint: math.NaN()}},
		{name: "infinite load", record: inferTeePreparedInstance{InstanceId: "test-b", E2ePublicKey: []byte{2}, Nonces: []string{"nonce-b"}, LoadHint: math.Inf(1)}},
		{name: "negative load", record: inferTeePreparedInstance{InstanceId: "test-b", E2ePublicKey: []byte{2}, Nonces: []string{"nonce-b"}, LoadHint: -1}},
	}
	for _, test := range recordCases {
		got, err := inferTeePrepareCandidates(listed, []inferTeePreparedInstance{first, test.record})
		if got != nil || InferErrorCodeOf(err) != InferErrorTeeUnverified {
			t.Errorf("%s: expected refusal with no candidates, got %d candidates and %v", test.name, len(got), err)
		}
	}
}

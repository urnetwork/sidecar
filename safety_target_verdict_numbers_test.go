//go:build !ios_extension && !sidecar_http

// Fixed wire examples for QD-2140. A verdict can ask about an untrusted target,
// but it can never stand in for a signed harness action.
package sidecar_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The first sixteen rule numbers were written before the action and verdict extensions.
// Pin the request, action and payload bytes independently of the current protobuf writer.
func TestSafetyVerdictEntryRuleNumbers(t *testing.T) {
	const prefix = "0a10000102030405060708090a0b0c0d0e0f" +
		"12202121212121212121212121212121212121212121212121212121212121212121" +
		"1802200452241220222222222222222222222222222222222222222222222222222222222222222248015a"
	var approvalId sidecar.Id
	for i := range approvalId {
		approvalId[i] = byte(i)
	}
	action := bytes.Repeat([]byte{0x21}, sha256.Size)
	payload := &sidecar.SafetyInput{Held: sidecar.SafetyInputHeldWhole}
	for i := range payload.Sha256 {
		payload.Sha256[i] = 0x22
	}
	for _, test := range []struct {
		wire   string
		rules  []sidecar.SafetyRule
		refuse bool
	}{
		{wire: "100102030405060708090a0b0c0d0e0f10", rules: []sidecar.SafetyRule{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}},
		{wire: "0113", rules: []sidecar.SafetyRule{sidecar.SafetyRuleUntrustedTarget}},
		{wire: "020b13", rules: []sidecar.SafetyRule{sidecar.SafetyRuleNewDestination, sidecar.SafetyRuleUntrustedTarget}},
		{wire: "0111", rules: []sidecar.SafetyRule{17}, refuse: true},
		{wire: "020b11", rules: []sidecar.SafetyRule{11, 17}, refuse: true},
		{wire: "021113", rules: []sidecar.SafetyRule{17, 19}, refuse: true},
		{wire: "0112", rules: []sidecar.SafetyRule{18}, refuse: true},
		{wire: "020b12", rules: []sidecar.SafetyRule{11, 18}, refuse: true},
		{wire: "021213", rules: []sidecar.SafetyRule{18, 19}, refuse: true},
		{wire: "021313", rules: []sidecar.SafetyRule{19, 19}, refuse: true},
		{wire: "02130b", rules: []sidecar.SafetyRule{19, 11}, refuse: true},
		{wire: "0114", rules: []sidecar.SafetyRule{sidecar.SafetyRuleFirstInSession}, refuse: true},
		{wire: "020b14", rules: []sidecar.SafetyRule{11, 20}, refuse: true},
		{wire: "0115", rules: []sidecar.SafetyRule{21}, refuse: true},
	} {
		data, err := hex.DecodeString(prefix + test.wire)
		if err != nil {
			t.Fatal(err)
		}
		original := bytes.Clone(data)
		verdict := &sidecar.SafetyVerdict{
			Verdict: sidecar.SafetyVerdictAsk, Reason: sidecar.SafetyReasonRule,
			Payload: payload, Rules: test.rules,
		}
		written, writeErr := sidecar.NewSafetyVerdictEntry(verdict, approvalId, action, nil)
		read, readErr := sidecar.ParseSafetyVerdictEntry(data, nil)
		if !bytes.Equal(original, data) {
			t.Fatalf("reader changed stored verdict %s", test.wire)
		}
		if test.refuse {
			if read != nil || written != nil || !errors.Is(readErr, sidecar.ErrSafetyVerdictInvalid) || !errors.Is(writeErr, sidecar.ErrSafetyVerdictInvalid) {
				t.Fatalf("%s read %v, write %v", test.wire, readErr, writeErr)
			}
			continue
		}
		if readErr != nil || writeErr != nil || !bytes.Equal(read.Bytes, original) || !bytes.Equal(written.Bytes, original) {
			t.Fatalf("%s failed to preserve its encoding, read %v, write %v", test.wire, readErr, writeErr)
		}
		if result, err := read.AutoVerdict(); result != nil || !errors.Is(err, sidecar.ErrSafetyVerdictInvalid) {
			t.Fatalf("%s produced a decision", test.wire)
		}
	}
}

// Evidence belongs only to its original request. Replacing the bytes or either hash,
// including an ambiguous verdict beside an otherwise allowing body, cannot authorize it.
func TestSafetyVerdictEntryEvidenceBinding(t *testing.T) {
	world := newTestRecordWorld(t)
	requester := world.device(true)
	request, entry, _ := testSafetyAutoFiling(t, world, requester, nil)
	pin := &bridge.AuthPin{}
	member := world.memberId
	if _, err := sidecar.SafetyAutoDecisionBody(request, member, pin, entry); err != nil {
		t.Fatal(err)
	}
	check := func(t *testing.T, changed *sidecar.SafetyVerdictEntry) {
		t.Helper()
		if decision, err := sidecar.SafetyAutoDecisionBody(request, member, pin, changed); decision != nil || !errors.Is(err, sidecar.ErrSafetyVerdictInvalid) {
			t.Fatalf("accepted changed evidence: %v", err)
		}
	}
	other, err := sidecar.NewSafetyVerdictEntry(testSafetyAllowVerdict(), sidecar.NewId(), entry.Body.GetActionId(), nil)
	if err != nil {
		t.Fatal(err)
	}
	check(t, other)
	otherAction := bytes.Clone(entry.Body.GetActionId())
	otherAction[0] ^= 1
	other, err = sidecar.NewSafetyVerdictEntry(testSafetyAllowVerdict(), request.ApprovalId(), otherAction, nil)
	if err != nil {
		t.Fatal(err)
	}
	check(t, other)
	bad := *entry
	bad.Bytes = nil
	check(t, &bad)
	bad = *entry
	bad.Sha256[0] ^= 1
	check(t, &bad)
	bad = *entry
	bad.InputsSha256[0] ^= 1
	check(t, &bad)
	bad = *entry
	bad.Bytes = append(bytes.Clone(entry.Bytes), 0x5a, 0x01, 17)
	bad.Sha256 = sha256.Sum256(bad.Bytes)
	check(t, &bad)
}

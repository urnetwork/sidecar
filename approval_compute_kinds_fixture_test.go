//go:build !ios_extension

package sidecar

// One action of each of DESIGN-COMPUTE.md §16.3's kinds as its builder stores it, for the tests of every leg that files
// one. Synthetic values only.

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A synthetic 16-byte id.
func testComputeId(fill byte) []byte {
	return bytes.Repeat([]byte{fill}, recordIdByteCount)
}

// The SHA-256 a test's kind-24 send names: field 46 as the builder stores it.
func testComputeSendSha256(t testing.TB, send *protocol.SendFields) []byte {
	t.Helper()
	stored, err := proto.MarshalOptions{Deterministic: true}.Marshal(send)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(stored)
	return sum[:]
}

// A kind-26 call's body and its SHA-256.
const testComputeServiceBody = `{"text":"buy milk"}`

func testComputeServiceSha256() []byte {
	sum := sha256.Sum256([]byte(testComputeServiceBody))
	return sum[:]
}

// One full version-5 action of each kind, as its builder fills it, with kind 5's version-5 egress_change beside them;
// kinds 19 and 21 without their sealed detail, which testComputeStored seals. Synthetic values only.
func testComputeActions(t testing.TB) map[SidecarActionKind]*protocol.CanonicalAction {
	t.Helper()
	enclave := &protocol.EnclaveFields{
		EnclaveId: testComputeId(0x51), Name: "builder", Shape: "cpu-2", Provider: "hippius", Label: "AP",
		PricePerHour: 120_000_000, Incarnation: 2,
	}
	send := &protocol.SendFields{
		TargetAgent: "reviewer", TargetAgentId: testComputeId(0x52), Mode: 1, Text: "check the build", Cwd: "/work",
		Refs: []*protocol.RefFields{{RepoId: testComputeId(0x53), Path: "notes/plan.md", Version: 7}},
	}
	return map[SidecarActionKind]*protocol.CanonicalAction{
		SidecarActionEgressChange: {
			Kind: uint32(SidecarActionEgressChange), Version: canonicalActionVersionCompute, Subject: testComputeId(0x50),
			EgressMode: uint32(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO), TookTainted: true,
		},
		SidecarActionEnclaveCreate: {
			Kind: uint32(SidecarActionEnclaveCreate), EgressMode: uint32(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO),
			Enclave: &protocol.EnclaveFields{
				EnclaveId: testComputeId(0x51), Shape: "cpu-2", Provider: "hippius", Label: "AP", PricePerHour: 120_000_000,
				Incarnation: 1,
			},
		},
		SidecarActionEnclaveEgressDirect: {
			Kind: uint32(SidecarActionEnclaveEgressDirect), Subject: testComputeId(0x54), Enclave: enclave,
		},
		SidecarActionComputeBudgetRaise: {
			Kind: uint32(SidecarActionComputeBudgetRaise),
			Budget: &protocol.BudgetFields{
				AgentId: testComputeId(0x55), Period: approvalComputeBudgetPeriodDay, Amount: 10_000_000_000,
				Current: 5_000_000_000,
			},
		},
		SidecarActionEnclaveDelete: {
			Kind: uint32(SidecarActionEnclaveDelete), Subject: testComputeId(0x54), Enclave: enclave,
		},
		SidecarActionFetchUnlistedUrl: {
			Kind: uint32(SidecarActionFetchUnlistedUrl), Host: "xn--bcher-kva.example", Url: "https://xn--bcher-kva.example/a?b=1",
			TaintReasons: []string{"web_fetch"}, Auto: &protocol.AutoFields{Basis: approvalComputeAutoBasisTaint},
		},
		SidecarActionTaintedSend: {
			Kind: uint32(SidecarActionTaintedSend), BodySha256: testComputeSendSha256(t, send), Subject: testComputeId(0x56),
			Tool: "agent_prompt", Send: send, TaintReasons: []string{"mail"},
			Auto:       &protocol.AutoFields{Basis: approvalComputeAutoBasisTaint, Rules: []uint32{1, 9}},
			EgressMode: uint32(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS), Enclave: enclave,
		},
		SidecarActionCalendarWrite: {
			Kind: uint32(SidecarActionCalendarWrite), CalendarLabel: "Work", CalendarHost: "caldav.example.com",
			CalendarEvents: []*protocol.CalendarEventAction{
				{
					Operation: approvalComputeEventOperationAdd, Uid: "u1@example.com", Title: "Lunch with Bo",
					Start: "2026-11-27T12:00:00", End: "2026-11-27T13:00:00", Zone: "Europe/Berlin", Reminders: []string{"-PT15M"},
					Source: "the mail from Bo",
				},
				{
					Operation: approvalComputeEventOperationChange, Uid: "u2@example.com", Expected: "etag-7", Title: "Standup",
					Attendees: []string{"ana@example.com"}, Mails: []string{"an update to ana@example.com"},
					Before: &protocol.CalendarEventFields{Title: "Stand-up", Attendees: []string{"ana@example.com"}},
				},
			},
			CalendarLink: testComputeId(0x57), CalendarTarget: bytes.Repeat([]byte{0x58}, recordHashByteCount),
			CalendarName: "Work", Auto: &protocol.AutoFields{Basis: approvalComputeAutoBasisAlways, Rules: []uint32{2}},
		},
		SidecarActionServiceWrite: {
			Kind: uint32(SidecarActionServiceWrite), BodySha256: testComputeServiceSha256(), Host: "api.example.com",
			TaintReasons: []string{"service_call"},
			ServiceCall: &protocol.ServiceCallFields{
				Connection: testComputeId(0x59), Label: "Notes", Service: "notes", Account: "me@example.com", Method: "POST",
				Path: "/v1/notes", ContentType: "application/json", Body: testComputeServiceBody,
				Class: approvalComputeServiceClassWrite, Feature: "notes",
			},
			Auto: &protocol.AutoFields{Basis: approvalComputeAutoBasisTaint},
		},
	}
}

// What a test's kind-19 and kind-21 actions seal.
func testComputeDetails() map[SidecarActionKind]*protocol.CanonicalActionDetail5 {
	return map[SidecarActionKind]*protocol.CanonicalActionDetail5{
		SidecarActionEnclaveCreate:      {Name: "builder", Role: approvalComputeDetailRoleAgents, Harness: "ur"},
		SidecarActionComputeBudgetRaise: {},
	}
}

// kind's test action as stored: built by NewCanonicalAction, or for kinds 19 and 21 sealed by
// NewSealedCanonicalAction5 under the test key and a fixed nonce in the test's network.
func testComputeStored(t testing.TB, kind SidecarActionKind) *StoredCanonicalAction {
	t.Helper()
	action := testComputeActions(t)[kind]
	if detail, sealed := testComputeDetails()[kind]; sealed {
		stored, err := NewSealedCanonicalAction5(action, detail, testConfigSealKey(testActionDetailGeneration),
			testActionDetailNetworkId(), testActionDetailRandom())
		if err != nil {
			t.Fatalf("kind %d: %v", kind, err)
		}
		return stored
	}
	stored, err := NewCanonicalAction(action)
	if err != nil {
		t.Fatalf("kind %d: %v", kind, err)
	}
	return stored
}

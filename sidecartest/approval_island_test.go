//go:build !sidecar_http && !sidecar_page && !ios_extension

// Approvals on Community islands (D-MCP-38; owner decision 816; §16.6's harness_ok and spend check; STORAGE-814 T52),
// on PairingNet's islands, each a device holding its own store and log (pairing_net.go). An island's device alone is
// its member's one approval-capable device, so harness_ok holds for its own request and the harness decision it signs
// spends under its island's verified state; pairing changes neither, since a paired device, bit 5 alone, is consented
// for no member (D-ACL-29) and so is no other approval-capable device. And no decision crosses a pairing: the paired
// device's device or harness decision on this device's request is refused at the signer, harness_ok refuses this
// device's request at the paired device's state, and this device's harness decision spends nothing there either. A
// presence key on one island clears harness_ok there and nowhere else, so harness_ok's refusal is the state's doing.

package sidecartest

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The island's approval states at its log's newest verified state.
func approvalIslandStates(t *testing.T, island *PairingIsland) (*sidecar.ConfigApprovalStates, *sidecar.AclGateSnapshot) {
	t.Helper()
	snapshot := island.states.current()
	if snapshot == nil {
		t.Fatalf("%s's log holds no state", island.Name())
	}
	states, err := sidecar.NewConfigApprovalStates(snapshot.Config, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	return states, snapshot
}

// An agent-config write's request the island's device files for itself, its member the approver, as the gate files one
// where no rule names another: a kind harness evidence may approve.
func approvalIslandRequest(t *testing.T, test *pairingNetTest, island *PairingIsland) *sidecar.StoredApprovalRequest {
	t.Helper()
	digest := sha256.Sum256([]byte("# rules for " + island.Name() + "\n"))
	stored, err := sidecar.NewCanonicalAction(&protocol.CanonicalAction{
		Kind: uint32(sidecar.SidecarActionAgentConfigWrite), RepoId: sidecar.NewId().Bytes(), Path: "CLAUDE.md", BaseVersion: 1,
		ContentSha256: digest[:],
	})
	if err != nil {
		t.Fatal(err)
	}
	approvalId := sidecar.NewId()
	actionId := stored.ActionId(approvalId)
	payloadSha256 := stored.PayloadSha256()
	requestBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.ApprovalRequest{
		ApprovalId: approvalId.Bytes(), ActionId: actionId[:], CanonicalAction: stored.Bytes, PayloadSha256: payloadSha256[:],
		Risk: uint32(sidecar.SidecarRiskNormal), RequesterSidecarId: island.SidecarId().Bytes(),
		Approvers: [][]byte{island.world.OwnerMemberId().Bytes()}, NotAfterMillis: test.clock.Now().Add(time.Hour).UnixMilli(),
		Version: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	request, err := sidecar.ParseStoredApprovalRequest(requestBytes)
	if err != nil {
		t.Fatal(err)
	}
	return request
}

// A decision on request signed by signer's device under its identity key, as Sidecar.SignHarnessDecision and the
// approver side sign one: harness evidence at pin, or with device the same decision on the device channel.
func approvalIslandDecision(t *testing.T, signer *PairingIsland, request *sidecar.StoredApprovalRequest, pin *bridge.AuthPin,
	device bool) *sidecar.StoredApprovalDecision {
	t.Helper()
	evidence := sha256.Sum256([]byte("an island's hook event"))
	body, err := sidecar.HarnessDecisionBody(request, signer.world.OwnerMemberId(), pin, evidence[:], time.UnixMilli(request.Request.GetNotAfterMillis()))
	if err != nil {
		t.Fatal(err)
	}
	if device {
		decision := &protocol.ApprovalDecision{}
		if err := proto.Unmarshal(body, decision); err != nil {
			t.Fatal(err)
		}
		decision.Channel, decision.EvidenceSha256 = uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE), nil
		if body, err = (proto.MarshalOptions{Deterministic: true}).Marshal(decision); err != nil {
			t.Fatal(err)
		}
	}
	signed, err := proto.Marshal(&bridge.Signed{
		Body:      body,
		SignerId:  signer.SidecarId().Bytes(),
		Signature: SigningKeyOf(signer.world.env.owner.key).Sign(sidecar.ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, body),
		Type:      uint32(bridge.SignedType_SIGNED_APPROVAL_DECISION),
	})
	if err != nil {
		t.Fatal(err)
	}
	decision, err := sidecar.ParseStoredApprovalDecision(signed)
	if err != nil {
		t.Fatal(err)
	}
	return decision
}

// Whether decision spends request's action for spender at the island's state: nil, or the refusal's code.
func approvalIslandSpend(t *testing.T, test *pairingNetTest, island *PairingIsland, decision *sidecar.StoredApprovalDecision,
	request *sidecar.StoredApprovalRequest, spender sidecar.Id) error {
	t.Helper()
	snapshot := island.states.current()
	state, err := sidecar.NewConfigSpendState(snapshot.Config, false)
	if err != nil {
		t.Fatal(err)
	}
	return sidecar.Spendable(decision, &sidecar.SpendInput{Action: request.Action, Spender: spender, Now: test.clock.Now()}, state, nil)
}

// harness_ok of island's own request at judge's state.
func approvalIslandHarnessOk(t *testing.T, test *pairingNetTest, judge *PairingIsland, requester *PairingIsland,
	request *sidecar.StoredApprovalRequest) (sidecar.Id, error) {
	t.Helper()
	states, _ := approvalIslandStates(t, judge)
	return sidecar.HarnessOk(states, &sidecar.HarnessOkArgs{Request: request, Requester: requester.SidecarId(), Now: test.clock.Now()})
}

// Registers a presence key of the island's member on the island's own log, signed by its device.
func approvalIslandPresenceKey(t *testing.T, test *pairingNetTest, island *PairingIsland, seed string) {
	t.Helper()
	key := NewFixturePresenceKey(seed, bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
	purpose, ok := sidecar.ConfigStatementPurpose(bridge.SignedType_SIGNED_KEY_REGISTER)
	if !ok {
		t.Fatal("a key registration has no purpose")
	}
	var registerErr error
	_, err := island.post(test.ctx, nil, func() []byte {
		body, err := key.RegisterBody(&protocol.KeyRegister{
			Header: island.world.Header(), MemberId: island.world.OwnerMemberId().Bytes(),
			NotAfter: test.clock.Now().Add(365 * 24 * time.Hour).UnixMilli(),
		})
		if err != nil {
			registerErr = err
			return nil
		}
		signed, err := proto.MarshalOptions{Deterministic: true}.Marshal(&bridge.Signed{
			Body:      body,
			SignerId:  island.SidecarId().Bytes(),
			Signature: SigningKeyOf(island.world.env.owner.key).Sign(purpose, bridge.SignedType_SIGNED_KEY_REGISTER, body),
			Type:      uint32(bridge.SignedType_SIGNED_KEY_REGISTER),
		})
		if err != nil {
			registerErr = err
		}
		return signed
	})
	if err := errors.Join(registerErr, err); err != nil {
		t.Fatalf("%s's presence key: %v", island.Name(), err)
	}
}

// An island's device alone is its member's one approval-capable device: harness_ok holds for its own request, naming
// the member, and the harness decision it signs at its state spends for it there. Paired with another island the same
// holds, the paired device being no approval-capable device of the member, and the decision still spends. A presence
// key the member registers on that island clears harness_ok there, while the paired island, whose log holds no such
// key, still holds it for its own request.
func TestApprovalOnAnIslandTakesHarnessEvidence(t *testing.T) {
	test := newPairingNetTest(t)
	a, b := test.island("a"), test.island("b")
	member := a.world.OwnerMemberId()
	spends := func(name string, request *sidecar.StoredApprovalRequest) {
		t.Helper()
		approver, err := approvalIslandHarnessOk(t, test, a, a, request)
		if err != nil || approver != member {
			t.Fatalf("%s: harness_ok %s, %v", name, approver, err)
		}
		_, snapshot := approvalIslandStates(t, a)
		decision := approvalIslandDecision(t, a, request, snapshot.Pin, false)
		if err := approvalIslandSpend(t, test, a, decision, request, a.SidecarId()); err != nil {
			t.Fatalf("%s: the harness decision does not spend: %v", name, err)
		}
	}
	spends("an island alone", approvalIslandRequest(t, test, a))

	test.pair(a, b)
	states, _ := approvalIslandStates(t, a)
	if states.ApprovalCapable(b.SidecarId(), member) || states.OtherApprovalCapable(member, a.SidecarId()) {
		t.Fatal("the paired device is an approval-capable device of the member")
	}
	if _, ok := states.DeviceMember(b.SidecarId()); ok {
		t.Fatal("the paired device is a device of the member")
	}
	spends("paired", approvalIslandRequest(t, test, a))

	approvalIslandPresenceKey(t, test, a, "island a's presence key")
	if states, _ := approvalIslandStates(t, a); !states.HoldsPresenceKey(member) {
		t.Fatal("the island's state holds no presence key of the member")
	}
	if _, err := approvalIslandHarnessOk(t, test, a, a, approvalIslandRequest(t, test, a)); !errors.Is(err, sidecar.ErrHarnessNotOk) ||
		!strings.Contains(err.Error(), "presence key") {
		t.Fatalf("harness_ok with the member's presence key at the island: %v", err)
	}
	if states, _ := approvalIslandStates(t, b); states.HoldsPresenceKey(member) {
		t.Fatal("the paired island's state holds the member's presence key")
	}
	if approver, err := approvalIslandHarnessOk(t, test, b, b, approvalIslandRequest(t, test, b)); err != nil || approver != member {
		t.Fatalf("harness_ok at the paired island, which holds no presence key: %s, %v", approver, err)
	}
}

// No decision crosses a pairing: at a's state, b's device decision on a's request and b's harness decision on it are
// refused at the signer; harness_ok refuses a's request at b's state, where a is a paired device and no device of the
// member; and a's own harness decision, which spends at a's state, spends nothing at b's, for a or for b.
func TestApprovalNoDecisionCrossesAPairing(t *testing.T) {
	test := newPairingNetTest(t)
	a, b := test.island("a"), test.island("b")
	test.pair(a, b)
	request := approvalIslandRequest(t, test, a)
	_, snapshotA := approvalIslandStates(t, a)
	_, snapshotB := approvalIslandStates(t, b)
	// the signer refused, for why: a paired device approves for no member, and harness evidence is its signer's own
	const notCapable, notOwn = "no approval-capable device", "another sidecar signed"
	refusedAtSigner := func(name string, err error, why string) {
		t.Helper()
		var refusal *sidecar.SpendRefusal
		if !errors.As(err, &refusal) || refusal.Code != sidecar.SpendRefusalSigner || !strings.Contains(err.Error(), why) {
			t.Errorf("%s: %v, want the signer refused: %s", name, err, why)
		}
	}
	refusedAtSigner("b's device decision at a", approvalIslandSpend(t, test, a, approvalIslandDecision(t, b, request, snapshotA.Pin, true), request, a.SidecarId()), notCapable)
	refusedAtSigner("b's harness decision at a", approvalIslandSpend(t, test, a, approvalIslandDecision(t, b, request, snapshotA.Pin, false), request, a.SidecarId()), notOwn)
	if _, err := approvalIslandHarnessOk(t, test, b, a, request); !errors.Is(err, sidecar.ErrHarnessNotOk) ||
		!strings.Contains(err.Error(), "no approval-capable device") {
		t.Errorf("harness_ok of a's request at b's state: %v", err)
	}
	own := approvalIslandDecision(t, a, request, snapshotA.Pin, false)
	if err := approvalIslandSpend(t, test, a, own, request, a.SidecarId()); err != nil {
		t.Fatalf("a's harness decision at a: %v", err)
	}
	refusedAtSigner("a's harness decision at b, spent by a", approvalIslandSpend(t, test, b, own, request, a.SidecarId()), notCapable)
	refusedAtSigner("a's harness decision at b, spent by b", approvalIslandSpend(t, test, b, own, request, b.SidecarId()), notOwn)
	atB := approvalIslandDecision(t, a, request, snapshotB.Pin, false)
	refusedAtSigner("a's harness decision at b's pin", approvalIslandSpend(t, test, b, atB, request, a.SidecarId()), notCapable)
	if !bytes.Equal(own.Decision.GetRequesterSidecarId(), a.SidecarId().Bytes()) {
		t.Fatal("the decision names another requester")
	}
}

//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The mail enclave's own gate (enclave_indexer_listen_gate.go), as Sidecar.Authorize asks it: the receiver's listen passes
// with the designation and ends with it, nothing waits for a person, and every other action is refused as with no gate.

package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Counts its runs, each of which must come under no approval.
type testIndexerListenEffect struct {
	t     *testing.T
	count int
}

func (self *testIndexerListenEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	if len(effectKey) != 0 {
		self.t.Error("the listen ran under an approval")
	}
	self.count += 1
	return nil, nil
}

func TestEnclaveIndexerListensByItsDesignationAlone(t *testing.T) {
	boot := newTestEnclaveIndexerBoot(t)
	net := &testMailEnclaveNet{testEnclaveNet: boot.net}
	net.turnEnclaveMailOn()
	enclaveId, err := IdFromBytes(boot.joined.Bootstrap.GetEnclaveId())
	if err != nil {
		t.Fatal(err)
	}
	engine := NewAclEngine(boot.guest.sidecarId, nil, nil, nil)
	boot.running.ConfigFollower().aclEngine = engine
	// what the follower does with each entry
	install := func() {
		t.Helper()
		if err := engine.Install(net.acl(), nil); err != nil {
			t.Fatal(err)
		}
		boot.clock.advance(time.UnixMilli(net.timeMs).Sub(boot.clock.Now()))
	}
	install()
	effect := &testIndexerListenEffect{t: t}
	listen := func(subject Id, names []string, allow ...string) *SidecarAction {
		t.Helper()
		stored, err := NewCanonicalAction(&protocol.CanonicalAction{
			Kind: uint32(SidecarActionListen), Subject: subject.Bytes(), GrantDst: names, GrantAllow: allow,
		})
		if err != nil {
			t.Fatal(err)
		}
		action, err := NewSidecarAction(stored, SidecarRiskNormal, SidecarRiskNormal, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		action.Effect = effect
		return action
	}
	receiver := []string{socketListenGrantDstPrefix + aclMailReceiverName}
	mail := func() *SidecarAction { return listen(boot.guest.sidecarId, receiver, socketListenGrantAllow) }
	refused := func(what string, action *SidecarAction, decision *bridge.Signed, want error) {
		t.Helper()
		count := effect.count
		err := boot.running.Authorize(t.Context(), action, decision)
		var pending *ApprovalPendingError
		if !errors.Is(err, want) || errors.As(err, &pending) || effect.count != count {
			t.Errorf("%s: %v, and it ran %d times", what, err, effect.count-count)
		}
	}
	passes := func(what string) {
		t.Helper()
		action, count := mail(), effect.count
		if err := boot.running.Authorize(t.Context(), action, nil); err != nil || effect.count != count+1 ||
			action.Outcome == nil || action.Outcome.State != ApprovalOutcomeDone {
			t.Errorf("%s: %v, and it ran %d times", what, err, effect.count-count)
		}
	}

	refused("before the room's services start", mail(), nil, errSidecarGateAbsent)
	indexer, err := boot.running.StartEnclaveIndexer(t.Context(), boot.joined, boot.address)
	if err != nil {
		t.Fatal(err)
	}
	defer indexer.Service.Close()
	refused("before the yes", mail(), nil, ErrApprovalRefused)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.designation(enclaveId, false))
	install()
	refused("named without the mail", mail(), nil, ErrApprovalRefused)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.designation(enclaveId, true))
	install()
	passes("under the yes")
	passes("asked again")

	// nothing beside that one listen
	refused("another name", listen(boot.guest.sidecarId, []string{"sock:smtp/587/submit"}, socketListenGrantAllow), nil, ErrApprovalRefused)
	refused("a second name", listen(boot.guest.sidecarId, append([]string{"sock:smtp/587/submit"}, receiver...), socketListenGrantAllow), nil, ErrApprovalRefused)
	refused("a dial of it", listen(boot.guest.sidecarId, receiver, "dial"), nil, ErrApprovalRefused)
	refused("for another device", listen(net.owner.sidecarId, receiver, socketListenGrantAllow), nil, ErrApprovalRefused)
	refused("with a decision", mail(), &bridge.Signed{}, ErrApprovalRefused)
	runId := NewId()
	fromRun := mail()
	fromRun.RunId = &runId
	refused("from a run", fromRun, nil, ErrApprovalRefused)
	for _, kind := range SidecarOutwardKinds() {
		if kind == SidecarActionListen || sidecarGatePolicies[kind] != nil {
			continue
		}
		other := mail()
		other.Kind = kind
		if err := boot.running.gate().Authorize(t.Context(), other, nil); !errors.Is(err, errSidecarGateAbsent) {
			t.Errorf("an action of kind %d: %v", kind, err)
		}
	}

	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.retirement(enclaveId))
	install()
	refused("once the designation ended", mail(), nil, ErrApprovalRefused)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.designation(enclaveId, true))
	install()
	passes("named again")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(boot.guest, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	// even before its engine has that entry
	refused("once the room was removed", mail(), nil, ErrEnclaveDaemonUnavailable)
	indexer.Service.Close()
	refused("once the room's services ended", mail(), nil, errSidecarGateAbsent)
}

// A host that has a gate keeps it.
func TestEnclaveIndexerKeepsAGateThatStands(t *testing.T) {
	boot := newTestEnclaveIndexerBoot(t)
	gate := &enclaveIndexerListenGate{}
	defer boot.running.InstallGate(gate)()
	indexer, err := boot.running.StartEnclaveIndexer(t.Context(), boot.joined, boot.address)
	if err != nil {
		t.Fatal(err)
	}
	if boot.running.gate() != SidecarGate(gate) {
		t.Error("another gate replaced it")
	}
	indexer.Service.Close()
	if boot.running.gate() != SidecarGate(gate) {
		t.Error("the end of the room's services took it away")
	}
}

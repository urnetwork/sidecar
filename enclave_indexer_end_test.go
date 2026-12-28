//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// The end of the network's mail computer: its removal ends its designation too, or nobody could ever set up another one,
// and a start takes no designation that a person took back (DESIGN-COMPUTE 11.10, 11.11).

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The Owner's device over the net's own log, with a broker that has no row of any enclave left.
type testIndexerEnd struct {
	*testMailEnclaveNet
	host      *enclaveBrokerSource
	authority *storageJoinTestAuthority
	api       *testDeltaApi
	// how many of the device's posts the log has
	taken int
}

func newTestIndexerEnd(t *testing.T) *testIndexerEnd {
	t.Helper()
	net := newTestMailEnclaveNet(t)
	net.turnEnclaveMailOn()
	world := newRevokeTestWorld(t)
	device := world.sidecar
	func() {
		device.stateLock.Lock()
		defer device.stateLock.Unlock()
		identity := *device.identity
		identity.NetworkId, identity.SidecarId = net.networkId, net.owner.sidecarId
		device.identity = &identity
	}()
	world.clock.advance(time.UnixMilli(net.timeMs).Sub(world.clock.Now()))
	test := &testIndexerEnd{
		testMailEnclaveNet: net, api: world.deltaApi,
		authority: &storageJoinTestAuthority{testActAuthority: newTestActAuthority(), state: net.log.State()},
	}
	t.Cleanup(device.InstallAuthority(test.authority))
	client := newTestEnclaveClient(t, testEnclaveClientBrokerUrl, &testComputeCredentials{tokens: []string{"synthetic-compute-token"}},
		func(request *http.Request) (*http.Response, error) {
			return testEnclaveClientReply(http.StatusNotFound, "application/json", []byte(`{"code":"not_found"}`)), nil
		})
	test.host = &enclaveBrokerSource{device: device, clock: device.clock, view: client.Get, state: device.verifiedConfigState,
		settings: func(ctx context.Context, enclaveId Id) (*EnclaveSettingsRead, error) {
			return &EnclaveSettingsRead{EnclaveId: enclaveId, Version: 1}, nil
		}}
	return test
}

// The device reads the log as it is now.
func (self *testIndexerEnd) read() {
	self.authority.stateLock.Lock()
	defer self.authority.stateLock.Unlock()
	self.authority.state = self.log.State()
}

// What the device signed since the last look, by type. The log takes the first count of them.
func (self *testIndexerEnd) take(count int) []bridge.SignedType {
	self.t.Helper()
	types := []bridge.SignedType{}
	posts := self.api.postsSoFar()
	for index, post := range posts[self.taken:] {
		signed := &bridge.Signed{}
		if err := proto.Unmarshal(post, signed); err != nil {
			self.t.Fatal(err)
		}
		signedType := bridge.SignedType(signed.GetType())
		types = append(types, signedType)
		if count <= index {
			continue
		}
		switch signedType {
		case bridge.SignedType_SIGNED_SIDECAR_REVOKE:
			revoke := &bridge.SidecarRevoke{}
			if err := proto.Unmarshal(signed.GetBody(), revoke); err != nil {
				self.t.Fatal(err)
			}
			revoke.Header = self.header()
			self.mustPost(self.owner, signedType, revoke)
		case bridge.SignedType_SIGNED_INDEXER_SET:
			designation := &protocol.IndexerSet{}
			if err := proto.Unmarshal(signed.GetBody(), designation); err != nil {
				self.t.Fatal(err)
			}
			designation.Header = self.header()
			self.mustPost(self.owner, signedType, designation)
		default:
			self.t.Fatalf("the device signed %s", signedType)
		}
	}
	self.taken = len(posts)
	self.read()
	return types
}

func (self *testIndexerEnd) status(target EnclaveLifecycleTarget) EnclaveRemovalStatus {
	self.t.Helper()
	status, err := self.host.status(self.t.Context(), target)
	if err != nil {
		self.t.Fatal(err)
	}
	return status
}

// A stop leaves the designation for the next start. The removal ends it, also where only the revocation landed, and the
// network can name another enclave then.
func TestRemovingTheMailComputerLetsAnotherBeSetUp(t *testing.T) {
	test := newTestIndexerEnd(t)
	enclaveId, nextId := testConfigId("the mail enclave"), testConfigId("the next mail enclave")
	first := test.letIn("the first mail incarnation", enclaveId)
	test.mustPost(test.owner, bridge.SignedType_SIGNED_INDEXER_SET, test.designation(enclaveId, true))
	test.read()
	effectKey := sha256.Sum256([]byte("the removal"))
	revokeType, setType := bridge.SignedType_SIGNED_SIDECAR_REVOKE, bridge.SignedType_SIGNED_INDEXER_SET

	// it stops: the address goes, the designation stands
	target := EnclaveLifecycleTarget{EnclaveId: enclaveId, SidecarId: first.sidecarId, Incarnation: 1}
	if err := test.host.device.revokeEnclave(t.Context(), target, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED); err != nil {
		t.Fatal("the stop", err)
	}
	if types := test.take(1); !slices.Equal(types, []bridge.SignedType{revokeType}) {
		t.Fatalf("a stop signed %v", types)
	}
	if !test.log.State().enclaveIndexerNamed(enclaveId) || test.status(target).Revoked {
		t.Fatal("a stop ended the designation, or the removal has nothing left to end")
	}

	// it starts again under the same designation: what a start revokes first leaves it too. Then it is removed.
	test.letIn("the second mail incarnation", enclaveId)
	test.read()
	if err := test.host.sweep(t.Context(), target, effectKey[:]); err != nil {
		t.Fatal("a start's revocation", err)
	}
	if types := test.take(1); !slices.Equal(types, []bridge.SignedType{revokeType}) || !test.log.State().enclaveIndexerNamed(enclaveId) {
		t.Fatalf("a start's revocation signed %v, or ended the designation", types)
	}
	second := test.letIn("the third mail incarnation", enclaveId)
	test.read()
	target.SidecarId, target.Incarnation = second.sidecarId, 2
	if status := test.status(target); !status.Known || status.Revoked || !status.CardsRetired {
		t.Fatalf("before the removal: %+v", status)
	}
	if err := test.host.revoke(t.Context(), target, effectKey[:]); err != nil {
		t.Fatal("the removal", err)
	}
	// the device stops between the two: only the revocation landed
	if types := test.take(1); !slices.Equal(types, []bridge.SignedType{revokeType, setType}) {
		t.Fatalf("a removal signed %v", types)
	}
	if status := test.status(target); status.Revoked {
		t.Fatal("a removal whose designation stands counts as done")
	}
	test.mustRefuse(test.owner, setType, test.designation(nextId, true), ErrConfigRule)
	if err := test.host.revoke(t.Context(), target, effectKey[:]); err != nil {
		t.Fatal("the removal again", err)
	}
	if types := test.take(1); !slices.Equal(types, []bridge.SignedType{setType}) {
		t.Fatalf("the rest of a removal signed %v", types)
	}
	if status := test.status(target); !status.Known || !status.Revoked || !status.VmGone || !status.CardsRetired {
		t.Fatalf("after the removal: %+v", status)
	}
	// nothing is left to sign
	if err := test.host.revoke(t.Context(), target, effectKey[:]); err != nil || len(test.take(0)) != 0 {
		t.Fatalf("a removal that is done signed again: %v", err)
	}
	if _, stands := test.log.State().EnclaveIndexer(test.timeMs, 0, nil); stands {
		t.Fatal("the network still has a mail indexer")
	}
	test.letIn("the next mail incarnation", nextId)
	test.mustPost(test.owner, setType, test.designation(nextId, true))
	test.everyReaderAgrees()
}

// A machine that ended is revoked before the next one is let in, as lost only on the broker's word that its seller lost
// it, and one that still runs, or a view of an earlier one, revokes nothing.
func TestAnEndedMailComputerIsRevokedForItsReason(t *testing.T) {
	test := newTestIndexerEnd(t)
	enclaveId := testConfigId("the mail enclave")
	view := &protocol.EnclaveView{EnclaveId: enclaveId.Bytes(), Provider: EnclaveProviderCathedral}
	test.host.view = func(context.Context, Id) (*protocol.EnclaveView, error) { return view, nil }
	target := EnclaveLifecycleTarget{EnclaveId: enclaveId}
	for index, each := range []struct {
		name    string
		seen    uint64
		state   protocol.EnclaveState
		failure string
		want    bridge.SidecarRevokeReason
		fails   error
	}{
		{name: "running", seen: 1, state: protocol.EnclaveState_ENCLAVE_STATE_RUNNING, fails: ErrEnclaveLaunchChanged},
		{name: "stopping", seen: 1, state: protocol.EnclaveState_ENCLAVE_STATE_STOPPING, fails: ErrEnclaveLaunchChanged},
		{name: "an earlier one", seen: 0, state: protocol.EnclaveState_ENCLAVE_STATE_STOPPED, fails: ErrEnclaveSettingsConflict},
		{name: "stopped", seen: 1, state: protocol.EnclaveState_ENCLAVE_STATE_STOPPED, want: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED},
		{name: "failed", seen: 1, state: protocol.EnclaveState_ENCLAVE_STATE_FAILED, want: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED},
		{name: "lost", seen: 1, state: protocol.EnclaveState_ENCLAVE_STATE_FAILED, failure: EnclaveFailureLost, want: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST},
		{name: "a later one runs", seen: 2, state: protocol.EnclaveState_ENCLAVE_STATE_RUNNING, want: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED},
	} {
		incarnation := test.letIn("the mail incarnation "+string(rune('a'+index)), enclaveId)
		test.read()
		target.SidecarId, target.Incarnation = incarnation.sidecarId, uint64(index)+1
		view.Incarnation, view.State, view.Failure = uint64(index)+each.seen, each.state, each.failure
		posts := len(test.api.postsSoFar())
		if err := test.host.settlePredecessor(t.Context(), target); !errors.Is(err, each.fails) {
			t.Errorf("%s: %v", each.name, err)
		}
		signed := test.api.postsSoFar()[posts:]
		if each.fails != nil {
			if len(signed) != 0 {
				t.Errorf("%s: %d acts were signed", each.name, len(signed))
			}
			continue
		}
		post, revoke := &bridge.Signed{}, &bridge.SidecarRevoke{}
		if len(signed) != 1 || proto.Unmarshal(signed[0], post) != nil || proto.Unmarshal(post.GetBody(), revoke) != nil || revoke.GetReason() != each.want {
			t.Errorf("%s: %d acts, for %s", each.name, len(signed), revoke.GetReason())
		}
		test.take(1)
	}
}

// Which start of the mail computer names it: the first that is let in, whatever its number. A later one goes on under the
// designation that stands, and brings back none that was taken back.
func TestOnlyTheFirstMailComputerLetInIsNamed(t *testing.T) {
	enclaveId, otherId := testConfigId("the mail enclave"), testConfigId("another mail enclave")
	designate := func(net *testMailEnclaveNet, incarnation testConfigDevice, number uint64) error {
		device, _ := testIndexerMember(t, net.testEnclaveNet, net.owner)
		// the settings file names no earlier one as let in, as once it dropped its oldest attempts: the log alone says who was
		file := &EnclaveSettingsFile{EnclaveId: enclaveId, Role: "indexer"}
		for earlier := uint64(1); earlier < number; earlier++ {
			file.Incarnations = append(file.Incarnations, &EnclaveProvisionState{Incarnation: earlier, Step: EnclaveStepCreate})
		}
		file.Incarnations = append(file.Incarnations, &EnclaveProvisionState{Incarnation: number, Step: EnclaveStepAdmitted, SidecarId: &incarnation.sidecarId})
		attempt := &enclaveAttempt{
			host: &EnclaveProvisioner{device: device}, review: EnclaveLaunchReview{EnclaveId: enclaveId, Role: "indexer", NetworkId: net.networkId, DeviceId: net.owner.sidecarId},
			target: EnclaveLifecycleTarget{EnclaveId: enclaveId, SidecarId: incarnation.sidecarId, Incarnation: number}, file: file,
		}
		return attempt.designate(t.Context())
	}
	// this device has no config key, so what is to be signed ends there
	signs := ErrEnclaveIndexerUnavailable
	for name, each := range map[string]struct {
		number uint64
		before func(net *testMailEnclaveNet)
		want   error
	}{
		"the first": {number: 1, want: signs},
		// the ones before it failed before they were let in
		"the first let in is the third": {number: 3, want: signs},
		"it stands": {number: 2, before: func(net *testMailEnclaveNet) {
			net.letIn("the one before", enclaveId)
			net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.designation(enclaveId, true))
		}},
		"taken back": {number: 2, want: ErrEnclaveSettingsConflict, before: func(net *testMailEnclaveNet) {
			net.letIn("the one before", enclaveId)
			net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.designation(enclaveId, true))
			net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.retirement(enclaveId))
		}},
		"another enclave's stands": {number: 1, want: ErrEnclaveSettingsConflict, before: func(net *testMailEnclaveNet) {
			net.letIn("another's", otherId)
			net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.designation(otherId, true))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			net := newTestMailEnclaveNet(t)
			net.turnEnclaveMailOn()
			if each.before != nil {
				each.before(net)
			}
			if err := designate(net, net.letIn("this one", enclaveId), each.number); !errors.Is(err, each.want) {
				t.Fatalf("got %v, want %v", err, each.want)
			}
		})
	}
}

// A provisioner starts the next machine with the revocation that leaves the designation, where the lifecycle has one.
func TestAStartsRevocationIsNotTheRemovals(t *testing.T) {
	called := ""
	revocation := func(name string) func(context.Context, EnclaveLifecycleTarget, []byte) error {
		return func(context.Context, EnclaveLifecycleTarget, []byte) error {
			called = name
			return nil
		}
	}
	for _, test := range []struct {
		sweep func(context.Context, EnclaveLifecycleTarget, []byte) error
		want  string
	}{
		{sweep: revocation("the start's"), want: "the start's"},
		{want: "the removal's"},
	} {
		provisioner := &EnclaveProvisioner{lifecycle: &EnclaveLifecycle{Keeper: &EnclaveKeeper{}, Revoke: revocation("the removal's"), sweep: test.sweep}}
		provisioner.bindLifecycle()
		if err := provisioner.revoke(t.Context(), EnclaveLifecycleTarget{}, nil); err != nil || called != test.want {
			t.Errorf("a start revokes by %s, not by %s: %v", called, test.want, err)
		}
	}
}

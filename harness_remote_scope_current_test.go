//go:build !ios_extension && !sidecar_http && !js

// Keep one scope per signed discovery, including during a transport open.
package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A change to the signed enrollment invalidates every copy. Sharing
// the lock across checks cannot substitute for checking the live state.
func TestRemoteHarnessesTargetsShareCurrentScope(t *testing.T) {
	core, net := testRemoteHarnessController(t)
	first, second := net.admitRemoteHarnessDevice("first"), net.admitRemoteHarnessDevice("second")
	key := net.registerRemoteHarnessKey(first, "first key", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	net.registerRemoteHarnessKey(second, "second key", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	var opened RemoteHarnessTarget
	detach, err := core.InstallRemoteHarnessHost(RemoteHarnessHost{
		Observe: func(context.Context, RemoteHarnessTarget) (*RemoteHarnessObservation, error) {
			return &RemoteHarnessObservation{Allowed: true, Answered: true}, nil
		},
		Open: func(_ context.Context, target RemoteHarnessTarget, _ Id) (*HarnessRemoteSessionArgs, error) {
			opened = target
			return nil, ErrRemoteHarnessUnavailable
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer detach()
	_, targets, host, err := core.remoteHarnessList(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	a := targets["device:"+first.sidecarId.String()]
	b := targets["device:"+second.sidecarId.String()]
	if a.scope == nil || a.scope != b.scope || a.scopeLock == nil || a.scopeLock != b.scopeLock || !a.currentScope() || !b.currentScope() {
		t.Fatal("sibling targets lost the live discovery scope")
	}
	if _, err := core.openRemoteHarnessTarget(t.Context(), host, a, NewId()); !errors.Is(err, ErrRemoteHarnessUnavailable) ||
		opened.scope != a.scope || opened.scopeLock != a.scopeLock {
		t.Fatal("opening a copy replaced its scope", err)
	}
	// DUE-17 to DUE-20. Another write of this device, or a check on another host, holds what the scope reads for a
	// moment. That refuses no link: the check waits for it, but not for ever.
	core.settings = DefaultSidecarSettings()
	for _, lock := range []interface {
		Lock()
		Unlock()
	}{&core.enrollLock, &core.stateLock, a.scope.keychain.persistLock} {
		core.settings.Ssh.ScopeBusyTimeout = time.Millisecond
		lock.Lock()
		busy := a.currentScope()
		core.settings.Ssh.ScopeBusyTimeout = time.Hour
		answered, checking := make(chan bool, 1), make(chan struct{})
		go func() {
			close(checking)
			answered <- a.currentScope()
		}()
		<-checking
		lock.Unlock()
		if busy || !<-answered {
			t.Fatal("a check of a busy scope answered while it was busy, or refused it afterwards")
		}
	}
	// DUE-24. A run reads its instructions while the scope is checked, as for each link that opens. The read waits for
	// the check and is not refused.
	allowed := make(chan bool, 1)
	if err := a.scope.withCurrent(func() error {
		go func() {
			unlock, ok := core.lockEnrollCheck()
			if ok {
				unlock()
			}
			allowed <- ok
		}()
		awaitTestParked(t, "a read during a check of the scope", "sync.Mutex.Lock", "sidecar.(*Sidecar).lockEnrollCheck", allowed)
		return nil
	}); err != nil || !<-allowed {
		t.Fatal("a read during a check of the scope was refused", err)
	}
	// DUE-16 to DUE-20. A new repo moves the configuration, as an agent's own does when its host starts it. That takes no
	// device's right to reach that host away, so its links go on. A new device or a revoked key ends every copy.
	pinned := a.scope.state
	repo := testConfigId("a later repo")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: repo.Bytes(),
		Kind: protocol.RepoKind_REPO_KIND_VAULT})
	if net.log.State() == pinned || net.log.State().Repo(repo) == nil || a.scope.Current() {
		t.Fatal("the new repo did not move the configuration")
	}
	if !a.currentScope() || !b.currentScope() || !opened.currentScope() {
		t.Fatal("a new repo ended the links between its member's devices")
	}
	_, later, _, err := core.remoteHarnessList(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	net.admitRemoteHarnessDevice("third")
	if a.currentScope() || later["device:"+second.sidecarId.String()].currentScope() {
		t.Fatal("the original scope survived a new device")
	}
	_, later, _, err = core.remoteHarnessList(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	c := later["device:"+second.sidecarId.String()]
	if !c.currentScope() {
		t.Fatal("a scope found under the new enrollment does not stand")
	}
	net.mustPost(first, bridge.SignedType_SIGNED_KEY_REVOKE, &protocol.KeyRevoke{Header: net.header(), KeyId: key.KeyId})
	if a.currentScope() || b.currentScope() || opened.currentScope() || c.currentScope() {
		t.Fatal("the original scope survived a signed revocation")
	}
}

// BOT-14, TEE-13. A link to the person's own enclave outlives a later configuration as one to a device does. It ends with
// the enclave's admission, and another enclave's name on the same incarnation is given nothing.
func TestRemoteHarnessEnclaveLinkStandsUnderALaterConfiguration(t *testing.T) {
	core, net := testRemoteHarnessController(t)
	enclaveId := NewEnclaveId()
	incarnation := net.incarnation("studio incarnation 1")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(incarnation, net.member, enclaveId))
	detach, err := core.InstallRemoteHarnessHost(RemoteHarnessHost{
		Enclaves: func(context.Context, Id) ([]RemoteHarnessEnclave, error) {
			return []RemoteHarnessEnclave{{Name: "studio", EnclaveId: enclaveId, SidecarId: incarnation.sidecarId, Incarnation: 1, State: "running"}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer detach()
	_, targets, _, err := core.remoteHarnessList(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	studio := targets["enclave:studio"]
	if !studio.currentScope() || !studio.standing() || !studio.own() {
		t.Fatal("an enclave found now does not stand, or isn't the member's own")
	}
	// under the very configuration it was found by, another member's enclave is not the caller's own (Q-HARN-8)
	guest := studio
	guest.MemberId = NewId()
	if !guest.currentScope() || guest.own() {
		t.Fatal("another member's enclave passes for the caller's own")
	}
	net.admitRemoteHarnessDevice("tablet")
	if studio.currentScope() || !studio.standing() {
		t.Fatalf("under a later configuration the enclave is current %t and stands %t", studio.currentScope(), studio.standing())
	}
	other, stopped := studio, studio
	other.EnclaveId, stopped.writer = NewEnclaveId(), Id{}
	if other.standing() || stopped.standing() {
		t.Fatal("an incarnation admitted for one enclave stands for another, or one that never ran does")
	}
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
		net.revocation(incarnation, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	if studio.standing() {
		t.Fatal("the link survives the enclave's admission")
	}
}

// ENC-2. An agent started in the person's own enclave goes on past a later statement in the network's log, as the one it
// makes itself with its first message is, and ends with the enclave's admission.
func TestStartedEnclaveChildOutlivesALaterConfiguration(t *testing.T) {
	core, net := testRemoteHarnessController(t)
	enclaveId, caller := NewEnclaveId(), net.sponsorDevice.sidecarId
	incarnation := net.incarnation("studio incarnation 1")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(incarnation, net.member, enclaveId))
	detach, err := core.InstallRemoteHarnessHost(RemoteHarnessHost{
		Enclaves: func(context.Context, Id) ([]RemoteHarnessEnclave, error) {
			return []RemoteHarnessEnclave{{Name: "studio", EnclaveId: enclaveId, SidecarId: incarnation.sidecarId, Incarnation: 1, State: "running"}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer detach()
	fields := testEnclaveBootstrapVectorFields()[0].args(t)
	fields.EnclaveId, fields.NetworkId, fields.SidecarId, fields.Incarnation = enclaveId, net.networkId, incarnation.sidecarId, 1
	bootstrap, err := NewEnclaveBootstrap(fields, DefaultEnclaveFormatSettings())
	if err != nil {
		t.Fatal(err)
	}
	data, err := MarshalEnclaveSettingsFile(&EnclaveSettingsFile{
		Version: 1, EnclaveId: enclaveId, Name: "studio", Shape: "cpu-4", Role: "agents", Provider: "reference", Label: "AP", Egress: string(EnclaveEgressNone),
		Incarnations: []*EnclaveProvisionState{{Incarnation: 1, Step: EnclaveStepRunning, Tries: 1, Bootstrap: bootstrap, SidecarId: &incarnation.sidecarId}},
	}, DefaultEnclaveSettings())
	if err != nil {
		t.Fatal(err)
	}
	vault := newTestEnclaveStoreWorld()
	vault.authority = &testMemberConfigAuthority{members: map[Id]Id{caller: net.member}, consented: map[Id]bool{caller: true},
		approvalCapable: map[Id]bool{caller: true}, vaults: map[Id]Id{net.member: vault.vaultId}}
	vault.vault.put(EnclaveSettingsPath(enclaveId), caller, data)
	components := core.compute.Load().(*sidecarComputeComponents)
	entries, setTiers := testHarnessRemoteEnclaveTiers(t, core, net, "reference", vault.storeOf(t, caller))
	testAddComputeEntries(core, entries...)
	t.Cleanup(func() { core.compute.Store(components) })

	_, targets, _, err := core.remoteHarnessList(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	started := &harnessChildGrant{owner: core, target: targets["enclave:studio"], parent: &harnessAgent{}}
	if started.reach, err = core.childReach(t.Context(), started.target); err != nil {
		t.Fatal(err)
	}
	if !started.stands(t.Context()) {
		t.Fatal("an agent was refused as it was started")
	}
	// the device reads the policy of a new statement a moment after the statement: the agent goes on meanwhile, and a
	// request for new work there waits for it
	waits := 0
	core.clock = &testWaitClock{fixedClock: fixedClock{at: core.clock.Now()}, until: func() {
		waits += 1
		setTiers(nil)
	}}
	net.admitRemoteHarnessDevice("tablet")
	if started.target.currentScope() || !started.stands(t.Context()) || waits != 0 {
		t.Fatalf("an agent in an enclave ended as a tablet joined, after %d waits", waits)
	}
	if _, err := started.changed(t.Context()); err != nil || waits != 1 {
		t.Fatalf("a request as a tablet joined: %v, after %d waits for the policy", err, waits)
	}
	// the enclave's tier is asked of new work alone: what runs there goes on (DESIGN-COMPUTE 59.5)
	setTiers([]ModelTier{ModelTierLight})
	tierOff := (*ComputeModelRefusedError)(nil)
	if _, err := started.changed(t.Context()); !errors.As(err, &tierOff) || tierOff.Rule != ComputeModelRuleTier {
		t.Fatalf("a request for an enclave whose tier is off: %v", err)
	}
	if !started.stands(t.Context()) {
		t.Fatal("an agent in an enclave ended as the enclave's tier was switched off")
	}
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
		net.revocation(incarnation, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	if started.stands(t.Context()) {
		t.Fatal("an agent goes on in an enclave whose admission ended")
	}
}

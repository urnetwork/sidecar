//go:build !ios_extension && !sidecar_http && !js

// The Harness attach between this island's device and one it is paired with (D-ACL-29; DESIGN-COMPUTE §7.10; BOT-5):
// each end is held to the SSH key the paired device stated for this one (storage_pair_ssh.go), in both directions,
// and a key that no statement, admission or registration carries names no one.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"testing"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An island's own device, registered, and a laptop it is paired with, whose SSH key only its statement tells.
type testSshPaired struct {
	net     *testEnclaveNet
	client  *ConfigClient
	laptop  testConfigDevice
	stated  []*PairedSshKey
	harness *Harness
	agent   *harnessAgent
}

// A laptop paired into a network of another person's, and that network's own config.
func newTestSshPaired(t *testing.T) *testSshPaired {
	t.Helper()
	network := newTestEnclaveNet(t)
	paired := &testSshPaired{net: network, laptop: network.admitPaired("paired laptop"), client: newTestSshConfigClient(t, network)}
	testFileSshKey(network, network.owner, testConfigId("own ssh"), testSshPairedKey("own ssh").Public().(ed25519.PublicKey))
	paired.stated = []*PairedSshKey{paired.statement(paired.laptop, "laptop ssh")}
	paired.harness = &Harness{settings: DefaultHarnessSettings(), clock: newHarnessTestClock(), agents: map[Id]*harnessAgent{}}
	paired.agent = testHarnessManageAgent(paired.harness, Id{2}, Id{11}, "editor", "fixture/example")
	paired.harness.agents[paired.agent.id] = paired.agent
	return paired
}

// The key made of label, the same in every run.
func testSshPairedKey(label string) ed25519.PrivateKey {
	return testConfigDeviceKey(label)
}

// device's checked statement of the key label names.
func (self *testSshPaired) statement(device testConfigDevice, label string) *PairedSshKey {
	return &PairedSshKey{
		SidecarId: device.sidecarId, IdentityKeySha256: bridge.SigningKeyHash(device.publicKey()), PublicKey: testSshPairedKey(label).Public().(ed25519.PublicKey),
	}
}

// The registry of this island's log with what its paired devices stated.
func (self *testSshPaired) registry() *SshKeyRegistry {
	registry := NewSshKeyRegistry(self.client)
	registry.paired = func() []*PairedSshKey { return self.stated }
	return registry
}

// device's end, signing with the key label names.
func (self *testSshPaired) identity(t *testing.T, device testConfigDevice, label string) *sshDeviceIdentity {
	t.Helper()
	signer, err := ssh.NewSignerFromKey(testSshPairedKey(label))
	if err != nil {
		t.Fatal(err)
	}
	return &sshDeviceIdentity{
		network: self.net.networkId, device: device.sidecarId, registry: self.registry(), signer: signer,
		settings: DefaultSshSettings(), active: func() bool { return true },
	}
}

// The attach origin under device's identity key.
func testSshPairedSign(device testConfigDevice) func(*protocol.HarnessAttachOrigin) (*bridge.Signed, error) {
	return func(statement *protocol.HarnessAttachOrigin) (*bridge.Signed, error) {
		body, err := proto.MarshalOptions{Deterministic: true}.Marshal(statement)
		if err != nil {
			return nil, err
		}
		return &bridge.Signed{
			Body: body, SignerId: device.sidecarId.Bytes(), Type: uint32(bridge.SignedType_SIGNED_ATTACH_ORIGIN),
			Signature: device.signingKey().Sign(HarnessAttachOriginPurpose, bridge.SignedType_SIGNED_ATTACH_ORIGIN, body),
		}, nil
	}
}

// Joins caller to host's endpoint, whose end done answers.
func (self *testSshPaired) connect(t *testing.T, caller testConfigDevice, callerKey string, host testConfigDevice, hostKey string) (local *sshDeviceIdentity, ctx context.Context, conn net.Conn, done <-chan error) {
	t.Helper()
	receipts := &testSshDevices{}
	endpoint := &SshDeviceEndpoint{
		local: self.identity(t, host, hostKey), target: self.harness, writer: receipts, editor: &receipts.editor, clock: self.client.clock,
		flow: func(context.Context, net.Conn) (Id, AclSubject, error) {
			return self.net.networkId, AclSidecarSubject(caller.sidecarId), nil
		},
	}
	local = self.identity(t, caller, callerKey)
	ctx, cancel := context.WithTimeout(t.Context(), local.settings.ExecTimeout)
	t.Cleanup(cancel)
	near, far := NewHarnessAttachPipe(nil, nil)
	t.Cleanup(func() { near.Close() })
	ended := make(chan error, 1)
	go func() {
		ended <- endpoint.Serve(ctx, &testSshDeviceConn{HarnessAttachLink: far})
	}()
	return local, ctx, &testSshDeviceConn{HarnessAttachLink: near}, ended
}

// Opens caller's session at host's endpoint; the answer is the caller's error, the host's having ended with it.
func (self *testSshPaired) attach(t *testing.T, caller testConfigDevice, callerKey string, host testConfigDevice, hostKey string) error {
	t.Helper()
	local, ctx, conn, done := self.connect(t, caller, callerKey, host, hostKey)
	args, err := local.openSession(ctx, conn, host.sidecarId, self.agent.run.Id(), testSshPairedSign(caller))
	if err == nil {
		session, sessionErr := NewHarnessRemoteSession(ctx, args)
		if sessionErr != nil {
			t.Fatal(sessionErr)
		}
		response, callErr := session.Call(ctx, NewHarnessRpcCommand("state", HarnessRpcGetState))
		if callErr != nil || response == nil || !response.Success {
			t.Fatalf("the attached session answered %+v, %v", response, callErr)
		}
		session.Close()
	}
	conn.Close()
	<-done
	return err
}

// The person attaches from this device to the paired laptop's Harness and from the laptop to this one's, each end's key
// the other's to check. Without the laptop's statement, with another key, once it is suspended and once it is
// unpaired, neither goes through.
func TestSshDeviceAttachReachesAPairedDevicesHarness(t *testing.T) {
	paired := newTestSshPaired(t)
	both := func(laptopKey string) (toLaptop error, fromLaptop error) {
		return paired.attach(t, paired.net.owner, "own ssh", paired.laptop, laptopKey), paired.attach(t, paired.laptop, laptopKey, paired.net.owner, "own ssh")
	}
	refused := func(what string, laptopKey string) {
		t.Helper()
		if to, from := both(laptopKey); to == nil || from == nil {
			t.Errorf("%s: to the laptop %v, from it %v", what, to, from)
		}
	}
	if to, from := both("laptop ssh"); to != nil || from != nil {
		t.Fatalf("a paired device's attach: to it %v, from it %v", to, from)
	}
	refused("another key than the one stated", "another ssh")
	stated := paired.stated
	paired.stated = nil
	refused("no statement", "laptop ssh")
	paired.stated = stated

	net := paired.net
	suspendId := aclTestSuspendId("paired laptop")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Header: net.header(), Subject: paired.laptop.sidecarId.Bytes(), SuspendId: suspendId})
	refused("a suspended device", "laptop ssh")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_UNSUSPEND, &bridge.Unsuspend{Header: net.header(), Subject: paired.laptop.sidecarId.Bytes(), SuspendId: suspendId})
	if to, from := both("laptop ssh"); to != nil || from != nil {
		t.Fatalf("after the suspension: to it %v, from it %v", to, from)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(paired.laptop, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED))
	refused("an unpaired device", "laptop ssh")
}

// A stated key names the paired device it was checked under and no other: not where the row holds another identity key,
// where two paired devices state it, where the device is no paired one, or where this island's own registry holds that
// key, live or revoked.
func TestSshKeyRegistryTakesAPairedDevicesStatedKey(t *testing.T) {
	paired := newTestSshPaired(t)
	registry := paired.registry()
	public := func(label string) ssh.PublicKey {
		key, err := ssh.NewPublicKey(testSshPairedKey(label).Public())
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	laptop := public("laptop ssh")
	if owner, ok := registry.Sidecar(laptop); !ok || owner != paired.laptop.sidecarId {
		t.Fatalf("a stated key names %s, %t", owner, ok)
	}
	if err := registry.VerifyDeviceHostKey(paired.laptop.sidecarId, laptop); err != nil {
		t.Fatal(err)
	}
	if err := registry.VerifyDeviceHostKey(paired.net.owner.sidecarId, laptop); !errors.Is(err, ErrSshDeviceKeyRefused) {
		t.Fatalf("the paired device's key passed for this device's: %v", err)
	}
	requireTestSshUnknownKey(t, NewSshKeyRegistry(paired.client), laptop)

	stated := paired.stated
	otherIdentity := *stated[0]
	otherIdentity.IdentityKeySha256[0] ^= 1
	tablet := paired.net.admitPaired("paired tablet")
	member := *stated[0]
	member.SidecarId, member.IdentityKeySha256 = paired.net.sponsorDevice.sidecarId, bridge.SigningKeyHash(paired.net.sponsorDevice.publicKey())
	for what, keys := range map[string][]*PairedSshKey{
		"another identity key's statement": {&otherIdentity},
		"a key two paired devices state":   {stated[0], paired.statement(tablet, "laptop ssh")},
		"a device that is not paired":      {&member},
	} {
		paired.stated = keys
		if owner, ok := registry.Sidecar(laptop); ok {
			t.Errorf("%s names %s", what, owner)
		}
	}

	// this island's own registration of the same bytes stands alone, and once revoked no statement brings the key back
	paired.stated = []*PairedSshKey{paired.statement(paired.laptop, "own ssh"), stated[0]}
	if owner, ok := registry.Sidecar(public("own ssh")); !ok || owner != paired.net.owner.sidecarId {
		t.Fatalf("a statement took this device's own key: %s, %t", owner, ok)
	}
	paired.net.mustPost(paired.net.owner, bridge.SignedType_SIGNED_KEY_REVOKE, &protocol.KeyRevoke{Header: paired.net.header(), KeyId: testConfigId("own ssh").Bytes()})
	requireTestSshUnknownKey(t, registry, public("own ssh"))
}

// The member's list names a paired device whose key is known, beside the member's own devices, and none that states no
// key or is this device itself.
func TestRemoteHarnessDevicesNameAPairedDevice(t *testing.T) {
	paired := newTestSshPaired(t)
	net := paired.net
	list := func(callerId Id, keys ...*PairedSshKey) map[Id]bool {
		return remoteHarnessDeviceIds(net.log.State(), callerId, net.ownerMemberId, net.timeMs, keys)
	}
	if devices := list(net.owner.sidecarId, paired.stated...); len(devices) != 1 || !devices[paired.laptop.sidecarId] {
		t.Fatalf("with the laptop's key: %v", devices)
	}
	if devices := list(net.owner.sidecarId); len(devices) != 0 {
		t.Fatalf("with no key: %v", devices)
	}
	if devices := list(net.owner.sidecarId, paired.statement(paired.laptop, "own ssh")); len(devices) != 0 {
		t.Fatalf("with a key this island's own registry holds, which no attach takes: %v", devices)
	}
	if devices := remoteHarnessDeviceIds(net.log.State(), net.sponsorDevice.sidecarId, net.member, net.timeMs, paired.stated); len(devices) != 0 {
		t.Fatalf("another member's list: %v", devices)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(paired.laptop, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED))
	if devices := list(net.owner.sidecarId, paired.stated...); len(devices) != 0 {
		t.Fatalf("after the unpairing: %v", devices)
	}
}

// What this device states is the key it holds and its own person registered, and none before or after that: a key only
// made is not stated, and no statement makes or registers one.
func TestSshPairedOwnKeyIsTheRegisteredOne(t *testing.T) {
	device, net, client, _ := newTestSshRegistration(t)
	// before its components stand nothing can be told, so nothing is stated
	if public, err := pairedSshOwnKeyFor(device); !errors.Is(err, ErrComputeComponentUnavailable) || public != nil {
		t.Fatalf("before the start: %x, %v", public, err)
	}
	keys := testSshComponent(t, device)
	if public, err := pairedSshOwnKeyFor(device); err != nil || public != nil {
		t.Fatalf("with no key: %x, %v", public, err)
	}
	if names, err := device.coreSecrets.List("ssh/client/"); err != nil || len(names) != 0 {
		t.Fatalf("a statement made a key: %v, %v", names, err)
	}
	signer, err := keys.Signer()
	if err != nil {
		t.Fatal(err)
	}
	if public, err := pairedSshOwnKeyFor(device); err != nil || public != nil {
		t.Fatalf("with a key not registered: %x, %v", public, err)
	}
	if err := keys.Register(t.Context(), SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	raw, _ := sshPlainDeviceKey(signer.PublicKey())
	if public, err := pairedSshOwnKeyFor(device); err != nil || !bytes.Equal(public, raw) {
		t.Fatalf("once registered: %x, %v", public, err)
	}
	var keyId []byte
	for _, key := range client.State().keys {
		if bytes.Equal(key.GetPublicKey(), raw) {
			keyId = key.GetKeyId()
		}
	}
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_KEY_REVOKE, &protocol.KeyRevoke{Header: net.header(), KeyId: keyId})
	client.configLog.Store(net.log)
	if public, err := pairedSshOwnKeyFor(device); err != nil || public != nil {
		t.Fatalf("once revoked: %x, %v", public, err)
	}
}

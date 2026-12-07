//go:build !ios_extension && !sidecar_http

// SSH device keys in an in-memory keychain, and their standing through a synthetic signed config log.

package sidecar

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The default component settings name the design's session and output limits.
func TestSshSettingsDefaults(t *testing.T) {
	settings := DefaultSidecarSettings().Ssh
	if settings == nil || settings.ClientSessionMaxCount != 16 || settings.EnclaveSessionMaxCount != 64 ||
		settings.SessionIdleTimeout != 12*time.Hour || settings.ExecStreamMaxByteCount != 256*1024 ||
		settings.CheckPeriod != 12*time.Hour || settings.ExecTimeout <= 0 || settings.EvidenceTimeout <= 0 ||
		settings.AgentSocketPath != ".local/state/ur/ssh-agent.sock" {
		t.Fatalf("SSH defaults: %+v", settings)
	}
}

// Reopening or renewing the client keeps the key, and a signing handle ends with its enrollment.
func TestSshKeyMadeOnceAndKept(t *testing.T) {
	device, _, _ := newIdentityTestSidecar(t)
	identity := device.Identity()
	device.networkId = &identity.NetworkId
	keys := testSshComponent(t, device)
	first, err := keys.Signer()
	if err != nil {
		t.Fatal(err)
	}
	secrets := device.coreSecrets
	reopened := newSidecarBase(nil, cheapKeychainSettings())
	reopened.networkId = &identity.NetworkId
	if !reopened.applyTransition(sidecarTransition{to: SidecarStateUnenrolled}) {
		t.Fatal("cannot open the fixture's keychain")
	}
	if err := reopened.adoptIdentity(secrets); err != nil {
		t.Fatal(err)
	}
	device.Close()
	message := []byte("a synthetic SSH signature check")
	if signature, err := first.Sign(nil, message); signature != nil || !errors.Is(err, ErrSidecarClosed) {
		t.Fatalf("a handle used after close gave %v", err)
	}
	reopenedKeys := testSshComponent(t, reopened)
	second, err := reopenedKeys.Signer()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.PublicKey().Marshal(), second.PublicKey().Marshal()) {
		t.Fatal("the public key changed when the component reopened")
	}
	signature, err := second.Sign(nil, message)
	if err != nil || second.PublicKey().Verify(message, signature) != nil {
		t.Fatalf("the kept key could not sign: %v", err)
	}
	newOwner := identity.clone()
	newOwner.ClientId = testConfigId("ssh renewed client")
	newOwner.Generation++
	reopened.setIdentity(secrets, newOwner)
	if signature, err := second.Sign(nil, message); signature != nil || !errors.Is(err, ErrSshKeyRefused) {
		t.Fatalf("an old generation's signing handle gave %v", err)
	}
	third, err := reopenedKeys.Signer()
	if err != nil || !bytes.Equal(first.PublicKey().Marshal(), third.PublicKey().Marshal()) {
		t.Fatalf("renewal did not keep the device's SSH key: %v", err)
	}
}

// A malformed keychain value is a failed read and does not authorize a replacement.
func TestSshKeyDoesNotOverwriteCorruptRecord(t *testing.T) {
	device, _, _ := newIdentityTestSidecar(t)
	identity := device.Identity()
	device.networkId = &identity.NetworkId
	name := "ssh/client/" + identity.SidecarId.String()
	corrupt := []byte{1, 2, 3}
	if err := device.coreSecrets.Put(name, corrupt); err != nil {
		t.Fatal(err)
	}
	keys := testSshComponent(t, device)
	if signer, err := keys.Signer(); signer != nil || !errors.Is(err, ErrSidecarStoreFailed) {
		t.Fatalf("a malformed key record gave %v", err)
	}
	if current, err := device.coreSecrets.Get(name); err != nil || !bytes.Equal(current, corrupt) {
		t.Fatalf("a malformed key record was changed: %v", err)
	}
}

// A confirmed registration verifies as the sidecar's own statement. The verified row answers a repeat.
func TestSshKeyRegisteredOnce(t *testing.T) {
	device, net, client, transport := newTestSshRegistration(t)
	keys := testSshComponent(t, device)
	for _, origin := range []SidecarActOrigin{SidecarActUnconfirmed, SidecarActMcp, SidecarActHook} {
		if err := keys.Register(t.Context(), origin, nil); !errors.Is(err, ErrSidecarActMode) {
			t.Fatalf("unconfirmed origin %v gave %v", origin, err)
		}
	}
	if names, err := device.coreSecrets.List("ssh/client/"); err != nil || len(names) != 0 || len(transport.posts) != 0 {
		t.Fatalf("an unconfirmed request changed local or signed state: %v", err)
	}
	if err := keys.Register(t.Context(), SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if len(transport.posts) != 1 {
		t.Fatalf("a first registration sent %d statements", len(transport.posts))
	}
	registered := newTestSshRegisteredKey(t, transport.posts[0])
	key := client.State().RegisteredKey(registered.GetKeyId())
	if !bytes.Equal(key.GetSigner(), net.sponsorDevice.sidecarId.Bytes()) ||
		!bytes.Equal(key.GetMemberId(), net.member.Bytes()) || key.GetPurpose() != bridge.KeyPurpose_KEY_PURPOSE_SSH ||
		key.GetAlg() != bridge.KeyAlg_KEY_ALG_SSH_ED25519 ||
		bytes.Equal(key.GetPublicKey(), device.Identity().IdentityPublicKey) {
		t.Fatal("the verified config did not keep the separate SSH key for this member and sidecar")
	}
	if err := testSshComponent(t, device).Register(t.Context(), SidecarActConfirmed, nil); err != nil || len(transport.posts) != 1 {
		t.Fatalf("an already verified registration filed again: %v, %d posts", err, len(transport.posts))
	}
}

// A lost config post leaves the signed statement for a replacement component to send again.
func TestSshKeyRegistrationRetriesExactPendingBytes(t *testing.T) {
	device, _, _, transport := newTestSshRegistration(t)
	transport.lose = true
	keys := testSshComponent(t, device)
	if err := keys.Register(t.Context(), SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarActPending) {
		t.Fatalf("the lost reply gave %v", err)
	}
	if err := testSshComponent(t, device).Register(t.Context(), SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if len(transport.posts) != 2 || !bytes.Equal(transport.posts[0], transport.posts[1]) {
		t.Fatalf("the retry signed different bytes or made the wrong number of posts: %d", len(transport.posts))
	}
	if pending, err := device.pendingStatements(); err != nil || len(pending) != 0 {
		t.Fatalf("the applied statement remains pending: %v", err)
	}
}

// The registry accepts an applied SSH-purpose key while its sidecar stands in the verified network.
func TestSshKeyRegistryLiveOnly(t *testing.T) {
	net := newTestEnclaveNet(t)
	client := newTestSshConfigClient(t, net)
	registry := NewSshKeyRegistry(client)
	keyId := testConfigId("ssh device registry key")
	public := testConfigDeviceKey("ssh client signer").Public().(ed25519.PublicKey)
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	requireTestSshUnknownKey(t, registry, key)
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_KEY_REGISTER, &protocol.KeyRegister{
		Header: net.header(), MemberId: net.member.Bytes(), KeyId: testConfigId("unrelated sshsig").Bytes(),
		Alg: bridge.KeyAlg_KEY_ALG_SSH_ED25519, PublicKey: public,
		Purpose: bridge.KeyPurpose_KEY_PURPOSE_SSHSIG, NotAfter: net.timeMs + time.Hour.Milliseconds(),
	})
	requireTestSshUnknownKey(t, registry, key)
	testFileSshKey(net, net.sponsorDevice, keyId, public)
	if owner, ok := registry.Sidecar(key); !ok || owner != net.sponsorDevice.sidecarId {
		t.Fatalf("a live key resolved to %s, %t", owner, ok)
	}
	wrongNetwork := newTestSshConfigClient(t, net)
	wrongNetwork.args.NetworkId = testConfigId("another SSH network")
	requireTestSshUnknownKey(t, NewSshKeyRegistry(wrongNetwork), key)
	suspendId := aclTestSuspendId("ssh registry owner")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
		Header: net.header(), Subject: net.sponsorDevice.sidecarId.Bytes(), SuspendId: suspendId,
	})
	requireTestSshUnknownKey(t, registry, key)
}

// A key row can stop being usable by revocation or by its own deadline.
func TestSshKeyRegistryHonorsKeyRevocationAndExpiry(t *testing.T) {
	net := newTestEnclaveNet(t)
	client := newTestSshConfigClient(t, net)
	registry := NewSshKeyRegistry(client)
	for _, name := range []string{"revoked", "expired"} {
		keyId := testConfigId("ssh registry " + name)
		public := testConfigDeviceKey("ssh client " + name).Public().(ed25519.PublicKey)
		key, err := ssh.NewPublicKey(public)
		if err != nil {
			t.Fatal(err)
		}
		testFileSshKey(net, net.sponsorDevice, keyId, public)
		if _, ok := registry.Sidecar(key); !ok {
			t.Fatalf("%s key did not start live", name)
		}
		if name == "revoked" {
			net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_KEY_REVOKE, &protocol.KeyRevoke{
				Header: net.header(), KeyId: keyId.Bytes(),
			})
		} else {
			client.clock.(*testConfigClock).Advance(2 * time.Hour)
		}
		requireTestSshUnknownKey(t, registry, key)
	}
}

// A compromised admission parks its descendants and makes their SSH keys unavailable.
func TestSshKeyRegistryRefusesParkedSidecar(t *testing.T) {
	net := newTestEnclaveNet(t)
	registry := NewSshKeyRegistry(newTestSshConfigClient(t, net))
	parent := net.device("ssh compromised parent", net.member)
	child := net.device("ssh parked child", net.member)
	net.admitDevice(net.sponsorDevice, parent, 0)
	since := net.n + 1
	net.admitDevice(parent, child, 0)
	public := testConfigDeviceKey("ssh parked signer").Public().(ed25519.PublicKey)
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	testFileSshKey(net, child, testConfigId("ssh parked key"), public)
	if owner, ok := registry.Sidecar(key); !ok || owner != child.sidecarId {
		t.Fatal("the child's SSH key did not start live")
	}
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.compromise(parent, since))
	if !net.log.State().Parked(child.sidecarId) {
		t.Fatal("the signed revocation did not park the child")
	}
	requireTestSshUnknownKey(t, registry, key)
}

// The host key must belong to the exact enclave incarnation and equal the key its evidence bound.
func TestSshKeyRegistryHostKey(t *testing.T) {
	net := newTestEnclaveNet(t)
	registry := NewSshKeyRegistry(newTestSshConfigClient(t, net))
	enclaveId := testConfigId("ssh host enclave")
	incarnation := net.incarnation("ssh host incarnation")
	attested := testConfigDeviceKey("ssh attested public key").Public().(ed25519.PublicKey)
	foreign := testConfigDeviceKey("ssh wrong public key").Public().(ed25519.PublicKey)
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(incarnation, net.member, enclaveId))
	testFileSshKey(net, net.sponsorDevice, testConfigId("ssh ordinary member key"), foreign)
	if _, err := registry.HostKey(enclaveId, incarnation.sidecarId, attested); !errors.Is(err, ErrSshKeyRefused) {
		t.Fatalf("an unapplied host registration gave %v", err)
	}
	testFileSshKey(net, incarnation, testConfigId("ssh enclave host key"), attested)
	want, err := ssh.NewPublicKey(attested)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := registry.HostKey(enclaveId, incarnation.sidecarId, attested); err != nil || !bytes.Equal(got.Marshal(), want.Marshal()) {
		t.Fatalf("the signed key of this incarnation did not match its attestation: %v", err)
	}
	for _, c := range []struct {
		enclaveId Id
		sidecarId Id
		public    ed25519.PublicKey
	}{
		{testConfigId("a different enclave"), incarnation.sidecarId, attested},
		{enclaveId, net.sponsorDevice.sidecarId, foreign},
		{enclaveId, incarnation.sidecarId, foreign},
	} {
		if got, err := registry.HostKey(c.enclaveId, c.sidecarId, c.public); got != nil || !errors.Is(err, ErrSshKeyRefused) {
			t.Fatalf("a mismatched host binding gave %v", err)
		}
	}
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
		Header: net.header(), SidecarId: incarnation.sidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED,
	})
	if got, err := registry.HostKey(enclaveId, incarnation.sidecarId, attested); got != nil || !errors.Is(err, ErrSshKeyRefused) {
		t.Fatalf("a stopped incarnation's host binding gave %v", err)
	}
}

// Opens just the registered production key component on the fixture sidecar.
func testSshComponent(t *testing.T, device *Sidecar) *SshKeys {
	t.Helper()
	for _, registration := range sidecarComputeRegistrations {
		if registration.name == sshKeysComponentName {
			device.compute.Store(newSidecarComputeComponents(device, []*sidecarComputeRegistration{registration}))
			keys, err := device.SshKeys()
			if err != nil {
				t.Fatal(err)
			}
			return keys
		}
	}
	t.Fatal("the SSH key component did not register")
	return nil
}

// A confirmed follower over a synthetic, signed config log. No projection transport or follow loop runs.
func newTestSshConfigClient(t *testing.T, net *testEnclaveNet) *ConfigClient {
	t.Helper()
	client := &ConfigClient{
		args:      &ConfigClientArgs{NetworkId: net.networkId},
		clock:     newTestConfigClock(),
		ctx:       t.Context(),
		callbacks: NewCallbackList[SidecarAuthorityEntryFunction](),
	}
	client.configLog.Store(net.log)
	return client
}

// A keychain and an enrolled device whose confirmed act reaches the real config verifier through an in-memory API.
func newTestSshRegistration(t *testing.T) (*Sidecar, *testEnclaveNet, *ConfigClient, *testSshConfigTransport) {
	t.Helper()
	net := newTestEnclaveNet(t)
	_, secrets := newIdentityTestSecrets(t, net.networkId)
	binding := testBindingFields()
	binding.NetworkId = net.networkId
	binding.SidecarId = net.sponsorDevice.sidecarId
	binding.IssuedAt = time.UnixMilli(net.timeMs)
	_, clientSeed := testBindingSeeds()
	identityKeys := &sidecarIdentityKeys{identitySeed: net.sponsorDevice.key.Seed(), clientKeySeed: clientSeed}
	t.Cleanup(identityKeys.erase)
	signed, err := NewSidecarIdentityBinding(binding, identityKeys.identitySeed, identityKeys.clientKeySeed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := persistSidecarIdentity(secrets, identityKeys, signed); err != nil {
		t.Fatal(err)
	}
	device := newSidecarBase(nil, cheapKeychainSettings())
	device.clock = newTestConfigClock()
	device.networkId = &binding.NetworkId
	if !device.applyTransition(sidecarTransition{to: SidecarStateUnenrolled}) {
		t.Fatal("cannot open the fixture's keychain")
	}
	if err := device.adoptIdentity(secrets); err != nil {
		t.Fatal(err)
	}
	client := newTestSshConfigClient(t, net)
	t.Cleanup(device.InstallAuthority(client.Authority()))
	transport := &testSshConfigTransport{t: t, net: net}
	api, err := newSidecarApi(device.settings, transport, device.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	api.SetByJwt("a synthetic credential for the SSH registration fixture")
	device.sidecarApi = api
	return device, net, client, transport
}

// The fixture's config POST that applies signed bytes in process or simulates a lost request once.
type testSshConfigTransport struct {
	t     *testing.T
	net   *testEnclaveNet
	posts [][]byte
	lose  bool
}

// Applies an actual config statement without opening a socket.
func (self *testSshConfigTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	defer request.Body.Close()
	wire := &sidecarConfigDeltaWire{}
	if err := json.NewDecoder(request.Body).Decode(wire); err != nil || len(wire.Signed) == 0 {
		return nil, errors.New("the fixture received no signed config delta")
	}
	self.posts = append(self.posts, wire.Signed)
	if self.lose {
		self.lose = false
		return nil, errors.New("the fixture lost the config delta")
	}
	verdict := self.net.push(self.net.makeEntry(bridge.AuthEntryKindStatement, wire.Signed))
	if !verdict.Accepted() {
		self.t.Errorf("the signed fixture statement did not apply: %v", verdict.Refusal)
		return nil, errors.New("the fixture refused the config delta")
	}
	pin := self.net.log.Pin()
	answer, err := json.Marshal(&sidecarConfigPinReply{N: pin.GetVersion(), Chain: pin.GetChain()})
	if err != nil {
		return nil, err
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(answer)),
		Request:    request,
	}, nil
}

// The registration that the core's act signed for the local fixture.
func newTestSshRegisteredKey(t *testing.T, raw []byte) *protocol.KeyRegister {
	t.Helper()
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(raw, signed); err != nil {
		t.Fatal(err)
	}
	register := &protocol.KeyRegister{}
	if err := proto.Unmarshal(signed.GetBody(), register); err != nil {
		t.Fatal(err)
	}
	return register
}

// Applies the signed key row of a synthetic device or incarnation.
func testFileSshKey(net *testEnclaveNet, device testConfigDevice, keyId Id, public ed25519.PublicKey) {
	register := &protocol.KeyRegister{
		Header: net.header(), KeyId: keyId.Bytes(), Alg: bridge.KeyAlg_KEY_ALG_SSH_ED25519,
		PublicKey: public, Purpose: bridge.KeyPurpose_KEY_PURPOSE_SSH, NotAfter: net.timeMs + time.Hour.Milliseconds(),
	}
	row := net.log.State().SidecarRow(device.sidecarId)
	register.MemberId = row.GetMemberId()
	net.mustPost(device, bridge.SignedType_SIGNED_KEY_REGISTER, register)
}

// Checks that an offered key names no standing sidecar.
func requireTestSshUnknownKey(t *testing.T, registry *SshKeyRegistry, key ssh.PublicKey) {
	t.Helper()
	if owner, ok := registry.Sidecar(key); ok || owner != (Id{}) {
		t.Fatalf("an unavailable key resolved to %s, %t", owner, ok)
	}
}

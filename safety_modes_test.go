//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// testSafetyApprovalWorld holds a native read owner, a signed member config log and an in-process EVS vault.
type testSafetyApprovalWorld struct {
	core      *Sidecar
	vault     *evsTestWorld
	attest    *testAttestStoreWorld
	policy    *ComputePolicyStore
	config    *testConfigNet
	forkEntry []byte
}

// newTestSafetyApprovalWorld attaches the real components to a verified local identity. EVS serves signed, encrypted
// fixture bytes over its test transport. The policy store verifies the synthetic policy signature.
func newTestSafetyApprovalWorld(t *testing.T, data string) *testSafetyApprovalWorld {
	t.Helper()
	net := newTestConfigNet(t)
	forkEntry := net.makeEntry(bridge.AuthEntryKindStatement,
		net.sign(net.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT, net.memberAdmitStatement("conflicting member")))
	vault := newEvsTestWorld(t)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: vault.repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
	})
	state := net.log.State()
	pin := state.Pin()
	vault.signer = &evsTestSigner{sidecarId: net.owner.sidecarId, privateKey: net.owner.key}
	vault.authVersion, vault.authChain = pin.GetVersion(), pin.GetChain()
	vault.config.repo = state.Repo(vault.repoId)
	vault.config.identityKeys = map[Id][]byte{net.owner.sidecarId: state.IdentityKey(net.owner.sidecarId)}
	vault.config.writers, vault.config.readers = []Id{net.owner.sidecarId}, []Id{net.owner.sidecarId}

	instance := newInstanceOn(t, NewSidecarMemoryBackend(), newFakeKeyStore())
	if err := instance.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	if _, err := instance.createKeychain(net.networkId); err != nil {
		t.Fatal(err)
	}
	keys := &sidecarIdentityKeys{
		identitySeed:  net.owner.key.Seed(),
		clientKeySeed: testConfigDeviceKey("approvals settings client").Seed(),
	}
	defer keys.erase()
	clientId := testConfigId("approvals settings client")
	binding, err := NewSidecarIdentityBinding(&SidecarIdentityBinding{
		NetworkId: net.networkId, SidecarId: net.owner.sidecarId, ClientId: clientId,
		Generation: 1, IssuedAt: testAttestNow,
	}, keys.identitySeed, keys.clientKeySeed)
	if err != nil {
		t.Fatal(err)
	}
	secrets := instance.secrets(net.networkId, sidecarCoreSecretsNamespace)
	identity, err := persistSidecarIdentity(secrets, keys, binding)
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.RecordNetwork(SidecarNetworkRecord{
		NetworkId: net.networkId, SidecarId: net.owner.sidecarId, ClientId: clientId,
		Generation: 1, ConnectInstanceId: testConfigId("approvals settings instance"),
	}); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	attest := newTestAttestStoreWorld(t)
	policy := attest.open(t, 0)
	gate, err := NewComputePolicyGate(&ComputePolicyGateArgs{
		Store: policy, Verifier: attest.verifier, Settings: DefaultAttestSettings(),
	})
	if err != nil {
		t.Fatal(err)
	}
	core := &Sidecar{
		ctx: ctx, cancel: cancel, instance: instance, networkId: &net.networkId, identity: identity,
		coreSecrets: secrets, settings: cheapKeychainSettings(), clock: attest.clock, log: NewNoopLogger(),
	}
	client := &ConfigClient{args: &ConfigClientArgs{NetworkId: net.networkId}}
	client.configLog.Store(net.log)
	core.authorities.authority = client.Authority()
	reader := vault.reader(t, net.owner.sidecarId)
	reader.client.args.NetworkId = net.networkId
	reader.client.args.Identity = core.Identity
	reader.client.args.Config = func() GkmAuthView { return client.State() }
	core.memberReplica = &MemberReplica{
		running: core, ctx: ctx, identity: *identity.clone(), evs: reader.client,
		follower: &SidecarConfigFollower{state: NewMonitorValue(SidecarConfigFollowerStanding), client: client},
	}

	registrations := []*sidecarComputeRegistration{
		newSidecarComputeRegistration(sidecarModelsComponentName, newSidecarModels, nil),
		newSidecarComputeRegistration(computeDisclosureComponentName, newComputeDisclosureComponent, nil),
		newSidecarComputeRegistration(computeAttestComponentName, func(*Sidecar) (*ComputeAttest, error) {
			return &ComputeAttest{store: policy, gate: gate}, nil
		}, nil),
	}
	core.compute.Store(newSidecarComputeComponents(core, registrations))
	world := &testSafetyApprovalWorld{
		core: core, vault: vault, attest: attest, policy: policy, config: net, forkEntry: forkEntry,
	}
	world.offerPolicy(t, 3, 1)
	vault.push(
		&evsTestChange{path: "harness", children: []string{"config.json"}},
		&evsTestChange{path: MemberHarnessConfigPath, content: []byte(data)},
	)
	return world
}

// Adds the writing transport and the real native identity and signer to the read world.
func newTestSafetyApprovalWriter(t *testing.T, data string) (*testSafetyApprovalWorld, *evsTestPushServer) {
	t.Helper()
	world := newTestSafetyApprovalWorld(t, data)
	server := newEvsTestPushServer(t, world.vault)
	server.know(MemberHarnessConfigPath)
	replica := world.core.MemberReplica()
	client := replica.evs
	client.args.Gkm = newEvsTestWriteGkm()
	client.args.Identity = replica.activeIdentity
	client.args.Sign = world.core.Sign
	client.http.transport = wrapSidecarApiTransport(&evsTestTransport{handler: server})
	return world, server
}

// TestSetSafetyApprovalSettingsKeepsOtherKeys verifies the actual signed write and the byte splice after a path conflict.
func TestSetSafetyApprovalSettingsKeepsOtherKeys(t *testing.T) {
	const base = `{"version":1, "models":{"allow":[ "local:test" ]}, "compute":{"disclosures":{"approvals:auto":1}}}`
	const competing = `{"version":1, "models":{"allow":[ "local:other" ]}, "compute":{"disclosures":{"approvals:auto":1}}}`
	world, server := newTestSafetyApprovalWriter(t, base)
	ctx := t.Context()
	confirmed := &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}
	if err := world.core.SetSafetyApprovalSettings(ctx, confirmed, `{"mode":"auto"}`); err != nil {
		t.Fatalf("selecting the default: %v", err)
	}
	if len(server.postedStatements) != 0 {
		t.Fatal("selecting the default filed a write")
	}

	var once sync.Once
	server.onPush = func(statement *EvsStatement) {
		once.Do(func() {
			world.vault.push(&evsTestChange{path: MemberHarnessConfigPath, content: []byte(competing)})
		})
	}
	if err := world.core.SetSafetyApprovalSettings(ctx, confirmed, `{"mode":"ask"}`); err != nil {
		t.Fatal(err)
	}
	if err := world.core.SetSafetyApprovalSettings(ctx, confirmed, `{"mode":"ask"}`); err != nil {
		t.Fatal(err)
	}
	if len(server.postedStatements) != 2 {
		t.Fatalf("expected one conflicting push, one commit and then no more pushes, got %d", len(server.postedStatements))
	}
	identity := world.core.Identity()
	pin := world.config.log.Pin()
	for _, encoded := range server.postedStatements {
		statement, err := ParseEvsStatement(encoded)
		if err != nil {
			t.Fatal(err)
		}
		push := statement.Push
		if err := statement.Verify(identity.IdentityPublicKey); err != nil ||
			!proto.Equal(push.GetAuth(), pin) || !bytes.Equal(push.GetSignerSidecarId(), identity.SidecarId.Bytes()) ||
			!bytes.Equal(push.GetClientId(), identity.ClientId.Bytes()) || !bytes.Equal(push.GetRepoId(), world.vault.repoId.Bytes()) {
			t.Fatalf("the push did not bind the confirmed device and vault: %v", err)
		}
	}
	coldClient := world.vault.reader(t, identity.SidecarId).client
	coldClient.args.Config = func() GkmAuthView { return world.config.log.State() }
	cold := coldClient.Repo(world.vault.repoId)
	var data bytes.Buffer
	if _, err := cold.ReadHead(ctx, &EvsReadArgs{Path: MemberHarnessConfigPath}, &data); err != nil {
		t.Fatal(err)
	}
	const want = `{"version":1, "models":{"allow":[ "local:other" ]}, "compute":{"disclosures":{"approvals:auto":1}},"approvals":{"mode":"ask"}}`
	if data.String() != want {
		t.Fatalf("vault edit changed other keys: %s", data.Bytes())
	}
	settings, err := world.core.SafetyApprovalSettings(ctx)
	if err != nil || settings == nil || settings.Preference != "ask" || !settings.Acknowledged {
		t.Fatalf("the owner read %v, %v", settings, err)
	}
}

// TestSetSafetyApprovalSettingsPreservesUnsupportedStoredMode protects nested fields the setter cannot interpret.
func TestSetSafetyApprovalSettingsPreservesUnsupportedStoredMode(t *testing.T) {
	cases := []struct {
		name      string
		approvals string
	}{
		{name: "legacy and future fields", approvals: `{"mode":"auto","kinds":{"service_write":"ask"},"future":{"rules":[1,2]}}`},
		{name: "future fields", approvals: `{"mode":"ask","future":{"rules":[1,2]}}`},
	}
	for _, current := range cases {
		data := `{"version":1,"approvals":` + current.approvals + `,"models":{"allow":[ "local:test" ]}}`
		world, server := newTestSafetyApprovalWriter(t, data)
		beforeVersion, beforeChain := world.vault.head()
		confirmed := &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}
		for _, settings := range []string{`{"mode":"ask"}`, `{"mode":"auto"}`} {
			if err := world.core.SetSafetyApprovalSettings(t.Context(), confirmed, settings); !errors.Is(err, ErrHarnessConfigUnreadable) {
				t.Fatalf("%s: changing the unsupported setting to %s: %v", current.name, settings, err)
			}
		}
		if version, chain := world.vault.head(); version != beforeVersion || chain != beforeChain {
			t.Fatalf("%s: refusing a mode write changed the vault head", current.name)
		}
		if len(server.uploads) != 0 || len(server.postedStatements) != 0 {
			t.Fatalf("%s: refusing a mode write uploaded objects or submitted a push", current.name)
		}
		store, err := world.core.MemberHarnessConfig()
		if err != nil {
			t.Fatal(err)
		}
		read, err := store.Read(t.Context())
		if err != nil || read == nil || string(read.Bytes()) != data {
			t.Fatalf("%s: the stored config did not round-trip unchanged: %v", current.name, err)
		}
	}
}

// TestSetSafetyApprovalSettingsRefusesOtherOrigins checks refusal before the vault sees a request.
func TestSetSafetyApprovalSettingsRefusesOtherOrigins(t *testing.T) {
	world, server := newTestSafetyApprovalWriter(t, `{"version":1}`)
	for _, args := range []*MemberHarnessConfigUpdateArgs{
		nil,
		{Origin: SidecarActMcp},
		{Origin: SidecarActHook},
		{Origin: SidecarActUnconfirmed},
		{Origin: SidecarActConfirmed, HarnessAncestor: true},
	} {
		if err := world.core.SetSafetyApprovalSettings(t.Context(), args, `{"mode":"ask"}`); !errors.Is(err, ErrHarnessConfigRefused) {
			t.Fatalf("unconfirmed settings write: %v", err)
		}
	}
	for _, data := range []string{`{}`, `{"mode":"ASK"}`, `{"mode":"auto","kinds":{}}`, `{"mode":"auto","mode":"ask"}`, `{"mode":"ask"}{}`} {
		if err := world.core.SetSafetyApprovalSettings(t.Context(), &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}, data); !errors.Is(err, ErrHarnessConfigEdit) {
			t.Fatalf("invalid settings write: %v", err)
		}
	}
	if world.vault.reads != 0 || len(server.postedStatements) != 0 {
		t.Fatal("a refused act contacted the vault")
	}
}

// TestSetSafetyApprovalSettingsStopsAfterToken checks the scope after a token is acquired for a signed push.
func TestSetSafetyApprovalSettingsStopsAfterToken(t *testing.T) {
	for _, renew := range []bool{false, true} {
		world, server := newTestSafetyApprovalWriter(t, `{"version":1}`)
		replica := world.core.MemberReplica()
		client := replica.evs
		if renew {
			server.pushRefusals = []*evsTestRefusal{{
				status: http.StatusUnauthorized,
				reply:  &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAUTHENTICATED},
			}}
		}
		var signed atomic.Bool
		sign := client.args.Sign
		client.args.Sign = func(purpose string, kind bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error) {
			answer, err := sign(purpose, kind, body, agentId)
			signed.Store(err == nil)
			return answer, err
		}
		token := client.http.serviceToken
		client.http.serviceToken = func(ctx context.Context, resource string, scopes []string) (string, error) {
			if signed.Load() && (!renew || len(server.postedStatements) == 1) {
				// A quick lock and unlock keeps the identity and both config versions. The lifetime still ended.
				world.core.instance.Lock()
				if err := world.core.instance.Unlock(testPass); err != nil {
					t.Fatal(err)
				}
			}
			return token(ctx, resource, scopes)
		}
		base, _ := world.vault.head()
		err := world.core.SetSafetyApprovalSettings(t.Context(), &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}, `{"mode":"ask"}`)
		if !errors.Is(err, ErrHarnessConfigUnavailable) || !signed.Load() {
			t.Fatalf("lost scope with renewal %t: %v", renew, err)
		}
		if head, _ := world.vault.head(); head != base {
			t.Fatal("a write crossed the end of its lifetime")
		}
		if submitted := len(server.postedStatements); (!renew && submitted != 0) || (renew && submitted != 1) {
			t.Fatalf("unexpected signed submissions with renewal %t: %d", renew, submitted)
		}
	}
}

// offerPolicy signs an approvals:auto disclosure and installs it through the real policy store.
func (self *testSafetyApprovalWorld) offerPolicy(t *testing.T, policyVersion int, disclosureVersion uint32) {
	t.Helper()
	var document map[string]json.RawMessage
	if err := json.Unmarshal(testAttestPolicyVersion(t, policyVersion), &document); err != nil {
		t.Fatal(err)
	}
	disclosures, err := json.Marshal([]*ComputePolicyDisclosure{{
		Id: safetyApprovalDisclosureId, Version: disclosureVersion, GraceDays: 14,
		SinceMs: self.attest.clock.Now().UnixMilli(),
		Locales: []*ComputePolicyDisclosureText{{
			Locale:  "en",
			Summary: "An automatic decision can be wrong.",
			Exposed: []string{"A decision can affect your data."},
			Private: []string{"The check keeps its input on this device."},
		}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	document["disclosures"] = disclosures
	data, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	signature := testAttestSign(t, self.attest.keys.policy, ComputePolicyNamespace, data)
	if _, err := self.policy.Offer(data, signature); err != nil {
		t.Fatal(err)
	}
}

// A browser sets ask, and never auto, whichever of the two is stored. An app sets both.
func TestSafetyApprovalModeChangeInABrowserOnlyAsks(t *testing.T) {
	stored := func(raw string) *MemberHarnessConfigRead {
		if raw == "" {
			return &MemberHarnessConfigRead{Source: MemberHarnessConfigSourceMissing}
		}
		object, err := parseHarnessJsonObject([]byte(raw), 0, len(raw))
		if err != nil {
			t.Fatal(err)
		}
		return &MemberHarnessConfigRead{Source: MemberHarnessConfigSourceFile, data: []byte(raw), object: object}
	}
	ask, auto := `{"approvals":{"mode":"ask"}}`, `{"approvals":{"mode":"auto"}}`
	for _, test := range []struct {
		stored  string
		mode    string
		autoOn  bool
		edits   int
		refused bool
	}{
		{ask, safetyApprovalModeAuto, false, 0, true},
		{ask, safetyApprovalModeAuto, true, 1, false},
		{ask, safetyApprovalModeAsk, false, 0, false},
		{auto, safetyApprovalModeAsk, false, 1, false},
		// a config without the key has the default, auto
		{"", safetyApprovalModeAsk, false, 1, false},
		{"", safetyApprovalModeAuto, false, 0, false},
	} {
		edits, err := safetyApprovalModeChange(test.mode, test.autoOn)(stored(test.stored))
		if len(edits) != test.edits || errors.Is(err, ErrHarnessConfigRefused) != test.refused || (err != nil) != test.refused {
			t.Errorf("%s from %q, auto on %t: %d edits, %v", test.mode, test.stored, test.autoOn, len(edits), err)
		}
	}
}

// TestSafetyApprovalSettingsStoredModes keeps the default distinct from malformed or older settings.
func TestSafetyApprovalSettingsStoredModes(t *testing.T) {
	cases := []struct {
		name       string
		data       string
		preference string
	}{
		{name: "absent", data: `{"version":1}`, preference: "auto"},
		{name: "ask", data: `{"version":1,"approvals":{"mode":"ask"}}`, preference: "ask"},
		{name: "auto", data: `{"version":1,"approvals":{"mode":"auto"}}`, preference: "auto"},
		{name: "legacy kinds", data: `{"version":1,"approvals":{"mode":"auto","kinds":{"service_write":"ask"}}}`, preference: ""},
		{name: "null mode", data: `{"version":1,"approvals":{"mode":null}}`, preference: ""},
		{name: "null key", data: `{"version":1,"approvals":null}`, preference: ""},
		{name: "duplicate", data: `{"version":1,"approvals":{"mode":"ask","mode":"auto"}}`, preference: ""},
		{name: "unknown mode", data: `{"version":1,"approvals":{"mode":"other"}}`, preference: ""},
	}
	for _, current := range cases {
		world := newTestSafetyApprovalWorld(t, current.data)
		before, _ := world.vault.head()
		got, err := world.core.SafetyApprovalSettings(t.Context())
		if current.preference == "" {
			if got != nil || !errors.Is(err, ErrHarnessConfigUnreadable) {
				t.Fatalf("%s: settings %v, error %v", current.name, got, err)
			}
		} else if err != nil || got == nil || got.Preference != current.preference || got.Acknowledged {
			t.Fatalf("%s: settings %v, error %v", current.name, got, err)
		}
		if after, _ := world.vault.head(); before != after {
			t.Fatalf("%s: the settings read changed the vault head", current.name)
		}
	}
}

// TestSafetyApprovalSettingsExactDisclosure requires the exact personal version, even during a catalog grace period.
func TestSafetyApprovalSettingsExactDisclosure(t *testing.T) {
	world := newTestSafetyApprovalWorld(t, `{"version":1,"compute":{"disclosures":{"approvals:auto":1}}}`)
	first, err := world.core.SafetyApprovalSettings(t.Context())
	if err != nil || first == nil || first.DisclosureVersion != 1 || !first.Acknowledged {
		t.Fatalf("current acknowledgment: %v, %v", first, err)
	}
	world.offerPolicy(t, 4, 2)
	next, err := world.core.SafetyApprovalSettings(t.Context())
	if err != nil || next == nil || next.DisclosureVersion != 2 || next.Acknowledged {
		t.Fatalf("older acknowledgment during grace: %v, %v", next, err)
	}
	world.attest.clock.Set(world.policy.Newest().NotAfter().Add(time.Second))
	if got, err := world.core.SafetyApprovalSettings(t.Context()); got != nil || !errors.Is(err, ErrComputePolicyNotCurrent) {
		t.Fatalf("expired policy: %v, %v", got, err)
	}

	future := newTestSafetyApprovalWorld(t, `{"version":1,"compute":{"disclosures":{"approvals:auto":2}}}`)
	if got, err := future.core.SafetyApprovalSettings(t.Context()); err != nil || got == nil || got.Acknowledged {
		t.Fatalf("future acknowledgment: %v, %v", got, err)
	}
}

// TestSafetyApprovalSettingsVerifiedVault reads one member's accepted file through the installed config and EVS.
func TestSafetyApprovalSettingsVerifiedVault(t *testing.T) {
	var unstarted Sidecar
	if got, err := unstarted.SafetyApprovalSettings(t.Context()); got != nil || !errors.Is(err, ErrComputeComponentUnavailable) {
		t.Fatalf("before launch: %v, %v", got, err)
	}

	world := newTestSafetyApprovalWorld(t, `{"version":1,"approvals":{"mode":"ask"},"compute":{"disclosures":{"approvals:auto":1}}}`)
	world.vault.beforeRead = func(*protocol.EvsReadRequest) {
		if !world.core.enrollLock.TryLock() {
			t.Error("the enrollment lock was held over a vault read")
			return
		}
		world.core.enrollLock.Unlock()
	}
	got, err := world.core.SafetyApprovalSettings(t.Context())
	if err != nil || got == nil || got.Preference != "ask" || got.DisclosureVersion != 1 || !got.Acknowledged {
		t.Fatalf("the owner's vault: %v, %v", got, err)
	}
	reads := world.vault.reads
	if reads == 0 {
		t.Fatal("the settings did not reach the member's EVS vault")
	}
	world.core.InstallAuthority(nil)
	if got, err := world.core.SafetyApprovalSettings(t.Context()); got != nil || !errors.Is(err, ErrHarnessConfigUnavailable) {
		t.Fatalf("without installed authority: %v, %v", got, err)
	}
	if world.vault.reads != reads {
		t.Fatal("an unavailable owner reached the vault")
	}
}

// testSafetyApprovalPolicyClock holds the reader at the final attestation clock observation.
type testSafetyApprovalPolicyClock struct {
	Clock
	wait func()
}

// Now waits while the test changes an independent part of the read scope.
func (self *testSafetyApprovalPolicyClock) Now() time.Time {
	self.wait()
	return self.Clock.Now()
}

// TestSafetyApprovalSettingsDiscardsHeldRead covers independent changes during an admitted read and the final
// enrollment interlock.
func TestSafetyApprovalSettingsDiscardsHeldRead(t *testing.T) {
	type result struct {
		settings *SafetyApprovalSettings
		err      error
	}
	const (
		vaultRead = iota
		ownerCheck
		policyCheck
	)
	cases := []struct {
		name    string
		change  func(*testSafetyApprovalWorld)
		want    error
		barrier int
	}{
		{name: "close", change: func(world *testSafetyApprovalWorld) { world.core.Close() }, want: ErrSidecarClosed, barrier: vaultRead},
		{name: "authority", change: func(world *testSafetyApprovalWorld) { world.core.InstallAuthority(nil) }, want: ErrHarnessConfigUnavailable, barrier: vaultRead},
		{name: "policy", change: func(world *testSafetyApprovalWorld) { world.offerPolicy(t, 4, 2) }, want: ErrDisclosureChanged, barrier: vaultRead},
		{name: "lock round trip", change: func(world *testSafetyApprovalWorld) {
			world.core.instance.Lock()
			if err := world.core.instance.Unlock(testPass); err != nil {
				t.Fatal(err)
			}
		}, want: ErrHarnessConfigUnavailable, barrier: vaultRead},
		{name: "policy during final owner check", change: func(world *testSafetyApprovalWorld) {
			world.offerPolicy(t, 4, 2)
		}, want: ErrDisclosureChanged, barrier: ownerCheck},
		{name: "expiry during final owner check", change: func(world *testSafetyApprovalWorld) {
			world.attest.clock.Set(world.policy.Newest().NotAfter().Add(time.Second))
		}, want: ErrComputePolicyNotCurrent, barrier: ownerCheck},
		{name: "fork during final policy check", change: func(world *testSafetyApprovalWorld) {
			state := world.config.log.State()
			_, err := world.config.log.Apply(world.forkEntry, world.config.source)
			fork := testConfigForkOf(t, err)
			if fork.N != state.Pin().GetVersion() || world.config.log.State() != state {
				t.Fatal("the competing signed entry did not stop the same accepted state")
			}
		}, want: ErrHarnessConfigUnavailable, barrier: policyCheck},
		{name: "enrollment during final policy check", change: func(world *testSafetyApprovalWorld) {
			// Pair and Logout enter here before they can change the persisted binding.
			if world.core.enrollLock.TryLock() {
				world.core.enrollLock.Unlock()
				t.Error("an enrollment change can enter before the settings read returns")
			}
		}, want: nil, barrier: policyCheck},
	}
	for _, current := range cases {
		world := newTestSafetyApprovalWorld(t, `{"version":1,"approvals":{"mode":"auto"},"compute":{"disclosures":{"approvals:auto":1}}}`)
		entered, release := make(chan struct{}), make(chan struct{})
		var hold sync.Once
		wait := func() {
			hold.Do(func() {
				close(entered)
				<-release
			})
		}
		var arm sync.Once
		var armed atomic.Bool
		world.vault.beforeRead = func(*protocol.EvsReadRequest) {
			if current.barrier == vaultRead {
				wait()
			} else {
				arm.Do(func() { armed.Store(true) })
			}
		}
		holdOnceArmed := func() {
			if armed.Swap(false) {
				wait()
			}
		}
		switch current.barrier {
		case ownerCheck:
			// After EVS starts, the next touch of the owner's instance is the final BoundGeneration read.
			now := world.core.instance.now
			world.core.instance.now = func() time.Time {
				holdOnceArmed()
				return now()
			}
		case policyCheck:
			// The attestation clock is separate from the owner instance's clock.
			world.policy.clock = &testSafetyApprovalPolicyClock{Clock: world.policy.clock, wait: holdOnceArmed}
		}
		unblock := sync.OnceFunc(func() { close(release) })
		done := make(chan struct{})
		t.Cleanup(func() {
			unblock()
			select {
			case <-done:
			case <-time.After(sidecarTestTimeout):
				t.Error("the held settings call did not end")
			}
		})
		results := make(chan result, 1)
		go func() {
			defer close(done)
			got, err := world.core.SafetyApprovalSettings(t.Context())
			results <- result{settings: got, err: err}
		}()
		select {
		case <-entered:
		case early := <-results:
			t.Fatalf("%s: the read was never held: %v, %v", current.name, early.settings, early.err)
		case <-time.After(sidecarTestTimeout):
			t.Fatalf("%s: the read did not reach its barrier", current.name)
		}
		current.change(world)
		unblock()
		select {
		case got := <-results:
			if current.want == nil {
				if got.err != nil || got.settings == nil || !got.settings.Acknowledged {
					t.Fatalf("%s: held settings %v, error %v", current.name, got.settings, got.err)
				}
			} else if got.settings != nil || !errors.Is(got.err, current.want) {
				t.Fatalf("%s: held settings %v, error %v", current.name, got.settings, got.err)
			}
		case <-time.After(sidecarTestTimeout):
			t.Fatalf("%s: the held read did not finish", current.name)
		}
	}
}

// TestSafetyModesAnswersAutoOk reads the person's one switch and approvals:auto's acknowledgment from the member's vault
// at each decision: not_acknowledged until the acknowledgment and again at a new version, the person's ask at the very
// next decision, auto once acknowledged, and an error, which asks, for another member or a kind without automatic
// approvals.
func TestSafetyModesAnswersAutoOk(t *testing.T) {
	world, _ := newTestSafetyApprovalWriter(t, `{"version":1}`)
	modes, err := NewSafetyModes(world.core.safetyApprovalSettingsHere, DefaultSafetySettings())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewSafetyModes(nil, nil); err == nil {
		t.Fatal("modes without a reader")
	}
	memberId := world.config.owner.memberId
	if memberId == (Id{}) {
		t.Fatal("the fixture's owner has no member")
	}
	ctx := t.Context()
	env := newTestSafetyAutoEnv(t, DefaultSafetySettings())
	env.args.MemberId = memberId
	env.sources.Mode = modes
	mode := func(want bool, wantAcknowledged bool) {
		t.Helper()
		auto, acknowledged, err := modes.Mode(ctx, memberId, SidecarActionFetchUnlistedUrl)
		if err != nil || auto != want || acknowledged != wantAcknowledged {
			t.Fatalf("the mode read %t, %t, %v", auto, acknowledged, err)
		}
	}

	// the default, auto, not yet acknowledged
	mode(true, false)
	if verdict := env.decide(); verdict.Verdict != SafetyVerdictAsk || verdict.Reason != SafetyReasonNotAcknowledged || !verdict.AutoMode {
		t.Fatalf("before the acknowledgment: %+v", verdict)
	}
	// acknowledged at its current version: the check decides
	world.vault.push(&evsTestChange{path: MemberHarnessConfigPath, content: []byte(`{"version":1,"compute":{"disclosures":{"approvals:auto":1}}}`)})
	mode(true, true)
	if verdict := env.decide(); verdict.Verdict != SafetyVerdictAllow || verdict.Reason != SafetyReasonClean {
		t.Fatalf("after the acknowledgment: %+v", verdict)
	}
	// the person's ask, read at the next decision with nothing cached
	if err := world.core.SetSafetyApprovalSettings(ctx, &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}, `{"mode":"ask"}`); err != nil {
		t.Fatal(err)
	}
	mode(false, true)
	if verdict := env.decide(); verdict.Verdict != SafetyVerdictAsk || verdict.Reason != SafetyReasonRule || verdict.AutoMode {
		t.Fatalf("after the person's ask: %+v", verdict)
	}
	// auto again from the next decision
	if err := world.core.SetSafetyApprovalSettings(ctx, &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}, `{"mode":"auto"}`); err != nil {
		t.Fatal(err)
	}
	mode(true, true)
	// a new version of the disclosure asks again
	world.offerPolicy(t, 4, 2)
	mode(true, false)
	if verdict := env.decide(); verdict.Verdict != SafetyVerdictAsk || verdict.Reason != SafetyReasonNotAcknowledged {
		t.Fatalf("at a new disclosure version: %+v", verdict)
	}

	if _, _, err := modes.Mode(ctx, NewId(), SidecarActionFetchUnlistedUrl); err == nil {
		t.Fatal("another member's decision read this member's settings")
	}
	if _, _, err := modes.Mode(ctx, memberId, SidecarActionEnclaveCreate); err == nil {
		t.Fatal("a kind without automatic approvals read a mode")
	}
	env.args.MemberId = NewId()
	if verdict := env.decide(); verdict.Verdict != SafetyVerdictAsk || verdict.Reason != SafetyReasonNotAcknowledged {
		t.Fatalf("another member's decision: %+v", verdict)
	}
	world.core.InstallAuthority(nil)
	if _, _, err := modes.Mode(ctx, memberId, SidecarActionFetchUnlistedUrl); err == nil {
		t.Fatal("a read without the installed authority answered")
	}
}

// TestSafetyModesTimesOut asks once the read passes ModeReadTimeout.
func TestSafetyModesTimesOut(t *testing.T) {
	settings := DefaultSafetySettings()
	settings.ModeReadTimeout = time.Millisecond
	modes, err := NewSafetyModes(func(ctx context.Context) (*SafetyApprovalSettings, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}, settings)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := modes.Mode(t.Context(), NewId(), SidecarActionFetchUnlistedUrl); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a read past its timeout answered %v", err)
	}
	unread, err := NewSafetyModes(func(ctx context.Context) (*SafetyApprovalSettings, error) {
		return &SafetyApprovalSettings{Preference: "sometimes", memberId: testNetworkId}, nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := unread.Mode(t.Context(), testNetworkId, SidecarActionFetchUnlistedUrl); err == nil {
		t.Fatal("a mode that does not read answered")
	}
}

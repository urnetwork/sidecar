//go:build !ios_extension && !sidecar_http && !js

// The actual SSH handshake with an admitted agents' writer, a device
// and signed synthetic TDX evidence. No listener or machine is needed.
package sidecar

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Admit a real signed agents' row and register the same Ed25519 key
// that its original provisioning evidence verified.
func testSshIncarnation(t *testing.T) (*testSshDevices, *testEnclaveVerifyWorld, *sshEnclaveInstance) {
	t.Helper()
	return testSshIncarnationIn(t, "")
}

// testSshIncarnation's, in the person's own cloud where cloud is one.
func testSshIncarnationIn(t *testing.T, cloud string) (*testSshDevices, *testEnclaveVerifyWorld, *sshEnclaveInstance) {
	t.Helper()
	caller := newTestSshDevices(t)
	network := caller.net
	device := network.incarnation("attach agents")
	_, provision := testEnclaveBootstrap(t)
	provision.NetworkId, provision.SidecarId = network.networkId, network.sponsorDevice.sidecarId
	if cloud != "" {
		provision.BrokerUrl, provision.Cloud = "", cloud
	}
	bootstrap, err := NewEnclaveBootstrap(provision, DefaultEnclaveFormatSettings())
	if err != nil {
		t.Fatal(err)
	}
	network.mustPost(network.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		network.enclaveAdmission(device, network.member, provision.EnclaveId))
	key := testConfigDeviceKey("measured host key")
	public := key.Public().(ed25519.PublicKey)
	testFileSshKey(network, device, testConfigId("measured agents key"), public)
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	world := newTestEnclaveVerifyWorldOf(t, ComputePolicyCpuTdx, bootstrap)
	world.keys.SshHostPublicKey = public
	if cloud != "" {
		world.provider.Id = cloud
	}
	world.provider.Schemes = append(world.provider.Schemes, ComputePolicySchemeEnclaveSession)
	verified, err := world.verifier.Verify(t.Context(), world.args(world.evidence(world.nonce, bootstrap, world.keys, nil)))
	if err != nil {
		t.Fatal(err)
	}
	host := &sshEnclaveInstance{
		id: provision.EnclaveId, network: provision.NetworkId, device: device.sidecarId,
		incarnation: provision.Incarnation, bootstrap: bootstrap, keys: verified.Keys, result: verified.Result,
	}
	caller.server.local.device, caller.server.local.signer = device.sidecarId, signer
	caller.server.enclave = host
	caller.server.quote = func(ctx context.Context, nonce, exchange []byte) (*protocol.EnclaveEvidenceAnswer, error) {
		report, err := AttestReportDataEnclaveSession(nonce, exchange)
		if err != nil {
			return nil, err
		}
		world.tdx.body.reportData = report
		return &protocol.EnclaveEvidenceAnswer{Evidence: world.tdx.quote(4)}, nil
	}
	return caller, world, host
}

// Verify the full session and refuse missing or misbound evidence
// before signing an origin or executing a command.
func TestSshEnclaveSessionAdmission(t *testing.T) {
	caller, world, host := testSshIncarnation(t)
	quote := caller.server.quote
	for _, mode := range []string{"missing", "other session", "current"} {
		caller.server.quote = quote
		switch mode {
		case "missing":
			caller.server.quote = nil
		case "other session":
			caller.server.quote = func(ctx context.Context, nonce, exchange []byte) (*protocol.EnclaveEvidenceAnswer, error) {
				return quote(ctx, nonce, []byte("different session"))
			}
		}
		signed := false
		sign := func(statement *protocol.HarnessAttachOrigin) (*bridge.Signed, error) {
			signed = true
			return caller.sign(statement)
		}
		ctx, conn, done := caller.connect(t)
		args, err := caller.local.openAttachChannel(ctx, conn, host.device, Id{}, sign, HarnessPersonOrigin(), false, host, world.verifier)
		if mode != "current" {
			if err == nil || args != nil || signed || <-done == nil || len(caller.receipts) != 0 {
				t.Fatal("evidence failure admitted a session", mode)
			}
			continue
		}
		if err != nil || !signed || !args.enclaveEntry {
			t.Fatal("admitted session failed", err)
		}
		session, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := session.listAgents(ctx)
		session.Close()
		if err != nil || len(rows) != 1 || rows[0].Id != caller.agent.id {
			t.Fatal("missing verified agent listing", err)
		}
		if err := <-done; err != nil || len(caller.receipts) != 2 {
			t.Fatal("missing paired receipts", err)
		}
	}
}

// §5.4's attach column (QD-1668, QD-1688). A machine in the person's own
// cloud and a room that gives no report open on the registered host key
// alone. A room whose reports are available binds each session to one, and
// a room made before they were opens nothing. Another host key is refused
// whatever the provider proves.
func TestSshEnclaveEvidenceFollowsProvider(t *testing.T) {
	for _, c := range []struct {
		name     string
		cloud    string
		room     bool
		reported bool // the room was provisioned on a report of its own
		listed   bool // the policy takes the rooms' reports for a session
		silent   bool // the machine has no report to give
		foreign  bool // the machine proves another key than its registered one
		opens    bool
		quotes   int
	}{
		{name: "Google Cloud", cloud: EnclaveProviderGcp, opens: true},
		{name: "AWS", cloud: EnclaveProviderAws, opens: true},
		{name: "own cloud with another key", cloud: EnclaveProviderGcp, foreign: true},
		{name: "a room with no report", room: true, silent: true, opens: true},
		{name: "a room with another key", room: true, silent: true, foreign: true},
		{name: "a room that reports", room: true, reported: true, listed: true, opens: true, quotes: 1},
		{name: "a room that stopped reporting", room: true, reported: true, listed: true, silent: true, quotes: 1},
		{name: "a room made before reports", room: true, listed: true, quotes: 1},
		{name: "another provider with no report", silent: true, quotes: 1},
	} {
		caller, world, host := testSshIncarnationIn(t, c.cloud)
		if c.room {
			world.provider.Id = EnclaveProviderCathedral
			host.result.Provider = EnclaveProviderCathedral
			if !c.listed {
				world.policy.Providers = nil
			}
			if !c.reported {
				host.result = nil
			}
		}
		if c.foreign {
			caller.server.local.signer = caller.local.signer
		}
		quotes, quote := 0, caller.server.quote
		caller.server.quote = func(ctx context.Context, nonce, exchange []byte) (*protocol.EnclaveEvidenceAnswer, error) {
			quotes += 1
			if c.silent {
				return nil, ErrEnclaveGuestQuote
			}
			return quote(ctx, nonce, exchange)
		}
		caller.server.unbound = func() bool { return c.cloud != "" || c.room && c.silent }
		if _, err := host.check(world.verifier.formats); err != nil {
			t.Fatalf("%s: the provisioning record is refused: %v", c.name, err)
		}
		signed := false
		sign := func(statement *protocol.HarnessAttachOrigin) (*bridge.Signed, error) {
			signed = true
			return caller.sign(statement)
		}
		ctx, conn, done := caller.connect(t)
		args, err := caller.local.openAttachChannel(ctx, conn, host.device, Id{}, sign, HarnessPersonOrigin(), false, host, world.verifier)
		if !c.opens {
			if err == nil || args != nil || signed || <-done == nil || len(caller.receipts) != 0 || quotes != c.quotes {
				t.Errorf("%s: opened (%v), signed %t, asked for %d reports", c.name, err, signed, quotes)
			}
			continue
		}
		if err != nil || !signed || quotes != c.quotes {
			t.Errorf("%s: %v, signed %t, asked for %d reports", c.name, err, signed, quotes)
			continue
		}
		session, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := session.listAgents(ctx)
		session.Close()
		if err != nil || len(rows) != 1 || rows[0].Id != caller.agent.id {
			t.Errorf("%s: the session lists %+v, %v", c.name, rows, err)
		}
		if err := <-done; err != nil || len(caller.receipts) != 2 {
			t.Errorf("%s: %d receipts, %v", c.name, len(caller.receipts), err)
		}
	}
}

// An enclave that has a report to give opens no channel before it was
// asked for one, whatever the device that dials it skipped.
func TestSshEnclaveRefusesUnaskedChannel(t *testing.T) {
	caller, world, host := testSshIncarnation(t)
	host.result = nil
	world.policy.Providers = nil
	ctx, conn, done := caller.connect(t)
	args, err := caller.local.openAttachChannel(ctx, conn, host.device, Id{}, caller.sign, HarnessPersonOrigin(), false, host, world.verifier)
	if err == nil || args != nil || <-done == nil || len(caller.receipts) != 0 {
		t.Fatalf("a channel nobody asked evidence for opened: %v", err)
	}
}

// A record that names one of the person's clouds stands for no machine a
// broker placed, nor the reverse, so neither skips what the other proves.
func TestSshEnclaveRecordNamesItsOwnCloud(t *testing.T) {
	_, world, host := testSshIncarnation(t)
	host.result.Provider = EnclaveProviderGcp
	if _, err := host.check(world.verifier.formats); err == nil {
		t.Fatal("a broker's machine passed for one in the person's own cloud")
	}
	_, world, host = testSshIncarnationIn(t, EnclaveProviderGcp)
	host.result.Provider = EnclaveProviderAws
	if _, err := host.check(world.verifier.formats); err == nil {
		t.Fatal("a machine on Google Cloud passed for one on AWS")
	}
	host.result = nil
	if _, err := host.check(world.verifier.formats); err == nil {
		t.Fatal("a machine on Google Cloud passed for a room")
	}
}

// A matching key on a former incarnation cannot authorize the new one.
func TestSshEnclaveSettingsBindSelectedIncarnation(t *testing.T) {
	_, world, host := testSshIncarnation(t)
	keys, err := proto.Marshal(host.keys)
	if err != nil {
		t.Fatal(err)
	}
	result, err := proto.Marshal(host.result)
	if err != nil {
		t.Fatal(err)
	}
	last := &EnclaveProvisionState{
		Step: EnclaveStepRunning, SidecarId: &host.device, Incarnation: host.incarnation,
		Keys: keys, Attestation: result, Bootstrap: host.bootstrap,
	}
	file := &EnclaveSettingsFile{
		EnclaveId: host.id, Name: "test", Role: "agents", Provider: host.result.GetProvider(),
		Label: host.result.GetLabel(), Incarnations: []*EnclaveProvisionState{last},
	}
	target := RemoteHarnessTarget{
		NetworkId: host.network, writer: host.device, Name: "enclave:test",
		EnclaveId: host.id, Incarnation: host.incarnation,
	}
	if _, err := sshEnclaveFromSettings(file, target, world.verifier.formats); err != nil {
		t.Fatal(err)
	}
	for _, edit := range []func(*EnclaveSettingsFile){
		func(file *EnclaveSettingsFile) { file.Role = "indexer" },
		func(file *EnclaveSettingsFile) { file.Name = "other" },
		func(file *EnclaveSettingsFile) { file.Provider = "another" },
		func(file *EnclaveSettingsFile) {
			unproven := *last
			unproven.Attestation = nil
			file.Label, file.Incarnations = "", []*EnclaveProvisionState{&unproven}
		},
		func(file *EnclaveSettingsFile) {
			file.Incarnations = append(file.Incarnations, &EnclaveProvisionState{Incarnation: host.incarnation + 1})
		},
	} {
		other := *file
		edit(&other)
		if _, err := sshEnclaveFromSettings(&other, target, world.verifier.formats); err == nil {
			t.Fatal("stale or substituted settings authorized a connection")
		}
	}
	// a room at Cathedral as offered has no attestation, and then no label
	room := *last
	room.Attestation = nil
	file.Provider, file.Label, file.Incarnations = EnclaveProviderCathedral, "", []*EnclaveProvisionState{&room}
	if instance, err := sshEnclaveFromSettings(file, target, world.verifier.formats); err != nil || instance.result != nil {
		t.Fatalf("a room's record: %+v, %v", instance, err)
	}
	file.Label = host.result.GetLabel()
	if _, err := sshEnclaveFromSettings(file, target, world.verifier.formats); err == nil {
		t.Fatal("a labelled room without its attestation authorized a connection")
	}
}

// A device that holds no compute policy, as one that does no remote work of its own, fetches it before it dials an
// enclave: the handshake that follows is timed and judges the enclave's evidence by that policy.
func TestSshEnclaveAttachFetchesThePolicyBeforeItDials(t *testing.T) {
	devices, world, host := testSshIncarnation(t)
	core, _, _ := testPageHarnessClient(t, devices)
	device, member := core.Identity().SidecarId, devices.net.member
	saved := newTestEnclaveStoreWorld()
	saved.authority = &testMemberConfigAuthority{
		members: map[Id]Id{device: member, host.device: member}, consented: map[Id]bool{device: true, host.device: true},
		approvalCapable: map[Id]bool{device: true}, enclaves: map[Id]bool{host.device: true}, vaults: map[Id]Id{member: saved.vaultId},
	}
	saved.vault.writer = device
	store, directory := testEnclaveDirectoryStore(t, saved, device)
	keys, err := proto.Marshal(host.keys)
	if err != nil {
		t.Fatal(err)
	}
	result, err := proto.Marshal(host.result)
	if err != nil {
		t.Fatal(err)
	}
	read, err := store.Read(t.Context(), host.id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Write(t.Context(), read, &EnclaveSettingsFile{
		Version: 1, EnclaveId: host.id, Name: "build", Shape: "cpu-4", Role: "agents", Egress: "auto",
		Provider: host.result.GetProvider(), Label: host.result.GetLabel(), Incarnations: []*EnclaveProvisionState{{
			Step: EnclaveStepRunning, Tries: 1, SidecarId: &host.device, Incarnation: host.incarnation, Keys: keys, Attestation: result, Bootstrap: host.bootstrap,
		}},
	}); err != nil {
		t.Fatal(err)
	}
	directory.listing.Entries = append(directory.listing.Entries, &EvsListEntry{
		Name: []byte(strings.TrimPrefix(EnclaveSettingsPath(host.id), enclaveSettingsDirectory)), Kind: protocol.EvsEntryKind_EVS_ENTRY_FILE,
	})
	policies := newTestAttestStoreWorld(t)
	fetches := 0
	gate, err := NewComputePolicyGate(&ComputePolicyGateArgs{Store: policies.open(t, 0), Verifier: policies.verifier, Settings: DefaultAttestSettings(),
		Refresh: func(context.Context) error {
			fetches += 1
			return errors.New("no route to the service")
		}})
	if err != nil {
		t.Fatal(err)
	}
	testAddComputeEntries(core, testAreasEntry(sidecarModelsComponentName, &sidecarModels{enclaves: store}),
		testAreasEntry(computeAttestComponentName, &ComputeAttest{gate: gate}), testAreasEntry(enclaveVerifierComponentName, world.verifier))
	// the running replica the member's scope stands on
	core.ctx = t.Context()
	core.memberReplica = &MemberReplica{
		running: core, identity: *core.Identity(), ctx: core.ctx, cancel: func() {},
		evs: &EvsClient{subscriber: &evsSubscriber{}}, follower: core.ConfigFollower(),
	}
	scope, err := core.CaptureMemberTeamScope(t.Context(), member)
	if err != nil {
		t.Fatal(err)
	}
	target := RemoteHarnessTarget{
		Name: "enclave:build", NetworkId: devices.net.networkId, MemberId: member, CallerId: device,
		EnclaveId: host.id, Incarnation: host.incarnation, writer: host.device, scope: scope,
	}
	dialed := errors.New("dialed")
	atDial := -1
	_, err = core.openSshEnclaveHarness(t.Context(), target, Id{}, HarnessPersonOrigin(), false, func(context.Context, Id, Id) (net.Conn, error) {
		atDial = fetches
		return nil, dialed
	})
	if !errors.Is(err, dialed) || atDial != 1 {
		t.Fatalf("the attach ended with %v after %d policy fetches at its dial", err, atDial)
	}
}

// Admission to this endpoint confers no ordinary ACL subject class or
// right to a different enclave, even under the same sponsor.
func TestSshEnclaveOnlyAdmittedSponsor(t *testing.T) {
	caller, _, host := testSshIncarnation(t)
	state, at := caller.local.registry.current()
	acl := testConsentReplayAcl(t, state)
	source := AclSidecarSubject(caller.local.device)
	destination := AclSidecarSubject(host.device)
	now := aclTime(at)
	allowed := func(source, destination AclSubject, enclave Id, now time.Time) bool {
		ruleId, err := acl.allowsSponsorAttach(nil, source, destination, enclave, "agent", nil, now)
		return err == nil && ruleId == nil
	}
	if !allowed(source, destination, host.id, now) ||
		acl.sidecarState(host.device).valid || allowed(source, destination, NewId(), now) ||
		allowed(AclSidecarSubject(caller.net.owner.sidecarId), destination, host.id, now) ||
		allowed(source, destination, host.id, aclTime(state.SidecarRow(host.device).GetNotAfter())) {
		t.Fatal("the sponsor grant widened or lost its current incarnation")
	}
	source.Deny = AclReasonAbuseHalt
	if allowed(source, destination, host.id, now) {
		t.Fatal("caller denial ignored")
	}
	source.Deny = 0
	destination.Deny = AclReasonAbuseHalt
	if allowed(source, destination, host.id, now) {
		t.Fatal("destination denial ignored")
	}
}

//go:build !ios_extension && !sidecar_http && !js

// The actual SSH handshake with an admitted agents' writer, a device
// and signed synthetic TDX evidence. No listener or machine is needed.
package sidecar

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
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
	cpu := ComputePolicyCpuTdx
	if cloud == EnclaveProviderAws {
		// AWS attests its SEV-SNP machines alone
		cpu = ComputePolicyCpuSnp
	}
	world := newTestEnclaveVerifyWorldOf(t, cpu, bootstrap)
	world.keys.SshHostPublicKey = public
	world.provider.Schemes = append(world.provider.Schemes, ComputePolicySchemeEnclaveSession)
	args := testSshIncarnationEvidence(t, world, cloud)
	verified, err := world.verifier.Verify(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	if cloud != "" {
		// what an own cloud's evidence proves beside this, its signed release first, is that verifier's and tested there:
		// here the record alone names the cloud
		world.provider.Id, verified.Result.Provider = cloud, cloud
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
		if world.tdx == nil {
			return nil, ErrEnclaveGuestQuote
		}
		world.tdx.body.reportData = report
		return &protocol.EnclaveEvidenceAnswer{Evidence: world.tdx.quote(4)}, nil
	}
	return caller, world, host
}

// What the device verifies the world's incarnation under. A machine in the
// person's own cloud passes only beside the signed release of its image
// (DESIGN-COMPUTE §4.3.1, D-ENC-20): Google's endorsement of the firmware
// goes with its release, and AWS's report is signed by AWS's own key.
func testSshIncarnationEvidence(t *testing.T, world *testEnclaveVerifyWorld, cloud string) *EnclaveVerifyArgs {
	t.Helper()
	switch cloud {
	case EnclaveProviderGcp:
		world.provider.Id = cloud
		release := newTestCloudEnclaveRelease(t, world)
		args := world.args(world.evidence(world.nonce, world.bootstrap, world.keys, nil))
		args.cloud = release.beside(t, args, testCloudEnclaveMachineType)
		return args
	case EnclaveProviderAws:
		world.provider.Id, world.provider.Label = cloud, ComputeLabelAp
		world.snp.signWithVlek()
		args := world.args(world.evidence(world.nonce, world.bootstrap, world.keys, nil))
		args.Answer.CertificateTable = world.snp.table()
		version := world.parsed.GetImageVersion()
		release := newTestCloudReleaseOf(t, version, testCloudReleaseManifestOf(version, hex.EncodeToString(world.snp.report.Measurement)))
		args.cloud = testCloudReleaseBeside(t, args, "m6a.large", &CloudEnclaveProviderArgs{
			Release: testCloudReleaseFiles{files: release.files}, ReleaseKeys: release.keys,
			Collateral: testCloudEgressCollateral{AttestCollateralClient: world.snp.client},
		})
		return args
	}
	return world.args(world.evidence(world.nonce, world.bootstrap, world.keys, nil))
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
				host.result, host.room = nil, true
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
	host.result, host.room = nil, true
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
	host.result, host.room = nil, true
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

// A device of the sponsor's that holds host's settings under the name build, as openSshEnclaveHarness reads them, and its
// target. It has no compute policy, and refresh is how it asks for one.
func newTestSshEnclaveCore(t *testing.T, devices *testSshDevices, world *testEnclaveVerifyWorld, host *sshEnclaveInstance, refresh func(context.Context) error) (*Sidecar, RemoteHarnessTarget) {
	t.Helper()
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
	gate, err := NewComputePolicyGate(&ComputePolicyGateArgs{Store: policies.open(t, 0), Verifier: policies.verifier, Settings: DefaultAttestSettings(),
		Refresh: refresh})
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
	return core, RemoteHarnessTarget{
		Name: "enclave:build", NetworkId: devices.net.networkId, MemberId: member, CallerId: device,
		EnclaveId: host.id, Incarnation: host.incarnation, writer: host.device, scope: scope,
	}
}

// A device that holds no compute policy, as one that does no remote work of its own, fetches it before it dials an
// enclave: the handshake that follows is timed and judges the enclave's evidence by that policy.
func TestSshEnclaveAttachFetchesThePolicyBeforeItDials(t *testing.T) {
	devices, world, host := testSshIncarnation(t)
	fetches := 0
	core, target := newTestSshEnclaveCore(t, devices, world, host, func(context.Context) error {
		fetches += 1
		return errors.New("no route to the service")
	})
	dialed := errors.New("dialed")
	atDial := -1
	_, err := core.openSshEnclaveHarness(t.Context(), target, Id{}, HarnessPersonOrigin(), false, func(context.Context, Id, Id) (net.Conn, error) {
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

// An ssh rule for everybody in the network, which names the incarnation's device: its row holds no atom that a rule for
// the enclave's tag could name.
func testSshEnclaveRule(id string, device Id) *protocol.AclRule {
	return &protocol.AclRule{
		RuleId: testConfigId(id).Bytes(), Actions: []uint32{uint32(protocol.AclAction_ACL_ACTION_SSH)},
		SrcAtoms: [][]byte{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER).Bytes()},
		Targets:  []*protocol.AclTarget{{SidecarId: device.Bytes()}},
	}
}

// Publishes a policy of rules and installs it on both ends, each ssh rule for the user agent.
func (self *testSshDevices) installPolicy(t *testing.T, rules ...*protocol.AclRule) {
	t.Helper()
	self.net.setPolicyRules(rules...)
	local := &AclLocalPolicy{HasDocument: true}
	for _, rule := range rules {
		detail := AclLocalRule{RuleId: Id(rule.GetRuleId())}
		if rule.GetActions()[0] == uint32(protocol.AclAction_ACL_ACTION_SSH) {
			detail.Ssh = &AclLocalSsh{Users: []string{"agent"}}
		}
		local.Rules = append(local.Rules, detail)
	}
	client := self.local.registry.client
	core, engine := newSidecarBase(nil, validSidecarSettings()), NewAclEngine(self.local.device, nil, nil, nil)
	engine.installed.Store(&aclEngineInstall{state: testConsentReplayAcl(t, client.Log().State()), local: local})
	core.configFollower.Store(&SidecarConfigFollower{
		sidecar: core, client: client, aclEngine: engine, state: NewMonitorValue(SidecarConfigFollowerStanding),
	})
	self.local.core, self.server.local.core = core, core
}

// Under an access policy a sponsor opens the sessions of their own cloud computer where the policy holds the attach
// rule for them, and nobody else does: not a colleague, an Admin, an Auditor or the network's Owner. No other form of
// rule gives it, an ssh rule included, and the enclave's tag still has to be the one its admission names.
func TestSshEnclaveOpensForItsSponsorAloneUnderAPolicy(t *testing.T) {
	caller, _, host := testSshIncarnation(t)
	network := caller.net
	others := []testConfigDevice{network.owner, network.admitAdmin("an admin"), network.admitMemberDevice("a colleague")}
	auditor := network.device("the auditor's device", testConfigId("the auditor"))
	network.admitMember(network.owner, auditor.memberId, bridge.MemberRole_MEMBER_ROLE_AUDITOR)
	network.admitDevice(network.owner, auditor, 0)
	others = append(others, auditor)
	allows := func(device testConfigDevice, enclave Id) bool {
		state, at := caller.local.registry.current()
		return testConsentReplayAcl(t, state).allowsSponsorHarness(AclSidecarSubject(device.sidecarId), AclSidecarSubject(host.device), enclave, aclTime(at)) == nil
	}
	narrow := testAclAttachRule()
	narrow.SrcAtoms = [][]byte{AclDerivedAtom(AclDerivedAtomMember, network.member.Bytes()).Bytes()}
	colleagues := testAclAttachRule()
	colleagues.SrcAtoms = [][]byte{AclDerivedAtom(AclDerivedAtomMember, others[2].memberId.Bytes()).Bytes()}
	ending := testAclAttachRule()
	ending.Expires = network.timeMs + time.Hour.Milliseconds()
	for _, test := range []struct {
		name  string
		rules []*protocol.AclRule
		opens bool
	}{
		{name: "the rule", rules: []*protocol.AclRule{testAclAttachRule()}, opens: true},
		{name: "the rule for the sponsor alone", rules: []*protocol.AclRule{narrow}, opens: true},
		{name: "no rule"},
		{name: "the rule for a colleague", rules: []*protocol.AclRule{colleagues}},
		{name: "a rule that ends", rules: []*protocol.AclRule{ending}},
		{name: "an ssh rule", rules: []*protocol.AclRule{testSshEnclaveRule("ssh", host.device)}},
	} {
		network.setPolicyRules(test.rules...)
		if allows(network.sponsorDevice, host.id) != test.opens {
			t.Errorf("%s: the sponsor: %t", test.name, !test.opens)
		}
		if allows(network.sponsorDevice, testConfigId("another enclave")) {
			t.Errorf("%s: another enclave's tag", test.name)
		}
		for _, other := range others {
			if allows(other, host.id) {
				t.Errorf("%s: device %s of another person", test.name, other.sidecarId)
			}
		}
	}
}

// A colleague's device gets no session under the attach rule and isn't asked for evidence. The sponsor's does, once the
// evidence stands.
func TestSshEnclaveUnderAPolicyAsksForItsEvidence(t *testing.T) {
	caller, world, host := testSshIncarnation(t)
	network := caller.net
	colleague := network.admitMemberDevice("a colleague")
	key := testConfigDeviceKey("the colleague's ssh")
	testFileSshKey(network, colleague, testConfigId("the colleague's ssh"), key.Public().(ed25519.PublicKey))
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	caller.server.commands = &testSshCommandHost{}
	caller.installPolicy(t, testAclAttachRule())
	quote, quotes := caller.server.quote, 0
	open := func(local *sshDeviceIdentity) (*HarnessRemoteSessionArgs, error) {
		ctx, conn, done := caller.connect(t)
		args, err := local.openAttachChannel(ctx, conn, host.device, Id{}, caller.sign, HarnessPersonOrigin(), false, host, world.verifier)
		if err != nil {
			<-done
		}
		return args, err
	}

	caller.server.quote = func(ctx context.Context, nonce, exchange []byte) (*protocol.EnclaveEvidenceAnswer, error) {
		quotes++
		return nil, ErrEnclaveEvidenceInvalid
	}
	other := *caller.local
	other.device, other.signer = colleague.sidecarId, signer
	flow := caller.server.flow
	caller.server.flow = func(context.Context, net.Conn) (Id, AclSubject, error) {
		return network.networkId, AclSidecarSubject(colleague.sidecarId), nil
	}
	if args, err := open(&other); err == nil || args != nil || quotes != 0 {
		t.Fatalf("a colleague's session: %v, evidence asked for %d times", err, quotes)
	}
	caller.server.flow = flow
	if args, err := open(caller.local); err == nil || args != nil || quotes != 1 || len(caller.receipts) != 0 {
		t.Fatalf("a session without evidence: %v, asked for %d times", err, quotes)
	}
	caller.server.quote = quote
	args, err := open(caller.local)
	if err != nil || !args.enclaveEntry {
		t.Fatalf("the sponsor's session: %v", err)
	}
	args.Link.Close()
}

// An open session on a cloud computer ends at the next recheck when the rule goes, when the sponsor leaves the team and
// when the policy leaves the sponsor out.
func TestSshEnclaveSessionEndsWithItsRight(t *testing.T) {
	for _, ends := range []string{"the rule out", "the sponsor out of the team", "the rule for another"} {
		caller, world, host := testSshIncarnation(t)
		network := caller.net
		colleague := network.admitMemberDevice("a colleague")
		network.setPolicyRules(testAclAttachRule())
		ctx, conn, done := caller.connect(t)
		args, err := caller.local.openAttachChannel(ctx, conn, host.device, Id{}, caller.sign, HarnessPersonOrigin(), false, host, world.verifier)
		if err != nil {
			t.Fatalf("%s: %v", ends, err)
		}
		clock, interval := caller.server.clock.(*testConfigClock), caller.local.settings.CommandRecheckInterval
		testSshDeviceWaits(ctx, t, clock, interval)
		testSshDeviceRecheck(ctx, t, clock, interval)
		select {
		case err := <-done:
			t.Fatalf("%s: a session whose right stands ended: %v", ends, err)
		default:
		}
		switch ends {
		case "the sponsor out of the team":
			network.mustPost(network.owner, bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: network.header(), MemberId: network.member.Bytes()})
		case "the rule for another":
			rule := testAclAttachRule()
			rule.SrcAtoms = [][]byte{AclDerivedAtom(AclDerivedAtomMember, colleague.memberId.Bytes()).Bytes()}
			network.setPolicyRules(rule)
		default:
			network.setPolicyRules()
		}
		clock.Advance(interval)
		select {
		case <-done:
		case <-ctx.Done():
			t.Fatalf("%s: the session stayed open", ends)
		}
		args.Link.Close()
		ctx, conn, done = caller.connect(t)
		if args, err := caller.local.openAttachChannel(ctx, conn, host.device, Id{}, caller.sign, HarnessPersonOrigin(), false, host, world.verifier); err == nil || args != nil {
			t.Errorf("%s: a new session opened", ends)
		}
		<-done
	}
}

// The attach rule gives no command, and an ssh rule no session. With both, each is judged by its own: the session opens,
// a command runs, and a command whose rule another one replaced ends.
func TestSshEnclaveCommandNeedsItsOwnRule(t *testing.T) {
	for _, test := range []struct {
		name            string
		attach, sshRule bool
	}{
		{name: "attach", attach: true}, {name: "ssh", sshRule: true}, {name: "both", attach: true, sshRule: true}, {name: "neither"},
	} {
		world := newTestSshCommand(t)
		caller := world.caller
		rules := []*protocol.AclRule{}
		if test.attach {
			rules = append(rules, testAclAttachRule())
		}
		if test.sshRule {
			rules = append(rules, testSshEnclaveRule("ssh", world.host.device))
		}
		caller.installPolicy(t, rules...)
		if err := world.invoke(t, world.client("exec"), nil); (err == nil) != test.sshRule || (world.backend.calls != 0) != test.sshRule {
			t.Errorf("%s: a command: %v, run %d times", test.name, err, world.backend.calls)
		}
		ctx, conn, done := caller.connect(t)
		args, err := caller.local.openAttachChannel(ctx, conn, world.host.device, Id{}, caller.sign, HarnessPersonOrigin(), false, world.host, world.world.verifier)
		if (err == nil) != test.attach {
			t.Errorf("%s: a session: %v", test.name, err)
		}
		if args != nil {
			args.Link.Close()
		}
		<-done

		// the host's own word on a command, whatever the caller's device let through
		grant := &sshDeviceGrant{
			local: caller.server.local, enclave: world.host, source: AclSidecarSubject(caller.local.device), target: world.host.device,
			sourceKey: caller.local.signer.PublicKey(), targetKey: caller.server.local.signer.PublicKey(),
		}
		if err := grant.verify(); (err == nil) != test.attach {
			t.Errorf("%s: the host's session: %v", test.name, err)
		} else if err != nil {
			continue
		}
		login, err := grant.command(t.Context())
		if (err == nil) != test.sshRule {
			t.Errorf("%s: the host's command: %v", test.name, err)
		}
		if err != nil {
			continue
		}
		caller.installPolicy(t, testAclAttachRule(), testSshEnclaveRule("another ssh", world.host.device))
		if login.verify() == nil {
			t.Errorf("%s: a command went on under a rule it did not begin with", test.name)
		}
		if err := grant.verify(); err != nil {
			t.Errorf("%s: the session whose rule stands: %v", test.name, err)
		}
	}
}

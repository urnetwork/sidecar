//go:build !ios_extension && !sidecar_http && !js

// The actual SSH handshake with an admitted agents' writer, a device
// and signed synthetic TDX evidence. No listener or machine is needed.
package sidecar

import (
	"context"
	"crypto/ed25519"
	"net"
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
	caller := newTestSshDevices(t)
	network := caller.net
	device := network.incarnation("attach agents")
	_, provision := testEnclaveBootstrap(t)
	provision.NetworkId, provision.SidecarId = network.networkId, network.sponsorDevice.sidecarId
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
			file.Incarnations = append(file.Incarnations, &EnclaveProvisionState{Incarnation: host.incarnation + 1})
		},
	} {
		other := *file
		edit(&other)
		if _, err := sshEnclaveFromSettings(&other, target, world.verifier.formats); err == nil {
			t.Fatal("stale or substituted settings authorized a connection")
		}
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
	if !acl.allowsSponsorAttach(source, destination, host.id, now) ||
		acl.sidecarState(host.device).valid || acl.allowsSponsorAttach(source, destination, NewId(), now) ||
		acl.allowsSponsorAttach(AclSidecarSubject(caller.net.owner.sidecarId), destination, host.id, now) ||
		acl.allowsSponsorAttach(source, destination, host.id, aclTime(state.SidecarRow(host.device).GetNotAfter())) {
		t.Fatal("the sponsor grant widened or lost its current incarnation")
	}
	source.Deny = AclReasonAbuseHalt
	if acl.allowsSponsorAttach(source, destination, host.id, now) {
		t.Fatal("caller denial ignored")
	}
	source.Deny = 0
	destination.Deny = AclReasonAbuseHalt
	if acl.allowsSponsorAttach(source, destination, host.id, now) {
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
		return testConsentReplayAcl(t, state).allowsSponsorAttach(AclSidecarSubject(device.sidecarId), AclSidecarSubject(host.device), enclave, aclTime(at))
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
		login, err := grant.command()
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

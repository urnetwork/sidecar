//go:build !ios_extension && !sidecar_http && !js

// A sponsor's own devices at its enclave's agents under a network's document
// (DESIGN-COMPUTE 12.5, 16.5), over a real document's compile and the actual
// handshake.
package sidecar

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Compiles source as its writer saves it over state, and answers the state
// that holds its rows and the policy a device keeps beside them.
func testSshEnclaveDocument(t *testing.T, state *ConfigState, source string) (*ConfigState, *AclLocalPolicy) {
	t.Helper()
	policy, err := ParseAclPolicy([]byte(source))
	if err != nil {
		t.Fatal(err)
	}
	tags, err := aclSaveTagTable(&protocol.ConfigAtomTable{}, aclSaveNamesOf(policy).tags, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rules, err := aclSaveRuleTable(&protocol.ConfigRuleTable{}, policy, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	input := &AclCompileInput{
		NetworkId: state.NetworkId(), Policy: []byte(source), Tags: tags, Rules: rules, Groups: &protocol.ConfigAtomTable{},
		Labels: &protocol.ConfigLabelTable{}, Resolve: &protocol.ConfigResolution{}, HeadTimeMs: state.TimeMs(),
		Statements: &protocol.AclRows{}, BridgeRoutes: []*BridgeLedgerRule{}, AuthFeatures: AuthFeatureEnclaves | AuthFeatureComputePolicy,
	}
	for _, memberId := range state.MemberIds() {
		input.Members = append(input.Members, state.Member(memberId))
	}
	for _, sidecarId := range state.SidecarIds() {
		input.Sidecars = append(input.Sidecars, state.SidecarRow(sidecarId))
	}
	next := configCopyState(state)
	if next.aclRows, err = CompileAcl(input); err != nil {
		t.Fatal(err)
	}
	local, err := CompileAclLocal(input)
	if err != nil {
		t.Fatal(err)
	}
	return next, local
}

// A document of these grants, whose tags every member may apply. An enclave's own tag is none of them: a save refuses
// owners for it (acl_validate.go).
func testSshEnclaveGrants(tags []string, grants ...string) string {
	owners := []string{}
	for _, tag := range tags {
		owners = append(owners, fmt.Sprintf(`%q: ["autogroup:member"]`, tag))
	}
	return fmt.Sprintf(`{"tagOwners": {%s}, "grants": [%s]}`, strings.Join(owners, ", "), strings.Join(grants, ", "))
}

// One ssh grant, from src to dst as users.
func testSshEnclaveGrant(src, dst, users, more string) string {
	return fmt.Sprintf(`{"src": [%q], "dst": [%q], "allow": ["ssh"], "users": [%s]%s}`, src, dst, users, more)
}

// Installs a document at both ends of the test's sessions: the state in their
// log and, with local, the policy they compiled of it.
func (self *testSshDevices) saveDocument(t *testing.T, state *ConfigState, local *AclLocalPolicy) {
	t.Helper()
	self.net.log.state.Store(state)
	for _, identity := range []*sshDeviceIdentity{self.local, self.server.local} {
		engine := NewAclEngine(identity.device, nil, nil, nil)
		if err := engine.Install(testConsentReplayAcl(t, state), local); err != nil {
			t.Fatal(err)
		}
		identity.core = &Sidecar{}
		identity.core.configFollower.Store(&SidecarConfigFollower{
			client: identity.registry.client, state: NewMonitorValue(SidecarConfigFollowerStanding), aclEngine: engine,
		})
	}
}

// Under a document the sponsor's device goes in where an ssh rule names the
// source, the enclave and the user, and nowhere else. Every other rule leaves
// it out, and says which one is missing.
func TestSshEnclaveSponsorNeedsTheDocumentsRule(t *testing.T) {
	caller, _, host := testSshIncarnation(t)
	state, at := caller.local.registry.current()
	source, destination := AclSidecarSubject(caller.local.device), AclSidecarSubject(host.device)
	own := "tag:enclave-" + hex.EncodeToString(host.id.Bytes())
	otherId := testConfigId("another enclave")
	other := "tag:enclave-" + hex.EncodeToString(otherId.Bytes())
	const member, agent, both = "autogroup:member", `"agent"`, `"agent", "root"`
	for _, c := range []struct {
		name  string
		tags  []string
		rules []string
		agent error
		root  error
	}{
		{name: "no rule", agent: errAclEnclaveNoRule, root: errAclEnclaveNoRule},
		{name: "every enclave", tags: []string{"tag:enclave"}, rules: []string{testSshEnclaveGrant(member, "tag:enclave", agent, "")}, root: errAclEnclaveNoRule},
		{name: "this enclave", rules: []string{testSshEnclaveGrant(member, own, both, "")}},
		{name: "its sidecar", rules: []string{testSshEnclaveGrant(member, "sidecar:"+host.device.String(), agent, "")}, root: errAclEnclaveNoRule},
		{name: "one's own", rules: []string{sshEnclaveSponsorRule}},
		{name: "root alone", rules: []string{testSshEnclaveGrant(member, "autogroup:self", `"root"`, "")}, agent: errAclEnclaveNoRule},
		{name: "another enclave", rules: []string{testSshEnclaveGrant(member, other, both, "")}, agent: errAclEnclaveNoRule, root: errAclEnclaveNoRule},
		{name: "every tagged sidecar", rules: []string{testSshEnclaveGrant(member, "autogroup:tagged", both, "")}, agent: errAclEnclaveNoRule, root: errAclEnclaveNoRule},
		{name: "other people", rules: []string{testSshEnclaveGrant("autogroup:owner", "autogroup:self", both, "")}, agent: errAclEnclaveNoRule, root: errAclEnclaveNoRule},
		{name: "a dial", tags: []string{"tag:enclave"}, rules: []string{`{"src": ["autogroup:member"], "dst": ["tag:enclave", "autogroup:self"], "allow": ["dial"]}`},
			agent: errAclEnclaveNoRule, root: errAclEnclaveNoRule},
		{name: "a check", rules: []string{testSshEnclaveGrant(member, "autogroup:self", agent, `, "check": "12h"`)}, agent: errAclEnclaveCheckDue, root: errAclEnclaveNoRule},
		{name: "a check beside a rule", tags: []string{"tag:enclave"}, rules: []string{
			testSshEnclaveGrant(member, "autogroup:self", both, `, "check": "12h"`), testSshEnclaveGrant(member, "tag:enclave", agent, "")}, root: errAclEnclaveCheckDue},
		{name: "two rules", tags: []string{"tag:enclave"}, rules: []string{sshEnclaveSponsorRule, testSshEnclaveGrant(member, "tag:enclave", agent, "")}},
	} {
		next, local := testSshEnclaveDocument(t, state, testSshEnclaveGrants(c.tags, c.rules...))
		acl := testConsentReplayAcl(t, next)
		for user, want := range map[string]error{"agent": c.agent, "root": c.root} {
			ruleId, err := acl.allowsSponsorAttach(local, source, destination, host.id, user, nil, aclTime(at))
			if !errors.Is(err, want) || (err == nil) != (len(ruleId) == aclAtomByteCount) {
				t.Errorf("%s as %s: rule %x, %v, want %v", c.name, user, ruleId, err, want)
			}
		}
	}
}

// A rule for everybody still opens an enclave to its own sponsor's devices
// alone: no other member, tagged, unconsented, revoked or denied device, no
// other enclave and no ended incarnation. An unread policy opens nothing.
func TestSshEnclaveRuleAdmitsOnlyTheSponsor(t *testing.T) {
	caller, _, host := testSshIncarnation(t)
	network := caller.net
	unconsented := network.device("unconsented", network.member)
	network.admitDevice(network.owner, unconsented, 0)
	revoked := network.admitRemoteHarnessDevice("revoked")
	network.mustPost(network.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_REVOKE, network.revocation(revoked, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	second := network.incarnation("second agents")
	network.mustPost(network.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, network.enclaveAdmission(second, network.member, testConfigId("second enclave")))
	state, at := caller.local.registry.current()
	grants := []string{}
	for _, src := range []string{"autogroup:member", "autogroup:tagged", "autogroup:sidecar"} {
		grants = append(grants, testSshEnclaveGrant(src, "tag:enclave", `"agent", "root"`, ""))
	}
	next, local := testSshEnclaveDocument(t, state, testSshEnclaveGrants([]string{"tag:enclave"}, grants...))
	acl := testConsentReplayAcl(t, next)
	source, destination := AclSidecarSubject(caller.local.device), AclSidecarSubject(host.device)
	if _, err := acl.allowsSponsorAttach(local, source, destination, host.id, "agent", nil, aclTime(at)); err != nil {
		t.Fatalf("the sponsor's device: %v", err)
	}
	denied := func(subject AclSubject) AclSubject {
		subject.Deny = AclReasonAbuseHalt
		return subject
	}
	for name, refused := range map[string]struct {
		source, destination AclSubject
		enclave             Id
		at                  int64
	}{
		"another member":       {source: AclSidecarSubject(network.owner.sidecarId), destination: destination, enclave: host.id, at: at},
		"a tagged sidecar":     {source: AclSidecarSubject(second.sidecarId), destination: destination, enclave: host.id, at: at},
		"an unconsented one":   {source: AclSidecarSubject(unconsented.sidecarId), destination: destination, enclave: host.id, at: at},
		"a revoked one":        {source: AclSidecarSubject(revoked.sidecarId), destination: destination, enclave: host.id, at: at},
		"a halted one":         {source: denied(source), destination: destination, enclave: host.id, at: at},
		"a halted enclave":     {source: source, destination: denied(destination), enclave: host.id, at: at},
		"another enclave's id": {source: source, destination: destination, enclave: testConfigId("second enclave"), at: at},
		"an ended incarnation": {source: source, destination: destination, enclave: host.id, at: next.SidecarRow(host.device).GetNotAfter()},
	} {
		for _, user := range []string{"agent", "root"} {
			if _, err := acl.allowsSponsorAttach(local, refused.source, refused.destination, refused.enclave, user, nil, aclTime(refused.at)); err == nil {
				t.Errorf("%s was let in as %s", name, user)
			}
		}
	}
	if _, err := acl.allowsSponsorAttach(local, source, destination, host.id, "edit", nil, aclTime(at)); err == nil {
		t.Error("edit was let in")
	}
	if _, err := acl.allowsSponsorAttach(nil, source, destination, host.id, "agent", nil, aclTime(at)); !errors.Is(err, errAclEnclaveUnread) {
		t.Errorf("before the policy is read: %v", err)
	}
}

// The handshake under a document: the sponsor's device manages the agents by
// the attach rule, goes on while a new head's policy is still being read, runs
// a command by the ssh rule, and stops once its rule is gone, told why.
func TestSshEnclaveAttachFollowsTheDocument(t *testing.T) {
	test := newTestSshCommand(t)
	caller := test.caller
	state, _ := caller.local.registry.current()
	ruled, local := testSshEnclaveDocument(t, state, testSshEnclaveGrants(nil, sshEnclaveSponsorRule, sshEnclaveAttachRule))
	caller.saveDocument(t, ruled, local)
	ctx, conn, done := caller.connect(t)
	args, err := caller.local.openAttachChannel(ctx, conn, test.host.device, Id{}, caller.sign, HarnessPersonOrigin(), false, test.host, test.world.verifier)
	if err != nil {
		t.Fatalf("the sponsor's attach under its rule: %v", err)
	}
	session, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	listed := func(when string) {
		t.Helper()
		if rows, err := session.listAgents(ctx); err != nil || len(rows) != 1 || rows[0].Id != caller.agent.id {
			t.Fatalf("the agents %s: %+v, %v", when, rows, err)
		}
	}
	listed("under the rule")
	caller.saveDocument(t, configCopyState(ruled), nil)
	listed("while the policy is being read")
	bare, bareLocal := testSshEnclaveDocument(t, state, testSshEnclaveGrants(nil))
	caller.saveDocument(t, bare, bareLocal)
	if _, err := session.listAgents(ctx); err == nil {
		t.Fatal("the link outlived its rule")
	}
	session.Close()
	<-done
	grant := &sshDeviceGrant{local: caller.local, enclave: test.host, source: AclSidecarSubject(caller.local.device), target: test.host.device,
		sourceKey: caller.local.signer.PublicKey(), targetKey: caller.server.local.signer.PublicKey()}
	unattached := grant.verifyFollowed(ctx)
	if !errors.Is(unattached, ErrHarnessRpcRefused) || !errors.Is(unattached, errAclEnclaveNoAttach) {
		t.Fatalf("a session without a rule: %v", unattached)
	}
	if said := sshEnclaveRefusalOf(sshEnclaveRefusal("enclave:harbor-bench", unattached), ErrHarnessRpcRefused).Error(); said !=
		"enclave SSH command refused: enclave harbor-bench: "+errAclEnclaveNoAttach.Error()+"; an Owner or Admin adds the rule "+sshEnclaveAttachRule {
		t.Errorf("the person reads %q of a session", said)
	}
	grant.login = "agent"
	refused := grant.verifyFollowed(ctx)
	if !errors.Is(refused, ErrHarnessRpcRefused) || !errors.Is(refused, errAclEnclaveNoRule) {
		t.Fatalf("without a rule: %v", refused)
	}
	want := "enclave SSH command refused: enclave harbor-bench: no ssh rule of the network's policy names it for this device and this user; " +
		"an Owner or Admin adds one such as " + sshEnclaveSponsorRule
	if said := sshEnclaveRefusalOf(sshEnclaveRefusal("enclave:harbor-bench", refused), ErrHarnessRpcRefused).Error(); said != want {
		t.Errorf("the person reads %q, want %q", said, want)
	}
	if err := test.invoke(t, test.client("exec"), nil); err == nil || test.backend.calls != 0 {
		t.Fatalf("a command ran without a rule: %v", err)
	}
	caller.saveDocument(t, ruled, local)
	if err := test.invoke(t, test.client("exec"), nil); err != nil || test.backend.calls != 1 {
		t.Fatalf("a command under the rule: %d calls, %v", test.backend.calls, err)
	}
}

// A command waits for the policy a new document came with, and is judged by it.
func TestSshEnclaveAttachWaitsForThePolicy(t *testing.T) {
	// its provider's server stays outside the bubble, whose time it would hold
	caller, _, host := testSshIncarnation(t)
	state, _ := caller.local.registry.current()
	synctest.Test(t, func(t *testing.T) {
		ruled, local := testSshEnclaveDocument(t, state, testSshEnclaveGrants(nil, sshEnclaveSponsorRule))
		caller.saveDocument(t, ruled, nil)
		follower := caller.local.core.ConfigFollower()
		follower.aclFollower = &AclFollower{installed: NewMonitorValue(aclAckPosition{}), localInstalled: NewMonitorValue[*AclLocalPolicy](nil)}
		grant := &sshDeviceGrant{local: caller.local, enclave: host, login: "agent", source: AclSidecarSubject(caller.local.device), target: host.device,
			sourceKey: caller.local.signer.PublicKey(), targetKey: caller.server.local.signer.PublicKey()}
		done := make(chan error, 1)
		go func() { done <- grant.verifyFollowed(t.Context()) }()
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("judged before the policy was read: %v", err)
		default:
		}
		if err := follower.aclEngine.Install(testConsentReplayAcl(t, ruled), local); err != nil {
			t.Fatal(err)
		}
		follower.aclFollower.localInstalled.Set(local)
		if err := <-done; err != nil {
			t.Fatalf("under the rule it waited for: %v", err)
		}
	})
}

// An enclave's tags are the ids its admission carries, whatever id an older
// save drew for the name. Any other tag keeps its own.
func TestAclSaveNamesAnEnclavesTags(t *testing.T) {
	enclaveId := testConfigId("named enclave")
	own := "enclave-" + hex.EncodeToString(enclaveId.Bytes())
	drawn, kept := testConfigId("drawn before"), testConfigId("kept")
	table, err := aclSaveTagTable(&protocol.ConfigAtomTable{Atoms: []*protocol.ConfigAtomName{
		{Name: "build", AtomId: kept.Bytes()}, {Name: "enclave", AtomId: drawn.Bytes()},
	}}, map[string]bool{"build": true, "enclave": true, own: true, "enclave-7": true}, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Id{}
	for _, row := range table.GetAtoms() {
		got[row.GetName()] = Id(row.GetAtomId())
	}
	if len(got) != 4 || got["build"] != kept || got["enclave"] != EnclaveTagAtom() || got[own] != EnclaveIdTagAtom(enclaveId) || got["enclave-7"] == (Id{}) {
		t.Fatalf("the saved tags: %v", got)
	}
}

// A document saved whole names an enclave by the ids its admission carries, so the rules of the state that its head
// makes are about that enclave, and a name of its own keeps the id the writer drew.
func TestAclSavedDocumentReachesTheEnclaveItNames(t *testing.T) {
	net := newTestEnclaveNet(t)
	_, runner := net.sponsorVaultRunner(true)
	state := net.log.State()
	admission, ok := ConfigRowEnclaveAdmission(state.SidecarRow(runner.sidecarId))
	if !ok {
		t.Fatal("the incarnation has no enclave's admission")
	}
	source := `{
		"tagOwners": {"tag:enclave": ["autogroup:admin"], "tag:build": ["autogroup:admin"]},
		"grants": [{"src": ["autogroup:member"], "dst": ["tag:enclave"], "allow": ["dial"]}, {"src": ["autogroup:member"], "dst": ["tag:build"], "allow": ["dial"]}]
	}`
	plan, err := PlanAclSave(t.Context(), &AclSaveInput{
		Policy: []byte(source), Head: aclTestsHead(t, net.testConfigNet, nil), State: state, Now: time.UnixMilli(state.TimeMs()),
	})
	if err != nil {
		t.Fatal(err)
	}
	all, build := aclTestsAtomId(t, plan.Head, ConfigHeadTagsPath, "enclave"), aclTestsAtomId(t, plan.Head, ConfigHeadTagsPath, "build")
	if all != EnclaveTagAtom() || !slices.ContainsFunc(state.SidecarRow(runner.sidecarId).GetTagIds(), func(id []byte) bool { return bytes.Equal(id, all.Bytes()) }) {
		t.Errorf("the saved document's tag:enclave is %v, and the incarnation %s carries %x", all, admission.EnclaveTagId, state.SidecarRow(runner.sidecarId).GetTagIds())
	}
	if build == (Id{}) || build == EnclaveTagAtom() {
		t.Errorf("the saved document's tag:build is %v", build)
	}
}

// A save's preview names each ssh rule whose check keeps everybody out of an
// enclave, and no other rule: the attach refuses it too, but only then.
func TestAclSavePreviewNamesAnEnclaveRuleWithACheck(t *testing.T) {
	caller, _, host := testSshIncarnation(t)
	state, at := caller.local.registry.current()
	const member, check = "autogroup:member", `, "check": "12h"`
	own, agents := "tag:enclave-"+hex.EncodeToString(host.id.Bytes()), "sidecar:"+host.device.String()
	desk := "sidecar:" + hex.EncodeToString(caller.net.sponsorDevice.sidecarId.Bytes())
	source := testSshEnclaveGrants([]string{"tag:enclave", "tag:build"}, sshEnclaveSponsorRule,
		testSshEnclaveGrant(member, "autogroup:self", `"agent"`, check), testSshEnclaveGrant(member, own, `"agent", "root"`, check),
		testSshEnclaveGrant(member, agents, `"root"`, check), testSshEnclaveGrant(member, "tag:build", `"agent"`, check),
		testSshEnclaveGrant(member, desk, `"agent"`, check), testSshEnclaveGrant(member, "tag:enclave", `"agent"`, ""))
	policy, err := ParseAclPolicy([]byte(source))
	if err != nil {
		t.Fatal(err)
	}
	next, _ := testSshEnclaveDocument(t, state, source)
	preview, err := aclSavePreview(&AclSaveInput{State: state, Now: aclTime(at)}, policy, next.aclRows, &protocol.ConfigResolution{}, &protocol.ConfigResolution{})
	if err != nil {
		t.Fatal(err)
	}
	want := []AclEnclaveCheck{{Dst: []string{"autogroup:self"}, Users: []string{"agent"}, Check: 12 * time.Hour},
		{Dst: []string{own}, Users: []string{"agent", "root"}, Check: 12 * time.Hour}, {Dst: []string{agents}, Users: []string{"root"}, Check: 12 * time.Hour}}
	if !reflect.DeepEqual(preview.EnclaveChecks, want) {
		t.Errorf("the preview names %+v, want %+v", preview.EnclaveChecks, want)
	}
}

// Team's starting document holds §16.5's ssh row once enclaves are on beside
// compute_policy: each member's devices reach that member's own enclave, as
// agent and as root, and nobody else's do. It passes its own tests.
func TestAclTeamStartLetsASponsorIntoItsEnclave(t *testing.T) {
	features := AuthFeatureEnclaves | AuthFeatureComputePolicy
	document := string(AclTeamStartDocumentFor(features))
	team := newAclTeamWorld(t, document)
	input := team.world.input()
	input.AuthFeatures = features
	if err := ValidateAclPolicy(&AclValidateInput{Compile: input, Limits: aclTestTeamLimits()}); err != nil {
		t.Fatalf("validation on Team: %v", err)
	}
	if report, err := AclPolicyTestRun(&AclPolicyTestInput{Compile: input, View: team.world.view(), Now: aclTestNow}); err != nil || !report.Passed() {
		t.Fatalf("its tests: %+v, %v", report, err)
	}
	caller, _, host := testSshIncarnation(t)
	state, at := caller.local.registry.current()
	next, local := testSshEnclaveDocument(t, state, document)
	acl := testConsentReplayAcl(t, next)
	for _, user := range []string{"agent", "root"} {
		if _, err := acl.allowsSponsorAttach(local, AclSidecarSubject(caller.local.device), AclSidecarSubject(host.device), host.id, user, nil, aclTime(at)); err != nil {
			t.Errorf("the sponsor as %s: %v", user, err)
		}
		if _, err := acl.allowsSponsorAttach(local, AclSidecarSubject(caller.net.owner.sidecarId), AclSidecarSubject(host.device), host.id, user, nil, aclTime(at)); err == nil {
			t.Errorf("the Team's Owner entered a member's enclave as %s", user)
		}
	}
}

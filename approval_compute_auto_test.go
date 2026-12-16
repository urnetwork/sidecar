//go:build !ios_extension && !sidecar_http && !js

package sidecar

// CACL-M13-01: channel auto's authority (DESIGN-COMPUTE §27.9, §27.10, §16.6; IC-22). A channel-4 decision spends only
// by its signer, auto_capable for its approver, on a version-5 action of kinds 23 to 27 whose field 70 says basis taint
// and names no rule, on a request its run filed tainted, at the daemon alone: never at a gate, in a GrantActivate, beside
// another decision or toward a k above 1, nor at a state that cannot say who decides automatically. The governing
// evidence list admits auto where the document leaves it out and only by name where it writes one, which this device
// reads from the document as compiled, never from rows, which stay as they were. Every channel-4 decision here is
// signed by the test, standing in for SAFE's (safety_auto_ok.go). Synthetic values only.

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A channel-4 decision's body as SAFE signs one (§27.9): version 3, auto set, an allowing clean verdict, one use, its
// evidence the verdict entry's SHA-256, on testSpendDecisionBody's request for approvalId.
func testAutoDecisionBody(action *StoredCanonicalAction, approvalId Id, approver Id, requester Id, pin *bridge.AuthPin, notAfterMs int64) *protocol.ApprovalDecision {
	body := testSpendDecisionBody(action, approvalId, approver, protocol.ApprovalChannel_APPROVAL_CHANNEL_AUTO, requester, pin, notAfterMs)
	testAutoDecisionFill(body)
	return body
}

// Sets a decision body's version-3 fields as SAFE fills them.
func testAutoDecisionFill(body *protocol.ApprovalDecision) {
	evidence := sha256.Sum256(append([]byte("auto test verdict entry "), body.GetApprovalId()...))
	body.EvidenceSha256 = evidence[:]
	body.Version = approvalDecisionVersionAuto
	body.Auto = true
	body.AutoVerdict = &protocol.AutoVerdict{
		Verdict: approvalAutoVerdictAllow, Reason: approvalAutoReasonClean, Score: 120, Threshold: 2000,
		Model: "safety-test-model", ModelSha256: bytes.Repeat([]byte{0x41}, recordHashByteCount),
		InputsSha256: bytes.Repeat([]byte{0x42}, recordHashByteCount), Windows: 2, RunCount: 1, DayCount: 1,
	}
}

// A kind-23 action whose field 70 is auto.
func testAutoFetch(t testing.TB, auto *protocol.AutoFields) *StoredCanonicalAction {
	t.Helper()
	action := proto.Clone(testComputeActions(t)[SidecarActionFetchUnlistedUrl]).(*protocol.CanonicalAction)
	action.Auto = auto
	stored, err := NewCanonicalAction(action)
	if err != nil {
		t.Fatal(err)
	}
	return stored
}

// A state that answers channel 4 over another (SpendAutoState): auto_capable where the state holds the device
// approval-capable for the member, or capable says, and every evidence list admitting auto unless refuses is set.
type testAutoStates struct {
	ApprovalStates
	capable func(sidecarId Id, memberId Id) bool
	refuses bool
}

func (self *testAutoStates) AutoCapable(sidecarId Id, memberId Id) bool {
	if self.capable != nil {
		return self.capable(sidecarId, memberId)
	}
	return self.ApprovalStates.ApprovalCapable(sidecarId, memberId)
}

func (self *testAutoStates) EvidenceAdmitsAuto(action *StoredCanonicalAction) bool {
	return !self.refuses
}

// The policy a compile world's head compiles under features, refused where the compile is.
func testAutoLocal(t testing.TB, source string, features AuthFeature) (*AclLocalPolicy, *protocol.AclRows, error) {
	t.Helper()
	world := newAclCompileWorld("auto evidence")
	if source != "" {
		world.setPolicy(t, source)
	}
	input := world.input()
	input.AuthFeatures = features
	local, err := CompileAclLocal(input)
	if err != nil {
		return nil, nil, err
	}
	rows, err := CompileAcl(input)
	if err != nil {
		return nil, nil, err
	}
	return local, rows, nil
}

// testAutoLocal, failing the test where the head does not compile.
func testAutoMustLocal(t testing.TB, source string, features AuthFeature) (*AclLocalPolicy, *protocol.AclRows) {
	t.Helper()
	local, rows, err := testAutoLocal(t, source, features)
	if err != nil {
		t.Fatalf("%s: %v", source, err)
	}
	return local, rows
}

// The id of a compiled policy's only requests rule whose own evidence wrote one of names, failing where none or two do.
func testAutoRequestId(t testing.TB, source string, local *AclLocalPolicy, index int) Id {
	t.Helper()
	world := newAclCompileWorld("auto evidence")
	world.setPolicy(t, source)
	ruleId := world.documentRuleId(t, "request", index)
	if local.Request(ruleId.Bytes()) == nil {
		t.Fatalf("%s: no requests rule %d compiled", source, index)
	}
	return ruleId
}

// §16.6's spend-check row and §27.9: a channel-4 decision spends only by its signer, auto_capable, on a version-5
// action of kinds 23 to 27 at basis taint naming no rule, alone, at the daemon's states; and every refusal the task
// names: a signer not the spender, an untainted request, kinds 19 to 22, basis always, a rule named, channel 4 at
// versions 1 and 2, at a gate, inside a GrantActivate and toward a k of n; with a reader's state, which reads no
// evidence list for auto.
func TestAutoDecisionSpendRules(t *testing.T) {
	net := newTestSpendNet(t)
	local, _ := testAutoMustLocal(t, "", 0)
	states, err := NewConfigApprovalStates(net.log.State(), false, local)
	if err != nil {
		t.Fatal(err)
	}
	pin := net.log.State().Pin()
	notAfterMs := net.timeMs + testConfigHourMs
	approvalId := NewId()
	sign := func(signer testConfigDevice, action *StoredCanonicalAction, requester Id, edit func(body *protocol.ApprovalDecision)) *StoredApprovalDecision {
		body := testAutoDecisionBody(action, approvalId, net.member, requester, pin, notAfterMs)
		if edit != nil {
			edit(body)
		}
		return testSpendParse(t, testSpendSignedBy(t, signer.sidecarId, signer.key, body))
	}
	fetch := testComputeStored(t, SidecarActionFetchUnlistedUrl)
	input := net.input(fetch, net.laptop.sidecarId)
	own := sign(net.laptop, fetch, net.laptop.sidecarId, nil)

	testSpendExpect(t, "its signer's own", Spendable(own, input, states, nil), "")
	if budget, err := SpendableSet([]*StoredApprovalDecision{own}, input, states, nil); err != nil || budget.Uses != 1 {
		t.Errorf("its signer's own as a set: %+v, %v", budget, err)
	}

	// spendable only by its signer, who is its requester (AD1)
	testSpendExpect(t, "a signer not the spender", Spendable(sign(net.phone, fetch, net.laptop.sidecarId, nil), input, states, nil), SpendRefusalSigner)
	testSpendExpect(t, "presented by another sidecar", Spendable(own, net.input(fetch, net.phone.sidecarId), states, nil), SpendRefusalSigner)
	testSpendExpect(t, "naming another requester", Spendable(sign(net.laptop, fetch, net.phone.sidecarId, nil), input, states, nil), SpendRefusalRequester)
	testSpendExpect(t, "for another member", Spendable(sign(net.laptop, fetch, net.laptop.sidecarId, func(body *protocol.ApprovalDecision) {
		body.ApproverMemberId = net.other.Bytes()
	}), input, states, nil), SpendRefusalSigner)

	// kinds 19 to 22, and the action's own field 70
	for _, kind := range []SidecarActionKind{SidecarActionEnclaveCreate, SidecarActionEnclaveEgressDirect, SidecarActionComputeBudgetRaise, SidecarActionEnclaveDelete} {
		action := testComputeStored(t, kind)
		testSpendExpect(t, fmt.Sprintf("kind %d", kind), Spendable(sign(net.laptop, action, net.laptop.sidecarId, nil), net.input(action, net.laptop.sidecarId), states, nil), SpendRefusalAuto)
	}
	// the five kinds spend where field 70 says basis taint and names no rule: the test's kind-24 action names rules,
	// and its kind-25 one says basis always
	support, err := NewSupportSendAction(testSupportSendActionArgs())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		action *StoredCanonicalAction
		want   SpendRefusalCode
	}{
		{name: "kind 26", action: testComputeStored(t, SidecarActionServiceWrite)},
		{name: "kind 27", action: support},
		{name: "kind 24 naming rules", action: testComputeStored(t, SidecarActionTaintedSend), want: SpendRefusalAuto},
		{name: "kind 25 at basis always", action: testComputeStored(t, SidecarActionCalendarWrite), want: SpendRefusalAuto},
	} {
		testSpendExpect(t, c.name, Spendable(sign(net.laptop, c.action, net.laptop.sidecarId, nil), net.input(c.action, net.laptop.sidecarId), states, nil), c.want)
	}
	always := testAutoFetch(t, &protocol.AutoFields{Basis: approvalComputeAutoBasisAlways})
	testSpendExpect(t, "basis always", Spendable(sign(net.laptop, always, net.laptop.sidecarId, nil), net.input(always, net.laptop.sidecarId), states, nil), SpendRefusalAuto)
	ruled := testAutoFetch(t, &protocol.AutoFields{Basis: approvalComputeAutoBasisTaint, Rules: []uint32{uint32(protocol.AutoRule_AUTO_RULE_SECRET)}})
	testSpendExpect(t, "a rule named", Spendable(sign(net.laptop, ruled, net.laptop.sidecarId, nil), net.input(ruled, net.laptop.sidecarId), states, nil), SpendRefusalAuto)

	// channel 4 at versions 1 and 2: the parse refuses either whole, and a decision taken past the parse spends nowhere
	for _, version := range []uint32{approvalDecisionVersion1, approvalDecisionVersionSelected} {
		body := testAutoDecisionBody(fetch, approvalId, net.member, net.laptop.sidecarId, pin, notAfterMs)
		body.Version = version
		signed := testSpendSignedBy(t, net.laptop.sidecarId, net.laptop.key, body)
		if _, err := ParseSignedApprovalDecision(signed); !errors.Is(err, ErrRecordStoredInvalid) {
			t.Errorf("channel 4 at version %d parses: %v", version, err)
		}
		unparsed := &StoredApprovalDecision{Decision: body, Signed: signed, Bytes: bytes.Clone(signed.GetBody())}
		testSpendExpect(t, "channel 4 at a version past the parse", Spendable(unparsed, input, states, nil), SpendRefusalAuto)
	}

	// never at a server gate, never toward a k of n
	_, err = SpendableAtGate([]*StoredApprovalDecision{own}, input, &SpendGateFields{Kind: SidecarActionFetchUnlistedUrl}, states)
	testSpendExpect(t, "at a gate", err, SpendRefusalAuto)
	person := net.deviceDecision(net.otherDevice, fetch, approvalId, net.other, net.laptop.sidecarId)
	_, err = SpendableSet([]*StoredApprovalDecision{own, person}, input, states, nil)
	testSpendExpect(t, "beside a person's decision", err, SpendRefusalAuto)
	world := newTestSpendWorld(t)
	fixture := world.state()
	fixture.rule.count = 2
	worldFetch := testComputeStored(t, SidecarActionFetchUnlistedUrl)
	worldOwn := testSpendParse(t, world.signed(t, world.laptop, testAutoDecisionBody(worldFetch, world.approvalId, world.member, world.laptop,
		world.pin, world.nowMs+testConfigHourMs)))
	twoOf := &testAutoStates{ApprovalStates: &testApprovalStates{testSpendFixtureState: fixture, approvers: []Id{world.member}}}
	worldInput := &SpendInput{Action: worldFetch, Spender: world.laptop, Now: time.UnixMilli(world.nowMs)}
	testSpendExpect(t, "toward a k of 2", Spendable(worldOwn, worldInput, twoOf, nil), SpendRefusalAuto)
	fixture.rule.count = 1
	testSpendExpect(t, "a k of 1", Spendable(worldOwn, worldInput, twoOf, nil), "")

	// a reader's state and a gate's answer no evidence list for auto, so they spend no channel-4 decision
	err = NewSpendCheck(nil).Spendable(net.acl(), own, fetch, net.laptop.sidecarId, pin, time.UnixMilli(net.timeMs))
	testSpendExpect(t, "at a reader's state", err, SpendRefusalSigner)
	testSpendExpect(t, "at a state that answers no channel 4", Spendable(worldOwn, worldInput, fixture, nil), SpendRefusalSigner)

	// TS1, spend step 3's: a channel-4 decision on a request its run filed untainted spends nothing
	tainted := &StoredApprovalRequest{Request: &protocol.ApprovalRequest{Tainted: true}}
	untainted := &StoredApprovalRequest{Request: &protocol.ApprovalRequest{Tainted: false}}
	testSpendExpect(t, "on an untainted request", approvalAutoRequestCheck(untainted, []*StoredApprovalDecision{own}), SpendRefusalAuto)
	testSpendExpect(t, "on a tainted request", approvalAutoRequestCheck(tainted, []*StoredApprovalDecision{own}), "")
	testSpendExpect(t, "a person's on an untainted request", approvalAutoRequestCheck(untainted, []*StoredApprovalDecision{person}), "")

	// a person may cancel an automatic decision, which only takes uses away
	cancel := &protocol.ApprovalCancel{ApprovalId: approvalId.Bytes()}
	cancelBytes := testConfigMarshal(t, cancel)
	signedCancel := &bridge.Signed{
		Body: cancelBytes, SignerId: net.phone.sidecarId.Bytes(), Type: uint32(bridge.SignedType_SIGNED_APPROVAL_CANCEL),
		Signature: testRecordSigningKey(net.phone.key).Sign(ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_CANCEL, cancelBytes),
	}
	testSpendExpect(t, "the person's cancel", CheckApprovalCancel(signedCancel, own, states), "")

	// never for a grant: a GrantActivate embedding a channel-4 decision is refused whole, the same without it activates
	net.log.settings.AclSpendCheck = NewSpendCheck(nil)
	ruleId := testConfigId("auto grant rule").Bytes()
	net.withDialRule(ruleId, []Id{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF)}, 1)
	grant := testSpendGrantAction(t, ruleId, net.laptop.sidecarId, aclTestDst(net.phone.sidecarId))
	grantApprovalId := NewId()
	device := net.deviceDecision(net.phone, grant, grantApprovalId, net.member, net.laptop.sidecarId)
	auto := testSpendParse(t, testSpendSignedBy(t, net.laptop.sidecarId, net.laptop.key,
		testAutoDecisionBody(grant, grantApprovalId, net.member, net.laptop.sidecarId, net.log.State().Pin(), net.timeMs+testConfigHourMs)))
	net.mustRefuse(net.laptop, bridge.SignedType_SIGNED_GRANT_ACTIVATE, testSpendGrantActivate(net.header(), grant, device, auto), ErrConfigRule)
	net.mustRefuse(net.laptop, bridge.SignedType_SIGNED_GRANT_ACTIVATE, testSpendGrantActivate(net.header(), grant, auto), ErrConfigRule)
	net.mustPost(net.laptop, bridge.SignedType_SIGNED_GRANT_ACTIVATE, testSpendGrantActivate(net.header(), grant, device))
}

// §27.9's TS1 through the daemon's gate (record_gate_spend.go's step 3): the requesting sidecar's own channel-4
// decision on its run's tainted request spends once, its effect run once, and one on a request its run filed untainted
// spends nothing; the inbox keeps no channel-4 decision another sidecar signed, so none crowds out the approver's.
func TestAutoDecisionSpendsOnlyOnATaintedRequest(t *testing.T) {
	setup := func(t *testing.T) (*testApprovalWorld, *StoredCanonicalAction) {
		world := newTestApprovalWorld(t)
		auto := &testAutoStates{ApprovalStates: world.states}
		world.args.States = func() (ApprovalStates, error) {
			return auto, nil
		}
		world.lookups[SidecarActionFetchUnlistedUrl] = world.effect.lookup
		return world, testComputeStored(t, SidecarActionFetchUnlistedUrl)
	}
	autoDecision := func(world *testApprovalWorld, request *StoredApprovalRequest, signerId Id) []byte {
		requestSha256 := request.Sha256()
		payloadSha256 := request.Action.PayloadSha256()
		body := &protocol.ApprovalDecision{
			ApprovalId: request.Request.GetApprovalId(), RequestSha256: requestSha256[:], PayloadSha256: payloadSha256[:],
			Decision: uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE), Uses: 1, NotAfterMillis: request.Request.GetNotAfterMillis(),
			ApproverMemberId: world.spend.member.Bytes(), Channel: uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_AUTO),
			RequesterSidecarId: request.Request.GetRequesterSidecarId(), AuthPin: world.spend.pin,
		}
		testAutoDecisionFill(body)
		stored, err := proto.Marshal(world.spend.signed(t, signerId, body))
		if err != nil {
			t.Fatal(err)
		}
		return stored
	}

	world, fetch := setup(t)
	if err := world.runs.Taint(t.Context(), world.runId, RunTaintWebTool); err != nil {
		t.Fatal(err)
	}
	request := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(fetch), nil))
	if !request.Request.GetTainted() {
		t.Fatal("a tainted run filed an untainted request")
	}
	// another of the member's devices signs channel 4 for the requester's request: never kept
	if _, err := world.inbox.Receive(t.Context(), autoDecision(world, request, world.spend.phone)); SpendRefusalCodeOf(err) != SpendRefusalSigner {
		t.Errorf("another sidecar's channel-4 decision kept: %v", err)
	}
	world.log.putDecision(request.ApprovalId(), autoDecision(world, request, world.spend.laptop))
	if err := world.inbox.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	action := world.action(fetch)
	testGateExpectOutcome(t, "its own channel-4 decision", world.gate.Authorize(t.Context(), action, nil), action, ApprovalOutcomeDone)
	// AU4: the same action again answers its outcome, its effect not run again
	retry := world.action(fetch)
	testGateExpectOutcome(t, "its retry", world.gate.Authorize(t.Context(), retry, nil), retry, ApprovalOutcomeDone)
	if runCount, effectCount := world.effect.counts(); runCount != 1 || effectCount != 1 {
		t.Errorf("%d runs, %d effects", runCount, effectCount)
	}
	if reserves := world.state(request.ApprovalId()).Reserves; len(reserves) != 1 {
		t.Errorf("%d reserves on a one-use automatic decision", len(reserves))
	}

	clean, cleanFetch := setup(t)
	cleanRequest := clean.pendingRequest(clean.gate.Authorize(t.Context(), clean.action(cleanFetch), nil))
	if cleanRequest.Request.GetTainted() {
		t.Fatal("an untainted run filed a tainted request")
	}
	clean.log.putDecision(cleanRequest.ApprovalId(), autoDecision(clean, cleanRequest, clean.spend.laptop))
	if err := clean.inbox.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := clean.gate.Authorize(t.Context(), clean.action(cleanFetch), nil); SpendRefusalCodeOf(err) != SpendRefusalAuto {
		t.Errorf("a channel-4 decision on an untainted request: %v", err)
	}
	if runCount, _ := clean.effect.counts(); runCount != 0 {
		t.Errorf("the effect ran %d times on an untainted request's automatic decision", runCount)
	}
	if reserves := clean.state(cleanRequest.ApprovalId()).Reserves; len(reserves) != 0 {
		t.Errorf("%d reserves on an untainted request's automatic decision", len(reserves))
	}
}

// auto_capable's enclave half, on a synthetic bit-3 row naming its sponsor beside its tags (DESIGN-COMPUTE §11.4): the
// running incarnation decides automatically for its sponsor alone, under the network's enclaves feature, while it
// stands, and on no person's channel; through the spend check it spends its own decision on its own request alone.
func TestAutoCapableEnclaveOwnRunsOnly(t *testing.T) {
	world := newTestSpendWorld(t)
	build := func(edit func(fixture *aclTestFixture, enclaveId Id), features AuthFeature) (*AclState, Id) {
		fixture := newAclTestFixture()
		fixture.view.members[world.member] = &bridge.MemberRow{MemberId: world.member.Bytes(), Role: bridge.MemberRole_MEMBER_ROLE_MEMBER}
		fixture.view.members[world.other] = &bridge.MemberRow{MemberId: world.other.Bytes(), Role: bridge.MemberRole_MEMBER_ROLE_MEMBER}
		// the sponsor's first device, consented by the invite an admitting device signed (§8.5's invited clause)
		fixture.view.sidecars[world.laptop] = &AclSidecar{
			Row: &bridge.SidecarRow{
				SidecarId: world.laptop.Bytes(), AdmittedAt: fixture.next(), AdmissionSigners: [][]byte{NewId().Bytes()},
				Capabilities: uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED),
			},
			MemberId: world.member,
		}
		enclaveId := testPredicateEnclave(fixture, world.member, world.laptop)
		if edit != nil {
			edit(fixture, enclaveId)
		}
		return testPredicateState(t, fixture, features), enclaveId
	}
	nowMs := world.nowMs

	acl, enclaveId := build(nil, AuthFeatureEnclaves)
	if !acl.AutoCapable(enclaveId, world.member, nowMs) {
		t.Fatal("the sponsor's running incarnation is not auto_capable for its sponsor")
	}
	if acl.AutoCapable(enclaveId, world.other, nowMs) || acl.ConfigSigner(enclaveId, world.member) || acl.ApprovalCapable(enclaveId) {
		t.Error("the incarnation holds another member's or a person's right")
	}
	if !acl.ApprovalCapable(world.laptop) || !acl.AutoCapable(world.laptop, world.member, nowMs) {
		t.Error("the sponsor's own device lost its rights beside its enclave")
	}
	for name, edit := range map[string]func(fixture *aclTestFixture, enclaveId Id){
		"revoked": func(fixture *aclTestFixture, enclaveId Id) {
			fixture.admission(enclaveId).Row.RevokedAt = fixture.next()
		},
		"parked": func(fixture *aclTestFixture, enclaveId Id) { fixture.view.parked[enclaveId] = true },
		"suspended": func(fixture *aclTestFixture, enclaveId Id) {
			fixture.rows.Suspensions = []*protocol.AclSuspension{{Subject: enclaveId.Bytes()}}
		},
		"past its not_after": func(fixture *aclTestFixture, enclaveId Id) {
			fixture.admission(enclaveId).Row.NotAfter = nowMs
		},
		"before its admission": func(fixture *aclTestFixture, enclaveId Id) {
			fixture.admission(enclaveId).Row.AdmittedTimeMs = nowMs + 1
		},
		"its sponsor removed": func(fixture *aclTestFixture, enclaveId Id) { delete(fixture.view.members, world.member) },
		"read_only": func(fixture *aclTestFixture, enclaveId Id) {
			fixture.admission(enclaveId).Row.Capabilities |= uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)
		},
		"ephemeral": func(fixture *aclTestFixture, enclaveId Id) { fixture.admission(enclaveId).Ephemeral = true },
	} {
		if acl, enclaveId := build(edit, AuthFeatureEnclaves); acl.AutoCapable(enclaveId, world.member, nowMs) {
			t.Errorf("%s: the incarnation is auto_capable", name)
		}
	}
	if acl, enclaveId := build(nil, AuthFeatureComputePolicy); acl.AutoCapable(enclaveId, world.member, nowMs) {
		t.Error("the incarnation is auto_capable before the network turns enclaves on")
	}
	if acl, enclaveId := build(nil, 0); acl.AutoCapable(enclaveId, world.member, nowMs) {
		t.Error("the incarnation is auto_capable at a state that cannot say whether enclaves is on")
	}

	// through the spend check, its decisions answering from the predicate above
	enclaveKey := testConfigDeviceKey("auto test enclave")
	fixture := world.state()
	fixture.identityKeys[enclaveId] = testIdentityPublicKey(enclaveKey)
	states := &testAutoStates{
		ApprovalStates: &testApprovalStates{testSpendFixtureState: fixture, approvers: []Id{world.member}},
		capable: func(sidecarId Id, memberId Id) bool {
			return acl.AutoCapable(sidecarId, memberId, nowMs)
		},
	}
	fetch := testComputeStored(t, SidecarActionFetchUnlistedUrl)
	decide := func(channel protocol.ApprovalChannel, approver Id, requester Id) *StoredApprovalDecision {
		body := testAutoDecisionBody(fetch, world.approvalId, approver, requester, world.pin, world.nowMs+testConfigHourMs)
		if channel != protocol.ApprovalChannel_APPROVAL_CHANNEL_AUTO {
			body = testSpendDecisionBody(fetch, world.approvalId, approver, channel, requester, world.pin, world.nowMs+testConfigHourMs)
		}
		return testSpendParse(t, testSpendSignedBy(t, enclaveId, enclaveKey, body))
	}
	at := func(spender Id) *SpendInput {
		return &SpendInput{Action: fetch, Spender: spender, Now: time.UnixMilli(world.nowMs)}
	}
	own := decide(protocol.ApprovalChannel_APPROVAL_CHANNEL_AUTO, world.member, enclaveId)
	testSpendExpect(t, "its own run's request", Spendable(own, at(enclaveId), states, nil), "")
	testSpendExpect(t, "its decision spent by its sponsor's device", Spendable(own, at(world.laptop), states, nil), SpendRefusalSigner)
	testSpendExpect(t, "on its sponsor's device's request", Spendable(decide(protocol.ApprovalChannel_APPROVAL_CHANNEL_AUTO, world.member, world.laptop),
		at(enclaveId), states, nil), SpendRefusalRequester)
	testSpendExpect(t, "under another member's settings", Spendable(decide(protocol.ApprovalChannel_APPROVAL_CHANNEL_AUTO, world.other, enclaveId),
		at(enclaveId), states, nil), SpendRefusalSigner)
	testSpendExpect(t, "as a person's device", Spendable(decide(protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, world.member, world.laptop),
		at(world.laptop), states, nil), SpendRefusalSigner)
	testSpendExpect(t, "on the harness channel", Spendable(decide(protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS, world.member, enclaveId),
		at(enclaveId), states, nil), SpendRefusalSigner)
	// at a state whose time lies before the admission's entry (testPredicateEnclave admits at aclTestNow), its own run's
	// decision is refused at the signer step
	before := &testAutoStates{ApprovalStates: states.ApprovalStates, capable: func(sidecarId Id, memberId Id) bool {
		return acl.AutoCapable(sidecarId, memberId, aclTestNow.UnixMilli()-1)
	}}
	testSpendExpect(t, "at a state before its admission", Spendable(own, at(enclaveId), before, nil), SpendRefusalSigner)
}

// The network's switch admits auto by default (DESIGN-COMPUTE §27.10, QD-1676): no document, a document writing no
// evidenceDefault, and one whose requests rule writes no evidence each admit it for an action no requests rule
// governs, and the classifier may decide each of the five kinds and no other. No requests rule's action is channel
// 4's (§27.9), and a kinds list from before QD-1676 admits no kind.
func TestEvidenceAdmitsAutoByDefault(t *testing.T) {
	implicit, _ := testAutoMustLocal(t, "", 0)
	if implicit.HasDocument || !implicit.EvidenceAdmitsAuto(nil) {
		t.Error("the implicit document does not admit auto")
	}
	empty, _ := testAutoMustLocal(t, `{}`, 0)
	if !empty.EvidenceAdmitsAuto(nil) {
		t.Error("a document writing no evidenceDefault does not admit auto")
	}
	source := `{"requests": [{"src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial"]}]}`
	withRule, _ := testAutoMustLocal(t, source, 0)
	if !withRule.EvidenceAdmitsAuto(nil) {
		t.Error("a document whose requests rule writes no evidence does not admit auto")
	}
	if withRule.EvidenceAdmitsAuto(testAutoRequestId(t, source, withRule, 0).Bytes()) {
		t.Error("an action a requests rule governs admits auto")
	}
	if withRule.EvidenceAdmitsAuto(NewId().Bytes()) {
		t.Error("a rule the head did not give admits auto")
	}
	var none *AclLocalPolicy
	if none.EvidenceAdmitsAuto(nil) {
		t.Error("no compiled policy admits auto")
	}

	view := NewComputePolicyView(nil, true)
	for _, kind := range aclComputeApprovalKindsAll {
		if !ApprovalAutoAllowed(view, empty, kind, nil) {
			t.Errorf("kind %d is not the classifier's by default", kind)
		}
	}
	for kind := SidecarActionKind(1); kind <= SidecarActionEnclaveDelete; kind += 1 {
		if ApprovalAutoAllowed(view, empty, kind, nil) {
			t.Errorf("kind %d is the classifier's", kind)
		}
	}
	if ApprovalAutoAllowed(view, withRule, SidecarActionFetchUnlistedUrl, testAutoRequestId(t, source, withRule, 0).Bytes()) {
		t.Error("an action a requests rule names is the classifier's")
	}
	if ApprovalAutoAllowed(nil, empty, SidecarActionFetchUnlistedUrl, nil) || ApprovalAutoAllowed(view, nil, SidecarActionFetchUnlistedUrl, nil) {
		t.Error("the classifier decides with no network policy read")
	}
	narrowed := NewComputePolicyView(&AclComputeBlock{Approvals: &AclComputeApprovals{Auto: []SidecarActionKind{SidecarActionServiceWrite}}}, true)
	if ApprovalAutoAllowed(narrowed, empty, SidecarActionFetchUnlistedUrl, nil) || ApprovalAutoAllowed(narrowed, empty, SidecarActionServiceWrite, nil) {
		t.Error("a kinds list from before QD-1676 admits a kind")
	}
}

// A document from before QD-1676 that wrote evidenceDefault forced ask with it (DESIGN-COMPUTE §27.10 as it stood):
// such a document keeps asking, at ApprovalAutoAllowed and at the spend check, until it writes the network's switch,
// which then governs alone. Whatever a requests rule's list says, its action is never channel 4's (§27.9).
func TestEvidenceListWithoutAutoForcesAsk(t *testing.T) {
	view := NewComputePolicyView(nil, true)
	for _, source := range []string{`{"evidenceDefault": ["device", "presence"]}`, `{"evidenceDefault": ["device", "presence", "harness"]}`} {
		local, _ := testAutoMustLocal(t, source, 0)
		if local.EvidenceAdmitsAuto(nil) || ApprovalAutoAllowed(view, local, SidecarActionFetchUnlistedUrl, nil) {
			t.Errorf("%s admits auto", source)
		}
	}
	for _, c := range []struct {
		source string
		want   bool
	}{
		{source: `{"evidenceDefault": ["device"], "compute": {"approvals": {"auto": true}}}`, want: true},
		{source: `{"evidenceDefault": ["device"], "compute": {"approvals": {"auto": false}}}`},
	} {
		local, _ := testAutoMustLocal(t, c.source, AuthFeatureComputePolicy)
		switched := NewComputePolicyView(local.Compute, true)
		if local.EvidenceAdmitsAuto(nil) != c.want || ApprovalAutoAllowed(switched, local, SidecarActionFetchUnlistedUrl, nil) != c.want {
			t.Errorf("%s: admits auto %t", c.source, !c.want)
		}
	}

	rules := `"requests": [
		{"src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial"], "evidence": ["device", "presence"]},
		{"src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["route"], "evidence": ["presence"]},
		{"src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial", "route"]}]`
	for _, c := range []struct {
		source      string
		defaultAuto bool
	}{
		{source: `{` + rules + `}`, defaultAuto: true},
		{source: `{"evidenceDefault": ["device"], ` + rules + `}`, defaultAuto: false},
		{source: `{"evidenceDefault": ["device"], "compute": {"approvals": {"auto": true}}, ` + rules + `}`, defaultAuto: true},
	} {
		local, _ := testAutoMustLocal(t, c.source, AuthFeatureComputePolicy)
		if local.EvidenceAdmitsAuto(nil) != c.defaultAuto {
			t.Errorf("%s: an action no rule governs admits auto %t", c.source, !c.defaultAuto)
		}
		for index := range 3 {
			if local.EvidenceAdmitsAuto(testAutoRequestId(t, c.source, local, index).Bytes()) {
				t.Errorf("%s: requests rule %d's action admits auto", c.source, index)
			}
		}
	}

	// the spend check reads the same answer: a channel-4 decision under a held or denying policy is refused at evidence
	net := newTestSpendNet(t)
	fetch := testComputeStored(t, SidecarActionFetchUnlistedUrl)
	own := testSpendParse(t, testSpendSignedBy(t, net.laptop.sidecarId, net.laptop.key, testAutoDecisionBody(fetch, NewId(), net.member,
		net.laptop.sidecarId, net.log.State().Pin(), net.timeMs+testConfigHourMs)))
	for _, c := range []struct {
		source string
		want   SpendRefusalCode
	}{
		{source: `{}`},
		{source: `{"evidenceDefault": ["device", "presence", "harness"]}`, want: SpendRefusalEvidence},
		{source: `{"evidenceDefault": ["harness"], "compute": {"approvals": {"auto": true}}}`},
		{source: `{"compute": {"approvals": {"auto": false}}}`, want: SpendRefusalEvidence},
	} {
		local, _ := testAutoMustLocal(t, c.source, AuthFeatureComputePolicy)
		states, err := NewConfigApprovalStates(net.log.State(), false, local)
		if err != nil {
			t.Fatal(err)
		}
		testSpendExpect(t, c.source, Spendable(own, net.input(fetch, net.laptop.sidecarId), states, nil), c.want)
	}
	if states, err := NewConfigApprovalStates(net.log.State(), false, nil); err != nil {
		t.Fatal(err)
	} else {
		testSpendExpect(t, "no compiled policy", Spendable(own, net.input(fetch, net.laptop.sidecarId), states, nil), SpendRefusalEvidence)
	}
}

// Rows never carry auto (DESIGN-COMPUTE §16.6's spend-check row; the plan's device-side reading): evidenceDefault
// written with the persons' three channels compiles to the bytes a document leaving it out does, the network's switch
// puts no channel 4 in any row, and a rule's id is what it was; auto in any evidence list, alone or beside a person's
// channel, is refused at the parse as an unknown channel (QD-1676), and so by both compilers under every feature
// (TestCompileAclRejectsAutoEvidence).
func TestEvidenceDefaultRowsUnchanged(t *testing.T) {
	all := []uint32{
		uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE), uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE),
		uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS),
	}
	request := `"requests": [{"src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial"]}]`
	_, leftOut := testAutoMustLocal(t, `{`+request+`}`, AuthFeatureComputePolicy)
	_, written := testAutoMustLocal(t, `{"evidenceDefault": ["device", "presence", "harness"], `+request+`}`, AuthFeatureComputePolicy)
	_, switched := testAutoMustLocal(t, `{"evidenceDefault": ["device", "presence", "harness"], "compute": {"approvals": {"auto": true}}, `+request+`}`,
		AuthFeatureComputePolicy)
	if !bytes.Equal(aclEncodeRows(t, written), aclEncodeRows(t, leftOut)) {
		t.Error("evidenceDefault written with the three persons' channels changes the rows")
	}
	for name, rows := range map[string]*protocol.AclRows{"left out": leftOut, "written": written, "with the switch": switched} {
		if !slices.Equal(rows.GetEvidenceDefault(), all) {
			t.Errorf("%s: evidence_default %v", name, rows.GetEvidenceDefault())
		}
		for _, rule := range rows.GetRequests() {
			if slices.Contains(rule.GetEvidence(), uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_AUTO)) {
				t.Errorf("%s: a requests row lists channel 4", name)
			}
		}
	}

	// a requests rule's id stays what it was whether the three channels are written or left out
	keys := func(source string) [][32]byte {
		policy, err := ParseAclPolicy([]byte(source))
		if err != nil {
			t.Fatal(err)
		}
		ruleKeys, err := AclPolicyRuleKeys(policy)
		if err != nil {
			t.Fatal(err)
		}
		sums := [][32]byte{}
		for _, key := range ruleKeys {
			sums = append(sums, key.CanonicalSha256)
		}
		return sums
	}
	if !slices.Equal(keys(`{`+request+`}`), keys(`{"evidenceDefault": ["device", "presence", "harness"], `+request+`}`)) {
		t.Error("writing the three persons' channels changes a rule's id")
	}

	for _, source := range []string{
		`{"evidenceDefault": ["auto"]}`,
		`{"evidenceDefault": ["device", "auto"]}`,
		`{"requests": [{"src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial"], "evidence": ["auto"]}]}`,
		`{"requests": [{"src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial"], "evidence": ["device", "auto"]}]}`,
	} {
		if _, err := ParseAclPolicy([]byte(source)); !errors.Is(err, ErrAclPolicyInvalid) {
			t.Errorf("%s parses: %v", source, err)
		}
	}
}

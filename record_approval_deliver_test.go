//go:build !ios_extension && !sidecar_http

// §16.8's ApprovalDelivery (owner decision 447), with synthetic keys and members: the seal opens for its requester in
// its own statement alone and does not tell a denial from an approval by its length; an approver's device files one for
// an answer its requester cannot read, once, and again where the first did not land; the requester takes what an
// approver of the request gave and nothing else, before what its log holds, and it stands after a restart.

package sidecar

import (
	"bytes"
	"context"
	"crypto/hpke"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A requester's ReaderKey as gkm serves it, or the error it answers, and its private half.
type testDeliveryKeys struct {
	key        *GkmReaderKey
	privateKey hpke.PrivateKey
	err        error
}

// A key for one requester, its private half kept to open what it is sent.
func newTestDeliveryKeys(t *testing.T) *testDeliveryKeys {
	t.Helper()
	privateKey, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	digest := testConfigId("delivery key " + NewId().String())
	return &testDeliveryKeys{key: &GkmReaderKey{PublicKey: privateKey.PublicKey(), KeySha256: slices.Concat(digest.Bytes(), digest.Bytes())}, privateKey: privateKey}
}

// The key or the error, whoever is asked for.
func (self *testDeliveryKeys) requesterKey(ctx context.Context, logId Id, requesterId Id) (*GkmReaderKey, error) {
	return self.key, self.err
}

// The key as its requester holds it.
func (self *testDeliveryKeys) own() *approvalDeliveryKey {
	return &approvalDeliveryKey{keySha256: self.key.KeySha256, privateKey: func() (hpke.PrivateKey, error) { return self.privateKey, nil }}
}

// An answer sealed as signerId's statement for requesterId.
func testDeliverySealed(t *testing.T, keys *testDeliveryKeys, signerId Id, requesterId Id, storedSigned []byte) *configApprovalDelivery {
	t.Helper()
	header := &bridge.StatementHeader{NetworkId: testNetworkId.Bytes(), Nonce: NewId().Bytes()}
	sealed, err := sealApprovalDelivery(DefaultAclApprovalDeliverySettings(), header, signerId, requesterId, keys.key, storedSigned)
	if err != nil {
		t.Fatal(err)
	}
	return &configApprovalDelivery{n: 1, signerId: signerId, delivery: &protocol.ApprovalDelivery{Header: header, RequesterSidecarId: requesterId.Bytes(), Sealed: sealed}}
}

// signerId's cancel of approvalId, as stored.
func testDeliveryCancel(t *testing.T, spend *testSpendWorld, approvalId Id, signerId Id) []byte {
	t.Helper()
	body := testConfigMarshal(t, &protocol.ApprovalCancel{ApprovalId: approvalId.Bytes()})
	stored, err := proto.Marshal(&bridge.Signed{
		Body:      body,
		SignerId:  signerId.Bytes(),
		Signature: testRecordSigningKey(spend.keys[signerId]).Sign(ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_CANCEL, body),
		Type:      uint32(bridge.SignedType_SIGNED_APPROVAL_CANCEL),
	})
	if err != nil {
		t.Fatal(err)
	}
	return stored
}

// The seal opens with its requester's key in its own statement. A copy in another statement, for another requester, by
// another signer, under another network or with a bit changed opens to nothing, and so does an answer that another
// device signed or a Signed that is no answer. A denial, an approval and a cancel seal to one length.
func TestApprovalDeliveryOpensForItsRequesterAlone(t *testing.T) {
	world := newTestApprovalWorld(t)
	world.states.approvers = []Id{world.spend.member, world.spend.other}
	request := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(world.mailAction("someone@example.com")), nil))
	deny, approve := protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE
	signerId, requesterId := world.spend.otherDevice, world.spend.laptop
	denial := testQuorumDecision(t, world.spend, request, world.spend.other, signerId, deny)
	keys := newTestDeliveryKeys(t)
	lengths := map[int]bool{}
	for _, stored := range [][]byte{denial, testQuorumDecision(t, world.spend, request, world.spend.other, signerId, approve), testDeliveryCancel(t, world.spend, request.ApprovalId(), signerId)} {
		delivery := testDeliverySealed(t, keys, signerId, requesterId, stored)
		lengths[len(delivery.delivery.GetSealed())] = true
		approvalId, answer, err := openApprovalDelivery(delivery, requesterId, []*approvalDeliveryKey{newTestDeliveryKeys(t).own(), keys.own()})
		if err != nil || approvalId != request.ApprovalId() || !bytes.Equal(answer.StoredSigned, stored) {
			t.Fatalf("its requester's key does not open it: %v", err)
		}
	}
	if len(lengths) != 1 {
		t.Errorf("the length tells one answer from another: %v", lengths)
	}
	cases := []struct {
		name   string
		change func(delivery *configApprovalDelivery) (requester Id, key *approvalDeliveryKey)
	}{
		{name: "another requester", change: func(delivery *configApprovalDelivery) (Id, *approvalDeliveryKey) {
			return world.spend.phone, keys.own()
		}},
		{name: "another key", change: func(delivery *configApprovalDelivery) (Id, *approvalDeliveryKey) {
			return requesterId, newTestDeliveryKeys(t).own()
		}},
		{name: "another signer's statement", change: func(delivery *configApprovalDelivery) (Id, *approvalDeliveryKey) {
			delivery.signerId = world.spend.phone
			return requesterId, keys.own()
		}},
		{name: "another statement", change: func(delivery *configApprovalDelivery) (Id, *approvalDeliveryKey) {
			delivery.delivery.Header.Nonce = NewId().Bytes()
			return requesterId, keys.own()
		}},
		{name: "another network", change: func(delivery *configApprovalDelivery) (Id, *approvalDeliveryKey) {
			delivery.delivery.Header.NetworkId = NewId().Bytes()
			return requesterId, keys.own()
		}},
		{name: "a changed byte", change: func(delivery *configApprovalDelivery) (Id, *approvalDeliveryKey) {
			delivery.delivery.Sealed[len(delivery.delivery.Sealed)-1] ^= 1
			return requesterId, keys.own()
		}},
		{name: "a short seal", change: func(delivery *configApprovalDelivery) (Id, *approvalDeliveryKey) {
			delivery.delivery.Sealed = delivery.delivery.Sealed[:len(delivery.delivery.Sealed)-1]
			return requesterId, keys.own()
		}},
	}
	for _, c := range cases {
		delivery := testDeliverySealed(t, keys, signerId, requesterId, denial)
		requester, key := c.change(delivery)
		if _, _, err := openApprovalDelivery(delivery, requester, []*approvalDeliveryKey{key}); !errors.Is(err, errApprovalDeliveryUnopened) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// the outer signer passes on what another device answered, and a Signed of another kind
	passedOn := testDeliverySealed(t, keys, world.spend.phone, requesterId, denial)
	if _, _, err := openApprovalDelivery(passedOn, requesterId, []*approvalDeliveryKey{keys.own()}); !errors.Is(err, errApprovalDeliveryUnopened) {
		t.Errorf("an answer another device signed: %v", err)
	}
	other, err := proto.Marshal(&bridge.Signed{Type: uint32(bridge.SignedType_SIGNED_SUSPEND), SignerId: signerId.Bytes()})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := openApprovalDelivery(testDeliverySealed(t, keys, signerId, requesterId, other), requesterId, []*approvalDeliveryKey{keys.own()}); !errors.Is(err, errApprovalDeliveryUnopened) {
		t.Errorf("a Signed that is no answer: %v", err)
	}
}

// The approver's log as the record answers a sender: who reads it, a request by its id and this device's own answers.
type testDeliverLog struct {
	*testApproverLog
	readers []Id
}

// None is approved here.
func (self *testDeliverLog) approved() ([]*RecordPendingApproval, error) { return nil, nil }

// None is held here.
func (self *testDeliverLog) approvals(logId Id, approvalId Id) [][]byte { return nil }

// Whether the test lets sidecarId read.
func (self *testDeliverLog) reads(logId Id, sidecarId Id) bool {
	return slices.Contains(self.readers, sidecarId)
}

// The pending request by its log and its id.
func (self *testDeliverLog) storedRequest(logId Id, approvalId Id, storedSigned []byte) *StoredApprovalRequest {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, waiting := range self.pending {
		if waiting.LogId == logId && waiting.Request.ApprovalId() == approvalId {
			return waiting.Request
		}
	}
	return nil
}

// This device's decisions and cancels, as the record would list them.
func (self *testDeliverLog) answersOf(signerId Id) ([]*approvalOwnAnswer, error) {
	answers := []*approvalOwnAnswer{}
	self.stateLock.Lock()
	filed := slices.Concat(self.decisions, self.cancels)
	logId := self.pending[0].LogId
	self.stateLock.Unlock()
	for _, storedSigned := range filed {
		kind := RecordKindApprovalDecision
		if _, err := ParseStoredApprovalDecision(storedSigned); err != nil {
			kind = RecordKindApprovalCancel
		}
		if approvalId, ok := recordAnswerApprovalIdOf(kind, storedSigned); ok && approvalSignedBy(storedSigned, signerId) {
			answers = append(answers, &approvalOwnAnswer{request: self.storedRequest(logId, approvalId, storedSigned), storedSigned: storedSigned, logIds: []Id{logId}})
		}
	}
	return answers, nil
}

// An approver's device whose request came from another sidecar, api and that sidecar's key.
type testDeliverWorld struct {
	*testApproverWorld
	log  *testDeliverLog
	api  *testDeltaApi
	keys *testDeliveryKeys
}

// That device, over a fake api, with the requester's key.
func newTestDeliverWorld(t *testing.T) *testDeliverWorld {
	t.Helper()
	world := &testDeliverWorld{testApproverWorld: newTestApproverWorld(t), api: &testDeltaApi{}, keys: newTestDeliveryKeys(t)}
	api, err := newSidecarApi(world.sidecar.settings, world.api, world.sidecar.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	api.SetByJwt("a-synthetic-client-token-for-the-deliver-tests")
	world.sidecar.sidecarApi = api
	world.log = &testDeliverLog{testApproverLog: world.testApproverWorld.log}
	world.approver = NewApprovalApprover(world.sidecar, world.log)
	world.approver.deliveryKeys = world.keys
	world.admit(world.requesterId, &AclSidecar{Row: &bridge.SidecarRow{SidecarId: world.requesterId.Bytes()}, MemberId: world.memberId})
	return world
}

// Has the network admit sidecarId as admission from now on.
func (self *testDeliverWorld) admit(sidecarId Id, admission *AclSidecar) {
	self.authority.stateLock.Lock()
	defer self.authority.stateLock.Unlock()
	self.authority.sidecars[sidecarId] = admission
}

// The answers posted as deliveries, opened as the requester opens them.
func (self *testDeliverWorld) delivered() [][]byte {
	self.t.Helper()
	answers := [][]byte{}
	for _, post := range self.api.postsSoFar() {
		signed := &bridge.Signed{}
		if err := proto.Unmarshal(post, signed); err != nil {
			self.t.Fatal(err)
		}
		if signed.GetType() != uint32(bridge.SignedType_SIGNED_APPROVAL_DELIVERY) {
			continue
		}
		delivery := &protocol.ApprovalDelivery{}
		if err := proto.Unmarshal(signed.GetBody(), delivery); err != nil {
			self.t.Fatal(err)
		}
		_, answer, err := openApprovalDelivery(&configApprovalDelivery{signerId: recordIdOf(signed.GetSignerId()), delivery: delivery}, self.requesterId, []*approvalDeliveryKey{self.keys.own()})
		if err != nil {
			self.t.Fatal(err)
		}
		answers = append(answers, answer.StoredSigned)
	}
	return answers
}

// The approver's device delivers a denial, and an approval of an action that asks no grant, to a requester that does not
// read the log it filed them in: the bytes it filed, once. It delivers nothing its requester reads, nothing to a sidecar
// revoked meanwhile and no approval a GrantActivate carries.
func TestApproverDeliversWhatItsRequesterCannotRead(t *testing.T) {
	cases := []struct {
		name       string
		reads      bool
		revoked    bool
		tagged     bool
		grant      bool
		decision   string
		deliveries int
	}{
		{name: "a denial", decision: SidecarDecisionDeny, deliveries: 1},
		{name: "an approval that asks no grant", decision: SidecarDecisionApprove, deliveries: 1},
		{name: "a denial of a grant", grant: true, decision: SidecarDecisionDeny, deliveries: 1},
		{name: "an approval of a grant", grant: true, decision: SidecarDecisionApprove},
		{name: "a denial to a tagged requester", tagged: true, decision: SidecarDecisionDeny, deliveries: 1},
		{name: "a denial its requester reads", reads: true, decision: SidecarDecisionDeny},
		{name: "an approval its requester reads", reads: true, decision: SidecarDecisionApprove},
		{name: "a denial to a revoked requester", revoked: true, decision: SidecarDecisionDeny},
	}
	for _, c := range cases {
		world := newTestDeliverWorld(t)
		requester := &AclSidecar{Row: &bridge.SidecarRow{SidecarId: world.requesterId.Bytes()}, MemberId: world.memberId}
		if c.tagged {
			requester.MemberId, requester.TagIds, requester.Ephemeral = Id{}, []Id{testConfigId("deliver tag")}, true
		}
		if c.revoked {
			requester.Row.RevokedAt = 1
		}
		world.admit(world.requesterId, requester)
		if c.reads {
			world.log.readers = []Id{world.requesterId}
		}
		action := testApproverDnsSet(t, "198.51.100.7")
		if c.grant {
			action = testDeliverPublish(t, world.requesterId)
		}
		request := world.put(world.requesterId, action, "")
		if err := world.approver.Decide(t.Context(), request.ApprovalId(), &SidecarRequestDecision{Decision: c.decision, RequestSha256: request.Sha256Hex()}, SidecarActConfirmed, nil); err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		delivered := world.delivered()
		if len(delivered) != c.deliveries {
			t.Errorf("%s: %d deliveries, want %d", c.name, len(delivered), c.deliveries)
			continue
		}
		if 0 < c.deliveries && (world.decisionCount() != 1 || !bytes.Equal(delivered[0], world.log.decisions[0])) {
			t.Errorf("%s: what it delivered is not the decision it filed, %d in the log", c.name, world.decisionCount())
		}
	}
}

// An approval of a template, and one of a Harness grant, which its own requester activates, are owed to a requester that
// does not read the log they are in; one of a publish, which the approver's device activates, is not.
func TestApproverDeliversTheApprovalsNoActivationCarries(t *testing.T) {
	world := newTestDeliverWorld(t)
	template := world.putUses(world.requesterId, testApproverDnsTemplate(t), 3)
	if err := world.approver.Decide(t.Context(), template.ApprovalId(), &SidecarRequestDecision{Decision: SidecarDecisionApprove, RequestSha256: template.Sha256Hex(), Uses: 3}, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if delivered := world.delivered(); len(delivered) != 1 || !bytes.Equal(delivered[0], world.log.decisions[0]) {
		t.Fatalf("%d deliveries of the template's approval", len(delivered))
	}
	harness, err := NewCanonicalAction(&protocol.CanonicalAction{
		Kind: uint32(SidecarActionAccessRequest), Version: canonicalActionVersionHarnessGrant, Subject: world.requesterId.Bytes(),
		GrantDst: []string{aclTestDst(testConfigId("deliver harness device"))}, GrantAllow: []string{"ssh"},
		RuleId: testConfigId("deliver rule").Bytes(), ExpiresMillis: world.sidecar.clock.Now().Add(time.Hour).UnixMilli(),
	})
	if err != nil {
		t.Fatal(err)
	}
	authority, identity, _, err := world.approver.standing()
	if err != nil {
		t.Fatal(err)
	}
	spend := newTestSpendWorld(t)
	for _, c := range []struct {
		name   string
		action *StoredCanonicalAction
		owed   bool
	}{
		{name: "a Harness grant", action: harness, owed: true},
		{name: "a publish", action: testDeliverPublish(t, world.requesterId)},
	} {
		request := world.put(world.requesterId, c.action, "")
		approval := testQuorumDecision(t, spend, request, spend.member, spend.phone, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE)
		answer := &approvalOwnAnswer{request: request, storedSigned: approval, logIds: []Id{world.vaultId}}
		if owed := world.approver.owesDelivery(authority, identity, answer); !answer.approves() || owed != c.owed {
			t.Errorf("an approval of %s: owed %t, want %t", c.name, owed, c.owed)
		}
	}
}

// A cancel is delivered as filed, and a person's answer stands though its delivery fails.
func TestApproverDeliversItsCancel(t *testing.T) {
	world := newTestDeliverWorld(t)
	request := world.put(world.requesterId, testApproverDnsSet(t, "198.51.100.7"), "")
	if err := world.approver.Cancel(t.Context(), request.ApprovalId(), SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if delivered := world.delivered(); len(delivered) != 1 || !bytes.Equal(delivered[0], world.log.cancels[0]) {
		t.Fatalf("%d deliveries of the cancel", len(delivered))
	}
	world.keys.err = errApprovalDeliveryKey
	another := world.put(world.requesterId, testApproverDnsSet(t, "198.51.100.8"), "")
	if err := world.approver.Decide(t.Context(), another.ApprovalId(), &SidecarRequestDecision{Decision: SidecarDecisionDeny, RequestSha256: another.Sha256Hex()}, SidecarActConfirmed, nil); err != nil {
		t.Errorf("a denial whose requester has no key yet: %v", err)
	}
	if world.decisionCount() != 1 || len(world.delivered()) != 1 {
		t.Errorf("%d decisions, %d deliveries", world.decisionCount(), len(world.delivered()))
	}
}

// A clock whose wait of timeout ends when the test closes over, and no other.
type testDeliverClock struct {
	*identityTestClock
	timeout time.Duration
	over    chan time.Time
	armed   atomic.Bool
}

func (self *testDeliverClock) After(timeout time.Duration) <-chan time.Time {
	if timeout != self.timeout {
		return self.identityTestClock.After(timeout)
	}
	self.armed.Store(true)
	return self.over
}

// gkm that does not answer: a read ends with its caller's context alone.
type testSilentDeliveryKeys struct {
	asked chan struct{}
}

func (self *testSilentDeliveryKeys) requesterKey(ctx context.Context, logId Id, requesterId Id) (*GkmReaderKey, error) {
	self.asked <- struct{}{}
	<-ctx.Done()
	return nil, ctx.Err()
}

// A person's denial or cancel that is in the log waits for a gkm that does not answer until ApprovalDeliverTimeout and
// no longer, and is theirs all the same; a later round delivers it.
func TestAnswerWaitsForItsDeliveryUpToATimeout(t *testing.T) {
	for _, cancel := range []bool{false, true} {
		world := newTestDeliverWorld(t)
		clock := &testDeliverClock{
			identityTestClock: world.sidecar.clock.(*identityTestClock),
			timeout:           world.sidecar.settings.Mcp.ApprovalDeliverTimeout,
			over:              make(chan time.Time),
		}
		world.sidecar.clock = clock
		silent := &testSilentDeliveryKeys{asked: make(chan struct{}, 1)}
		world.approver.deliveryKeys = silent
		request := world.put(world.requesterId, testApproverDnsSet(t, "198.51.100.7"), "")
		ctx, stop := context.WithCancel(t.Context())
		answered := make(chan error, 1)
		go func() {
			if cancel {
				answered <- world.approver.Cancel(ctx, request.ApprovalId(), SidecarActConfirmed)
			} else {
				answered <- world.approver.Decide(ctx, request.ApprovalId(), &SidecarRequestDecision{Decision: SidecarDecisionDeny, RequestSha256: request.Sha256Hex()}, SidecarActConfirmed, nil)
			}
		}()
		<-silent.asked
		bounded := clock.armed.Load()
		if bounded {
			close(clock.over)
		} else {
			t.Errorf("cancel %t: nothing but its caller ends the wait for gkm", cancel)
			stop()
		}
		err := <-answered
		stop()
		if err != nil {
			t.Errorf("cancel %t: %v", cancel, err)
		}
		if filed := len(world.log.decisions) + len(world.log.cancels); filed != 1 || len(world.delivered()) != 0 {
			t.Errorf("cancel %t: %d answers in the log, %d deliveries", cancel, filed, len(world.delivered()))
		}
		world.approver.deliveryKeys = world.keys
		watch := newApprovalDeliveryWatch(world.sidecar, nil, func() (*ApprovalApprover, error) { return world.approver, nil })
		if left, err := watch.round(t.Context()); left || err != nil || watch.wait != 0 || len(world.delivered()) != 1 {
			t.Errorf("cancel %t: a later round: %t, %v, the next after %s, %d deliveries", cancel, left, err, watch.wait, len(world.delivered()))
		}
	}
}

// What is owed is filed at a later round: once the requester has a ReaderKey, and again after the network refused one. A
// post whose answer was lost is the kept statement's to repeat, never a second one, and nothing is filed twice or for a
// request that expired. The rounds wait twice as long each time and stop once nothing is owed.
func TestOwedApprovalDeliveryIsFiledAgain(t *testing.T) {
	world := newTestDeliverWorld(t)
	settings := world.sidecar.settings.Mcp
	watch := newApprovalDeliveryWatch(world.sidecar, nil, func() (*ApprovalApprover, error) { return world.approver, nil })
	round := func() {
		t.Helper()
		if left, err := watch.round(t.Context()); left || err != nil {
			t.Fatalf("a round: %t, %v", left, err)
		}
	}
	deny := func(address string) *StoredApprovalRequest {
		t.Helper()
		request := world.put(world.requesterId, testApproverDnsSet(t, address), "")
		if err := world.approver.Decide(t.Context(), request.ApprovalId(), &SidecarRequestDecision{Decision: SidecarDecisionDeny, RequestSha256: request.Sha256Hex()}, SidecarActConfirmed, nil); err != nil {
			t.Fatal(err)
		}
		return request
	}
	world.keys.err = errApprovalDeliveryKey
	deny("198.51.100.7")
	for _, wait := range []time.Duration{settings.ApprovalActivateRetryWait, min(2*settings.ApprovalActivateRetryWait, settings.ApprovalActivateRetryLimit)} {
		round()
		if watch.wait != wait || len(world.api.postsSoFar()) != 0 {
			t.Fatalf("no key yet: the next round after %s, want %s, %d posts", watch.wait, wait, len(world.api.postsSoFar()))
		}
	}
	world.keys.err = nil
	world.api.answersNext("refused")
	round()
	if watch.wait == 0 {
		t.Fatal("a refused delivery is owed no more")
	}
	round()
	if len(world.api.postsSoFar()) != 2 || watch.wait != 0 {
		t.Fatalf("after a refusal: %d posts, next round after %s", len(world.api.postsSoFar()), watch.wait)
	}
	round()
	if len(world.api.postsSoFar()) != 2 {
		t.Fatalf("a delivery that landed was filed again: %d posts", len(world.api.postsSoFar()))
	}

	world.api.answersNext("lost")
	deny("198.51.100.8")
	round()
	posts := world.api.postsSoFar()
	for _, post := range posts[2:] {
		if !bytes.Equal(post, posts[2]) {
			t.Error("a delivery whose answer was lost was signed anew")
		}
	}

	world.keys.err = errApprovalDeliveryKey
	late := deny("198.51.100.9")
	world.keys.err = nil
	world.sidecar.clock.(*identityTestClock).advance(time.UnixMilli(late.Request.GetNotAfterMillis()).Sub(world.sidecar.clock.Now()))
	count := len(world.api.postsSoFar())
	round()
	if len(world.api.postsSoFar()) != count {
		t.Error("an answer to an expired request was delivered")
	}
}

// A device that may answer nothing for a while, as a suspended one, goes on looking after what it owes and delivers it
// once it may again. One that owes nothing, its request expired, looks no more.
func TestOwedApprovalDeliveryOutlastsItsDevicesSuspension(t *testing.T) {
	for _, expires := range []bool{false, true} {
		world := newTestDeliverWorld(t)
		watch := newApprovalDeliveryWatch(world.sidecar, nil, func() (*ApprovalApprover, error) { return world.approver, nil })
		consent := func(stands bool) {
			world.authority.stateLock.Lock()
			defer world.authority.stateLock.Unlock()
			world.authority.consents[[2]Id{world.sidecar.currentIdentity().SidecarId, world.memberId}] = stands
		}
		round := func(name string, owed bool, deliveries int) {
			t.Helper()
			if left, err := watch.round(t.Context()); left || err != nil || (watch.wait != 0) != owed || len(world.delivered()) != deliveries {
				t.Errorf("expires %t, %s: %t, %v, the next round after %s, %d deliveries", expires, name, left, err, watch.wait, len(world.delivered()))
			}
		}
		request := world.put(world.requesterId, testApproverDnsSet(t, "198.51.100.7"), "")
		world.keys.err = errApprovalDeliveryKey
		if err := world.approver.Decide(t.Context(), request.ApprovalId(), &SidecarRequestDecision{Decision: SidecarDecisionDeny, RequestSha256: request.Sha256Hex()}, SidecarActConfirmed, nil); err != nil {
			t.Fatal(err)
		}
		world.keys.err = nil
		consent(false)
		round("while it may not", true, 0)
		if expires {
			world.sidecar.clock.(*identityTestClock).advance(time.UnixMilli(request.Request.GetNotAfterMillis()).Sub(world.sidecar.clock.Now()))
			round("past the request's end", false, 0)
			continue
		}
		consent(true)
		round("once it may again", false, 1)
	}
}

// A log that is held and a store that is locked say nothing of what a device owes: it looks again, and delivers its
// answer once they end, though nothing else happens then. A device that answered nothing looks no more.
func TestOwedApprovalDeliveryOutlastsAHeldLogAndALockedStore(t *testing.T) {
	for _, locked := range []bool{false, true} {
		world := newTestDeliverWorld(t)
		var approverErr error
		watch := newApprovalDeliveryWatch(world.sidecar, nil, func() (*ApprovalApprover, error) { return world.approver, approverErr })
		keeps := func(kept bool) {
			switch {
			case locked && kept:
				approverErr = ErrSidecarStoreLocked
			case locked:
				approverErr = nil
			case kept:
				world.sidecar.setAuthority(testHeldAuthority())
			default:
				world.sidecar.setAuthority(world.authority)
			}
		}
		round := func(name string, owed bool, deliveries int) {
			t.Helper()
			if left, err := watch.round(t.Context()); left || err != nil || (watch.wait != 0) != owed || len(world.delivered()) != deliveries {
				t.Errorf("locked %t, %s: %t, %v, the next round after %s, %d deliveries", locked, name, left, err, watch.wait, len(world.delivered()))
			}
		}
		request := world.put(world.requesterId, testApproverDnsSet(t, "198.51.100.7"), "")
		world.keys.err = errApprovalDeliveryKey
		if err := world.approver.Decide(t.Context(), request.ApprovalId(), &SidecarRequestDecision{Decision: SidecarDecisionDeny, RequestSha256: request.Sha256Hex()}, SidecarActConfirmed, nil); err != nil {
			t.Fatal(err)
		}
		world.keys.err = nil
		keeps(true)
		round("while it is kept from it", true, 0)
		round("while it still is", true, 0)
		keeps(false)
		round("once it is not", false, 1)
	}

	world := newTestDeliverWorld(t)
	watch := newApprovalDeliveryWatch(world.sidecar, nil, func() (*ApprovalApprover, error) { return world.approver, nil })
	world.put(world.requesterId, testApproverDnsSet(t, "198.51.100.7"), "")
	world.sidecar.setAuthority(testHeldAuthority())
	if left, err := watch.round(t.Context()); left || err != nil || watch.wait != 0 {
		t.Errorf("a held log with no answer of this device's: %t, %v, the next round after %s", left, err, watch.wait)
	}
}

// The answers a requester was delivered, as the log's reader answers them, and the copies it filed in the vault.
type testDeliveredAnswers struct {
	approvalIdAnswers map[Id][]*ApprovalDeliveredAnswer
	err               error
	copied            [][]byte
}

// The answers delivered for approvalId, or the error.
func (self *testDeliveredAnswers) DeliveredAnswers(ctx context.Context, approvalId Id) ([]*ApprovalDeliveredAnswer, error) {
	return self.approvalIdAnswers[approvalId], self.err
}

// Whether the answer was filed in the vault.
func (self *testDeliveredAnswers) Copied(approvalId Id, answer *ApprovalDeliveredAnswer) bool {
	return slices.ContainsFunc(self.copied, func(copied []byte) bool { return bytes.Equal(copied, answer.StoredSigned) })
}

// Notes that the answer was filed.
func (self *testDeliveredAnswers) NoteCopied(approvalId Id, answer *ApprovalDeliveredAnswer, notAfterMs int64) error {
	self.copied = append(self.copied, answer.StoredSigned)
	return nil
}

// The world's approval log, which files copies too.
type testDeliveredLog struct {
	*testApprovalLog
	copies [][]byte
}

// Files the copy, as an entry of its own.
func (self *testDeliveredLog) FileDelivered(request *StoredApprovalRequest, storedSigned []byte) (*RecordEntryRef, error) {
	self.copies = append(self.copies, storedSigned)
	return &RecordEntryRef{LogId: testApprovalLogId, EntryId: NewId()}, nil
}

// A requester whose request asks its member and an admin, the spend world's other member, either enough.
type testDeliveredWorld struct {
	*testApprovalWorld
	deliveries *testDeliveredAnswers
	copies     *testDeliveredLog
	stored     *StoredCanonicalAction
	request    *StoredApprovalRequest
}

// That request, nothing delivered yet.
func newTestDeliveredWorld(t *testing.T) *testDeliveredWorld {
	t.Helper()
	world := &testDeliveredWorld{testApprovalWorld: newTestApprovalWorld(t), deliveries: &testDeliveredAnswers{approvalIdAnswers: map[Id][]*ApprovalDeliveredAnswer{}}}
	world.copies = &testDeliveredLog{testApprovalLog: world.log}
	world.states.approvers = []Id{world.spend.member, world.spend.other}
	world.states.rule.named = world.states.approvers
	world.wire()
	world.stored = world.mailAction("someone@example.com")
	world.request = world.pendingRequest(world.gate.Authorize(t.Context(), world.action(world.stored), nil))
	return world
}

// Has the inbox read the deliveries and file its copies.
func (self *testDeliveredWorld) wire() {
	self.args.Deliveries, self.args.Approvals = self.deliveries, self.copies
}

// Opens the inbox again over what was stored.
func (self *testDeliveredWorld) restart() {
	self.open()
	self.wire()
}

// Delivers an answer, or a cancel.
func (self *testDeliveredWorld) deliver(storedSigned []byte, cancel bool) {
	approvalId := self.request.ApprovalId()
	self.deliveries.approvalIdAnswers[approvalId] = append(self.deliveries.approvalIdAnswers[approvalId], &ApprovalDeliveredAnswer{StoredSigned: storedSigned, Cancel: cancel})
}

// Has the inbox read its answers once.
func (self *testDeliveredWorld) poll() {
	self.t.Helper()
	if err := self.inbox.Poll(self.t.Context()); err != nil {
		self.t.Fatal(err)
	}
}

// An admin's delivered denial, or cancel, closes the request though the vault holds the member's later approval and though
// the admin's device was revoked before the requester read it: the gate runs nothing, a restart changes nothing, and the
// vault gets the copy once.
func TestDeliveredRefusalStandsBeforeALaterApproval(t *testing.T) {
	for _, c := range []struct {
		cancel  bool
		revoked bool
	}{
		{},
		{cancel: true},
		{revoked: true},
		{cancel: true, revoked: true},
	} {
		cancel := c.cancel
		world := newTestDeliveredWorld(t)
		approvalId := world.request.ApprovalId()
		answer, want := testQuorumDecision(t, world.spend, world.request, world.spend.other, world.spend.otherDevice, protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY), ApprovalStatusDenied
		if cancel {
			answer, want = testDeliveryCancel(t, world.spend, approvalId, world.spend.otherDevice), ApprovalStatusCancelled
		}
		if c.revoked {
			device := [2]Id{world.spend.otherDevice, world.spend.other}
			delete(world.states.approvalCapable, device)
			world.states.formerlyCapable = map[[2]Id]bool{device: true}
		}
		heard := 0
		defer world.inbox.AddUpdateCallback(func(id Id) {
			if id == approvalId {
				heard += 1
			}
		})()
		world.deliver(answer, cancel)
		world.log.putDecision(approvalId, world.approve(world.request))
		world.poll()
		if got := world.status(approvalId); got != want || heard == 0 {
			t.Fatalf("%+v: status %s, want %s, heard %d times", c, got, want, heard)
		}
		// the delivery is gone by the restart, as one a week old is, and the member's approval still stands in the vault
		world.restart()
		copied := world.deliveries.approvalIdAnswers
		world.deliveries.approvalIdAnswers = nil
		world.poll()
		if got := world.status(approvalId); got != want {
			t.Errorf("%+v: after a restart: %s, want %s", c, got, want)
		}
		world.deliveries.approvalIdAnswers = copied
		world.poll()
		if len(world.copies.copies) != 1 || !bytes.Equal(world.copies.copies[0], answer) {
			t.Errorf("%+v: %d copies in the vault", c, len(world.copies.copies))
		}
		if err := world.gate.Authorize(t.Context(), world.action(world.stored), nil); err == nil {
			t.Errorf("%+v: the refused action runs", c)
		}
		if len(world.state(approvalId).Reserves) != 0 {
			t.Errorf("%+v: a use was reserved", c)
		}
	}
}

// An admin's delivered denial, or cancel, stands though the admin's device was revoked before the requester read it: the
// member's later approval opens nothing, and the vault gets the copy once. The same device's cancel of another request
// closes neither.
func TestDeliveredRefusalOfADeviceRevokedSinceStands(t *testing.T) {
	for _, test := range []struct {
		name    string
		cancel  bool
		another bool
		want    ApprovalStatusState
		copies  int
	}{
		{name: "a denial", want: ApprovalStatusDenied, copies: 1},
		{name: "a cancel", cancel: true, want: ApprovalStatusCancelled, copies: 1},
		{name: "a cancel of another request", cancel: true, another: true, want: ApprovalStatusApproved},
	} {
		world := newTestDeliveredWorld(t)
		approvalId := world.request.ApprovalId()
		answer := testQuorumDecision(t, world.spend, world.request, world.spend.other, world.spend.otherDevice, protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY)
		if test.cancel {
			cancelledId := approvalId
			if test.another {
				cancelledId = NewId()
			}
			answer = testDeliveryCancel(t, world.spend, cancelledId, world.spend.otherDevice)
		}
		world.deliver(answer, test.cancel)
		device := [2]Id{world.spend.otherDevice, world.spend.other}
		delete(world.states.approvalCapable, device)
		world.states.formerlyCapable = map[[2]Id]bool{device: true}
		world.log.putDecision(approvalId, world.approve(world.request))
		for range 2 {
			world.poll()
		}
		if got := world.status(approvalId); got != test.want || len(world.copies.copies) != test.copies {
			t.Errorf("%s: status %s, want %s, %d copies in the vault, want %d", test.name, got, test.want, len(world.copies.copies), test.copies)
		}
		if err := world.gate.Authorize(t.Context(), world.action(world.stored), nil); (err == nil) != test.another {
			t.Errorf("%s: the action: %v", test.name, err)
		}
	}
}

// An answer that was delivered while the rest of the log does not read closes the request, a denial or a cancel, though
// its device was revoked since, and its copy goes to the vault at the same poll, once: the member's other devices do not
// show a card nobody can answer until the rest reads.
func TestDeliveredAnswerIsCopiedThoughTheRestDoesNotRead(t *testing.T) {
	for _, test := range []struct {
		name    string
		cancel  bool
		revoked bool
		want    ApprovalStatusState
	}{
		{name: "a denial", want: ApprovalStatusDenied},
		{name: "a denial of a device revoked since", revoked: true, want: ApprovalStatusDenied},
		{name: "a cancel", cancel: true, want: ApprovalStatusCancelled},
		{name: "a cancel of a device revoked since", cancel: true, revoked: true, want: ApprovalStatusCancelled},
	} {
		world := newTestDeliveredWorld(t)
		approvalId := world.request.ApprovalId()
		answer := testQuorumDecision(t, world.spend, world.request, world.spend.other, world.spend.otherDevice, protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY)
		if test.cancel {
			answer = testDeliveryCancel(t, world.spend, approvalId, world.spend.otherDevice)
		}
		if test.revoked {
			device := [2]Id{world.spend.otherDevice, world.spend.other}
			delete(world.states.approvalCapable, device)
			world.states.formerlyCapable = map[[2]Id]bool{device: true}
		}
		world.deliver(answer, test.cancel)
		world.deliveries.err = errors.New("the base's head does not read")
		for poll := range 2 {
			world.poll()
			if status := world.status(approvalId); status != test.want || len(world.copies.copies) != 1 || !bytes.Equal(world.copies.copies[0], answer) {
				t.Errorf("%s, poll %d: status %s, want %s, %d copies in the vault", test.name, poll, status, test.want, len(world.copies.copies))
			}
		}
	}
}

// An admin's delivered approval of an action that asks no grant is its requester's to spend, once, though it comes twice
// and in the vault as well.
func TestDeliveredApprovalCountsOnce(t *testing.T) {
	world := newTestDeliveredWorld(t)
	approvalId := world.request.ApprovalId()
	answer := testQuorumDecision(t, world.spend, world.request, world.spend.other, world.spend.otherDevice, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE)
	world.deliver(answer, false)
	world.deliver(answer, false)
	world.poll()
	world.log.putDecision(approvalId, answer)
	world.poll()
	if state := world.state(approvalId); len(state.Decisions) != 1 || world.status(approvalId) != ApprovalStatusApproved {
		t.Fatalf("%d decisions kept, status %s", len(state.Decisions), world.status(approvalId))
	}
	if err := world.gate.Authorize(t.Context(), world.action(world.stored), nil); err != nil {
		t.Fatalf("the approved action: %v", err)
	}
	world.poll()
	if err := world.gate.Authorize(t.Context(), world.action(world.stored), nil); err == nil && 1 < len(world.state(approvalId).Reserves) {
		t.Error("one approval was spent twice")
	}
	if len(world.copies.copies) != 1 {
		t.Errorf("%d copies in the vault", len(world.copies.copies))
	}
}

// A delivered answer counts for nothing, and no copy of it is filed, where its approver is not one the request asks, it
// answers another request, it approves and its device was revoked before the requester read it, it cancels and its device
// was never the approver's, its signature is not its signer's or it comes after the request expired. The member's own
// approval still counts afterwards.
func TestDeliveredAnswerThatDoesNotCount(t *testing.T) {
	deny := protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY
	cases := []struct {
		name    string
		cancel  bool
		expired bool
		answer  func(world *testDeliveredWorld) []byte
	}{
		{name: "a denial of a member the request does not ask", answer: func(world *testDeliveredWorld) []byte {
			stranger := NewId()
			world.states.approvalCapable[[2]Id{world.spend.otherDevice, stranger}] = true
			return testQuorumDecision(t, world.spend, world.request, stranger, world.spend.otherDevice, deny)
		}},
		{name: "a cancel of a member the request does not ask", cancel: true, answer: func(world *testDeliveredWorld) []byte {
			stranger := NewId()
			delete(world.states.approvalCapable, [2]Id{world.spend.otherDevice, world.spend.other})
			world.states.approvalCapable[[2]Id{world.spend.otherDevice, stranger}] = true
			return testDeliveryCancel(t, world.spend, world.request.ApprovalId(), world.spend.otherDevice)
		}},
		{name: "a denial of another request", answer: func(world *testDeliveredWorld) []byte {
			another := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(world.mailAction("another@example.com")), nil))
			return testQuorumDecision(t, world.spend, another, world.spend.other, world.spend.otherDevice, deny)
		}},
		{name: "a cancel of another request", cancel: true, answer: func(world *testDeliveredWorld) []byte {
			return testDeliveryCancel(t, world.spend, NewId(), world.spend.otherDevice)
		}},
		{name: "an approval of a device revoked since", answer: func(world *testDeliveredWorld) []byte {
			device := [2]Id{world.spend.otherDevice, world.spend.other}
			delete(world.states.approvalCapable, device)
			world.states.formerlyCapable = map[[2]Id]bool{device: true}
			return testQuorumDecision(t, world.spend, world.request, world.spend.other, world.spend.otherDevice, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE)
		}},
		{name: "a cancel of another request by a device revoked since", cancel: true, answer: func(world *testDeliveredWorld) []byte {
			device := [2]Id{world.spend.otherDevice, world.spend.other}
			delete(world.states.approvalCapable, device)
			world.states.formerlyCapable = map[[2]Id]bool{device: true}
			return testDeliveryCancel(t, world.spend, NewId(), world.spend.otherDevice)
		}},
		{name: "a denial of a device that was never the approver's", answer: func(world *testDeliveredWorld) []byte {
			delete(world.states.approvalCapable, [2]Id{world.spend.otherDevice, world.spend.other})
			return testQuorumDecision(t, world.spend, world.request, world.spend.other, world.spend.otherDevice, deny)
		}},
		{name: "a cancel of a device that was never the approver's", cancel: true, answer: func(world *testDeliveredWorld) []byte {
			delete(world.states.approvalCapable, [2]Id{world.spend.otherDevice, world.spend.other})
			return testDeliveryCancel(t, world.spend, world.request.ApprovalId(), world.spend.otherDevice)
		}},
		{name: "a denial another key signed", answer: func(world *testDeliveredWorld) []byte {
			world.spend.keys[world.spend.otherDevice] = world.spend.keys[world.spend.phone]
			return testQuorumDecision(t, world.spend, world.request, world.spend.other, world.spend.otherDevice, deny)
		}},
		{name: "a denial after the request expired", expired: true, answer: func(world *testDeliveredWorld) []byte {
			return testQuorumDecision(t, world.spend, world.request, world.spend.other, world.spend.otherDevice, deny)
		}},
		{name: "a cancel after the request expired", cancel: true, expired: true, answer: func(world *testDeliveredWorld) []byte {
			return testDeliveryCancel(t, world.spend, world.request.ApprovalId(), world.spend.otherDevice)
		}},
	}
	for _, c := range cases {
		world := newTestDeliveredWorld(t)
		approvalId := world.request.ApprovalId()
		world.deliver(c.answer(world), c.cancel)
		if c.expired {
			world.clock.advance(7 * 24 * time.Hour)
		}
		world.poll()
		state := world.state(approvalId)
		if len(state.Decisions) != 0 || state.Cancel != nil || len(world.copies.copies) != 0 {
			t.Errorf("%s: %d decisions, cancelled %t, %d copies", c.name, len(state.Decisions), state.Cancel != nil, len(world.copies.copies))
		}
		if c.expired {
			if got := world.status(approvalId); got != ApprovalStatusExpired {
				t.Errorf("%s: status %s", c.name, got)
			}
			continue
		}
		world.log.putDecision(approvalId, world.approve(world.request))
		world.poll()
		if got := world.status(approvalId); got != ApprovalStatusApproved {
			t.Errorf("%s: the member's approval after it: %s", c.name, got)
		}
	}
}

// Where what was delivered does not read, as with a head that is away, what the log holds still counts.
func TestUnreadDeliveriesHoldUpNoAnswerOfTheLog(t *testing.T) {
	world := newTestDeliveredWorld(t)
	world.deliveries.err = errors.New("the head is away")
	world.log.putDecision(world.request.ApprovalId(), world.approve(world.request))
	world.poll()
	if got := world.status(world.request.ApprovalId()); got != ApprovalStatusApproved {
		t.Errorf("status %s", got)
	}
}

// A log's deliveries, read past a position as the client reads them.
type testDeliverySource struct {
	deliveries []*configApprovalDelivery
	through    uint64
	err        error
}

// The requester's deliveries past after, and how far the log was read.
func (self *testDeliverySource) approvalDeliveries(ctx context.Context, requesterId Id, after uint64) ([]*configApprovalDelivery, uint64, error) {
	past := []*configApprovalDelivery{}
	for _, delivery := range self.deliveries {
		if after < delivery.n && recordIdOf(delivery.delivery.GetRequesterSidecarId()) == requesterId {
			past = append(past, delivery)
		}
	}
	if self.err != nil {
		return past, after, self.err
	}
	return past, self.through, nil
}

// The requester opens each delivery once, one from before its request among them, waits with all of them while its
// keychain is locked, drops one it cannot open and goes on, and forgets one older than any request lives. A copy's note
// holds until the request expires.
func TestRequesterReadsItsDeliveriesOnce(t *testing.T) {
	spend := newTestSpendWorld(t)
	keys := newTestDeliveryKeys(t)
	clock := &recordTestClock{at: time.UnixMilli(spend.nowMs)}
	secrets := newGkmTestSecrets()
	requesterId, signerId := spend.laptop, spend.otherDevice
	timeout := defaultSidecarMcpSettings().ApprovalRequestTimeout
	approvalIds := []Id{NewId(), NewId(), NewId()}
	source := &testDeliverySource{through: 9}
	deliver := func(n uint64, at time.Time, approvalId Id, sealedTo *testDeliveryKeys) {
		delivery := testDeliverySealed(t, sealedTo, signerId, requesterId, testDeliveryCancel(t, spend, approvalId, signerId))
		delivery.n, delivery.timeMs = n, at.UnixMilli()
		source.deliveries = append(source.deliveries, delivery)
	}
	deliver(1, clock.Now().Add(-timeout-time.Minute), approvalIds[0], keys)
	deliver(2, clock.Now(), approvalIds[1], newTestDeliveryKeys(t))
	deliver(3, clock.Now(), approvalIds[2], keys)
	reads := 0
	var keysErr error
	deliveries := &sidecarApprovalDeliveries{
		sidecarId: requesterId, timeout: timeout, clock: clock,
		source: func() approvalDeliverySource { return source },
		keys: func() ([]*approvalDeliveryKey, error) {
			reads += 1
			return []*approvalDeliveryKey{keys.own()}, keysErr
		},
		secrets: func() SidecarSecrets { return secrets },
		taken:   map[uint64]bool{}, approvalIdAnswers: map[Id][]*openedApprovalAnswer{},
	}
	count := func(approvalId Id) (int, error) {
		answers, err := deliveries.DeliveredAnswers(t.Context(), approvalId)
		return len(answers), err
	}
	keysErr = ErrSidecarStoreLocked
	if got, err := count(approvalIds[2]); got != 0 || !errors.Is(err, ErrSidecarStoreLocked) {
		t.Fatalf("a locked keychain: %d answers, %v", got, err)
	}
	keysErr = nil
	source.err = errors.New("the head is away")
	if got, err := count(approvalIds[2]); got != 1 || !errors.Is(err, source.err) || !errors.Is(err, errApprovalDeliveryUnopened) {
		t.Fatalf("a head that is away: %d answers, %v", got, err)
	}
	source.err = nil
	for _, approvalId := range approvalIds {
		want := 0
		if approvalId == approvalIds[2] {
			want = 1
		}
		if got, err := count(approvalId); got != want || err != nil {
			t.Errorf("%d answers, want %d: %v", got, want, err)
		}
	}
	if reads != 2 {
		t.Errorf("the keys were read %d times", reads)
	}
	answers, err := deliveries.DeliveredAnswers(t.Context(), approvalIds[2])
	if err != nil {
		t.Fatal(err)
	}
	notAfterMs := clock.Now().Add(time.Hour).UnixMilli()
	if deliveries.Copied(approvalIds[2], answers[0]) {
		t.Error("a copy noted before it was filed")
	}
	if err := deliveries.NoteCopied(approvalIds[2], answers[0], notAfterMs); err != nil || !deliveries.Copied(approvalIds[2], answers[0]) {
		t.Errorf("a copy's note: %v", err)
	}
	clock.advance(timeout + time.Minute)
	if got, err := count(approvalIds[2]); got != 0 || err != nil {
		t.Errorf("an answer older than its request lives: %d, %v", got, err)
	}
	if err := deliveries.NoteCopied(approvalIds[0], answers[0], notAfterMs+timeout.Milliseconds()*2); err != nil || deliveries.Copied(approvalIds[2], answers[0]) {
		t.Errorf("a note outlives its request: %v", err)
	}
}

// A person's answer to a delivery review reaches a requester that was off, or could not use it, until the sixth of the
// seven days that review waits, and releases the delivery once. It was forgotten a day after it was filed, as an answer
// to a request that lives a day, so the review expired unanswered. It is forgotten once the review has expired.
func TestDeliveredAnswerWaitsAsLongAsADeliveryReview(t *testing.T) {
	for _, opened := range []bool{false, true} {
		world := newTestApprovalWorld(t)
		stored, _ := testDeliveryReview(t, world)
		world.lookups[SidecarActionDeliveryReview] = world.effect.lookup
		request := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(stored), nil))
		deliveries, ok := newTestDeliverWorld(t).sidecar.approvalDeliveries().(*sidecarApprovalDeliveries)
		if !ok {
			t.Fatal("a sidecar with an identity reads no deliveries")
		}
		world.clock.advance(time.Hour)
		keys := newTestDeliveryKeys(t)
		delivery := testDeliverySealed(t, keys, world.spend.phone, world.args.SidecarId, world.approve(request))
		delivery.timeMs = world.clock.Now().UnixMilli()
		source := &testDeliverySource{deliveries: []*configApprovalDelivery{delivery}, through: delivery.n}
		deliveries.sidecarId, deliveries.clock = world.args.SidecarId, world.clock
		deliveries.source = func() approvalDeliverySource { return source }
		deliveries.keys = func() ([]*approvalDeliveryKey, error) { return []*approvalDeliveryKey{keys.own()}, nil }
		count := func() int {
			t.Helper()
			answers, err := deliveries.DeliveredAnswers(t.Context(), request.ApprovalId())
			if err != nil {
				t.Fatal(err)
			}
			return len(answers)
		}
		if opened && count() != 1 {
			t.Fatal("the answer does not open on the day it was filed")
		}

		world.clock.advance(6 * 24 * time.Hour)
		world.open()
		world.args.Deliveries = deliveries
		if err := world.inbox.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := world.status(request.ApprovalId()); got != ApprovalStatusApproved {
			t.Fatalf("opened before %t: the review on its sixth day is %s, want %s", opened, got, ApprovalStatusApproved)
		}
		action := world.action(stored)
		testGateExpectOutcome(t, "delivery", world.gate.Authorize(t.Context(), action, nil), action, ApprovalOutcomeDone)
		if _, effects := world.effect.counts(); effects != 1 {
			t.Errorf("opened before %t: %d releases", opened, effects)
		}

		world.clock.advance(24*time.Hour + time.Minute)
		if got := count(); got != 0 {
			t.Errorf("opened before %t: %d answers kept past the life of the review", opened, got)
		}
	}
}

// The client answers the deliveries to one sidecar alone, from the entries it keeps and, once a base folded them, from
// the base's head, each once and past the position asked. One of a device already revoked, and one another key signed,
// are answered from neither, though a head holds them as it holds every entry.
func TestConfigClientAnswersTheDeliveriesToASidecar(t *testing.T) {
	world := newTestConfigClientWorld(t)
	net := world.net
	requester, another := net.admitMemberDevice("requester"), net.admitMemberDevice("another")
	refuse := func(signed []byte, want error) {
		t.Helper()
		if verdict := net.push(net.makeEntry(bridge.AuthEntryKindStatement, signed)); !errors.Is(verdict.Refusal, want) {
			t.Fatalf("%v, want %v", verdict.Refusal, want)
		}
	}
	post := func(requesterId Id) uint64 {
		delivery := aclTestDelivery(requesterId, 4)
		delivery.Header = net.header()
		net.mustPost(net.owner, bridge.SignedType_SIGNED_APPROVAL_DELIVERY, delivery)
		return net.n
	}
	first := post(requester.sidecarId)
	post(another.sidecarId)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(another, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	revoked, forged := aclTestDelivery(requester.sidecarId, 4), aclTestDelivery(requester.sidecarId, 4)
	revoked.Header = net.header()
	refuse(net.sign(another, bridge.SignedType_SIGNED_APPROVAL_DELIVERY, revoked), ErrConfigAuthority)
	forged.Header = net.header()
	forger := net.owner
	forger.key = another.key
	refuse(net.sign(forger, bridge.SignedType_SIGNED_APPROVAL_DELIVERY, forged), ErrConfigSigner)
	world.publish()
	client := world.client(nil)
	world.caughtUp(client)
	check := func(name string, after uint64, want ...uint64) {
		t.Helper()
		deliveries, through, err := client.approvalDeliveries(t.Context(), requester.sidecarId, after)
		positions := []uint64{}
		for _, delivery := range deliveries {
			positions = append(positions, delivery.n)
			if delivery.signerId != net.owner.sidecarId {
				t.Errorf("%s: signed by %s", name, delivery.signerId)
			}
		}
		if err != nil || !slices.Equal(positions, want) || through != net.n {
			t.Errorf("%s: %v through %d, want %v through %d: %v", name, positions, through, want, net.n, err)
		}
	}
	check("kept", 0, first)
	check("past it", first)
	if verdict := net.fold(net.owner, net.n, 2); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	second := post(requester.sidecarId)
	world.publish()
	folded := world.client(nil)
	world.caughtUp(folded)
	client = folded
	check("folded", 0, first, second)
	check("past the folded one", first, second)
}

// A device that starts at a base, after a restart too, reads what the base did not fold from the entries it took with the
// base's verdicts, as one that judged them does: an answer delivered to it, which its run waits for, and a denial, which
// its bridges hold.
func TestADeviceThatStartsAtABaseReadsWhatTheBaseDidNotFold(t *testing.T) {
	world := newTestConfigClientWorld(t)
	net := world.net
	requester, lost := net.admitMemberDevice("requester"), net.admitMemberDevice("lost")
	foldedThrough := net.n
	fold := func(version uint64) {
		t.Helper()
		if verdict := net.fold(net.owner, foldedThrough, version); !verdict.Accepted() {
			t.Fatal(verdict.Refusal)
		}
	}
	fold(2)
	delivery := aclTestDelivery(requester.sidecarId, 4)
	delivery.Header = net.header()
	net.mustPost(net.owner, bridge.SignedType_SIGNED_APPROVAL_DELIVERY, delivery)
	delivered := net.n
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(lost, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	revoked := net.n
	fold(3)
	world.publish()
	world.projection.stateLock.Lock()
	world.projection.retainedFrom = net.log.State().RetentionPoint()
	world.projection.stateLock.Unlock()

	for _, start := range []string{"the first start", "a restart"} {
		client := world.client(nil)
		world.caughtUp(client)
		deliveries, through, err := client.approvalDeliveries(t.Context(), requester.sidecarId, 0)
		if err != nil || len(deliveries) != 1 || deliveries[0].n != delivered || through != net.n {
			t.Errorf("%s: %d deliveries through %d, want the one at %d through %d: %v", start, len(deliveries), through, delivered, net.n, err)
		}
		reads := client.BridgeEntries(revoked, revoked)
		if len(reads) != 1 || len(reads[0].Denials) != 1 || !bytes.Equal(reads[0].Denials[0].Id, lost.sidecarId.Bytes()) {
			t.Errorf("%s: the revocation at %d reads as %v", start, revoked, reads)
		}
		client.Close()
	}
}

// A folded delivery is held to where its signer stood when it was filed: one of a device that was suspended, or parked
// since another device let it in and was stolen, is answered from no head, as the log refused it, and what the same
// device filed before stays.
func TestAFoldedDeliveryOfADeviceHeldBackIsNotAnswered(t *testing.T) {
	world := newTestConfigClientWorld(t)
	net := world.net
	requester := net.admitMemberDevice("requester")
	suspended, phone, tablet := net.device("owner desktop", net.ownerMemberId), net.device("owner phone", net.ownerMemberId), net.device("owner tablet", net.ownerMemberId)
	net.admitDevice(net.owner, suspended, 0)
	net.admitDevice(net.owner, phone, 0)
	since := net.n
	net.admitDevice(phone, tablet, 0)
	file := func(signer testConfigDevice) uint64 {
		t.Helper()
		delivery := aclTestDelivery(requester.sidecarId, 4)
		delivery.Header = net.header()
		net.post(signer, bridge.SignedType_SIGNED_APPROVAL_DELIVERY, delivery)
		return net.n
	}
	took := func(n uint64) bool { return net.verdicts[n].Accepted() }
	stood := []uint64{file(suspended), file(tablet)}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Header: net.header(), Subject: suspended.sidecarId.Bytes(), SuspendId: aclTestSuspendId("delivery")})
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
		Header: net.header(), SidecarId: phone.sidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE, SinceN: since,
	})
	if !net.log.State().Parked(tablet.sidecarId) {
		t.Fatal("the tablet a stolen phone let in is not parked")
	}
	held := []uint64{file(suspended), file(tablet)}
	if !took(stood[0]) || !took(stood[1]) || took(held[0]) || took(held[1]) {
		t.Fatalf("the log took %t, %t, %t and %t", took(stood[0]), took(stood[1]), took(held[0]), took(held[1]))
	}
	if verdict := net.fold(net.owner, net.n, 2); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	world.publish()
	client := world.client(nil)
	world.caughtUp(client)
	deliveries, through, err := client.approvalDeliveries(t.Context(), requester.sidecarId, 0)
	positions := []uint64{}
	for _, delivery := range deliveries {
		positions = append(positions, delivery.n)
	}
	if err != nil || !slices.Equal(positions, stood) || through != net.n {
		t.Errorf("%v through %d, want %v through %d: %v", positions, through, stood, net.n, err)
	}
}

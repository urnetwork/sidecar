//go:build !ios_extension && !sidecar_http && !js

// Check the approval and reader requirements on queued support messages.
package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A grant source that would allow every action. A floor must never consult this as authorization.
type testSupportGrant struct{}

// The unrestricted test grant.
func (self testSupportGrant) ActiveGrant(action *StoredCanonicalAction, spender Id, now time.Time) bool {
	return true
}

// A synthetic policy signed by the test key, passed through the verifier. No production reader pair is installed.
func testSupportReaderPolicy(t *testing.T, world *testSupportWorld, readers uint32) (*ComputePolicy, supportReaderPair) {
	t.Helper()
	if readers == supportReaderTriage {
		world.sources.readers = []*SupportSubprocessor{{Name: "Synthetic provider", Purpose: "triage", Retention: "none"}}
	}
	line, err := world.sources.SupportLine()
	if err != nil {
		t.Fatal(err)
	}
	entry := &ComputePolicyDisclosure{
		Id: SupportDisclosureId, Version: world.sources.current, SinceMs: testAttestNow.UnixMilli(),
		Locales: []*ComputePolicyDisclosureText{{Locale: "en", Summary: supportReaderNotice(readers), Exposed: []string{}, Private: []string{}}},
	}
	document := map[string]json.RawMessage{}
	if err := json.Unmarshal(testAttestPolicyDocument(t), &document); err != nil {
		t.Fatal(err)
	}
	var disclosures []*ComputePolicyDisclosure
	if err := json.Unmarshal(document["disclosures"], &disclosures); err != nil {
		t.Fatal(err)
	}
	document["disclosures"], err = json.Marshal(append(disclosures, entry))
	if err != nil {
		t.Fatal(err)
	}
	document["support"], err = json.Marshal(line)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := testAttestVerifyDocument(t, data)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := supportReaderDigest(readers, line.scope(), entry)
	if err != nil {
		t.Fatal(err)
	}
	pair := supportReaderPair{readers: readers, digest: digest}
	world.host.agentReaders = func(scope string, version uint32) (supportReaderPair, error) {
		return supportApprovedReaders(policy, scope, version, []supportReaderPair{pair})
	}
	return policy, pair
}

// Spend the same request and message as the fake gate, using a signed personal answer.
func testSupportFloorAnswer(t *testing.T, world *testSupportWorld) *StoredCanonicalAction {
	t.Helper()
	return testSupportFloorAnswerOn(t, world, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE)
}

// The answer to the newest request as channel gives it, bound to that request's own message.
func testSupportFloorAnswerOn(t *testing.T, world *testSupportWorld, channel protocol.ApprovalChannel) *StoredCanonicalAction {
	t.Helper()
	requests := world.host.requests
	action, err := ParseStoredCanonicalAction(requests[len(requests)-1].Canonical)
	if err != nil {
		t.Fatal(err)
	}
	request := testComputeApprovalRequest(t, action)
	decision := testRecordDecisionBody(request, channel)
	switch channel {
	case protocol.ApprovalChannel_APPROVAL_CHANNEL_AUTO:
		decision = testComputeAutoDecision(request)
	case ApprovalChannelStanding:
		decision.Version = approvalDecisionVersionStanding
		decision.Basis = &protocol.StandingBasis{ApprovalId: Id{0x28}.Bytes(), PayloadSha256: decision.GetPayloadSha256()}
	}
	decision.ApprovalId = Id{0x27}.Bytes()
	signed, err := proto.Marshal(testRecordSignDecision(t, decision))
	if err != nil {
		t.Fatal(err)
	}
	world.host.spendDecisions = [][]byte{signed}
	world.host.approved = true
	return action
}

func TestSupportFloorPersonalAndTeam(t *testing.T) {
	key := &HarnessModelsKeyRead{Key: &HarnessModelsKey{}}
	for _, floor := range []ComputeLabel{ComputeLabelNone, ComputeLabelAp, ComputeLabelA1, ComputeLabelA2} {
		for _, teeOnly := range []bool{false, true} {
			key.Key.TeeOnly = teeOnly
			on, err := supportAgentFloor(&ComputeNetworkModels{Floor: floor}, key)
			if err != nil || on != (teeOnly || floor != ComputeLabelNone) {
				t.Fatalf("%v at %v: %v, %v", teeOnly, floor, on, err)
			}
		}
	}
	for _, unavailable := range []*HarnessModelsKeyRead{nil, {}, {Key: key.Key, Unreadable: true}} {
		if _, err := supportAgentFloor(DefaultComputeNetworkModels(), unavailable); err == nil {
			t.Fatal("unavailable member settings read as off")
		}
	}
	for _, network := range []*ComputeNetworkModels{nil, {Floor: "unknown"}} {
		if _, err := supportAgentFloor(network, key); err == nil {
			t.Fatal("unavailable network policy read as off")
		}
	}
}

func TestSupportFloorShowsVerifiedReadersAndAsksForEachMessage(t *testing.T) {
	for _, readers := range []uint32{supportReaderPerson, supportReaderTriage} {
		world := newTestSupportWorld(t)
		_, pair := testSupportReaderPolicy(t, world, readers)
		result, err := world.send(world.harnessArgs("the first issue", testSupportCleanRun("first")))
		if err != nil || result.Outcome != SupportOutcomeApprovalPending || len(world.host.requests) != 1 {
			t.Fatalf("first request: %+v, %v", result, err)
		}
		action := testSupportFloorAnswer(t, world)
		support := action.Action.GetSupport()
		auto := action.Action.GetAuto()
		if support.GetReaders() != readers || !bytes.Equal(support.GetReaderScope(), pair.digest[:]) ||
			auto.GetBasis() != approvalComputeAutoBasisAlways || !slices.Equal(auto.GetRules(), []uint32{18}) {
			t.Fatalf("wrong signed reader fields or rule: %v", action.Action)
		}
		card := RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: testComputeApprovalRequest(t, action)})
		for _, text := range []string{world.host.requests[0].Summary, card.Meaning} {
			if !strings.HasPrefix(text, "A person") || strings.Contains(text, "model's provider") != (readers == supportReaderTriage) ||
				strings.Contains(text, "Synthetic provider") || strings.Contains(text, "Anthropic") {
				t.Fatalf("inaccurate floor prompt %q", text)
			}
		}
		gate := &ApprovalGate{grants: testSupportGrant{}}
		if gate.standingCovers(world.host.requests[0], action, testAttestNow) || approvalAsksAuto(action, true) {
			t.Fatal("standing or automatic authority covers the floor")
		}
		world.pass()
		world.pass()
		if posts := world.service.snapshot(); len(posts) != 1 || posts[0].approved != SupportApprovedPerson {
			t.Fatalf("expected just one release, got %d", len(posts))
		}
		world.host.approved = false
		second, err := world.send(world.harnessArgs("the next issue", testSupportCleanRun("second")))
		if err != nil || second.Outcome != SupportOutcomeApprovalPending || second.ClientRef == result.ClientRef {
			t.Fatalf("second message: %+v, %v", second, err)
		}
		world.host.approved = true
		world.pass()
		world.pass()
		if len(world.service.snapshot()) != 1 {
			t.Fatal("the earlier decision released another message")
		}
	}
}

// Require evidence of the person's approval for the submitted message.
func TestSupportFloorRejectsUnprovenApprovalAndReaders(t *testing.T) {
	testSupportFloorRejectsUnprovenApprovalAndReaders(t, "standing")
}

// Automatic reporting cannot substitute for an explicit approval.
func TestSupportFloorRejectsUnprovenApprovalAndReadersAutomatic(t *testing.T) {
	testSupportFloorRejectsUnprovenApprovalAndReaders(t, "automatic")
}

// Changing the disclosure text invalidates the original approval.
func TestSupportFloorRejectsUnprovenApprovalAndReadersChangedWords(t *testing.T) {
	testSupportFloorRejectsUnprovenApprovalAndReaders(t, "changed words")
}

// Require acknowledgment before releasing the message.
func TestSupportFloorRejectsUnprovenApprovalAndReadersNoAcknowledgment(t *testing.T) {
	testSupportFloorRejectsUnprovenApprovalAndReaders(t, "no acknowledgment")
}

// A changed route cannot inherit the original reader consent.
func TestSupportFloorRejectsUnprovenApprovalAndReadersNewRoute(t *testing.T) {
	testSupportFloorRejectsUnprovenApprovalAndReaders(t, "new route")
}

// Refuse delivery when the queued proof is missing.
func TestSupportFloorRejectsUnprovenApprovalAndReadersLostProof(t *testing.T) {
	testSupportFloorRejectsUnprovenApprovalAndReaders(t, "lost proof")
}

// An older queue entry must still meet the current reader requirements.
func TestSupportFloorRejectsUnprovenApprovalAndReadersOldQueue(t *testing.T) {
	testSupportFloorRejectsUnprovenApprovalAndReaders(t, "old queue")
}

// Exercise each invalidation independently against a newly approved message.
func testSupportFloorRejectsUnprovenApprovalAndReaders(t *testing.T, problem string) {
	t.Helper()
	world := newTestSupportWorld(t)
	policy, _ := testSupportReaderPolicy(t, world, supportReaderPerson)
	enforce := world.host.agentReaders
	if problem == "old queue" {
		world.host.agentReaders = nil
	}
	result, err := world.send(world.harnessArgs("the issue", testSupportCleanRun("request")))
	if err != nil {
		t.Fatal(err)
	}
	if problem == "old queue" {
		world.host.agentReaders = enforce
	} else {
		testSupportFloorAnswer(t, world)
	}
	switch problem {
	case "standing":
		world.host.spendDecisions = nil
	case "automatic":
		world.host.spendDecisions = [][]byte{testSupportDecision(t, protocol.ApprovalChannel_APPROVAL_CHANNEL_AUTO)}
	case "changed words":
		policy.Disclosure(SupportDisclosureId).Locales[0].Summary = "changed in place"
	case "no acknowledgment":
		world.sources.acknowledged = 0
	case "new route":
		world.sources.host = "another.example"
	case "lost proof":
		world.host.agentReaders = func(string, uint32) (supportReaderPair, error) {
			return supportReaderPair{}, ErrSupportUnavailable
		}
	}
	world.pass()
	world.pass()
	if len(world.service.snapshot()) != 0 {
		t.Fatalf("left the outbox under %s: %s", problem, result.ClientRef)
	}
}

// The classifier's yes and a standing rule's, each for this very message, spend nothing: the message goes on waiting
// for the person, whose own answer then sends it.
func TestSupportFloorKeepsTheMessageForThePersonsAnswer(t *testing.T) {
	for _, channel := range []protocol.ApprovalChannel{protocol.ApprovalChannel_APPROVAL_CHANNEL_AUTO, ApprovalChannelStanding} {
		world := newTestSupportWorld(t)
		testSupportReaderPolicy(t, world, supportReaderPerson)
		result, err := world.send(world.harnessArgs("the issue", testSupportCleanRun("request")))
		if err != nil || result.Outcome != SupportOutcomeApprovalPending {
			t.Fatalf("channel %v: expected a request: %+v, %v", channel, result, err)
		}
		testSupportFloorAnswerOn(t, world, channel)
		world.pass()
		world.pass()
		item, err := world.client.outboxItem(result.ClientRef)
		if err != nil || item.State != supportOutboxAwaiting || item.Hold != "" || len(world.service.snapshot()) != 0 {
			t.Fatalf("channel %v decided for the person: %+v, %v", channel, item, err)
		}
		testSupportFloorAnswer(t, world)
		world.pass()
		world.pass()
		if posts := world.service.snapshot(); len(posts) != 1 || posts[0].approved != SupportApprovedPerson {
			t.Fatalf("channel %v: the person's answer sent %d messages", channel, len(posts))
		}
	}
}

// The person's yes covers the readers its card named. A floor that came later, or a disclosure revised and approved
// anew, needs a new draft, although the new readers are approved and the answer is for this very message.
func TestSupportFloorHoldsAnAnswerGivenForOtherReaders(t *testing.T) {
	for _, change := range []string{"floor turned on", "disclosure approved anew"} {
		world := newTestSupportWorld(t)
		policy, pair := testSupportReaderPolicy(t, world, supportReaderPerson)
		enforce := world.host.agentReaders
		if change == "floor turned on" {
			world.host.agentReaders = nil
		}
		// a tainted run's message asks the person without a floor too
		run := testSupportCleanRun("request")
		run.Tainted, run.TaintReasons = true, []string{"web_tool"}
		result, err := world.send(world.harnessArgs("the issue", run))
		if err != nil || result.Outcome != SupportOutcomeApprovalPending {
			t.Fatalf("%s: expected a request: %+v, %v", change, result, err)
		}
		testSupportFloorAnswer(t, world)
		line, err := world.sources.SupportLine()
		if err != nil {
			t.Fatal(err)
		}
		if change == "disclosure approved anew" {
			disclosure := policy.Disclosure(SupportDisclosureId)
			disclosure.Revision += 1
			if pair.digest, err = supportReaderDigest(pair.readers, line.scope(), disclosure); err != nil {
				t.Fatal(err)
			}
			enforce = func(scope string, version uint32) (supportReaderPair, error) {
				return supportApprovedReaders(policy, scope, version, []supportReaderPair{pair})
			}
		}
		world.host.agentReaders = enforce
		if readers, err := enforce(line.scope(), world.sources.current); err != nil || readers.readers != supportReaderPerson {
			t.Fatalf("%s: the new readers are not approved: %+v, %v", change, readers, err)
		}
		world.pass()
		world.pass()
		item, err := world.client.outboxItem(result.ClientRef)
		if err != nil || item.Hold != SupportHoldNewDraft || len(world.service.snapshot()) != 0 {
			t.Fatalf("%s: the earlier answer still stands: %+v, %v", change, item, err)
		}
	}
}

func TestSupportFloorRefusesUnapprovedPairsAndExpiredConsent(t *testing.T) {
	world := newTestSupportWorld(t)
	policy, pair := testSupportReaderPolicy(t, world, supportReaderPerson)
	line, err := world.sources.SupportLine()
	if err != nil {
		t.Fatal(err)
	}
	scope := line.scope()
	version := world.sources.current
	if pairs := supportReleaseReaderPairs(); len(pairs) != 0 {
		t.Fatal("support reader pairs must stay withheld until review")
	}
	for _, pairs := range [][]supportReaderPair{nil, {pair, pair}, {{readers: 99, digest: pair.digest}}} {
		if _, err := supportApprovedReaders(policy, scope, version, pairs); err == nil {
			t.Fatal("ambiguous or unapproved pair")
		}
	}
	if _, err := supportApprovedReaders(policy, scope, version+1, []supportReaderPair{pair}); err == nil {
		t.Fatal("changed version")
	}
	result, err := world.send(world.harnessArgs("the issue", testSupportCleanRun("retry")))
	if err != nil || result.Outcome != SupportOutcomeApprovalPending {
		t.Fatalf("expected a request: %+v, %v", result, err)
	}
	testSupportFloorAnswer(t, world)
	world.pass()
	world.service.failNext = 1
	world.pass()
	if world.service.failNext != 0 || len(world.service.snapshot()) != 0 {
		t.Fatal("the fake service did not reject the first delivery")
	}
	policy.Disclosure(SupportDisclosureId).Revision += 1
	item, err := world.client.outboxItem(result.ClientRef)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.client.postScope(item); !errors.Is(err, ErrSupportUnavailable) {
		t.Fatalf("revised disclosure permitted retry: %v", err)
	}
}

func TestSupportFloorRefusesIncompleteFieldsAndDuplicateProof(t *testing.T) {
	args := testSupportSendActionArgs()
	legacy, err := NewSupportSendAction(args)
	if err != nil || legacy.Action.GetSupport().GetReaders() != 0 || len(legacy.Action.GetSupport().GetReaderScope()) != 0 {
		t.Fatalf("legacy: %v", err)
	}
	digest := bytes.Repeat([]byte{1}, 32)
	for _, proof := range []struct {
		readers uint32
		scope   []byte
	}{
		{readers: 1}, {scope: digest}, {readers: 3, scope: digest}, {readers: 1, scope: digest[1:]},
		{readers: 2, scope: make([]byte, 32)},
	} {
		args.Support.Readers, args.Support.ReaderScope = proof.readers, proof.scope
		if _, err := NewSupportSendAction(args); !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Fatalf("floor with readers %d and %d bytes: %v", proof.readers, len(proof.scope), err)
		}
	}
	args.Support.Readers, args.Support.ReaderScope = supportReaderPerson, digest
	action, err := NewSupportSendAction(args)
	if err != nil {
		t.Fatal(err)
	}
	for _, prior := range []*StoredCanonicalAction{legacy, action} {
		field := protowire.AppendTag(nil, 8, protowire.VarintType)
		field = protowire.AppendVarint(field, uint64(prior.Action.GetSupport().GetReaders()))
		raw := protowire.AppendTag(bytes.Clone(prior.Bytes), 80, protowire.BytesType)
		raw = protowire.AppendBytes(raw, field)
		if _, err := ParseStoredCanonicalAction(raw); err == nil {
			t.Fatal("an explicit zero or duplicate reader was accepted")
		}
	}
}

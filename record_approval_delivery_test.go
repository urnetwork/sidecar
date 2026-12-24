//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Independent byte fixture. After the domain and bytes 2, 1, 1,
// the preimage is every byte from 1 to 216 in that order.
func TestHarnessReviewBindingFormat(t *testing.T) {
	var fields [216]byte
	for index := range fields {
		fields[index] = byte(index + 1)
	}
	input := deliveryCardIdentity{host: 2, channel: 1, taint: 1, network: Id(fields[:16]), member: Id(fields[16:32]), sidecar: Id(fields[32:48]), client: Id(fields[48:64]),
		generation: 0x4142434445464748, log: Id(fields[72:88]), entry: Id(fields[88:104]), requester: Id(fields[104:120]),
		approval: Id(fields[120:136]), run: Id(fields[136:152]), request: [32]byte(fields[152:184]), payload: [32]byte(fields[184:])}
	const expected = "6673cea6e8c8cc0689b27cd0f3f22cd3994102bb763cb36772eeb4f0b26f2acf"
	if input.binding() != expected {
		t.Fatal("different delivery binding format")
	}
	for _, change := range []func(*deliveryCardIdentity){
		func(d *deliveryCardIdentity) { d.host = 1 }, func(d *deliveryCardIdentity) { d.channel = 2 },
		func(d *deliveryCardIdentity) { d.generation++ }, func(d *deliveryCardIdentity) { d.taint = 0 },
		func(d *deliveryCardIdentity) { d.payload[0]++ }, func(d *deliveryCardIdentity) { d.request[0]++ },
		func(d *deliveryCardIdentity) { d.approval[0]++ }, func(d *deliveryCardIdentity) { d.member[0]++ },
	} {
		altered := input
		change(&altered)
		if altered.binding() == expected {
			t.Fatal("substitution left the binding intact")
		}
	}
}

// One app request in the signed record fixture, including a matching
// action and run. The identity clock is independent from the gate's.
func testDeliveryCard(t *testing.T, world *testApproverWorld, requester Id) Id {
	t.Helper()
	return testDeliveryCardOf(t, world, requester, "")
}

// As testDeliveryCard, with the action's preview, or the fixture's words where empty.
func testDeliveryCardOf(t *testing.T, world *testApproverWorld, requester Id, preview string) Id {
	t.Helper()
	stored, _ := testDeliveryReview(t, newTestApprovalWorld(t))
	review, err := parseDeliveryReviewAction(stored.Action.GetDeviceAction())
	if err != nil {
		t.Fatal(err)
	}
	now := world.sidecar.clock.Now()
	review.CreatedMillis = now.UnixMilli()
	review.ExpiresMillis = now.Add(7 * 24 * time.Hour).UnixMilli()
	if preview != "" {
		review.Preview = preview
	}
	action, err := NewDeliveryReviewAction(review)
	if err != nil {
		t.Fatal(err)
	}
	request := world.put(requester, action, "synthetic delivery")
	message := proto.Clone(request.Request).(*protocol.ApprovalRequest)
	message.RunId = review.RunId.Bytes()
	message.NotAfterMillis = review.ExpiresMillis
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := ParseStoredApprovalRequest(body)
	if err != nil {
		t.Fatal(err)
	}
	world.log.pending[0].Request = fresh
	world.log.pending[0].WriterSidecarId = requester
	return fresh.ApprovalId()
}

// A generic app decision, a duplicate row, a stale binding or a local
// approval shown by another app host cannot substitute for this item.
func TestHarnessReviewAppDecision(t *testing.T) {
	for _, host := range []ApprovalHost{ApprovalHostAppLocal, ApprovalHostAppRemote} {
		world := newTestApproverWorld(t)
		world.approver = world.approver.ForHost(host)
		id := testDeliveryCard(t, world, world.requesterId)
		card := world.item(id)
		if card.ReviewBinding == "" || len(card.Decisions) != 2 {
			t.Fatal("complete app review unavailable")
		}
		decide := func(value string) error {
			return world.approver.Decide(t.Context(), id, &SidecarRequestDecision{Decision: SidecarDecisionApprove, RequestSha256: card.RequestSha256, ReviewBinding: value}, SidecarActConfirmed, nil)
		}
		if !errors.Is(decide(""), ErrSidecarApprovalDecision) {
			t.Fatal("bare decision")
		}
		waiting := world.log.pending[0]
		world.log.pending = append(world.log.pending, waiting)
		if decide(card.ReviewBinding) == nil {
			t.Fatal("duplicate")
		}
		world.log.pending = world.log.pending[:1]
		prior := waiting.EntryId
		waiting.EntryId = NewId()
		if decide(card.ReviewBinding) == nil {
			t.Fatal("changed entry")
		}
		waiting.EntryId = prior
		waiting.Flagged = true
		if decide(card.ReviewBinding) == nil {
			t.Fatal("new taint")
		}
		waiting.Flagged = false
		other := ApprovalHostAppLocal
		if host == ApprovalHostAppLocal {
			other = ApprovalHostAppRemote
		}
		if err := world.approver.ForHost(other).Decide(t.Context(), id, &SidecarRequestDecision{Decision: SidecarDecisionDeny, RequestSha256: card.RequestSha256, ReviewBinding: card.ReviewBinding}, SidecarActConfirmed, nil); err == nil || world.decisionCount() != 0 {
			t.Fatal("cross-host decision")
		}
		if err := decide(card.ReviewBinding); err != nil || world.decisionCount() != 1 {
			t.Fatalf("current card did not reach the ordinary signer: %v", err)
		}
	}
}

// Local presence stays mandatory. On its own word an app over the daemon of this
// computer may only withdraw this computer's request. Where the network takes
// the computer's own unlock (owner decision 1151) the app shows the card, and
// still only the unlock approves it. The original deadline survives all of it.
func TestHarnessReviewAppOwnRequest(t *testing.T) {
	unlocks := newTestUnlockWorld(t)
	world := unlocks.testApproverWorld
	world.approver = world.approver.ForHost(ApprovalHostAppLocal)
	id := testDeliveryCardOf(t, world, world.sidecar.currentIdentity().SidecarId, testReviewMailPreview)
	card := world.item(id)
	if card.ReviewBinding == "" || card.Channel != protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE {
		t.Fatal("no local presence row")
	}
	decision := &SidecarRequestDecision{Decision: SidecarDecisionApprove, RequestSha256: card.RequestSha256, ReviewBinding: card.ReviewBinding}
	if err := world.approver.Decide(t.Context(), id, decision, SidecarActConfirmed, nil); !errors.Is(err, ErrApprovalOwnRequest) {
		t.Fatal("presence bypass")
	}
	remote := world.approver.ForHost(ApprovalHostAppRemote)
	prompts := 0
	// a key in the app's hand changes nothing: this host asks it for no request of its own
	check := func(message []byte) (*bridge.WebAuthnEvidence, error) {
		prompts += 1
		return nil, errors.New("no key here")
	}
	refused := func(name string, binding string, want error) {
		t.Helper()
		for _, check := range []SidecarPresenceCheck{nil, check} {
			decision := &SidecarRequestDecision{Decision: SidecarDecisionApprove, RequestSha256: card.RequestSha256, ReviewBinding: binding}
			if err := remote.Decide(t.Context(), id, decision, SidecarActConfirmed, check); !errors.Is(err, want) || world.decisionCount() != 0 || prompts != 0 {
				t.Fatalf("%s: approved on the app's word: %v, %d decisions, %d prompts", name, err, world.decisionCount(), prompts)
			}
		}
	}

	unlocks.statesErr = errors.New("no policy reads")
	closed := unlocks.listed(remote, id)
	if closed.Channel != protocol.ApprovalChannel_APPROVAL_CHANNEL_UNSPECIFIED || closed.ReviewBinding != "" || closed.Delivery != nil ||
		closed.Review != "" || closed.Code != "" || !slices.Equal(closed.Decisions, []string{SidecarDecisionDeny}) {
		t.Fatalf("without the unlock the app may only withdraw: %+v", closed)
	}
	refused("no unlock", "", ErrApprovalRemoteOwnRequest)
	refused("no unlock, the phone's binding", card.ReviewBinding, ErrApprovalRemoteOwnRequest)

	unlocks.statesErr = nil
	open := unlocks.listed(remote, id)
	if open.Channel != ApprovalChannelUnlock || open.ReviewBinding == "" || open.ReviewBinding == card.ReviewBinding || open.Delivery == nil ||
		open.Review == "" || open.Code == "" || !slices.Equal(open.Decisions, []string{SidecarDecisionApprove, SidecarDecisionDeny}) {
		t.Fatalf("the card that an unlock approves: %+v", open)
	}
	for name, binding := range map[string]string{"no binding": "", "the phone's binding": card.ReviewBinding, "its own binding": open.ReviewBinding} {
		refused(name, binding, ErrApprovalTakesUnlock)
	}
	asked, err := remote.UnlockAsk(t.Context(), id)
	if err != nil || asked.Review != open.Review || asked.Code != open.Code {
		t.Fatalf("the unlock asks for another card: %+v, %v", asked, err)
	}

	if err := remote.Decide(t.Context(), id, &SidecarRequestDecision{Decision: SidecarDecisionDeny, RequestSha256: card.RequestSha256}, SidecarActConfirmed, nil); err != nil ||
		len(world.log.cancels) != 1 || world.decisionCount() != 0 {
		t.Fatalf("a withdrawal: %v, %d cancels, %d decisions", err, len(world.log.cancels), world.decisionCount())
	}

	world.sidecar.clock.(*identityTestClock).advance(7 * 24 * time.Hour)
	if world.item(id).ReviewBinding != "" {
		t.Fatal("expired review")
	}
	if late := unlocks.listed(remote, id); late.ReviewBinding != "" || late.Review != "" || late.Code != "" || slices.Contains(late.Decisions, SidecarDecisionApprove) {
		t.Fatalf("an expired review for the unlock: %+v", late)
	}
	if err := remote.ApproveUnlocked(t.Context(), asked, nil); err == nil || world.decisionCount() != 0 {
		t.Fatalf("an unlock approved an expired review: %v", err)
	}
}

// What an unlock may no longer approve: asked while the card stood, and refused once it doesn't.
func testUnlockWithoutItsCard(t *testing.T, end func(world *testUnlockWorld)) {
	t.Helper()
	world := newTestUnlockWorld(t)
	id := testDeliveryCard(t, world.testApproverWorld, world.hostId)
	asked, err := world.remote.UnlockAsk(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	end(world)
	if again, err := world.remote.UnlockAsk(t.Context(), id); !errors.Is(err, ErrApprovalUnshown) {
		t.Errorf("a prompt for a card that is gone: %+v, %v", again, err)
	}
	if err := world.remote.ApproveUnlocked(t.Context(), asked, nil); err == nil || world.decisionCount() != 0 {
		t.Errorf("signed for a card that is gone: %v, %d decisions", err, world.decisionCount())
	}
	if item := world.listed(world.remote, id); item.ReviewBinding != "" || item.Review != "" || item.Code != "" || slices.Contains(item.Decisions, SidecarDecisionApprove) {
		t.Errorf("listed as %+v", item)
	}
}

// A held delivery's own time ends the unlock too, also one that was asked before.
func TestUnlockTakesNoReviewPastItsDeadline(t *testing.T) {
	testUnlockWithoutItsCard(t, func(world *testUnlockWorld) {
		world.sidecar.clock.(*identityTestClock).advance(7 * 24 * time.Hour)
	})
}

// An entry that another device wrote in this computer's name is no request of this computer's.
func TestUnlockTakesNoReviewAnotherDeviceFiled(t *testing.T) {
	testUnlockWithoutItsCard(t, func(world *testUnlockWorld) {
		world.change(func(waiting *RecordPendingApproval) { waiting.WriterSidecarId = NewId() })
	})
}

// The fields come with the binding alone, from the payload it proves, and only
// where they show the action whole.
func TestHarnessReviewAppCard(t *testing.T) {
	world := newTestApproverWorld(t)
	world.approver = world.approver.ForHost(ApprovalHostAppRemote)
	id := testDeliveryCardOf(t, world, world.requesterId, testReviewMailPreview)
	item := world.item(id)
	now := world.sidecar.clock.Now()
	card := item.Delivery
	if item.ReviewBinding == "" || card == nil || card.Severity != "major" || len(card.Reasons) != 1 || len(card.Actions) != 1 ||
		card.Actions[0].Kind != "mail_send" || card.Result[0] != "Version one" ||
		card.CreatedMillis != now.UnixMilli() || card.ExpiresMillis != now.Add(7*24*time.Hour).UnixMilli() {
		t.Fatalf("card: %+v", card)
	}
	duplicate := world.log.pending[0]
	world.log.pending = append(world.log.pending, duplicate)
	if item := world.item(id); item.ReviewBinding != "" || item.Delivery != nil {
		t.Fatal("a card without its binding")
	}

	words := newTestApproverWorld(t)
	words.approver = words.approver.ForHost(ApprovalHostAppRemote)
	if item := words.item(testDeliveryCard(t, words, words.requesterId)); item.ReviewBinding == "" || item.Delivery != nil || item.Render.Text() == "" {
		t.Fatal("words read as fields")
	}
}

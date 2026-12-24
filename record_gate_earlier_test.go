//go:build !ios_extension

// The gate and an act that may already have been done (approval_earlier_act.go): what counts for the action that may repeat it, what the
// person is told, and that a device which can't show it refuses the request.

package sidecar

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

func testEarlierAct(world *testApprovalWorld) *ApprovalEarlierAct {
	return &ApprovalEarlierAct{SidecarId: world.spend.phone, Began: world.clock.Now().Add(-time.Hour),
		Evidence: protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT, Same: true}
}

// Neither a standing grant, nor the harness's own evidence, nor an approval of the same action given without a word of the earlier act
// lets it go on. A person's answer to a request that names the act does, once.
func TestEarlierActGoesOnlyOnAPersonsAnswer(t *testing.T) {
	world := newTestApprovalWorld(t)
	stored := world.mailAction("ada@example.test")
	// approved before the act, and never spent
	plain := world.approved(stored)
	world.grants.covers = true
	asked := 0
	world.harness = approvalHarnessFunc(func(ctx context.Context, action *SidecarAction, request *StoredApprovalRequest) ([]byte, error) {
		asked += 1
		return world.decision(request, world.spend.laptop, protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS,
			protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE, 1), nil
	})
	action := world.action(stored)
	action.earlier = testEarlierAct(world)
	request := world.pendingRequest(world.gate.Authorize(t.Context(), action, nil))
	if request.ApprovalId() == plain.ApprovalId() || asked != 0 {
		t.Fatalf("the approval given before the act is offered again (%t), the harness is asked %d times", request.ApprovalId() == plain.ApprovalId(), asked)
	}
	if got := approvalEarlierActOf(request.Request); request.Request.GetVersion() != approvalRequestVersion4 || got == nil ||
		got.SidecarId != world.spend.phone || got.Began.UnixMilli() != action.earlier.Began.UnixMilli() || !got.Same {
		t.Fatalf("version %d tells the person %+v", request.Request.GetVersion(), got)
	}
	// asked again, it is the same request
	if again := world.pendingRequest(world.gate.Authorize(t.Context(), action, nil)); again.ApprovalId() != request.ApprovalId() {
		t.Fatal("a second request for the same act")
	}
	harnessDecision := world.decision(request, world.spend.laptop, protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS,
		protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE, 1)
	if _, err := world.inbox.Receive(t.Context(), harnessDecision); !errors.Is(err, ErrApprovalRefused) {
		t.Fatalf("the harness's evidence is kept: %v", err)
	}
	if runs, _ := world.effect.counts(); runs != 0 {
		t.Fatalf("%d effects before the person decided", runs)
	}
	world.log.putDecision(request.ApprovalId(), world.approve(request))
	if err := world.inbox.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		// a second presentation answers with the first one's outcome
		if err := world.gate.Authorize(t.Context(), action, nil); err != nil || action.Outcome == nil || action.Outcome.State != ApprovalOutcomeDone {
			t.Fatalf("the person approved: %v, %+v", err, action.Outcome)
		}
	}
	if _, effects := world.effect.counts(); effects != 1 {
		t.Fatalf("%d effects, want 1", effects)
	}
	if world.status(plain.ApprovalId()) != ApprovalStatusApproved {
		t.Fatalf("the earlier approval is %s", world.status(plain.ApprovalId()))
	}
}

// A signed decision that is handed over with the action counts by the same rule, and a refusal counts whatever it was asked for.
func TestEarlierActTakesNoOtherDecision(t *testing.T) {
	world := newTestApprovalWorld(t)
	stored := world.mailAction("ada@example.test")
	plain := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(stored), nil))
	action := world.action(stored)
	action.earlier = testEarlierAct(world)
	if err := world.gate.Authorize(t.Context(), action, testGateSigned(t, world.approve(plain))); !errors.Is(err, ErrApprovalRefused) {
		t.Fatalf("an approval that names no earlier act was spent: %v", err)
	}
	refused := world.mailAction("bob@example.test")
	request := world.pendingRequest(world.gate.Authorize(t.Context(), world.action(refused), nil))
	world.log.putDecision(request.ApprovalId(), world.decision(request, world.spend.phone, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE,
		protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY, 0))
	if err := world.inbox.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	action = world.action(refused)
	action.earlier = testEarlierAct(world)
	if err := world.gate.Authorize(t.Context(), action, nil); !errors.Is(err, ErrApprovalDenied) {
		t.Fatalf("what the person refused is asked for again: %v", err)
	}
	if runs, _ := world.effect.counts(); runs != 0 {
		t.Fatalf("%d effects", runs)
	}
}

// A template stands for many acts: the person is told of the earlier one, and never that it is the same.
func TestEarlierActOnATemplate(t *testing.T) {
	world := newTestApprovalWorld(t)
	template := world.sendTemplate("ada@example.test", "bob@example.test")
	action := world.askingTemplate(world.mailTo("first", "ada@example.test"), template.Bytes, 2)
	action.earlier = testEarlierAct(world)
	request := world.pendingRequest(world.gate.Authorize(t.Context(), action, nil))
	if earlier := approvalEarlierActOf(request.Request); earlier == nil || earlier.Same || request.Request.GetUses() != 2 {
		t.Fatalf("the template's request tells %+v for %d uses", earlier, request.Request.GetUses())
	}
	world.approveUses(request, 2)
	if err := world.gate.Authorize(t.Context(), action, nil); err != nil {
		t.Fatal(err)
	}
	// the person knew of the earlier act for both uses
	second := world.askingTemplate(world.mailTo("second", "bob@example.test"), template.Bytes, 2)
	if err := world.gate.Authorize(t.Context(), second, nil); err != nil {
		t.Fatal(err)
	}
	if _, effects := world.effect.counts(); effects != 2 {
		t.Fatalf("%d effects, want 2", effects)
	}
}

// The render says it, a device of an earlier version refuses the whole request, and a request whose field doesn't fit its version isn't
// read.
func TestEarlierActRequestIsShownOrRefused(t *testing.T) {
	world := newTestApprovalWorld(t)
	action := world.action(world.mailAction("ada@example.test"))
	action.earlier = testEarlierAct(world)
	request := world.pendingRequest(world.gate.Authorize(t.Context(), action, nil))
	render := RenderApprovalRequestDetail(request, nil)
	if render.Earlier == nil || !render.Earlier.Same || !strings.Contains(render.Text(), "it may already have been done") ||
		!strings.Contains(render.Text(), "this same act") {
		t.Fatalf("the render doesn't say it:\n%s", render.Text())
	}
	known := func(version uint32) bool { return version < approvalRequestVersion4 }
	if _, err := parseApprovalVersions(request.Bytes, CanonicalActionVersionKnown, known); !errors.Is(err, ErrApprovalVersionUnknown) {
		t.Fatalf("an earlier version reads the request: %v", err)
	}
	noResult := uint32(protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT)
	away := uint32(protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DEVICE_AWAY)
	device := world.spend.phone.Bytes()
	for _, c := range []struct {
		name    string
		version uint32
		earlier *protocol.ApprovalEarlierAct
		isRead  bool
	}{
		{name: "whole", version: 4, earlier: &protocol.ApprovalEarlierAct{SidecarId: device, BeganMillis: 1, Evidence: noResult}, isRead: true},
		{name: "a device that was away", version: 4, earlier: &protocol.ApprovalEarlierAct{SidecarId: device, Evidence: away}, isRead: true},
		{name: "version 4 without it", version: 4},
		{name: "version 2 with it", version: 2, earlier: &protocol.ApprovalEarlierAct{SidecarId: device, BeganMillis: 1, Evidence: noResult}},
		{name: "version 2 without it", version: 2, isRead: true},
		{name: "no device", version: 4, earlier: &protocol.ApprovalEarlierAct{BeganMillis: 1, Evidence: noResult}},
		{name: "no time", version: 4, earlier: &protocol.ApprovalEarlierAct{SidecarId: device, Evidence: noResult}},
		{name: "no evidence", version: 4, earlier: &protocol.ApprovalEarlierAct{SidecarId: device, BeganMillis: 1}},
		{name: "evidence of a later version", version: 4, earlier: &protocol.ApprovalEarlierAct{SidecarId: device, BeganMillis: 1, Evidence: 5}},
		{name: "away, and the same act", version: 4, earlier: &protocol.ApprovalEarlierAct{SidecarId: device, Evidence: away, Same: true}},
	} {
		func() {
			t.Log(c.name)
			changed := proto.CloneOf(request.Request)
			changed.Version, changed.Earlier = c.version, c.earlier
			encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(changed)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParseStoredApprovalRequest(encoded); (err == nil) != c.isRead {
				t.Fatalf("read %t, want %t: %v", err == nil, c.isRead, err)
			}
		}()
	}
}

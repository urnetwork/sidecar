// ur approve --events (DESIGN-COMPUTE §15.1, §23.9; MAILCAL-M13-06): a calendar write's events approved by number, counted
// from 1 as the terminal prints them, the selection reaching the daemon's decide as the person gave it; every event approved where none is named; and the
// flag refused for another kind, on a deny, naming no event or one past the batch's, before the person is asked.
// Synthetic values only.

package cli

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A daemon target that keeps each request decision whole, its selection among it.
type testUrEventsTarget struct {
	testUrRequestsTarget
	decided []*sidecar.SidecarRequestDecision
}

// Keeps the decision whole.
func (self *testUrEventsTarget) decideRequest(ctx context.Context, network string, approvalId sidecar.Id, decision *sidecar.SidecarRequestDecision) error {
	self.decided = append(self.decided, decision)
	return nil
}

// A calendar write of eventCount additions as an approver's device lists it, with its cards.
func testUrCalendarRequestItem(t *testing.T, eventCount int) *sidecar.SidecarRequestItem {
	t.Helper()
	events := []*protocol.CalendarEventAction{}
	for i := range eventCount {
		events = append(events, &protocol.CalendarEventAction{
			Operation: 1, Uid: strings.Repeat("b", 31) + string(rune('0'+i)) + "@ur.io", Title: "Event",
			Start: "2026-12-04T09:00:00Z", End: "2026-12-04T10:00:00Z",
		})
	}
	action, err := sidecar.NewCanonicalAction(&protocol.CanonicalAction{
		Kind: uint32(sidecar.SidecarActionCalendarWrite), Version: 5, CalendarLabel: "personal",
		CalendarHost: "caldav.calendar.example", CalendarEvents: events, CalendarLink: sidecar.NewId().Bytes(),
		CalendarTarget: bytes.Repeat([]byte{0x58}, 32), CalendarName: "Personal",
		Auto: &protocol.AutoFields{Basis: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	approvalId := sidecar.NewId()
	actionId := action.ActionId(approvalId)
	payloadSha256 := action.PayloadSha256()
	stored, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.ApprovalRequest{
		ApprovalId: approvalId.Bytes(), ActionId: actionId[:], CanonicalAction: action.Bytes, PayloadSha256: payloadSha256[:],
		Risk: uint32(sidecar.SidecarRiskNormal), RequesterSidecarId: sidecar.NewId().Bytes(),
		Approvers: [][]byte{sidecar.NewId().Bytes()}, NotAfterMillis: time.Now().Add(time.Hour).UnixMilli(), Version: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	request, err := sidecar.ParseStoredApprovalRequest(stored)
	if err != nil {
		t.Fatal(err)
	}
	return &sidecar.SidecarRequestItem{
		ApprovalId: approvalId,
		EntryId:    sidecar.NewId(),
		Render:     sidecar.RenderApprovalRequest(request),
		Calendar:   sidecar.NewCalendarActionCards(request.Action),
		Decisions:  []string{sidecar.SidecarDecisionApprove, sidecar.SidecarDecisionDeny},
	}
}

// --events=3,1 approves the first and third events alone, which the decision names by index, 0 and 2; no --events approves
// every event; the flag on a dns request, on a deny, naming no event, event 0 or one past the batch's, is refused before
// the person is asked.
func TestUrApproveEventsFlag(t *testing.T) {
	calendar := testUrCalendarRequestItem(t, 3)
	dns := testUrDnsRequestItem(t, "")
	target := &testUrEventsTarget{testUrRequestsTarget: testUrRequestsTarget{requests: []*sidecar.SidecarRequestItem{calendar, dns}}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	approve := func(args ...string) (int, *testTty) {
		tty := &testTty{lines: []string{"yes"}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		return cli.main(context.Background(), append([]string{"ur", "approve"}, args...)), tty
	}

	code, tty := approve(calendar.ApprovalId.String(), "--events=3,1")
	if code != urExitOk || len(target.decided) != 1 || !slices.Equal(target.decided[0].Selected, []uint32{0, 2}) ||
		target.decided[0].Decision != sidecar.SidecarDecisionApprove {
		t.Fatalf("--events=3,1: exit %d, %+v, %s", code, target.decided, stderr.String())
	}
	if !strings.Contains(tty.written.String(), "writes events 1, 3 alone") {
		t.Errorf("the terminal showed:\n%s", tty.written.String())
	}
	code, tty = approve(calendar.ApprovalId.String())
	if code != urExitOk || len(target.decided) != 2 || target.decided[1].Selected != nil ||
		!strings.Contains(tty.written.String(), "every one of the 3 events") {
		t.Fatalf("no --events: exit %d, %+v", code, target.decided)
	}

	for name, args := range map[string][]string{
		"another kind":   {dns.ApprovalId.String(), "--events=1"},
		"a deny":         {calendar.ApprovalId.String(), "--deny", "--events=1"},
		"no event":       {calendar.ApprovalId.String(), "--events=,"},
		"past the batch": {calendar.ApprovalId.String(), "--events=4"},
		"not a number":   {calendar.ApprovalId.String(), "--events=one"},
	} {
		code, tty := approve(args...)
		if code == urExitOk || len(target.decided) != 2 {
			t.Errorf("%s: exit %d, %d decisions", name, code, len(target.decided))
		}
		if tty.written.Len() != 0 {
			t.Errorf("%s: the person was asked:\n%s", name, tty.written.String())
		}
	}

	// the last event is one the flag takes, and 0 names none: it says how events are numbered
	code, _ = approve(calendar.ApprovalId.String(), "--events=3")
	if code != urExitOk || len(target.decided) != 3 || !slices.Equal(target.decided[2].Selected, []uint32{2}) {
		t.Fatalf("--events=3: exit %d, %+v, %s", code, target.decided, stderr.String())
	}
	stderr.Reset()
	code, tty = approve(calendar.ApprovalId.String(), "--events=1,0")
	if code == urExitOk || len(target.decided) != 3 || tty.written.Len() != 0 ||
		!strings.Contains(stderr.String(), "Events are numbered from 1.") {
		t.Errorf("--events=1,0: exit %d, %d decisions, %s", code, len(target.decided), stderr.String())
	}
}

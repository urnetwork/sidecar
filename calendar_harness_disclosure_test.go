//go:build !ios_extension && !sidecar_http

// The Harness's calendar tools hold a link reached through a connection to its service's disclosure as the
// connection's own tools do (calendar_tools.go's calendarHarnessDisclosed; DESIGN-COMPUTE §25.12, §25.13's On each
// device row): acknowledged, the call goes on unasked; unacknowledged, the attached person is asked and their
// acknowledgment must have landed, "Not now" failing the call; with no one to ask, the previous version's grace alone
// lets it go on; a Sidecar with no check refuses. Synthetic values only.

package sidecar

import (
	"context"
	"errors"
	"testing"
)

// A disclosure check whose verdicts come in turn, the last one repeated.
type testCalendarDisclosures struct {
	verdicts []*ComputeDisclosureVerdict
	checked  int
	err      error
}

func (self *testCalendarDisclosures) Check(ctx context.Context, id string) (*ComputeDisclosureVerdict, error) {
	if self.err != nil {
		return nil, self.err
	}
	verdict := self.verdicts[min(self.checked, len(self.verdicts)-1)]
	self.checked += 1
	copied := *verdict
	copied.Id = id
	return &copied, nil
}

func TestCalendarHarnessDisclosureAsksThePerson(t *testing.T) {
	ctx := context.Background()
	id := "connect:google"
	acknowledged := &ComputeDisclosureVerdict{Version: 2, Asks: true, Scope: ComputeDisclosureScopePerson, Acknowledged: 2, Covered: true}
	unacknowledged := &ComputeDisclosureVerdict{Version: 2, Asks: true, Scope: ComputeDisclosureScopePerson, Askable: true}
	inGrace := &ComputeDisclosureVerdict{Version: 2, Asks: true, Scope: ComputeDisclosureScopePerson, Acknowledged: 1, Covered: true, InGrace: true}
	asked := []*HarnessUiRequest{}
	answer := func(err error) func(ctx context.Context, request *HarnessUiRequest) (*HarnessUiResponse, error) {
		return func(ctx context.Context, request *HarnessUiRequest) (*HarnessUiResponse, error) {
			asked = append(asked, request)
			if err != nil {
				return nil, err
			}
			return &HarnessUiResponse{}, nil
		}
	}
	checkOf := func(check *testCalendarDisclosures) func() (calendarDisclosureChecker, error) {
		return func() (calendarDisclosureChecker, error) { return check, nil }
	}

	// acknowledged at the current version: nobody is asked
	if err := calendarHarnessDisclosed(ctx, checkOf(&testCalendarDisclosures{verdicts: []*ComputeDisclosureVerdict{acknowledged}}), id, answer(nil)); err != nil || len(asked) != 0 {
		t.Fatalf("acknowledged: %v, asked %d", err, len(asked))
	}

	// unacknowledged: the attached person is asked once, and the call goes on only once their acknowledgment landed
	landed := &testCalendarDisclosures{verdicts: []*ComputeDisclosureVerdict{unacknowledged, acknowledged}}
	if err := calendarHarnessDisclosed(ctx, checkOf(landed), id, answer(nil)); err != nil || len(asked) != 1 ||
		asked[0].Method != HarnessUiDisclosure || asked[0].DisclosureId != id || asked[0].DisclosureVersion != 2 {
		t.Fatalf("asked and acknowledged: %v, %+v", err, asked)
	}
	notLanded := &testCalendarDisclosures{verdicts: []*ComputeDisclosureVerdict{unacknowledged}}
	if err := calendarHarnessDisclosed(ctx, checkOf(notLanded), id, answer(nil)); !errors.Is(err, ErrDisclosureRequired) || len(asked) != 2 {
		t.Fatalf("answered with no acknowledgment landed: %v", err)
	}

	// "Not now" fails the call, even under the previous version's grace
	declined := &InferError{Reason: InferDisclosureReasonDeclined}
	if err := calendarHarnessDisclosed(ctx, checkOf(&testCalendarDisclosures{verdicts: []*ComputeDisclosureVerdict{inGrace}}), id, answer(declined)); !errors.Is(err, ErrDisclosureRequired) || len(asked) != 3 {
		t.Fatalf("declined in grace: %v", err)
	}

	// no one to ask: the grace lets the call go on, and with none it is refused
	unattached := answer(ErrHarnessUiUnattached)
	if err := calendarHarnessDisclosed(ctx, checkOf(&testCalendarDisclosures{verdicts: []*ComputeDisclosureVerdict{inGrace}}), id, unattached); err != nil {
		t.Fatalf("unattached in grace: %v", err)
	}
	if err := calendarHarnessDisclosed(ctx, checkOf(&testCalendarDisclosures{verdicts: []*ComputeDisclosureVerdict{unacknowledged}}), id, nil); !errors.Is(err, ErrDisclosureRequired) {
		t.Fatalf("no one to ask: %v", err)
	}

	// a check that cannot read, or none at all, refuses
	unread := &testCalendarDisclosures{err: errors.New("synthetic read failure")}
	if err := calendarHarnessDisclosed(ctx, checkOf(unread), id, answer(nil)); !errors.Is(err, ErrDisclosureRequired) {
		t.Fatalf("an unread check: %v", err)
	}
	none := func() (calendarDisclosureChecker, error) { return nil, ErrComputeComponentUnavailable }
	if err := calendarHarnessDisclosed(ctx, none, id, answer(nil)); err == nil {
		t.Fatal("no check let the call go on")
	}
}

// Exercise recovery holds at the handoff between polling, billing and acknowledgement.
package computeservice

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Pause after the poll returns but before the first ticket can be settled.
type recoverySearchSigner struct {
	SearchSignerClient
	polls int
	held  bool
}

// Insert a hold during the first poll and keep counting subsequent attempts.
func (self *recoverySearchSigner) Reports(ctx context.Context) (*protocol.SearchSignerReports, error) {
	self.polls += 1
	if self.polls == 1 {
		self.held = true
	}
	return self.SearchSignerClient.Reports(ctx)
}

// No lease while held, no settlement when the hold arrives during the poll, and no acknowledgment
// under a hold after settlement. The original report is enough to resume without billing twice.
func TestSearchReportsWaitForRecovery(t *testing.T) {
	fixture := newComputeSearchFixture(t, nil)
	ticket := fixture.admitTicket(t, testSearchRequestId("recovery"), 1)
	fixture.signer.report(ticket, protocol.SearchSignerReportKind_SEARCH_SIGNER_REPORT_KIND_SETTLED, fixture.minuteS(), nil, nil)
	admission := fixture.admission()
	signer := &recoverySearchSigner{SearchSignerClient: fixture.signer}
	admission.signer = signer
	checkHeld := func(charges int) {
		t.Helper()
		if _, err := admission.Reports().Pull(t.Context()); !errors.Is(err, errComputeSearchRecovery) {
			t.Fatalf("a held poll returned %v", err)
		}
		if len(fixture.ledger.chargeList()) != charges || len(fixture.signer.answerList()) != 0 {
			t.Fatalf("a held poll changed the expected %d charges or acknowledged a report", charges)
		}
	}
	// This fixture drives each poll synchronously with no background poller.
	before := fixture.admissionsRedis.Dump()
	admission.engine.deps.SearchRecoveryHeld = nil
	checkHeld(0)
	signer.held = true
	admission.engine.deps.SearchRecoveryHeld = func(context.Context) bool { return signer.held }
	checkHeld(0)
	if signer.polls != 0 || !reflect.DeepEqual(before, fixture.admissionsRedis.Dump()) {
		t.Fatal("held admission polled the signer or wrote a lease")
	}
	signer.held = false
	checkHeld(0)
	if signer.polls != 1 {
		t.Fatalf("wanted one poll before the hold, got %d", signer.polls)
	}
	admission.engine.deps.SearchRecoveryHeld = func(context.Context) bool {
		return len(fixture.ledger.chargeList()) != 0
	}
	checkHeld(1)
	checkHeld(1)
	admission.engine.deps.SearchRecoveryHeld = func(context.Context) bool { return false }
	if resumed := fixture.pull(t); resumed.AnsweredCount != 1 || len(fixture.ledger.chargeList()) != 1 {
		t.Fatalf("resumption did not reuse the charged ticket: %+v", resumed)
	}
	if again := fixture.pull(t); again.ReportCount != 0 || len(fixture.ledger.chargeList()) != 1 {
		t.Fatalf("a completed report ran again: %+v", again)
	}
}

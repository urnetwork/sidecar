package searchsigner_test

// R2-09's acceptance (SRCH-M13-09; DESIGN-COMPUTE §21.5's Finality and attribution, §21.8's Reconciliation, D-SRCH-13)
// on the real signer and computetest.FakeBase: synthetic settlements finalized around UTC midnight while the broker's
// ticket map, then the signer's, loses a ticket, the passes and pulls replayed; computeservice's reconciliation then
// balances each day and the month. It lives here, not beside computeservice's own tests, since only searchsigner's
// tests reach the signer's in-memory MG-S1 (pgx stays out of this module); the broker's side is a stand-in that answers
// each report as ComputeSearchAdmission.AnswerReport does (charged for a ticket it holds, released for a lapse, unknown
// for a ticket it lost) and books each charge at the authorization's minute, since BAL's search path, which the real
// broker settles through, has not landed (BAL-M13-02).

import (
	"bytes"
	"encoding/hex"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/computeservice"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/searchsigner"
)

// The broker's side: its ticket map, network by ticket, and the charges it booked.
type testReconcileBroker struct {
	tickets map[string]string
	charges []*testReconcileCharge
	answers map[string]protocol.SearchReportAnswer
}

// One kind-6 charge: its network, its minute and its cost and amount in nano-USD.
type testReconcileCharge struct {
	network       string
	minute        time.Time
	costNanoUsd   int64
	amountNanoUsd int64
}

// Answers a report as the broker does, keeping its answer by ticket so a report sent twice books one charge.
func (self *testReconcileBroker) answer(report *protocol.SearchSignerReport) protocol.SearchReportAnswer {
	key := hex.EncodeToString(report.GetTicket())
	if given, ok := self.answers[key]; ok {
		return given
	}
	answer := protocol.SearchReportAnswer_SEARCH_REPORT_ANSWER_UNKNOWN
	if network, ok := self.tickets[key]; ok {
		switch report.GetKind() {
		case protocol.SearchSignerReportKind_SEARCH_SIGNER_REPORT_KIND_LAPSED:
			answer = protocol.SearchReportAnswer_SEARCH_REPORT_ANSWER_RELEASED
		default:
			answer = protocol.SearchReportAnswer_SEARCH_REPORT_ANSWER_CHARGED
			self.charges = append(self.charges, &testReconcileCharge{
				network:       network,
				minute:        time.Unix(report.GetMinuteS(), 0).UTC(),
				costNanoUsd:   10_000 * 1_000,
				amountNanoUsd: 12_000 * 1_000,
			})
		}
		delete(self.tickets, key)
	}
	self.answers[key] = answer
	return answer
}

// The day's charges, by their minute.
func (self *testReconcileBroker) chargeDay(dayStart time.Time) *computeservice.ComputeSearchChargeDay {
	day := &computeservice.ComputeSearchChargeDay{}
	for _, charge := range self.charges {
		if !charge.minute.Before(dayStart) && charge.minute.Before(dayStart.Add(24*time.Hour)) {
			day.Count += 1
			day.CostNanoUsd += charge.costNanoUsd
			day.AmountNanoUsd += charge.amountNanoUsd
		}
	}
	return day
}

func TestSearchReconcileMapsLost(t *testing.T) {
	world := newTestSettleWorld(t, time.Date(2026, 11, 29, 23, 58, 10, 0, time.UTC))
	broker := &testReconcileBroker{tickets: map[string]string{}, answers: map[string]protocol.SearchReportAnswer{}}
	payTo := searchsigner.DrawAddress("payee")
	authorize := func(label string, network string) *protocol.ComputeSearchAuthorization {
		authorization, ticket := world.authorize(label, payTo)
		broker.tickets[hex.EncodeToString(ticket)] = network
		return authorization
	}
	// day one: two authorizations at 23:58, settled at once by the facilitator
	early := authorize("early", "network-a")
	brokerLost := authorize("broker lost", "network-a")
	world.clock.Advance(5 * time.Second)
	world.submit(world.facilitator.Address(), early)
	world.submit(world.facilitator.Address(), brokerLost)
	// two at 23:59, one settled after midnight and one never submitted; one at 00:00, day two's
	world.clock.Advance(55 * time.Second)
	signerLost := authorize("signer lost", "network-b")
	authorize("lapsing", "network-b")
	world.clock.Advance(time.Minute)
	afterMidnight := authorize("after midnight", "network-a")
	world.clock.Advance(5 * time.Second)
	world.submit(world.facilitator.Address(), signerLost)
	world.submit(world.facilitator.Address(), afterMidnight)
	world.finalizeAndSettle()
	// the broker's map loses one ticket, then the signer's loses another
	delete(broker.tickets, hex.EncodeToString(searchsigner.DrawTicket("broker lost")))
	world.world.Redis().LoseKeys("{ssg}n:" + hex.EncodeToString(searchsigner.DrawNonce("signer lost")))
	// the passes replayed, the pulls repeated
	for i := 0; i < 3; i++ {
		world.finalizeAndSettle()
		world.pull(broker.answer)
	}
	// past the lapsing one's window: it lapses, reported and released
	world.clock.Advance(3 * time.Minute)
	world.base.Mine(1)
	world.finalizeAndSettle()
	for _, report := range world.pull(broker.answer) {
		if report.GetKind() != protocol.SearchSignerReportKind_SEARCH_SIGNER_REPORT_KIND_LAPSED || len(report.GetPayee()) != 0 {
			t.Fatalf("after the window the pull reported %v", report)
		}
	}
	if again := world.pull(broker.answer); len(again) != 0 {
		t.Fatalf("a pull after every answer reported %v", again)
	}

	dayOne := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	dayTwo := dayOne.AddDate(0, 0, 1)
	settings := computeservice.DefaultComputeSearchSettings()
	results := []*computeservice.ComputeSearchReconcileResult{}
	for _, day := range []time.Time{dayOne, dayTwo} {
		signerDay, err := world.world.Signer().Day(world.ctx, &protocol.SearchSignerDayRequest{DayS: day.Unix()})
		if err != nil {
			t.Fatal(err)
		}
		result := computeservice.ComputeSearchReconcile(settings, day, signerDay, broker.chargeDay(day))
		if !result.Balanced {
			t.Fatalf("the day %s does not balance: %+v, the signer's %v", day.Format(time.DateOnly), result, signerDay)
		}
		results = append(results, result)
	}
	// each settled authorization counted once, into its minute's day; only attributed ones charged
	one, two := results[0].Signer, results[1].Signer
	if one.GetIssuedCount() != 4 || one.GetSettledCount() != 3 || one.GetAttributedCount() != 1 || one.GetUnattributedCount() != 2 {
		t.Fatalf("day one is %v", one)
	}
	if two.GetIssuedCount() != 1 || two.GetSettledCount() != 1 || two.GetAttributedCount() != 1 || two.GetUnattributedCount() != 0 {
		t.Fatalf("day two is %v", two)
	}
	if results[0].Charges.Count != 1 || results[1].Charges.Count != 1 || len(broker.charges) != 2 {
		t.Fatalf("charged %d and %d (%d in all)", results[0].Charges.Count, results[1].Charges.Count, len(broker.charges))
	}
	if results[0].ExpenseNanoUsd != 2*10_000*1_000 {
		t.Fatalf("day one's unattributed expense is %d", results[0].ExpenseNanoUsd)
	}
	month := computeservice.ComputeSearchReconcileMonth(results)
	// Base's settlements equal the charges' cost plus the unattributed expense
	if !month.Balanced || month.SettledNanoUsd != month.ChargeCostNanoUsd+month.ExpenseNanoUsd || month.SettledNanoUsd != 4*10_000*1_000 {
		t.Fatalf("the month is %+v", month)
	}
	// no payee reached the broker but in an out-of-band report, of which there are none here
	for _, charge := range broker.charges {
		if bytes.Contains([]byte(charge.network), payTo[:]) {
			t.Fatal("a charge holds a payee")
		}
	}
}

// The signer's reports, the broker's answers and a day's totals (DESIGN-COMPUTE §21.5's Billing, Finality and
// attribution and No shared key, §21.8's Reconciliation, D-SRCH-13, compute-10; compute-plan-signer-report-path,
// QD-1377; SRCH-M13-04): the broker pulls, since only it reaches the signer.
//
//	Reports  POST /v1/reports: the final authorizations the broker has not answered, oldest first, at most
//	         ReportBatchMaxCount, each by its ticket: settled with its authorization minute, lapsed, or out_of_band
//	         with its payee and transaction for the sanctions record. An authorization whose ticket the signer's own
//	         Redis lost cannot be reported: a settled one is counted at once as settled and unattributed, charged to
//	         no network, an out-of-band one paging since no record can name its network, and a lapsed one is closed
//	Answer   POST /v1/reports/answers: the broker's answer to each by ticket counts the authorization into
//	         search_signer_day by its minute, never its block's time: charged as settled and attributed, unknown as
//	         settled and unattributed, released for a lapse; then the ticket's map is dropped. An answer its outcome
//	         does not allow (a release of a settlement, a charge of a lapse) counts as the chain shows, the settlement
//	         unattributed and the lapse nothing, and pages, the reconciliation then finding the charge's gap
//	Day      POST /v1/day: a UTC day's totals, issued, settled, attributed and unattributed counts and values, with no
//	         network, for the broker's reconciliation (SRCH-M13-09)
//
// A report sent twice gets the broker's one answer, and an answer given twice counts once: the row's answer is
// written once, in the same transaction as its day's counts.

package searchsigner

import (
	"context"

	"github.com/urnetwork/sidecar/protocol"
)

// The answers urnetwork_compute_signer_answers_total counts.
const (
	searchSignerAnswerWordAttributed   = "attributed"
	searchSignerAnswerWordUnattributed = "unattributed"
	searchSignerAnswerWordReleased     = "released"
	searchSignerAnswerWordLost         = "lost"
)

// The word an answer counts under.
func (self searchSignerAnswer) word() string {
	switch self {
	case searchSignerAnswerAttributed:
		return searchSignerAnswerWordAttributed
	case searchSignerAnswerUnattributed:
		return searchSignerAnswerWordUnattributed
	case searchSignerAnswerReleased:
		return searchSignerAnswerWordReleased
	}
	return "none"
}

// Whether an outcome is a settlement, through the facilitator or around it.
func (self searchSignerOutcome) settled() bool {
	return self == searchSignerOutcomeSettled || self == searchSignerOutcomeOutOfBand
}

// The report's kind for an outcome.
func (self searchSignerOutcome) reportKind() protocol.SearchSignerReportKind {
	switch self {
	case searchSignerOutcomeSettled:
		return protocol.SearchSignerReportKind_SEARCH_SIGNER_REPORT_KIND_SETTLED
	case searchSignerOutcomeLapsed:
		return protocol.SearchSignerReportKind_SEARCH_SIGNER_REPORT_KIND_LAPSED
	case searchSignerOutcomeOutOfBand:
		return protocol.SearchSignerReportKind_SEARCH_SIGNER_REPORT_KIND_OUT_OF_BAND
	}
	return protocol.SearchSignerReportKind_SEARCH_SIGNER_REPORT_KIND_UNSPECIFIED
}

// The answer an authorization whose ticket was lost takes: a settlement unattributed, a lapse closed.
func searchSignerLostAnswer(outcome searchSignerOutcome) searchSignerAnswer {
	if outcome.settled() {
		return searchSignerAnswerUnattributed
	}
	return searchSignerAnswerReleased
}

// The final authorizations not yet answered (see the file header).
func (self *SearchSigner) Reports(ctx context.Context) (*protocol.SearchSignerReports, error) {
	rows, err := self.store.unanswered(ctx, self.settings.ReportBatchMaxCount)
	if err != nil {
		return nil, err
	}
	reports := &protocol.SearchSignerReports{}
	for _, row := range rows {
		record, err := self.tickets.byNonce(ctx, row.nonce)
		if err != nil {
			return nil, err
		}
		if record == nil {
			answered, err := self.store.answer(ctx, row.nonce, searchSignerLostAnswer)
			if err != nil {
				return nil, err
			}
			if answered.applied {
				self.answers.Add(1, searchSignerAnswerWordLost)
				if answered.outcome == searchSignerOutcomeOutOfBand {
					self.alarm(SearchSignerAlarmOutOfBandUnknown, "an out-of-band settlement's ticket was lost: no sanctions record can name its network")
				}
			}
			continue
		}
		report := &protocol.SearchSignerReport{
			Ticket:  record.ticket,
			Kind:    row.outcome.reportKind(),
			MinuteS: record.minuteS,
		}
		if row.outcome == searchSignerOutcomeOutOfBand {
			report.Payee = record.payee[:]
			transaction, err := self.tickets.transactionOf(ctx, row.nonce)
			if err != nil {
				return nil, err
			}
			report.Transaction = transaction
		}
		reports.Reports = append(reports.Reports, report)
	}
	return reports, nil
}

// The broker's answers to reports (see the file header). ErrSearchSignerRequest for more answers than a call takes; an
// answer whose ticket the map no longer holds, or of another size, is passed over, its authorization reported again
// or counted lost at the next pull.
func (self *SearchSigner) Answer(ctx context.Context, answers *protocol.SearchSignerAnswers) error {
	if self.settings.AnswerBatchMaxCount < len(answers.GetAnswers()) {
		return ErrSearchSignerRequest
	}
	for _, answer := range answers.GetAnswers() {
		ticket := answer.GetTicket()
		if len(ticket) != self.settings.TicketByteCount {
			continue
		}
		nonce, err := self.tickets.nonceOf(ctx, ticket)
		if err != nil {
			return err
		}
		if nonce == nil {
			continue
		}
		record, err := self.tickets.byNonce(ctx, nonce)
		if err != nil {
			return err
		}
		brokerAnswer := answer.GetAnswer()
		choose := func(outcome searchSignerOutcome) searchSignerAnswer {
			switch {
			case outcome.settled() && brokerAnswer == protocol.SearchReportAnswer_SEARCH_REPORT_ANSWER_CHARGED:
				return searchSignerAnswerAttributed
			case outcome.settled():
				return searchSignerAnswerUnattributed
			default:
				return searchSignerAnswerReleased
			}
		}
		barrierKey := searchSignerBarrierKey(nonce)
		testHookBarrier(BarrierSearchSignerAnswerBefore, barrierKey)
		answered, err := self.store.answer(ctx, nonce, choose)
		testHookBarrier(BarrierSearchSignerAnswerAfter, barrierKey)
		if err != nil {
			return err
		}
		if answered.applied {
			self.answers.Add(1, answered.answer.word())
			expected := protocol.SearchReportAnswer_SEARCH_REPORT_ANSWER_RELEASED
			if answered.outcome.settled() {
				expected = protocol.SearchReportAnswer_SEARCH_REPORT_ANSWER_CHARGED
			}
			if brokerAnswer != expected && brokerAnswer != protocol.SearchReportAnswer_SEARCH_REPORT_ANSWER_UNKNOWN {
				self.alarm(SearchSignerAlarmReport, "the broker's answer is not one its authorization's outcome allows")
			}
		}
		if answered.applied || answered.answer != searchSignerAnswerNone {
			if record != nil {
				if err := self.tickets.drop(ctx, nonce, record); err != nil {
					// the map lapses at its ttl; the row's answer stands
					self.alarm(SearchSignerAlarmTicket, "an answered authorization's ticket was not dropped")
				}
			}
		}
	}
	return nil
}

// A UTC day's totals with no network (see the file header). ErrSearchSignerRequest for a day_s that is no UTC
// midnight.
func (self *SearchSigner) Day(ctx context.Context, request *protocol.SearchSignerDayRequest) (*protocol.SearchSignerDay, error) {
	dayS := request.GetDayS()
	if dayS < 0 || dayS%int64(searchSignerUtcDay.Seconds()) != 0 {
		return nil, ErrSearchSignerRequest
	}
	totals, err := self.store.day(ctx, searchSignerUnixDay(dayS))
	if err != nil {
		return nil, err
	}
	return &protocol.SearchSignerDay{
		DayS:              dayS,
		IssuedCount:       totals.issuedCount,
		IssuedValue:       totals.issuedValue,
		SettledCount:      totals.settledCount,
		SettledValue:      totals.settledValue,
		AttributedCount:   totals.attributedCount,
		AttributedValue:   totals.attributedValue,
		UnattributedCount: totals.unattributedCount,
		UnattributedValue: totals.unattributedValue,
	}, nil
}

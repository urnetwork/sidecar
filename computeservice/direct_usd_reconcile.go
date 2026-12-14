// The provider paid directly's part of compute_reconcile (E5d; §10.7 as DESIGN-SECOND-PASS entry 10 amends it,
// D-TEEP-2; TEE-LAUNCH-M12B's teep-m12b-direct-usd): each UTC day's charges matched with the provider's usage records,
// request by request, by URnetwork's request id, and the day's totals within DayGapMaxBasisPoints, 1%.
//
//	read      the day's inference charges of the provider from compute_charge (their cost, what URnetwork pays the
//	          provider, and their tokens), widened by ReconcileDayEdge each side so a call across midnight is found,
//	          and the provider's bill for the day, each record keyed by URnetwork's request id (E5d's usage lookup)
//	matched   a charge of the day whose request the bill holds once, finished, with the charge's tokens; a charge the
//	          bill lacks is looked up by its request id, since the provider may bill it on the day next to it
//	mismatch  a finished record whose tokens differ from the charge's: a review
//	duplicate a request billed more than once, charged more than once, or sharing a provider id with another request
//	          in the day's bill or the usage lookups: a review
//	missing   a charged request the provider has no finished record of a day after it started: a page
//	uncharged a request the provider billed that URnetwork never charged: a review
//	gap       the bill's total less the day's charges' cost; past DayGapMaxBasisPoints of that cost, a review
//
// A review is compute_provider_ledger's review row for the provider and day, one per day, its amount the gap and its
// note the counts, which the treasury rota closes (ComputeProviderReviewClose); each raises a page. The day read is
// ReconcileLagDayCount before compute_reconcile's, and a day younger than UsageMissingPageAfter past its end refuses,
// so a record merely late never pages. Running a day again opens no second review.
//
// What stays open (K-108): the provider's usage lookup and bill come from its adapter once it commits in writing; no
// source is installed by any host, and compute_reconcile does not run this step yet.

package computeservice

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// One of URnetwork's charges for a call to the provider (compute_charge, kind inference).
type ComputeDirectUsdCharge struct {
	// The request it charged (its subject_ref).
	RequestId operator.Id
	Units     model.ComputeUnits
	// What URnetwork pays the provider for it.
	CostNanoUsd int64
	StartTime   time.Time
}

// The provider's usage record of one of URnetwork's requests (E5d's lookup, N2's states).
type ComputeDirectUsdUsage struct {
	// URnetwork's request id, by which the provider keys its record.
	RequestId operator.Id
	// The provider's own id for the call.
	ProviderRequestId string
	State             ComputeUsageState
	// Once finished: its tokens, and the provider's charge for it.
	Units         model.ComputeUnits
	ChargeNanoUsd int64
}

// The provider's side of the reconciliation, which its adapter gives (K-108).
type ComputeDirectUsdUsageSource interface {
	// The provider's record of URnetwork's request requestId; nil, or one in state unknown, where it has none.
	RequestUsage(ctx context.Context, requestId operator.Id) (*ComputeDirectUsdUsage, error)
	// The records the provider billed for the UTC day starting at dayStart, from its statement, at most maxCount;
	// an error where the day holds more.
	BilledDay(ctx context.Context, dayStart time.Time, maxCount int) ([]*ComputeDirectUsdUsage, error)
}

// The charges the reconciliation reads, over the Env or a test's.
type computeDirectUsdChargeStore interface {
	// provider's inference charges started in [start, end), refunds aside, at most maxCount; an error where more stand.
	charges(ctx context.Context, provider int16, start time.Time, end time.Time, maxCount int) ([]*ComputeDirectUsdCharge, error)
	// Opens entry, a review of provider's day: whether this call opened it, one standing already keeping the first.
	openReview(ctx context.Context, entry *model.ComputeProviderLedgerEntry) (bool, error)
}

// compute_charge and compute_provider_ledger over an Env.
type envComputeDirectUsdChargeStore struct {
	env                    operator.Env
	recordTextMaxByteCount int
}

// See computeDirectUsdChargeStore.
func (self *envComputeDirectUsdChargeStore) charges(ctx context.Context, provider int16, start time.Time, end time.Time,
	maxCount int) ([]*ComputeDirectUsdCharge, error) {
	db, err := self.env.Db()
	if err != nil {
		return nil, err
	}
	charges := []*ComputeDirectUsdCharge{}
	err = db.Db(ctx, func(conn operator.DbConn) error {
		charges = []*ComputeDirectUsdCharge{}
		rows, err := conn.Query(ctx, `
			SELECT subject_ref, units, cost_nano_usd, start_time
			FROM compute_charge
			WHERE kind = $1 AND provider = $2 AND $3 <= start_time AND start_time < $4 AND 0 <= amount_nano_usd
			ORDER BY start_time, charge_id
			LIMIT $5
		`, int16(model.ComputeChargeKindInference), provider, start.UTC(), end.UTC(), maxCount+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			charge := &ComputeDirectUsdCharge{}
			var units []byte
			if err := rows.Scan(&charge.RequestId, &units, &charge.CostNanoUsd, &charge.StartTime); err != nil {
				return err
			}
			if charge.Units, err = model.ParseComputeUnits(units); err != nil {
				return err
			}
			charges = append(charges, charge)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	if maxCount < len(charges) {
		return nil, fmt.Errorf("compute direct usd: more than %d charges between %s and %s", maxCount, start.UTC(), end.UTC())
	}
	return charges, nil
}

// See computeDirectUsdChargeStore.
func (self *envComputeDirectUsdChargeStore) openReview(ctx context.Context, entry *model.ComputeProviderLedgerEntry) (bool, error) {
	return model.ComputeProviderLedgerAppend(self.env, ctx, entry, self.recordTextMaxByteCount)
}

// What builds a ComputeDirectUsdReconcileDay.
type ComputeDirectUsdReconcileArgs struct {
	// The process's Env, whose Postgres links MG-C1 and MG-C2. nil: operator's global one.
	Env operator.Env
	// The provider's usage lookup and bill. nil: none, as this build has none for the provider, so a configured run
	// refuses.
	Usage ComputeDirectUsdUsageSource
	// nil: DefaultComputeDirectUsdSettings, which configure no account.
	Settings *ComputeDirectUsdSettings
	// nil: the wall clock.
	Clock sidecar.Clock
	// Where the pages go. nil: the Env's metrics, and none where it gives none.
	Metrics sidecar.Metrics
	// nil discards.
	Log sidecar.Logger

	// A test's charges and reviews, in place of the Env's.
	testCharges computeDirectUsdChargeStore
}

// The provider paid directly's day in compute_reconcile. See the file header. Safe for concurrent use: each run reads
// its rows afresh, and a day's review is opened once.
type ComputeDirectUsdReconcileDay struct {
	settings *ComputeDirectUsdSettings
	usage    ComputeDirectUsdUsageSource
	charges  computeDirectUsdChargeStore
	clock    sidecar.Clock
	log      sidecar.Logger
	alarms   sidecar.MetricsCounter
}

// The reconciliation over args: settings that do not validate refuse it.
func NewComputeDirectUsdReconcileDay(args *ComputeDirectUsdReconcileArgs) (*ComputeDirectUsdReconcileDay, error) {
	if args == nil {
		args = &ComputeDirectUsdReconcileArgs{}
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultComputeDirectUsdSettings()
	}
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	env := args.Env
	if env == nil {
		env = operator.GlobalEnv()
	}
	clock := args.Clock
	if clock == nil {
		clock = sidecar.RealClock{}
	}
	log := args.Log
	if log == nil {
		log = sidecar.NewNoopLogger()
	}
	var charges computeDirectUsdChargeStore = &envComputeDirectUsdChargeStore{env: env, recordTextMaxByteCount: settings.RecordTextMaxByteCount}
	if args.testCharges != nil {
		charges = args.testCharges
	}
	self := &ComputeDirectUsdReconcileDay{
		settings: settings,
		usage:    args.Usage,
		charges:  charges,
		clock:    clock,
		log:      log,
	}
	metrics := args.Metrics
	if metrics == nil {
		if envMetrics, err := env.Metrics(); err == nil {
			metrics = envMetrics
		}
	}
	if metrics != nil {
		self.alarms = metrics.Counter("urnetwork_compute_alarms_total", "compute faults that alarm, by kind", "kind")
	}
	return self, nil
}

// A day younger than UsageMissingPageAfter past its end, whose missing records may only be late.
var ErrComputeDirectUsdReconcileEarly = errors.New("compute direct usd: the day's usage records may still be late")

// What one day came to (see the file header), every amount in nano-USD.
type ComputeDirectUsdReconcileResult struct {
	// The UTC day, at midnight.
	Day time.Time
	// Whether the settings configure an account; a run that is not configured reads and writes nothing.
	Configured bool
	// The day's charges, by count, and their cost.
	ChargeCount        int
	ChargedCostNanoUsd int64
	// The bill's records of the day, by count, and their total.
	BilledCount   int
	BilledNanoUsd int64
	// The bill less the charges' cost, and whether it is within the day's bound.
	GapNanoUsd int64
	Balanced   bool
	// The requests by outcome, each in the order read.
	MatchedCount         int
	MismatchedRequestIds []operator.Id
	DuplicateRequestIds  []operator.Id
	MissingRequestIds    []operator.Id
	UnchargedRequestIds  []operator.Id
	// Whether the day needs a review, and whether this run opened it.
	Review       bool
	ReviewOpened bool
}

// compute_reconcile's step: the day ReconcileLagDayCount before day, so every call of the day it reads is past
// UsageMissingPageAfter. It returns func(ctx, day) error, the shape of work.ComputeReconcileStep.
func (self *ComputeDirectUsdReconcileDay) Step() func(ctx context.Context, day time.Time) error {
	return func(ctx context.Context, day time.Time) error {
		_, err := self.Run(ctx, model.ComputeUtcDay(day).AddDate(0, 0, -self.settings.ReconcileLagDayCount))
		return err
	}
}

// Reconciles the UTC day of day: see the file header.
func (self *ComputeDirectUsdReconcileDay) Run(ctx context.Context, day time.Time) (*ComputeDirectUsdReconcileResult, error) {
	dayStart := model.ComputeUtcDay(day)
	dayEnd := dayStart.Add(computeTreasuryDay)
	result := &ComputeDirectUsdReconcileResult{Day: dayStart}
	account := self.settings.account()
	if !account.valid() {
		return result, nil
	}
	result.Configured = true
	if self.clock.Now().Before(dayEnd.Add(self.settings.UsageMissingPageAfter)) {
		return result, ErrComputeDirectUsdReconcileEarly
	}
	if self.usage == nil {
		return result, errors.New("compute direct usd: no usage source for the provider")
	}
	code, _ := ComputeProviderCodeOf(account.provider)
	maxCount := self.settings.ReconcileDayMaxCount
	charges, err := self.charges.charges(ctx, int16(code), dayStart.Add(-self.settings.ReconcileDayEdge), dayEnd.Add(self.settings.ReconcileDayEdge), maxCount)
	if err != nil {
		return result, err
	}
	billed, err := self.usage.BilledDay(ctx, dayStart, maxCount)
	if err != nil {
		return result, err
	}
	if maxCount < len(billed) {
		return result, fmt.Errorf("compute direct usd: the bill holds more than %d records", maxCount)
	}

	// The bill and the lookups share an index by request and by the provider's own id.
	requestIdRecords := map[operator.Id][]*ComputeDirectUsdUsage{}
	providerRequestIdRequestIds := map[string]map[operator.Id]bool{}
	indexRecord := func(record *ComputeDirectUsdUsage) {
		requestIdRecords[record.RequestId] = append(requestIdRecords[record.RequestId], record)
		if record.ProviderRequestId != "" {
			if providerRequestIdRequestIds[record.ProviderRequestId] == nil {
				providerRequestIdRequestIds[record.ProviderRequestId] = map[operator.Id]bool{}
			}
			providerRequestIdRequestIds[record.ProviderRequestId][record.RequestId] = true
		}
	}
	for _, record := range billed {
		if record == nil {
			return result, errors.New("compute direct usd: the bill holds an empty record")
		}
		result.BilledCount += 1
		if record.State == ComputeUsageFinished {
			result.BilledNanoUsd = computeTreasuryAdd(result.BilledNanoUsd, max(record.ChargeNanoUsd, 0))
		}
		indexRecord(record)
	}
	// every charge read, the day's edges included, by request; the day's own counted and summed
	requestIdChargeCounts := map[operator.Id]int{}
	for _, charge := range charges {
		if charge == nil {
			return result, errors.New("compute direct usd: an empty charge")
		}
		requestIdChargeCounts[charge.RequestId] += 1
		if !charge.StartTime.Before(dayStart) && charge.StartTime.Before(dayEnd) {
			result.ChargeCount += 1
			result.ChargedCostNanoUsd = computeTreasuryAdd(result.ChargedCostNanoUsd, max(charge.CostNanoUsd, 0))
		}
	}

	// Collect the missing records before classifying any charge. A lookup can expose a duplicate of an earlier charge.
	for _, charge := range charges {
		if charge.StartTime.Before(dayStart) || !charge.StartTime.Before(dayEnd) {
			continue
		}
		if _, indexed := requestIdRecords[charge.RequestId]; indexed {
			continue
		}
		record, err := self.usage.RequestUsage(ctx, charge.RequestId)
		if err != nil {
			return result, err
		}
		if record == nil {
			// Remember the empty lookup so a duplicate charge does not repeat it.
			requestIdRecords[charge.RequestId] = nil
			continue
		}
		if record.RequestId != charge.RequestId {
			return result, fmt.Errorf("compute direct usd: the lookup of %s answered another request's record", charge.RequestId)
		}
		indexRecord(record)
	}

	judged := map[operator.Id]bool{}
	for _, charge := range charges {
		if charge.StartTime.Before(dayStart) || !charge.StartTime.Before(dayEnd) || judged[charge.RequestId] {
			continue
		}
		judged[charge.RequestId] = true
		records := requestIdRecords[charge.RequestId]
		if 1 < requestIdChargeCounts[charge.RequestId] || 1 < len(records) {
			result.DuplicateRequestIds = append(result.DuplicateRequestIds, charge.RequestId)
			continue
		}
		if len(records) == 0 || records[0].State != ComputeUsageFinished {
			result.MissingRequestIds = append(result.MissingRequestIds, charge.RequestId)
			continue
		}
		record := records[0]
		switch {
		case 1 < len(providerRequestIdRequestIds[record.ProviderRequestId]):
			result.DuplicateRequestIds = append(result.DuplicateRequestIds, charge.RequestId)
		case !computeDirectUsdUnitsMatch(record.Units, charge.Units):
			result.MismatchedRequestIds = append(result.MismatchedRequestIds, charge.RequestId)
		default:
			result.MatchedCount += 1
		}
	}
	for _, record := range billed {
		if requestIdChargeCounts[record.RequestId] == 0 && !judged[record.RequestId] {
			judged[record.RequestId] = true
			result.UnchargedRequestIds = append(result.UnchargedRequestIds, record.RequestId)
		}
	}

	result.GapNanoUsd = result.BilledNanoUsd - result.ChargedCostNanoUsd
	result.Balanced = computeDirectUsdWithin(result.GapNanoUsd, result.ChargedCostNanoUsd, self.settings.DayGapMaxBasisPoints)
	if 0 < len(result.MissingRequestIds) {
		self.alarm(ComputeAlarmDirectUsdUsageMissing, "provider %s: %d charged requests of %s have no finished usage record a day later",
			account.provider, len(result.MissingRequestIds), dayStart.Format(time.DateOnly))
	}
	result.Review = !result.Balanced || 0 < len(result.MismatchedRequestIds) || 0 < len(result.DuplicateRequestIds) ||
		0 < len(result.UnchargedRequestIds)
	if result.Review {
		note := fmt.Sprintf("direct usd %s: %d mismatched, %d duplicate, %d billed never charged; billed $%s against $%s charged at cost",
			dayStart.Format(time.DateOnly), len(result.MismatchedRequestIds), len(result.DuplicateRequestIds), len(result.UnchargedRequestIds),
			computeDirectUsdDollars(result.BilledNanoUsd), computeDirectUsdDollars(result.ChargedCostNanoUsd))
		reviewDay := dayStart
		entry := &model.ComputeProviderLedgerEntry{
			EntryId:       sidecar.NewId(),
			Provider:      int16(code),
			Kind:          model.ComputeProviderLedgerReview,
			EntryTime:     self.clock.Now(),
			AmountNanoUsd: result.GapNanoUsd,
			Day:           &reviewDay,
			Note:          &note,
		}
		opened, err := self.charges.openReview(ctx, entry)
		if err != nil {
			return result, err
		}
		result.ReviewOpened = opened
		if opened {
			self.alarm(ComputeAlarmDirectUsdReview, "provider %s: %s", account.provider, note)
		}
	}
	return result, nil
}

// Raises a page of kind.
func (self *ComputeDirectUsdReconcileDay) alarm(kind string, format string, args ...any) {
	if self.alarms != nil {
		self.alarms.Add(1, kind)
	}
	self.log.Errorf("[compute-direct-usd] "+format, args...)
}

// Whether the provider's tokens are the charge's: input, output and cached, the counts an inference charge holds.
func computeDirectUsdUnitsMatch(billed model.ComputeUnits, charged model.ComputeUnits) bool {
	return billed.InputTokens == charged.InputTokens && billed.OutputTokens == charged.OutputTokens &&
		billed.CachedTokens == charged.CachedTokens
}

// Whether |gap| is at most basisPoints of base, in exact arithmetic; a base of nothing admits no gap.
func computeDirectUsdWithin(gap int64, base int64, basisPoints int64) bool {
	magnitude := new(big.Int).Abs(big.NewInt(gap))
	magnitude.Mul(magnitude, big.NewInt(10_000))
	bound := new(big.Int).Mul(big.NewInt(max(base, 0)), big.NewInt(basisPoints))
	return magnitude.Cmp(bound) <= 0
}

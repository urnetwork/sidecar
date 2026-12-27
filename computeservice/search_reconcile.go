// ComputeSearchReconcileDay, web search's day in compute_reconcile (DESIGN-COMPUTE §21.8's Reconciliation, §14.5,
// §14.7, D-SRCH-13, compute-10; SRCH-M13-09), run at 04:00 UTC for the day before, when every authorization of it is
// final and answered. The broker runs it (computeSearchDayBalance), not taskworker, since only the broker reaches the
// signer (§14.2, §21.5). There is no Parallel bill to match: the signer's own count of Base's settlements is the other
// side.
//
//	read     the signer's totals for the day over its mTLS API (SearchSignerClient.Day, with no network), and the
//	         day's kind-6 charges from compute_charge by their minute, still within the 72 hours their rows live:
//	         their count, their cost and their amount
//	signer   settled equals attributed plus unattributed, by count and value
//	charges  attributed equals the charges by count and by cost (the authorization's value in nano-USD), refunds
//	         aside, since a refund lowers the retail side and never the cost
//	expense  the unattributed value is URnetwork's expense for the day, in aggregate, never charged to a network
//	         afterwards since nothing joins it to one; above ReconcileUnattributedPageNanoUsd, $10, or above
//	         ReconcileUnattributedPageBasisPoints of the settled value, 1%, it pages
//	gaps     any other difference is a gap: it pages, the compute rota explains it within a business day, and it
//	         settles in the customer's favor, a charge with no settlement refunded at URnetwork's cost and a
//	         settlement with neither a charge nor an unattributed count booked as unattributed, which the expense here
//	         already counts
//
// The two sides are not read at one time, and the signer counts an answer as attributed the moment the broker sends it,
// before compute_settle has written its charge: a day read right after a pull that answered an outage's reports, or
// while another instance answers them, differs though nothing is wrong. So the broker tells of a gap, and of that day's
// values, only once a second read ReconcileConfirmInterval after the first finds the same totals.
//
// The charges' amounts less their cost is the markup, kept apart from the cost; the provider's cost is the charges'
// cost plus the unattributed expense. A month balances as its days do (ComputeSearchReconcileMonth). The run reads no
// per-search row past its 72 hours, so a day older than the ledger's SearchChargePurgeAge refuses.
//
// The gauges the monitor's compute-search-unattributed page reads: urnetwork_compute_search_unattributed_nano_usd and
// urnetwork_compute_search_settled_nano_usd, the day's values in nano-USD, and urnetwork_compute_search_day_unbalanced,
// 1 for a day with a gap. Booking the expense in URnetwork's accounts, and refunding a gap's charges, are the
// accountant's and the rota's: this computes them and pages. Safe for concurrent use.

package computeservice

import (
	"context"
	"errors"
	"fmt"
	"time"

	operator "github.com/urnetwork/operator-core"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

// A day's kind-6 charges.
type ComputeSearchChargeDay struct {
	Count         int64
	CostNanoUsd   int64
	AmountNanoUsd int64
}

// The day's charges, over the Env or a test's.
type computeSearchChargeDayStore interface {
	ChargeDay(ctx context.Context, dayStart time.Time) (*ComputeSearchChargeDay, error)
}

// compute_charge's kind-6 rows of a UTC day, by their minute (their start_time, the partition key).
type envComputeSearchChargeDayStore struct {
	env operator.Env
}

// See computeSearchChargeDayStore.
func (self *envComputeSearchChargeDayStore) ChargeDay(ctx context.Context, dayStart time.Time) (*ComputeSearchChargeDay, error) {
	db, err := self.env.Db()
	if err != nil {
		return nil, err
	}
	day := &ComputeSearchChargeDay{}
	err = db.Db(ctx, func(conn operator.DbConn) error {
		rows, err := conn.Query(ctx, `
			SELECT count(*), COALESCE(sum(cost_nano_usd), 0)::bigint, COALESCE(sum(amount_nano_usd), 0)::bigint
			FROM compute_charge
			WHERE kind = $1 AND $2 <= start_time AND start_time < $3
		`, int16(model.ComputeChargeKindWebSearch), dayStart.UTC(), dayStart.UTC().Add(computeSearchDay))
		if err != nil {
			return err
		}
		defer rows.Close()
		if rows.Next() {
			if err := rows.Scan(&day.Count, &day.CostNanoUsd, &day.AmountNanoUsd); err != nil {
				return err
			}
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return day, nil
}

// What the reconciliation runs on.
type ComputeSearchReconcileArgs struct {
	// The process's Env, whose Postgres links MG-C1. nil: operator's global one.
	Env operator.Env
	// The signer's mTLS client. nil refuses every run.
	Signer SearchSignerClient
	// nil: DefaultComputeSearchSettings.
	Settings *ComputeSearchSettings
	// The ledger's, whose per-search rows' purge age bounds the days a run may read. nil:
	// model.DefaultComputeLedgerSettings.
	LedgerSettings *model.ComputeLedgerSettings
	// nil: the wall clock.
	Clock sidecar.Clock
	// Where the gauges and pages go. nil: the Env's metrics, and none where it gives none.
	Metrics sidecar.Metrics
	// nil discards.
	Log sidecar.Logger

	// A test's charges, in place of the Env's.
	testCharges computeSearchChargeDayStore
}

// The day's reconciliation. See the file header.
type ComputeSearchReconcileDay struct {
	signer         SearchSignerClient
	charges        computeSearchChargeDayStore
	settings       *ComputeSearchSettings
	ledgerSettings *model.ComputeLedgerSettings
	clock          sidecar.Clock
	log            sidecar.Logger
	alarms         sidecar.MetricsCounter
	unattributed   sidecar.MetricsGauge
	settled        sidecar.MetricsGauge
	unbalanced     sidecar.MetricsGauge
}

// The alarms a day raises: its unattributed value past its line, and a gap.
const (
	ComputeAlarmSearchUnattributed = "search_unattributed"
	ComputeAlarmSearchDayGap       = "search_day_gap"
)

// The reconciliation over args: settings that do not validate, or no signer, refuse it.
func NewComputeSearchReconcileDay(args *ComputeSearchReconcileArgs) (*ComputeSearchReconcileDay, error) {
	if args == nil {
		args = &ComputeSearchReconcileArgs{}
	}
	if args.Signer == nil {
		return nil, errors.New("compute search: the reconciliation holds no signer client")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultComputeSearchSettings()
	}
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	ledgerSettings := args.LedgerSettings
	if ledgerSettings == nil {
		ledgerSettings = model.DefaultComputeLedgerSettings()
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
	var charges computeSearchChargeDayStore = &envComputeSearchChargeDayStore{env: env}
	if args.testCharges != nil {
		charges = args.testCharges
	}
	self := &ComputeSearchReconcileDay{
		signer:         args.Signer,
		charges:        charges,
		settings:       settings,
		ledgerSettings: ledgerSettings,
		clock:          clock,
		log:            log,
	}
	metrics := args.Metrics
	if metrics == nil {
		if envMetrics, err := env.Metrics(); err == nil {
			metrics = envMetrics
		}
	}
	if metrics != nil {
		self.alarms = metrics.Counter("urnetwork_compute_alarms_total", "compute faults that alarm, by kind", "kind")
		self.unattributed = metrics.Gauge("urnetwork_compute_search_unattributed_nano_usd", "the reconciled day's unattributed search value, in nano-USD")
		self.settled = metrics.Gauge("urnetwork_compute_search_settled_nano_usd", "the reconciled day's settled search value, in nano-USD")
		self.unbalanced = metrics.Gauge("urnetwork_compute_search_day_unbalanced", "whether the reconciled search day does not balance, 1 or 0")
	}
	return self, nil
}

// What one day came to (see the file header), every value in nano-USD.
type ComputeSearchReconcileResult struct {
	Day time.Time
	// The signer's totals as it answered them, in the asset's units.
	Signer *protocol.SearchSignerDay
	// The broker's charges of the day.
	Charges *ComputeSearchChargeDay
	// The markup: the charges' amounts less their cost.
	MarkupNanoUsd int64
	// The signer's settled, attributed and unattributed value.
	SettledNanoUsd      int64
	AttributedNanoUsd   int64
	UnattributedNanoUsd int64
	// Whether the signer's own totals balance: settled equals attributed plus unattributed.
	SignerBalanced bool
	// Charges less attributed authorizations, by count and cost: above zero, charges with no settlement, refunded at
	// URnetwork's cost; below zero, settlements with no charge, booked as unattributed.
	ChargeGapCount       int64
	ChargeGapCostNanoUsd int64
	// URnetwork's expense for the day: the unattributed value and the settlements with neither a charge nor an
	// unattributed count.
	ExpenseNanoUsd int64
	// What a charge gap refunds at URnetwork's cost.
	RefundNanoUsd int64
	// Whether the day balances, and whether its unattributed value pages.
	Balanced         bool
	UnattributedPage bool
}

// The UTC day dayStart, which must be a UTC midnight whose day has ended and whose per-search rows still live, read once
// and told to the gauges and the alarms.
func (self *ComputeSearchReconcileDay) Run(ctx context.Context, dayStart time.Time) (*ComputeSearchReconcileResult, error) {
	result, err := self.read(ctx, dayStart)
	if err != nil {
		return nil, err
	}
	self.tell(result)
	return result, nil
}

// Run's reads and its arithmetic, telling nobody.
func (self *ComputeSearchReconcileDay) read(ctx context.Context, dayStart time.Time) (*ComputeSearchReconcileResult, error) {
	dayStart = dayStart.UTC()
	if !dayStart.Equal(dayStart.Truncate(computeSearchDay)) {
		return nil, fmt.Errorf("compute search: a reconciliation's day starts at a UTC midnight")
	}
	now := self.clock.Now()
	if now.Before(dayStart.Add(computeSearchDay)) {
		return nil, fmt.Errorf("compute search: the day has not ended")
	}
	if !now.Before(dayStart.Add(self.ledgerSettings.SearchChargePurgeAge)) {
		return nil, fmt.Errorf("compute search: the day's per-search rows are past their purge")
	}
	signerDay, err := self.signer.Day(ctx, &protocol.SearchSignerDayRequest{DayS: dayStart.Unix()})
	if err != nil {
		return nil, err
	}
	if signerDay.GetDayS() != dayStart.Unix() {
		return nil, fmt.Errorf("compute search: the signer answered another day")
	}
	charges, err := self.charges.ChargeDay(ctx, dayStart)
	if err != nil {
		return nil, err
	}
	return ComputeSearchReconcile(self.settings, dayStart, signerDay, charges), nil
}

// Sets the gauges to what a day came to, and raises its alarms.
func (self *ComputeSearchReconcileDay) tell(result *ComputeSearchReconcileResult) {
	if self.settled != nil {
		self.settled.Set(float64(result.SettledNanoUsd))
		self.unattributed.Set(float64(result.UnattributedNanoUsd))
		unbalanced := 0.0
		if !result.Balanced {
			unbalanced = 1
		}
		self.unbalanced.Set(unbalanced)
	}
	if result.UnattributedPage {
		self.alarm(ComputeAlarmSearchUnattributed, "a day's unattributed search value passed its line")
	}
	if !result.Balanced {
		self.alarm(ComputeAlarmSearchDayGap, "a web search day does not balance")
	}
}

// Raises kind's alarm, with its line, which names no network.
func (self *ComputeSearchReconcileDay) alarm(kind string, message string) {
	if self.alarms != nil {
		self.alarms.Add(1, kind)
	}
	self.log.Errorf("[compute-search] %s", message)
}

// Whether both reads of a day found the same totals on either side.
func (self *ComputeSearchReconcileResult) sameTotals(other *ComputeSearchReconcileResult) bool {
	return proto.Equal(self.Signer, other.Signer) && *self.Charges == *other.Charges
}

// The day's arithmetic (see the file header): a pure function of the signer's totals and the day's charges.
func ComputeSearchReconcile(settings *ComputeSearchSettings, dayStart time.Time, signerDay *protocol.SearchSignerDay, charges *ComputeSearchChargeDay) *ComputeSearchReconcileResult {
	unit := settings.webSearch().AssetUnitNanoUsd
	result := &ComputeSearchReconcileResult{
		Day:                 dayStart,
		Signer:              signerDay,
		Charges:             charges,
		MarkupNanoUsd:       charges.AmountNanoUsd - charges.CostNanoUsd,
		SettledNanoUsd:      int64(signerDay.GetSettledValue()) * unit,
		AttributedNanoUsd:   int64(signerDay.GetAttributedValue()) * unit,
		UnattributedNanoUsd: int64(signerDay.GetUnattributedValue()) * unit,
	}
	result.SignerBalanced = signerDay.GetSettledCount() == signerDay.GetAttributedCount()+signerDay.GetUnattributedCount() &&
		signerDay.GetSettledValue() == signerDay.GetAttributedValue()+signerDay.GetUnattributedValue()
	result.ChargeGapCount = charges.Count - int64(signerDay.GetAttributedCount())
	result.ChargeGapCostNanoUsd = charges.CostNanoUsd - result.AttributedNanoUsd
	result.ExpenseNanoUsd = result.UnattributedNanoUsd
	if result.ChargeGapCostNanoUsd < 0 {
		// settlements with neither a charge nor an unattributed count: booked as unattributed
		result.ExpenseNanoUsd += -result.ChargeGapCostNanoUsd
	} else {
		// charges with no settlement: refunded at URnetwork's cost
		result.RefundNanoUsd = result.ChargeGapCostNanoUsd
	}
	// a signer whose settled value passes attributed and unattributed: the rest is a settlement no one counted
	if unexplained := result.SettledNanoUsd - result.AttributedNanoUsd - result.UnattributedNanoUsd; 0 < unexplained {
		result.ExpenseNanoUsd += unexplained
	}
	result.Balanced = result.SignerBalanced && result.ChargeGapCount == 0 && result.ChargeGapCostNanoUsd == 0
	result.UnattributedPage = settings.ReconcileUnattributedPageNanoUsd < result.UnattributedNanoUsd ||
		int64(settings.ReconcileUnattributedPageBasisPoints)*result.SettledNanoUsd < result.UnattributedNanoUsd*10_000
	return result
}

// A month of reconciled days.
type ComputeSearchReconcileMonthResult struct {
	Days int
	// Base's settlements, the charges' cost and the unattributed expense, in nano-USD, and the month's markup.
	SettledNanoUsd    int64
	ChargeCostNanoUsd int64
	ExpenseNanoUsd    int64
	RefundNanoUsd     int64
	MarkupNanoUsd     int64
	// Whether each day balanced, and whether Base's settlements equal the charges' cost, less what a gap refunds, plus
	// the unattributed expense.
	Balanced bool
}

// A month as its days add up (§21.8: "A month balances as its days do").
func ComputeSearchReconcileMonth(days []*ComputeSearchReconcileResult) *ComputeSearchReconcileMonthResult {
	month := &ComputeSearchReconcileMonthResult{Balanced: true}
	for _, day := range days {
		month.Days += 1
		month.SettledNanoUsd += day.SettledNanoUsd
		month.ChargeCostNanoUsd += day.Charges.CostNanoUsd
		month.ExpenseNanoUsd += day.ExpenseNanoUsd
		month.RefundNanoUsd += day.RefundNanoUsd
		month.MarkupNanoUsd += day.MarkupNanoUsd
		month.Balanced = month.Balanced && day.Balanced
	}
	month.Balanced = month.Balanced && month.SettledNanoUsd == month.ChargeCostNanoUsd-month.RefundNanoUsd+month.ExpenseNanoUsd
	return month
}

// The day before's balance on this broker instance, after the report loop's pulls. Every instance reads it for itself, a
// read of two totals, so that their gauges tell one day and none goes on telling an older one. Not safe for concurrent
// use: the report loop's alone.
type computeSearchDayBalance struct {
	admission *ComputeSearchAdmission
	reconcile *ComputeSearchReconcileDay
	// The newest day read, and when.
	day    time.Time
	readAt time.Time
	// That read, where it did not balance and none before it found the same: told to nobody yet, nil for none
	unconfirmed *ComputeSearchReconcileResult
}

// Balances the newest day that ended ReconcileAfterDay ago, where this instance has not within ReconcileRepeatInterval.
// One that could not be read is read again at the next call, and one that does not balance ReconcileConfirmInterval
// later, until two reads in a row find the same: a charge on its way to compute_charge is no gap (see the file header).
func (self *computeSearchDayBalance) pass(ctx context.Context) error {
	engine, settings := self.admission.engine, self.admission.settings
	now := engine.clock.Now().UTC()
	day := now.Add(-settings.ReconcileAfterDay).Truncate(computeSearchDay).Add(-computeSearchDay)
	interval := settings.ReconcileRepeatInterval
	if self.unconfirmed != nil {
		interval = settings.ReconcileConfirmInterval
	}
	if self.day.Equal(day) && now.Before(self.readAt.Add(interval)) {
		return nil
	}
	if !engine.GroupLinked(ComputeMigrationGroupC1) {
		// no charges to read
		return nil
	}
	if self.reconcile == nil {
		args := &ComputeSearchReconcileArgs{
			Env: engine.Env(), Signer: self.admission.signer, Settings: settings, LedgerSettings: engine.brokerSettings().ledger(),
			Clock: engine.clock, Metrics: engine.host.Metrics, Log: engine.log,
		}
		if test := engine.deps.testSearch; test != nil {
			args.testCharges = test.charges
		}
		reconcile, err := NewComputeSearchReconcileDay(args)
		if err != nil {
			return err
		}
		self.reconcile = reconcile
	}
	result, err := self.reconcile.read(ctx, day)
	if err != nil {
		return err
	}
	confirmed := result.Balanced || self.unconfirmed != nil && self.day.Equal(day) && result.sameTotals(self.unconfirmed)
	self.day, self.readAt, self.unconfirmed = day, now, nil
	if !confirmed {
		self.unconfirmed = result
		return nil
	}
	self.reconcile.tell(result)
	return nil
}

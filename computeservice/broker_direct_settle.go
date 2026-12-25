// Settling direct calls at the broker (DESIGN-COMPUTE §6.6's step 4 and its bullets, §9.7's direct row and budgets as
// caps, §9.11's mismatch row, §14.4's {cmpd_<k_p>} and {cmpp_<k_p>}, §14.5's compute_direct_settle; R-INFER-6, R-PROV-7,
// D-INFER-5, D-PROV-5, IC-17, compute-1; INFER-M12-05). computeDirectSettle is where a direct call's liability ends,
// whichever party brings it: the device's settlement (POST compute/v1/infer/settle, broker_settle.go) or
// compute_direct_settle's lookups (ComputeDirectSettleJob below), each settling one call by its nonce:
//
//	usage        the provider's signed receipt the device returned, checked through the adapter's VerifyReceipt
//	             against the hash kept by nonce, or, where the cache lost it, the hash the settlement tag vouches
//	             for; a receipt that does not verify, another call's among them, is passed over and never charged
//	             from. Without one, the adapter's DirectUsage by the nonce and the hash, never an id only the device
//	             knows (N2): unknown, in progress or finished
//	unknown      the hold stays until the provider's window and DirectUnknownGrace have passed, then is released at
//	             no charge
//	in progress  the hold stays, asked again at the next run
//	unpriced     a finished call whose catalog versions, gamma value or ledger could not be read stands uncharged, and
//	             the next run asks and prices it again; so does one whose release the ledger did not take
//	past hash    any call still open DirectHashTtl after its nonce, when its hash is gone, is in the pending set,
//	             whatever keeps it open, so the in-flight index's hour never loses a call that is owed a charge or a
//	             release
//	failing      a lookup that errs leaves the hold pending in {cmpp_<k_p>}, neither charged nor released, and marks
//	             the provider's lookups failing, so the authorization signs it no new call (capacity); pending calls
//	             are asked again by nonce at every run
//	unread       a process that cannot ask the provider at all, its adapter not Reachable there, leaves the call as a
//	             lookup in progress would and marks no lookup failing, since the provider did not fail one;
//	             compute_direct_settle says so loudly while such a call is due
//	24 hours     a call no lookup answered within DirectPendingMaxAge of its nonce is released at no charge, its cost
//	             URnetwork's (§10.7), by the last run within its day, since its pending field lives exactly that day
//	             (compute-1's at most 24 hours); no unanswered hold becomes a charge (§9.7)
//	finished     the charge: the usage at the call's catalog version's prices of the model the provider reports (the
//	             declared entry's where the served id is one the policy maps to it, else the version's entry whose
//	             provider id it is), or outside the catalog, the provider's own charge times the markup; BAL's
//	             ledger charges the network all of it, past the call's budget reservation where it runs over, and
//	             URnetwork absorbs nothing (§9.7; Q-BAL-16 by the owner, QD-1678), and the answer carries the
//	             charge, which the device's usage event shows, its covered amount zero
//	mismatch     BAL's ComputeDirectJudge reads the served model against the ids the policy maps to the declared
//	             entry (its provider id and the aliases its gate recorded) and the provider's list as the call's
//	             catalog version holds it: an id that list does not hold, one the provider listed after the call
//	             was admitted, is its substitution, alarmed and never the network's; one it holds alarms and flags
//	             the network through BAL (ComputeDirectMismatch). A mismatch is advisory. Two unanswered overruns
//	             pause the affected provider's direct calls (§44.7)
//	receipts     a settled call whose provider's account (its receipt, or its usage record) fails the policy's rule,
//	             a served model the entry does not map to or zero retention not shown where the map requires it,
//	             alarms, and counts against the provider's UTC day, each network's at most
//	             DirectReceiptFailureNetworkDayMaxCount a day; past DirectReceiptFailureBasisPoints of the day's
//	             settled calls, from at least DirectReceiptFailureNetworkMinCount networks, the provider is suspended,
//	             out of the catalog until a person reviews it, and the page's signal raised (QD-1475's guard, as §6.7
//	             guards disputes: a few modified clients cannot take the only provider out)
//
// A settled or released call is forgotten: its hash, its index field and its pending field, and a released one's request's
// pointer. A settled one's pointer goes on for DirectCallTtl without its nonce, so the request is not signed again (§6.6).
// Nothing here logs or meters a hash, a nonce, a tag or a receipt's content beyond the served model and its counts
// (compute-1, IC-13): a log line names the provider, a metric its slug.
//
// BAL's ledger (BAL-M12-21) settles and flags: ComputeSettle on the direct path, ComputeDirectMismatch and
// ComputeDirectAllowed. Its mismatch record, compute_direct_mismatch under compute-1 (QD-1476), names the network for a
// review, which the alarms here never do (IC-13); a flag the ledger could not keep alarms here too.
//
// Safe for concurrent use: a settlement's state is its own call's, every shared step is one Redis call or the ledger's
// conditional move, and two settlements of one call meet the ledger's state, so it is charged once and its flags and
// counts come from the one that settled it.

package computeservice

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"slices"
	"strconv"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

// One direct call's settlement as BAL's ledger takes it (§9.7's direct row).
type ComputeDirectSettleRequest struct {
	ServedId  string
	NetworkId sidecar.Id
	OpKey     sidecar.Id
	// The provider's usage, as charged.
	Units model.ComputeUnits
	// The whole charge: the usage at the named catalog version's prices of the model served, or the provider's own
	// charge times the markup. BAL charges the network all of it, past the call's budget reservation where it runs over
	// (QD-1678).
	ChargeNanoUsd int64
	// What URnetwork pays the provider for it.
	CostNanoUsd int64
	// The catalog version it was priced at, which BAL's row holds to the one the call was admitted under.
	CatalogVersion uint64
	EndTime        time.Time
}

// What BAL's ledger did with a settlement.
type ComputeDirectSettleAnswer struct {
	// settled for this delivery, repeat for one settled before, released for a row released at no charge, gone for a
	// row booked and deleted.
	State controller.ComputeSettleState
	// For settled and repeat: what the network was charged, the whole charge as the call's row holds it.
	AmountNanoUsd  int64
	OverrunNanoUsd int64
	// The budget the overrun ran past, by category and period.
	BindingBudget string
}

// A served model the policy does not map to the declared entry (§6.6, §9.11), which BAL counts toward the network.
type ComputeDirectMismatch struct {
	NetworkId sidecar.Id
	OpKey     sidecar.Id
	Provider  ComputeProviderCode
	// The catalog id the call was admitted for, <provider>-<model>, and the provider's own id of the model served.
	CatalogId     string
	ServedModelId string
	Time          time.Time
}

// BAL's settlement side of direct calls (§9.7, §9.11; BAL-M12-21), which ComputeDirectLedger carries. A refusal is an
// answer; an error means the ledger could not say, and nothing changed. Safe for concurrent use.
type ComputeDirectSettleLedger interface {
	// Settles the call's operation row from its outcome, the network charged the whole charge.
	SettleDirect(ctx context.Context, request *ComputeDirectSettleRequest) (*ComputeDirectSettleAnswer, error)
	// Flags the network for a mismatch.
	FlagMismatch(ctx context.Context, mismatch *ComputeDirectMismatch) error
	// False only for a pause on this network's direct calls to this provider.
	DirectAllowed(ctx context.Context, networkId sidecar.Id, provider ComputeProviderCode) (bool, error)
	// Whether the network's row of opKey names sidecarId as the caller it was held for: false for another's, and where
	// the network has no such row.
	HeldFor(ctx context.Context, networkId sidecar.Id, opKey sidecar.Id, sidecarId sidecar.Id) (bool, error)
	// Whether the network's charge chargeId is sidecarId's own: its operation's row names it, or, the row deleted once
	// booked, the booked charge does. False for another's, and where neither stands, as past the charges' retention.
	ChargedTo(ctx context.Context, networkId sidecar.Id, chargeId sidecar.Id, sidecarId sidecar.Id) (bool, error)
}

// See ComputeDirectSettleLedger: controller.ComputeSettle on the direct path, which charges the network the whole
// charge, past the call's budget reservation where it runs over, URnetwork absorbing nothing (BAL-M12-21, QD-1678).
func (self *envComputeDirectLedger) SettleDirect(ctx context.Context, request *ComputeDirectSettleRequest) (*ComputeDirectSettleAnswer, error) {
	answer, err := controller.ComputeSettle(self.env, ctx, self.settings, &controller.ComputeSettleRequest{
		NetworkId: request.NetworkId,
		OpKey:     request.OpKey,
		Path:      model.ComputeHoldPathDirect,
		Outcome: &controller.ComputeOutcome{
			Units: request.Units, ServedId: request.ServedId,
			AmountNanoUsd: request.ChargeNanoUsd,
			CostNanoUsd:   request.CostNanoUsd,
			EndTime:       request.EndTime,
			SettleTime:    request.EndTime,
		},
	})
	if err != nil {
		return nil, err
	}
	result := &ComputeDirectSettleAnswer{State: answer.State}
	if answer.Outcome != nil {
		result.AmountNanoUsd = answer.Outcome.AmountNanoUsd
		result.OverrunNanoUsd = answer.OverrunNanoUsd
		result.BindingBudget = answer.BindingBudget
	}
	return result, nil
}

// See ComputeDirectSettleLedger: controller.ComputeDirectMismatch, once a call, kept in compute_direct_mismatch; an
// error the settlement alarms on.
func (self *envComputeDirectLedger) FlagMismatch(ctx context.Context, mismatch *ComputeDirectMismatch) error {
	_, err := controller.ComputeDirectMismatch(self.env, ctx, self.settings, &controller.ComputeDirectMismatchReport{
		NetworkId:     mismatch.NetworkId,
		OpKey:         mismatch.OpKey,
		Provider:      int16(mismatch.Provider),
		CatalogId:     mismatch.CatalogId,
		ServedModelId: mismatch.ServedModelId,
		Time:          mismatch.Time,
	})
	return err
}

// See ComputeDirectSettleLedger: controller.ComputeDirectAllowed.
func (self *envComputeDirectLedger) DirectAllowed(ctx context.Context, networkId sidecar.Id, provider ComputeProviderCode) (bool, error) {
	return controller.ComputeDirectAllowed(self.env, ctx, self.settings, networkId, int16(provider))
}

// See ComputeDirectSettleLedger.
func (self *envComputeDirectLedger) HeldFor(ctx context.Context, networkId sidecar.Id, opKey sidecar.Id, sidecarId sidecar.Id) (bool, error) {
	op, err := model.ComputeOpGet(self.env, ctx, networkId, opKey)
	if errors.Is(err, model.ErrComputeOpNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return op.SidecarId == sidecarId, nil
}

// See ComputeDirectSettleLedger. The row is read first: booking writes the charge before it deletes the row, so a
// charge booked between the two reads is found by the second.
func (self *envComputeDirectLedger) ChargedTo(ctx context.Context, networkId sidecar.Id, chargeId sidecar.Id, sidecarId sidecar.Id) (bool, error) {
	if held, err := self.HeldFor(ctx, networkId, chargeId, sidecarId); held || err != nil {
		return held, err
	}
	clock, err := self.env.Clock()
	if err != nil {
		return false, err
	}
	db, err := self.env.Db()
	if err != nil {
		return false, err
	}
	since := clock.Now().Add(-self.settings.ChargeRetention)
	var charge *model.ComputeCharge
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		var err error
		charge, err = model.ComputeChargeGetInTx(self.env, ctx, tx, &networkId, chargeId, since)
		return err
	}, operator.DbIsolationReadCommitted, operator.DbReadOnly)
	if err != nil {
		return false, err
	}
	return charge != nil && charge.SidecarId == sidecarId, nil
}

// Where a settlement reaches a provider's adapter for work under way: the registry's Reachable, which serves a
// suspended or out provider's calls too, or a test's. An error is this process's, which cannot ask the provider: its
// calls stand, uncharged, until their day ends.
type ComputeDirectSettleProviders interface {
	Reachable(ctx context.Context, id ComputeProviderId) (ComputeProvider, error)
}

// K_P's public side, which names a provider's {cmpd_<k_p>} and {cmpp_<k_p>}: GAMMA's signer on the broker, a public
// source on taskworker, which holds no hotkey's secret.
type ComputeHotkeySource interface {
	Hotkey(provider ComputeProviderId) (*ComputeHotkey, error)
}

// One settlement's world, which the route builds over its engine and compute_direct_settle over its process.
type computeDirectSettler struct {
	settings  *ComputeBrokerSettings
	redis     func(keys ...string) (sidecar.Redis, error)
	ledger    ComputeDirectLedger
	providers ComputeDirectSettleProviders
	// the newest DirectSettleCatalogVersionMaxCount catalog versions, newest first
	versions func(ctx context.Context) ([]*ComputeCatalogVersion, error)
	// one gamma's USD value for a provider as its newest price read gave it, in nano-USD
	gamma func(ctx context.Context, provider ComputeProviderId) (int64, error)
	// suspends a provider for its receipts, until a person resumes it
	suspend func(ctx context.Context, provider ComputeProviderId, reason string) error
	clock   sidecar.Clock
	log     sidecar.Logger
	alarm   func(kind string, format string, args ...any)
}

// One call to settle, as the broker knows it.
type computeDirectSettleCall struct {
	provider ComputeProviderId
	hotkey   []byte
	nonce    int64
	// nil where the cache lost it and no tag vouched for the device's
	bodySha256 []byte
	record     *computeDirectRecord
	// the provider's receipt the device returned, nil for none
	receipt []byte
	// whether the call is in the pending set
	pending bool
}

// What a settlement came to.
type computeDirectSettleResult struct {
	state protocol.InferSettleState
	// settled: the provider's usage, the whole charge as priced now and what the network was charged, the row's, which
	// are one figure since QD-1678; nil and zeros for a row the ledger had already booked away
	usage          *ComputeUsage
	chargeNanoUsd  int64
	amountNanoUsd  int64
	overrunNanoUsd int64
	bindingBudget  string
	// pending: when to ask again
	retryAfter time.Duration
}

// A result the call stands pending at.
func (self *computeDirectSettler) pendingResult() *computeDirectSettleResult {
	return &computeDirectSettleResult{state: protocol.InferSettleState_INFER_SETTLE_STATE_PENDING, retryAfter: self.settings.DirectSettleRetryAfter}
}

// The flights of call's K_P over the settler's Redis.
func (self *computeDirectSettler) flights(hotkey []byte) *computeDirectFlights {
	return &computeDirectFlights{redis: self.redis, hotkey: hotkey, settings: self.settings}
}

// Settles call (see the file header). An error is the ledger's or Redis's failing to answer, which leaves the call as it
// stood.
func (self *computeDirectSettler) computeDirectSettle(ctx context.Context, call *computeDirectSettleCall) (*computeDirectSettleResult, error) {
	now := self.clock.Now()
	record := call.record
	networkId, err := sidecar.ParseId(record.NetworkId)
	if err != nil {
		return nil, fmt.Errorf("compute direct: a call record names no network")
	}
	opKey, err := sidecar.ParseId(record.OpKey)
	if err != nil {
		return nil, fmt.Errorf("compute direct: a call record names no operation")
	}
	requestId, _ := sidecar.ParseId(record.RequestId)
	flights := self.flights(call.hotkey)
	nonceTime := time.Unix(0, call.nonce)
	if !now.Add(self.settings.DirectSettleRetryAfter).Before(nonceTime.Add(self.settings.DirectPendingMaxAge)) {
		// no lookup answered in its day: released at no charge by the last run within it, the provider's bill, if
		// any, URnetwork's (§10.7)
		return self.release(ctx, flights, call, networkId, opKey, requestId)
	}
	// before anything that can leave the call open, a price or a ledger that does not read among them: what settles or
	// releases it forgets both places
	self.keepPastHash(ctx, flights, call, nonceTime, now)
	adapter, err := self.providers.Reachable(ctx, call.provider)
	if err != nil {
		// no adapter here reads the provider: the call stands, and its day's bound releases it
		return self.pendingResult(), nil
	}
	usage := (*ComputeUsage)(nil)
	if 0 < len(call.receipt) && call.bodySha256 != nil {
		verified, err := adapter.VerifyReceipt(call.receipt, call.bodySha256)
		if err == nil && verified != nil && verified.State == ComputeUsageFinished {
			usage = verified
		}
		// a receipt that does not verify, another call's among them, is passed over: the lookup decides
	}
	if usage == nil {
		lookupCtx, cancel := context.WithTimeout(ctx, self.settings.DirectLookupTimeout)
		looked, err := adapter.DirectUsage(lookupCtx, []byte(strconv.FormatInt(call.nonce, 10)), call.bodySha256)
		cancel()
		state := ComputeUsageState(0)
		if err == nil && looked != nil {
			state = looked.State
		}
		switch state {
		case ComputeUsageUnknown:
			if now.Before(nonceTime.Add(self.settings.DirectProviderWindow).Add(self.settings.DirectUnknownGrace)) {
				return self.pendingResult(), nil
			}
			return self.release(ctx, flights, call, networkId, opKey, requestId)
		case ComputeUsageInProgress:
			return self.pendingResult(), nil
		case ComputeUsageFinished:
			usage = looked
		default:
			// the lookup failed: pending, neither charged nor released, and no new call signed to the provider
			flights.markLookupFailing(ctx)
			if !call.pending {
				self.movePending(ctx, flights, call, now)
			}
			return self.pendingResult(), nil
		}
	}
	return self.charge(ctx, flights, adapter, call, usage, networkId, opKey, requestId, now)
}

// A finished call's charge, settled through BAL's ledger, and what it shows of the provider and the network.
func (self *computeDirectSettler) charge(ctx context.Context, flights *computeDirectFlights, adapter ComputeProvider, call *computeDirectSettleCall,
	usage *ComputeUsage, networkId sidecar.Id, opKey sidecar.Id, requestId sidecar.Id, now time.Time) (*computeDirectSettleResult, error) {
	record := call.record
	name, err := sidecar.InferParseModelName(record.Model, self.settings.infer())
	if err != nil || name.Provider != string(call.provider) {
		// a record the authorization wrote names its call's provider; one that does not is not settled from
		return nil, fmt.Errorf("compute direct: a call record whose name is not its provider's")
	}
	// the declared entry's ids and aliases, as the newest verified policy pins them: none where it pins none, so every
	// served model is then no alias of the declared one
	target, _ := adapter.DirectTarget(name.Model)
	versions, err := self.versions(ctx)
	if err != nil {
		return self.pendingResult(), nil
	}
	callVersion := computeDirectVersion(versions, record.CatalogVersion)
	served := controller.ComputeDirectJudge(usage.ModelId, computeDirectDeclaredIds(target), computeDirectListedIds(callVersion, call.provider))
	declared := served == controller.ComputeDirectServedDeclared
	entry := (*protocol.InferCatalogModel)(nil)
	if callVersion != nil {
		if declared {
			entry = computeDirectVersionEntryByPart(callVersion, call.provider, name.Model)
		} else {
			entry = computeDirectVersionEntryById(callVersion, call.provider, usage.ModelId)
		}
	}
	ledgerSettings := self.settings.ledger()
	var chargeNanoUsd, costNanoUsd int64
	if entry != nil {
		chargeNanoUsd, err = computeDirectUsageCharge(usage, entry)
		if err != nil {
			return self.pendingResult(), nil
		}
		costNanoUsd, err = computeDirectCost(ctx, self, call.provider, usage, chargeNanoUsd, ledgerSettings)
	} else {
		// outside the catalog: the provider's own charge times the markup (§6.6)
		costNanoUsd, err = computeDirectProviderCost(ctx, self, call.provider, usage)
		if err == nil {
			chargeNanoUsd, err = computeDirectMarkup(costNanoUsd, ledgerSettings)
		}
	}
	if err != nil {
		// no price reads for it: the call stands until one does, and its day's bound releases it
		return self.pendingResult(), nil
	}
	request := &ComputeDirectSettleRequest{
		NetworkId:      networkId,
		OpKey:          opKey,
		Units:          computeDirectUnits(usage),
		ChargeNanoUsd:  chargeNanoUsd,
		CostNanoUsd:    costNanoUsd,
		CatalogVersion: record.CatalogVersion,
		EndTime:        now,
	}
	if !declared {
		request.ServedId = "other"
		if entry != nil {
			request.ServedId = string(call.provider) + "-" + entry.GetModel()
		}
	}
	barrierKey := sidecar.EvsKeyId(opKey)
	testHookBarrier(BarrierComputeDirectSettleBefore, barrierKey)
	answer, err := self.ledger.SettleDirect(ctx, request)
	testHookBarrier(BarrierComputeDirectSettleAfter, barrierKey)
	switch {
	case errors.Is(err, model.ErrComputeHoldPathUnbuilt):
		// BAL-M12-21's settlement has not landed: the call stays pending, uncharged
		return self.pendingResult(), nil
	case err != nil:
		return nil, err
	}
	result := &computeDirectSettleResult{state: protocol.InferSettleState_INFER_SETTLE_STATE_SETTLED}
	switch answer.State {
	case controller.ComputeSettleSettled, controller.ComputeSettleRepeat:
		result.usage = usage
		result.chargeNanoUsd = chargeNanoUsd
		result.amountNanoUsd = answer.AmountNanoUsd
		result.overrunNanoUsd = answer.OverrunNanoUsd
		result.bindingBudget = answer.BindingBudget
	case controller.ComputeSettleReleased:
		result.state = protocol.InferSettleState_INFER_SETTLE_STATE_RELEASED
	case controller.ComputeSettleGone:
		// booked and deleted before this delivery: nothing more to settle, and nothing to show
	default:
		return nil, fmt.Errorf("compute direct: the ledger answered %q", answer.State)
	}
	self.forgetServed(ctx, flights, call, networkId, requestId)
	if answer.State == controller.ComputeSettleSettled {
		// once, by the delivery that settled it
		self.judge(ctx, flights, call, usage, target, served, networkId, opKey, now)
	}
	return result, nil
}

// The mismatch and the receipt rule of a call just settled (see the file header).
func (self *computeDirectSettler) judge(ctx context.Context, flights *computeDirectFlights, call *computeDirectSettleCall, usage *ComputeUsage,
	target *ComputeDirectTarget, served controller.ComputeDirectServed, networkId sidecar.Id, opKey sidecar.Id, now time.Time) {
	failed := false
	if served != controller.ComputeDirectServedDeclared {
		failed = true
		if served == controller.ComputeDirectServedSubstitution {
			// an id the provider listed after the call was admitted: its substitution, never the network's (§9.7)
			self.alarm("direct_substitution", "%s served a model it listed after a direct call was admitted", call.provider)
		} else {
			self.alarm("direct_mismatch", "%s served another model than a direct call declared", call.provider)
			code, _ := ComputeProviderCodeOf(call.provider)
			err := self.ledger.FlagMismatch(ctx, &ComputeDirectMismatch{
				NetworkId:     networkId,
				OpKey:         opKey,
				Provider:      code,
				CatalogId:     call.record.Model,
				ServedModelId: usage.ModelId,
				Time:          now,
			})
			if err != nil {
				self.alarm("direct_mismatch_flag", "a direct call's mismatch was not flagged with the ledger: %s", err)
			}
		}
	}
	if target != nil && target.ZeroRetention && !usage.ZeroRetention {
		// the policy requires zero retention, and the provider's own account does not show it (§6.6)
		failed = true
		self.alarm("direct_zero_retention", "%s did not show zero retention on a direct call the policy requires it of", call.provider)
	}
	self.countReceipt(ctx, flights, call.provider, networkId, failed, now)
}

// Counts a settled call toward its provider's UTC day, a failed receipt among them, at most
// DirectReceiptFailureNetworkDayMaxCount of one network's, and suspends the provider once its counted failures pass
// DirectReceiptFailureBasisPoints of the day's calls and come from DirectReceiptFailureNetworkMinCount networks. A count
// Redis did not take is lost, never guessed.
func (self *computeDirectSettler) countReceipt(ctx context.Context, flights *computeDirectFlights, provider ComputeProviderId, networkId sidecar.Id, failed bool, now time.Time) {
	day := now.UTC().Format("20060102")
	callsKey := computeDirectDayKey(flights.hotkey, day, "c")
	failedKey := computeDirectDayKey(flights.hotkey, day, "r")
	networksKey := computeDirectDayKey(flights.hotkey, day, "w")
	networkKey := computeDirectDayKey(flights.hotkey, day, "n:"+sidecar.EvsKeyId(networkId))
	outKey := computeDirectDayKey(flights.hotkey, day, "o")
	redis, err := flights.mainRedis(callsKey, failedKey, networksKey, networkKey, outKey)
	if err != nil {
		return
	}
	calls, err := redis.Increment(ctx, callsKey, self.settings.DirectReceiptCountTtl)
	if err != nil || !failed {
		return
	}
	networkFailures, err := redis.Increment(ctx, networkKey, self.settings.DirectReceiptCountTtl)
	if err != nil {
		return
	}
	read := func(key string) (int64, error) {
		value, found, err := redis.Get(ctx, key)
		if err != nil || !found {
			return 0, err
		}
		return strconv.ParseInt(string(value), 10, 64)
	}
	var networks, failures int64
	if networkFailures == 1 {
		networks, err = redis.Increment(ctx, networksKey, self.settings.DirectReceiptCountTtl)
	} else {
		networks, err = read(networksKey)
	}
	if err != nil {
		return
	}
	if networkFailures <= self.settings.DirectReceiptFailureNetworkDayMaxCount {
		failures, err = redis.Increment(ctx, failedKey, self.settings.DirectReceiptCountTtl)
	} else {
		// past the network's day: alarmed, and counted no further toward its provider
		failures, err = read(failedKey)
	}
	if err != nil {
		return
	}
	if networks < max(self.settings.DirectReceiptFailureNetworkMinCount, 1) ||
		!computeDirectReceiptsPastShare(failures, calls, self.settings.DirectReceiptFailureBasisPoints) {
		return
	}
	first, err := redis.SetIfAbsent(ctx, outKey, []byte{1}, self.settings.DirectReceiptCountTtl)
	if err != nil || !first {
		return
	}
	self.alarm("direct_receipts", "%s's receipts failed in %d of the UTC day's %d settled direct calls: it leaves the catalog until reviewed", provider, failures, calls)
	if self.suspend == nil {
		return
	}
	reason := fmt.Sprintf("receipts failed in %d of %d direct calls on %s (UTC), past %d basis points", failures, calls, day, self.settings.DirectReceiptFailureBasisPoints)
	if err := self.suspend(ctx, provider, reason); err != nil && !errors.Is(err, ErrComputeProviderTransition) {
		self.alarm("direct_receipts_suspend", "%s was not suspended for its receipts: %s", provider, err)
	}
}

// Whether failures pass basisPoints of calls: more than the share, any at all where it is not positive.
func computeDirectReceiptsPastShare(failures int64, calls int64, basisPoints int64) bool {
	if failures <= 0 {
		return false
	}
	if basisPoints <= 0 {
		return true
	}
	hi, lo := bits.Mul64(uint64(failures), 10_000)
	callsHi, callsLo := bits.Mul64(uint64(max(calls, 0)), uint64(basisPoints))
	return callsHi < hi || (callsHi == hi && callsLo < lo)
}

// A UTC day's receipt count of K_P: {cmpp_<k_p>}:d:<day>:<suffix>.
func computeDirectDayKey(hotkey []byte, day string, suffix string) string {
	return ComputeDirectPendingRedisKey(hotkey) + ":d:" + day + ":" + suffix
}

// Releases the call at no charge and forgets it, or, where it is charged already, forgets it as one that was served.
func (self *computeDirectSettler) release(ctx context.Context, flights *computeDirectFlights, call *computeDirectSettleCall, networkId sidecar.Id, opKey sidecar.Id, requestId sidecar.Id) (*computeDirectSettleResult, error) {
	barrierKey := sidecar.EvsKeyId(opKey)
	testHookBarrier(BarrierComputeDirectReleaseBefore, barrierKey)
	state, err := self.ledger.Release(ctx, networkId, opKey)
	testHookBarrier(BarrierComputeDirectReleaseAfter, barrierKey)
	if err != nil {
		return nil, err
	}
	charged := state == controller.ComputeReleaseSettled
	if state == controller.ComputeReleaseGone {
		// booked, or released before by a broker that stopped before it forgot the call: the charge tells, and where it
		// does not read the call stands
		sidecarId, err := sidecar.ParseId(call.record.SidecarId)
		if err != nil {
			return nil, fmt.Errorf("compute direct: a call record names no device")
		}
		if charged, err = self.ledger.ChargedTo(ctx, networkId, opKey, sidecarId); err != nil {
			return nil, err
		}
	}
	if charged {
		// another delivery settled it first: the charge stands, and this one shows nothing more
		self.forgetServed(ctx, flights, call, networkId, requestId)
		return &computeDirectSettleResult{state: protocol.InferSettleState_INFER_SETTLE_STATE_SETTLED}, nil
	}
	self.forget(ctx, flights, call, networkId, requestId)
	return &computeDirectSettleResult{state: protocol.InferSettleState_INFER_SETTLE_STATE_RELEASED}, nil
}

// Forgets the call everywhere the broker kept it.
func (self *computeDirectSettler) forget(ctx context.Context, flights *computeDirectFlights, call *computeDirectSettleCall, networkId sidecar.Id, requestId sidecar.Id) {
	flights.forget(ctx, call.nonce, networkId, requestId)
	flights.forgetPending(ctx, call.nonce)
}

// Forgets the call, which was served, everywhere but in its request's pointer, which says so (forgetServed of the
// flights).
func (self *computeDirectSettler) forgetServed(ctx context.Context, flights *computeDirectFlights, call *computeDirectSettleCall, networkId sidecar.Id, requestId sidecar.Id) {
	if flights.forgetServed(ctx, call.nonce, networkId, requestId) {
		flights.forgetPending(ctx, call.nonce)
	}
}

// Keeps an open call whose hash is gone by nonce in the pending set, past the in-flight index's life.
func (self *computeDirectSettler) keepPastHash(ctx context.Context, flights *computeDirectFlights, call *computeDirectSettleCall, nonceTime time.Time, now time.Time) {
	if !call.pending && !now.Before(nonceTime.Add(self.settings.DirectHashTtl)) {
		self.movePending(ctx, flights, call, now)
	}
}

// Moves the call from the in-flight index to the pending set, its field living until DirectPendingMaxAge from its
// nonce; its hash keeps its own life, which a device's settlement still reads. A move Redis did not take leaves the
// call in the index until its hour ends, and compute_op_recover's day then releases it.
func (self *computeDirectSettler) movePending(ctx context.Context, flights *computeDirectFlights, call *computeDirectSettleCall, now time.Time) {
	life := time.Unix(0, call.nonce).Add(self.settings.DirectPendingMaxAge).Sub(now)
	if life <= 0 {
		return
	}
	if err := flights.putPending(ctx, call.nonce, call.record, life); err != nil {
		return
	}
	call.pending = true
	callsKey := computeDirectCallsKey(flights.hotkey)
	if redis, err := flights.mainRedis(callsKey); err == nil {
		redis.HashDelete(ctx, callsKey, []string{computeDirectNonceField(call.nonce)})
	}
}

// The pending set: {cmpp_<k_p>}:p, a hash of nonce to record, no hash.
func computeDirectPendingKey(hotkey []byte) string {
	return ComputeDirectPendingRedisKey(hotkey) + ":p"
}

// Puts the call of nonce in the pending set for life.
func (self *computeDirectFlights) putPending(ctx context.Context, nonce int64, record *computeDirectRecord, life time.Duration) error {
	pendingKey := computeDirectPendingKey(self.hotkey)
	redis, err := self.mainRedis(pendingKey)
	if err != nil {
		return err
	}
	recordJson, err := json.Marshal(record)
	if err != nil {
		return err
	}
	field := computeDirectNonceField(nonce)
	if err := redis.HashSet(ctx, pendingKey, map[string][]byte{field: recordJson}); err != nil {
		return err
	}
	return redis.HashExpire(ctx, pendingKey, []string{field}, life)
}

// The pending call of nonce, false for none.
func (self *computeDirectFlights) pendingCall(ctx context.Context, nonce int64) (*computeDirectRecord, bool, error) {
	pendingKey := computeDirectPendingKey(self.hotkey)
	redis, err := self.mainRedis(pendingKey)
	if err != nil {
		return nil, false, err
	}
	value, found, err := redis.HashGet(ctx, pendingKey, computeDirectNonceField(nonce))
	if err != nil || !found {
		return nil, false, err
	}
	record, err := computeDirectRecordRead(value)
	if err != nil {
		return nil, false, err
	}
	return record, true, nil
}

// Takes the call of nonce out of the pending set. A failure leaves a field its life ends.
func (self *computeDirectFlights) forgetPending(ctx context.Context, nonce int64) {
	pendingKey := computeDirectPendingKey(self.hotkey)
	redis, err := self.mainRedis(pendingKey)
	if err != nil {
		return
	}
	redis.HashDelete(ctx, pendingKey, []string{computeDirectNonceField(nonce)})
}

// A hash of nonce to record, read whole: each call by nonce, at most maxCount in nonce order, a field that does not
// read passed over.
func (self *computeDirectFlights) listCalls(ctx context.Context, key string, maxCount int) ([]int64, map[int64]*computeDirectRecord, error) {
	redis, err := self.mainRedis(key)
	if err != nil {
		return nil, nil, err
	}
	fieldValues, err := redis.HashGetAll(ctx, key)
	if err != nil {
		return nil, nil, err
	}
	nonces := []int64{}
	nonceRecords := map[int64]*computeDirectRecord{}
	for field, value := range fieldValues {
		nonce, err := strconv.ParseInt(field, 10, 64)
		if err != nil || nonce <= 0 {
			continue
		}
		record, err := computeDirectRecordRead(value)
		if err != nil {
			continue
		}
		nonces = append(nonces, nonce)
		nonceRecords[nonce] = record
	}
	slices.Sort(nonces)
	if maxCount < len(nonces) {
		nonces = nonces[:maxCount]
	}
	return nonces, nonceRecords, nil
}

// The ids the policy maps to the declared entry: the provider's own id for it and the aliases its gate recorded,
// prefixed forms among them (§6.6); none for no target.
func computeDirectDeclaredIds(target *ComputeDirectTarget) []string {
	if target == nil || target.ProviderModelId == "" {
		return nil
	}
	return append([]string{target.ProviderModelId}, target.Aliases...)
}

// The provider's direct models as version lists them, by the provider's own ids: its list as of the call's admission,
// as far as the catalog holds it; none for no version.
func computeDirectListedIds(version *ComputeCatalogVersion, provider ComputeProviderId) []string {
	if version == nil {
		return nil
	}
	ids := []string{}
	for _, entry := range version.Answer.GetModels() {
		if entry.GetKind() == protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT && entry.GetProvider() == string(provider) &&
			entry.GetProviderModelId() != "" {
			ids = append(ids, entry.GetProviderModelId())
		}
	}
	return ids
}

// The version of number among versions, nil for none.
func computeDirectVersion(versions []*ComputeCatalogVersion, number uint64) *ComputeCatalogVersion {
	for _, version := range versions {
		if version.Version == number {
			return version
		}
	}
	return nil
}

// The version's direct entry of provider and model part, nil for none.
func computeDirectVersionEntryByPart(version *ComputeCatalogVersion, provider ComputeProviderId, part string) *protocol.InferCatalogModel {
	for _, entry := range version.Answer.GetModels() {
		if entry.GetKind() == protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT &&
			entry.GetProvider() == string(provider) && entry.GetModel() == part {
			return entry
		}
	}
	return nil
}

// The version's direct entry of provider whose provider id is modelId, nil for none.
func computeDirectVersionEntryById(version *ComputeCatalogVersion, provider ComputeProviderId, modelId string) *protocol.InferCatalogModel {
	if modelId == "" {
		return nil
	}
	for _, entry := range version.Answer.GetModels() {
		if entry.GetKind() == protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT &&
			entry.GetProvider() == string(provider) && entry.GetProviderModelId() == modelId {
			return entry
		}
	}
	return nil
}

// A token count as a units column holds it, at most int64's largest.
func computeDirectCount(count uint64) int64 {
	return int64(min(count, math.MaxInt64))
}

// A usage's cache reads, its cache writes and the longer-lived part of them, each held within what holds it: the reads
// within all the input, the writes within what the reads leave of it, and the longer-lived writes within the writes
// (QD-1884). What a charge prices and its units count alike.
func computeDirectCacheCounts(usage *ComputeUsage) (cached uint64, written uint64, longWritten uint64) {
	cached = min(usage.CachedInputTokens, usage.InputTokens)
	written = min(usage.CacheWriteTokens, usage.InputTokens-cached)
	longWritten = min(usage.CacheWriteLongTokens, written)
	return cached, written, longWritten
}

// A settled call's units for its kind 1 charge (§9.4, §9.6; DESIGN-SECOND-PASS.md entry 25 §50.11): its input, output
// and cache reads, and its cache writes by lifetime as computeDirectUsageCharge priced them, every write in
// CacheWriteTokens and the longer lifetime's part in CacheWriteLongTokens (QD-1884), so the rollups' cache_write_tokens
// and a statement add up to what the charges priced.
func computeDirectUnits(usage *ComputeUsage) model.ComputeUnits {
	cached, written, longWritten := computeDirectCacheCounts(usage)
	return model.ComputeUnits{
		InputTokens:          computeDirectCount(usage.InputTokens),
		OutputTokens:         computeDirectCount(usage.OutputTokens),
		CachedTokens:         computeDirectCount(cached),
		CacheWriteTokens:     computeDirectCount(written),
		CacheWriteLongTokens: computeDirectCount(longWritten),
	}
}

// usage at entry's prices per million tokens, rounded up to the nano-USD (§9.6; DESIGN-SECOND-PASS.md entry 25
// §50.11, D-CACHE-16): its fresh input at the input price, its cached input at the cached price, its cache writes by
// lifetime at the catalog's write price of each, a write the entry prices at nothing charged as plain input, as on
// Chutes (QD-1884's two fields: the longer lifetime's writes, and the rest at the shorter's), and its output, reasoning
// included, at the output price. Reads and writes are parts of all the input, each held within what remains of it.
// Exact in 128 bits, an error past int64.
func computeDirectUsageCharge(usage *ComputeUsage, entry *protocol.InferCatalogModel) (int64, error) {
	if entry.GetInputNanoUsdPerMillion() < 0 || entry.GetOutputNanoUsdPerMillion() < 0 || entry.GetCachedInputNanoUsdPerMillion() < 0 {
		return 0, fmt.Errorf("%w: a negative price", model.ErrComputePrice)
	}
	shortWritePrice, longWritePrice := computeCatalogWritePrices(entry)
	if shortWritePrice < 0 || longWritePrice < 0 {
		return 0, fmt.Errorf("%w: a negative price", model.ErrComputePrice)
	}
	cached, written, longWritten := computeDirectCacheCounts(usage)
	terms := []struct {
		tokens uint64
		price  int64
	}{
		{tokens: usage.InputTokens - cached - written, price: entry.GetInputNanoUsdPerMillion()},
		{tokens: cached, price: entry.GetCachedInputNanoUsdPerMillion()},
		{tokens: written - longWritten, price: shortWritePrice},
		{tokens: longWritten, price: longWritePrice},
		{tokens: usage.OutputTokens, price: entry.GetOutputNanoUsdPerMillion()},
	}
	var sumHi, sumLo uint64
	for _, term := range terms {
		hi, lo := bits.Mul64(term.tokens, uint64(term.price))
		var carry, overflow uint64
		sumLo, carry = bits.Add64(sumLo, lo, 0)
		sumHi, overflow = bits.Add64(sumHi, hi, carry)
		if overflow != 0 {
			return 0, fmt.Errorf("%w: past int64", model.ErrComputePrice)
		}
	}
	const tokensPerPriceUnit = 1_000_000
	if tokensPerPriceUnit <= sumHi {
		return 0, fmt.Errorf("%w: past int64", model.ErrComputePrice)
	}
	quotient, remainder := bits.Div64(sumHi, sumLo, tokensPerPriceUnit)
	if remainder != 0 {
		quotient += 1
	}
	if math.MaxInt64 < quotient {
		return 0, fmt.Errorf("%w: past int64", model.ErrComputePrice)
	}
	return int64(quotient), nil
}

// What URnetwork pays a provider for a call: its own charge at the gamma's newest value where it states one, else the
// catalog charge less the markup, rounded down.
func computeDirectCost(ctx context.Context, settler *computeDirectSettler, provider ComputeProviderId, usage *ComputeUsage, chargeNanoUsd int64, ledger *model.ComputeLedgerSettings) (int64, error) {
	if 0 < usage.ChargeNanoGamma {
		if cost, err := computeDirectProviderCost(ctx, settler, provider, usage); err == nil {
			return cost, nil
		}
	}
	if ledger.MarkupNumerator <= 0 || ledger.MarkupDenominator <= 0 || chargeNanoUsd < 0 {
		return 0, fmt.Errorf("%w: no markup to take out", model.ErrComputePrice)
	}
	hi, lo := bits.Mul64(uint64(chargeNanoUsd), uint64(ledger.MarkupDenominator))
	if uint64(ledger.MarkupNumerator) <= hi {
		return 0, fmt.Errorf("%w: past int64", model.ErrComputePrice)
	}
	quotient, _ := bits.Div64(hi, lo, uint64(ledger.MarkupNumerator))
	return int64(min(quotient, math.MaxInt64)), nil
}

// The provider's own charge for a call in nano-USD at the gamma's newest value: zero where it charged nothing.
func computeDirectProviderCost(ctx context.Context, settler *computeDirectSettler, provider ComputeProviderId, usage *ComputeUsage) (int64, error) {
	if usage.ChargeNanoGamma <= 0 {
		return 0, nil
	}
	if settler.gamma == nil {
		return 0, errors.New("compute direct: no gamma value to price the provider's own charge")
	}
	gammaNanoUsd, err := settler.gamma(ctx, provider)
	if err != nil {
		return 0, err
	}
	return computeNanoGammaToNanoUsd(usage.ChargeNanoGamma, gammaNanoUsd)
}

// A cost times the ledger's markup, rounded up to the nano-USD (§9.6), outside the catalog's per-million steps.
func computeDirectMarkup(costNanoUsd int64, ledger *model.ComputeLedgerSettings) (int64, error) {
	if ledger.MarkupNumerator <= 0 || ledger.MarkupDenominator <= 0 || costNanoUsd < 0 {
		return 0, fmt.Errorf("%w: no markup", model.ErrComputePrice)
	}
	hi, lo := bits.Mul64(uint64(costNanoUsd), uint64(ledger.MarkupNumerator))
	if uint64(ledger.MarkupDenominator) <= hi {
		return 0, fmt.Errorf("%w: past int64", model.ErrComputePrice)
	}
	quotient, remainder := bits.Div64(hi, lo, uint64(ledger.MarkupDenominator))
	if remainder != 0 {
		quotient += 1
	}
	if math.MaxInt64 < quotient {
		return 0, fmt.Errorf("%w: past int64", model.ErrComputePrice)
	}
	return int64(quotient), nil
}

// What builds a ComputeDirectSettleJob.
type ComputeDirectSettleJobArgs struct {
	// Required: the process's Env, whose Redis holds {cmpd_<k_p>} and {cmpp_<k_p>} (the broker's main instance) and whose
	// Db holds the ledger's rows, the catalog's versions and the providers' price reads.
	Env operator.Env
	// Required: the providers' adapters for work under way (ComputeProviderRegistry.Reachable).
	Providers ComputeDirectSettleProviders
	// Required: each direct provider's K_P, public side alone.
	Hotkeys ComputeHotkeySource
	// nil: BAL's over Env.
	Ledger ComputeDirectLedger
	// nil: compute_catalog_version over Env's Db.
	catalogStore computeCatalogVersionStore
	// nil: the newest price read of compute_provider_price over Env's Db.
	Gamma func(ctx context.Context, provider ComputeProviderId) (int64, error)
	// nil: ComputeProviderStore.Suspend over Env's Db.
	Suspend func(ctx context.Context, provider ComputeProviderId, reason string) error
	// nil: DefaultComputeBrokerSettings.
	Settings *ComputeBrokerSettings
	// nil discards.
	Log sidecar.Logger
}

// compute_direct_settle (§14.5): every minute, for each direct provider's K_P, each call in flight whose window has
// passed and each pending call, settled by computeDirectSettle. Built once per process; its Run is what sidecar/work's
// install takes. Safe for concurrent use: each run reads Redis afresh, and two runs meet the ledger's state.
type ComputeDirectSettleJob struct {
	settings  *ComputeBrokerSettings
	env       operator.Env
	providers ComputeDirectSettleProviders
	hotkeys   ComputeHotkeySource
	settler   *computeDirectSettler
	log       sidecar.Logger
}

// The job over args.
func NewComputeDirectSettleJob(args *ComputeDirectSettleJobArgs) (*ComputeDirectSettleJob, error) {
	if args == nil || args.Env == nil || args.Providers == nil || args.Hotkeys == nil {
		return nil, errors.New("compute_direct_settle: an Env, the providers and their hotkeys")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultComputeBrokerSettings()
	}
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	log := args.Log
	if log == nil {
		log = sidecar.NewNoopLogger()
	}
	clock, err := args.Env.Clock()
	if err != nil {
		return nil, err
	}
	env := args.Env
	ledger := args.Ledger
	if ledger == nil {
		ledger = NewComputeDirectLedger(env, settings.ledger())
	}
	catalogStore := args.catalogStore
	gamma := args.Gamma
	if gamma == nil {
		gamma = func(ctx context.Context, provider ComputeProviderId) (int64, error) {
			db, err := env.Db()
			if err != nil {
				return 0, err
			}
			return computeDirectNewestGamma(ctx, NewComputeProviderStore(db, nil), provider)
		}
	}
	suspend := args.Suspend
	if suspend == nil {
		suspend = func(ctx context.Context, provider ComputeProviderId, reason string) error {
			db, err := env.Db()
			if err != nil {
				return err
			}
			_, err = NewComputeProviderStore(db, nil).Suspend(ctx, provider, &ComputeProviderStatusChange{By: settings.DirectReceiptSuspendBy, Reason: reason}, clock.Now())
			return err
		}
	}
	job := &ComputeDirectSettleJob{
		settings:  settings,
		env:       env,
		providers: args.Providers,
		hotkeys:   args.Hotkeys,
		log:       log,
	}
	metrics, _ := env.Metrics()
	job.settler = &computeDirectSettler{
		settings: settings,
		redis: func(keys ...string) (sidecar.Redis, error) {
			if !sidecar.RedisKeysShareTag(keys) {
				return nil, errors.New("CROSSSLOT: the keys of one compute call share no hash tag")
			}
			return env.Redis()
		},
		ledger:    ledger,
		providers: args.Providers,
		versions: func(ctx context.Context) ([]*ComputeCatalogVersion, error) {
			store := catalogStore
			if store == nil {
				db, err := env.Db()
				if err != nil {
					return nil, err
				}
				store = NewComputeCatalogStore(db, settings)
			}
			return store.Newest(ctx, settings.DirectSettleCatalogVersionMaxCount)
		},
		gamma:   gamma,
		suspend: suspend,
		clock:   clock,
		log:     log,
		alarm: func(kind string, format string, args ...any) {
			if metrics != nil {
				metrics.Counter(computeDirectSettleAlarmMetric, "compute faults that alarm, by kind", "kind").Add(1, kind)
			}
			log.Errorf("[compute_direct_settle] "+format, args...)
		},
	}
	return job, nil
}

// The alarms compute_direct_settle raises on taskworker, by kind: the broker's own metric and kinds, which the
// monitor's compute families read.
const computeDirectSettleAlarmMetric = "urnetwork_compute_alarms_total"

// The kind of a direct provider that the process settling its calls cannot ask about them, which pages.
const ComputeAlarmDirectSettleUnread = "direct_settle_unread"

// One run (see the type): every provider whose K_P this process knows, its calls in flight past their windows and its
// pending calls, each settled, a call whose settlement failed left for the next run. A provider with no K_P here was
// signed no direct call, and costs nothing. An error is a K_P's Redis not answering, or calls due at a provider this
// process cannot ask, which it charges nobody for and releases when their day ends; the other providers still run.
func (self *ComputeDirectSettleJob) Run(ctx context.Context) error {
	errs := []error{}
	for _, spec := range computeProviderSpecs {
		if spec.kind != ComputeProviderKindInference {
			continue
		}
		hotkey, err := self.hotkeys.Hotkey(spec.id)
		if err != nil || hotkey == nil || len(hotkey.PublicKey) == 0 {
			continue
		}
		_, unread := self.providers.Reachable(ctx, spec.id)
		openCount, err := self.runProvider(ctx, spec.id, hotkey.PublicKey)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", spec.id, err))
		}
		if unread != nil && 0 < openCount {
			if !errors.Is(unread, sidecar.ErrComputePolicyUnconfirmed) {
				// a process that just started waits for its policy with calls open, which is no fault of a deployment's
				self.settler.alarm(ComputeAlarmDirectSettleUnread, "%d direct calls of %s are due and cannot be asked about here, so they stay held and uncharged until their day ends: %v", openCount, spec.id, unread)
			}
			errs = append(errs, fmt.Errorf("%s: %d direct calls are due and cannot be asked about: %w", spec.id, openCount, unread))
		}
		if ctx.Err() != nil {
			break
		}
	}
	return errors.Join(errs...)
}

// One provider's calls in flight past their windows, then its pending ones. Answers how many of them stay open.
func (self *ComputeDirectSettleJob) runProvider(ctx context.Context, provider ComputeProviderId, hotkey []byte) (openCount int, err error) {
	flights := self.settler.flights(hotkey)
	now := self.settler.clock.Now()
	inFlight, inFlightRecords, err := flights.listCalls(ctx, computeDirectCallsKey(hotkey), self.settings.DirectSettleBatchMaxCount)
	if err != nil {
		return 0, err
	}
	pendingNonces, pendingRecords, err := flights.listCalls(ctx, computeDirectPendingKey(hotkey), self.settings.DirectSettleBatchMaxCount)
	if err != nil {
		return 0, err
	}
	settled := map[int64]bool{}
	settle := func(nonce int64, record *computeDirectRecord, pending bool) {
		if settled[nonce] || record.Provider != string(provider) {
			return
		}
		settled[nonce] = true
		call := &computeDirectSettleCall{provider: provider, hotkey: hotkey, nonce: nonce, record: record, pending: pending}
		if !pending {
			if hash, found, err := flights.hash(ctx, nonce); err == nil && found {
				call.bodySha256 = hash
			}
		}
		result, err := self.settler.computeDirectSettle(ctx, call)
		if err != nil {
			self.log.Warningf("[compute_direct_settle]a call of %s was not settled this run: %s", provider, err)
		}
		if err != nil || result.state == protocol.InferSettleState_INFER_SETTLE_STATE_PENDING {
			openCount += 1
		}
	}
	for _, nonce := range inFlight {
		if now.Before(time.Unix(0, nonce).Add(self.settings.DirectProviderWindow)) {
			// the provider may still take it: its lookup cannot say unknown yet
			continue
		}
		settle(nonce, inFlightRecords[nonce], false)
	}
	for _, nonce := range pendingNonces {
		settle(nonce, pendingRecords[nonce], true)
	}
	return openCount, nil
}

// One gamma's USD value as provider's newest price read gave it.
func computeDirectNewestGamma(ctx context.Context, store *ComputeProviderStore, provider ComputeProviderId) (int64, error) {
	reads, err := store.LatestPriceReads(ctx, provider)
	if err != nil {
		return 0, err
	}
	newest := (*ComputeProviderPriceRead)(nil)
	for _, read := range reads {
		if read.Item == ComputeProviderPriceItemModel && (newest == nil || newest.ReadTime.Before(read.ReadTime)) {
			newest = read
		}
	}
	if newest == nil || newest.GammaNanoUsd <= 0 {
		return 0, fmt.Errorf("compute direct: no price read of %s gives a gamma value", provider)
	}
	return newest.GammaNanoUsd, nil
}

// Whether two hashes are one: a direct call's kept hash and the one a device returned.
func computeDirectSameHash(kept []byte, returned []byte) bool {
	return len(kept) == len(returned) && bytes.Equal(kept, returned)
}

// The settler over an engine: its Redis, ledger, providers, catalog, price reads and policy, a test's where its deps
// set them (broker_settle.go).
func newComputeEngineDirectSettler(engine *ComputeEngine) *computeDirectSettler {
	settings := engine.brokerSettings()
	direct := engine.direct
	test := engine.deps.testDirectSettle
	var providers ComputeDirectSettleProviders = engine.providers
	if test != nil && test.providers != nil {
		providers = test.providers
	}
	gamma := func(ctx context.Context, provider ComputeProviderId) (int64, error) {
		db, err := engine.Env().Db()
		if err != nil {
			return 0, err
		}
		return computeDirectNewestGamma(ctx, NewComputeProviderStore(db, nil), provider)
	}
	suspend := func(ctx context.Context, provider ComputeProviderId, reason string) error {
		db, err := engine.Env().Db()
		if err != nil {
			return err
		}
		_, err = NewComputeProviderStore(db, nil).Suspend(ctx, provider, &ComputeProviderStatusChange{By: settings.DirectReceiptSuspendBy, Reason: reason}, engine.clock.Now())
		return err
	}
	if test != nil && test.gamma != nil {
		gamma = test.gamma
	}
	if test != nil && test.suspend != nil {
		suspend = test.suspend
	}
	return &computeDirectSettler{
		settings:  settings,
		redis:     engine.MainRedis,
		ledger:    direct.ledger(),
		providers: providers,
		versions: func(ctx context.Context) ([]*ComputeCatalogVersion, error) {
			store, err := engine.catalog.store()
			if err != nil {
				return nil, err
			}
			return store.Newest(ctx, settings.DirectSettleCatalogVersionMaxCount)
		},
		gamma:   gamma,
		suspend: suspend,
		clock:   engine.clock,
		log:     engine.log,
		alarm:   engine.alarm,
	}
}

// A test's settlement seams, set on ComputeEngineDeps.testDirectSettle.
type computeDirectSettleTestDeps struct {
	// The providers' adapters for work under way in place of the registry's.
	providers ComputeDirectSettleProviders
	// One gamma's value in place of the price reads'.
	gamma func(ctx context.Context, provider ComputeProviderId) (int64, error)
	// A provider's suspension in place of compute_provider's.
	suspend func(ctx context.Context, provider ComputeProviderId, reason string) error
}

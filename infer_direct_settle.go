//go:build !ios_extension && !sidecar_http

// The direct path's settlement on the device (DESIGN-COMPUTE §6.6's step 4 and its settlement tag, §9.7; R-INFER-6,
// D-INFER-5, IC-17; INFER-M12-05): InferDirectSettlementKeeper keeps each direct call's material, its nonce, hash, any
// receipt and settlement tag, with its name, version, request id and operation key, until the broker answers that the
// call settled, sending it on POST compute/v1/infer/settle (compute-plan-direct-settle-route, QD-1241):
//
//   - at once as the call ends; where the provider served something (a usage or a receipt), the call's end waits at most
//     DirectSettleAnswerWait for the broker's answer, so its usage event carries the charge, the part charged and what
//     URnetwork covered (§9.7); an attempt that served nothing waits for none;
//   - again every DirectSettleRetryInterval while the broker answers pending or does not answer, at the broker's own
//     retry time where it names a later one, until DirectSettleKeepMaxAge from the call's start, past which the broker
//     has released the call at no charge and the material settles nothing; with nothing kept, the loop waits for a call
//     and arms no timer, so an idle keeper wakes no phone;
//   - dropped at the broker's settled or released, and at its invalid, a refusal that the material is no call it
//     admitted, which no retry changes.
//
// Each settled answer that carries its usage goes to the charge's check (INFER-M12-06's inferCheckCharge, through
// InferDirectChargeCheck), which compares it with the usage the device saw.
//
// What it keeps lives in memory, at most DirectSettleKeepMaxCount calls, the oldest dropped past it: a daemon that
// restarts drops what it kept, and the broker's own lookups by nonce settle those calls, or, where its cache lost them
// meanwhile, compute_op_recover's day releases them at no charge, §6.6's "a device that returns nothing" (a reading;
// the review phase may keep them on disk). Nothing kept reaches a log line or an error: the hash, nonce, tag and receipt
// go to the broker alone.
//
// Safe for concurrent use: the kept calls sit under stateLock, and each send runs outside it, one at a time a call.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The broker's route a direct call settles on (§14.3, QD-1241).
const inferDirectSettlePath = "/v1/infer/settle"

// The broker's code for a request it does not take, which no retry of the same material changes: computeservice's
// ComputeRefusalInvalid.
const inferDirectSettleRefusalInvalid = "invalid"

// What the keeper asks the broker. Safe for concurrent use.
type InferDirectSettleBroker interface {
	// POST compute/v1/infer/settle: the broker's answer, or its refusal as a *ComputeServiceError.
	Settle(ctx context.Context, request *protocol.InferSettleRequest) (*protocol.InferSettleAnswer, error)
}

// What the broker answered of a settled call: the usage its charge was made from, its charge, the part charged and what
// URnetwork covered in Usage's charge fields, and the provider's own id for the model that served.
type InferDirectCharge struct {
	Usage         *InferUsage
	ServedModelId string
}

// The check of a settled call's charge against what the device saw (INFER-M12-06's). Safe for concurrent use.
type InferDirectChargeCheck interface {
	Check(ctx context.Context, call *InferDirectCall, charge *InferDirectCharge)
}

// What NewInferDirectSettlementKeeper builds on.
type InferDirectSettlementKeeperArgs struct {
	// Required.
	Settings *InferSettings
	// Required: the broker's settle route.
	Broker InferDirectSettleBroker
	// Nil checks no charge.
	Charges InferDirectChargeCheck
	// Nil reads real time.
	Clock Clock
	// Nil logs nothing.
	Log Logger
}

// One call kept.
type inferDirectKept struct {
	call *InferDirectCall
	// when to send it next, and whether a send is under way
	nextAt  time.Time
	sending bool
}

// §6.6's settlement on the device. See the file header.
type InferDirectSettlementKeeper struct {
	settings *InferSettings
	broker   InferDirectSettleBroker
	charges  InferDirectChargeCheck
	clock    Clock
	log      Logger

	// how many calls are kept, which the loop waits on while it is zero
	keptCount *MonitorValue[int]

	stateLock sync.Mutex
	// by operation key, and in the order kept, oldest first
	opKeyCalls map[Id]*inferDirectKept
	opKeys     []Id
}

var _ InferDirectSettlement = (*InferDirectSettlementKeeper)(nil)

// A keeper over args, its retries run until ctx ends.
func NewInferDirectSettlementKeeper(ctx context.Context, args *InferDirectSettlementKeeperArgs) (*InferDirectSettlementKeeper, error) {
	if args == nil || args.Settings == nil || args.Broker == nil {
		return nil, errors.New("direct settlement: settings and a broker")
	}
	if args.Settings.DirectSettleRetryInterval <= 0 {
		return nil, fmt.Errorf("direct settlement: the retry interval %s is not positive", args.Settings.DirectSettleRetryInterval)
	}
	clock := args.Clock
	if clock == nil {
		clock = RealClock{}
	}
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	keeper := &InferDirectSettlementKeeper{
		settings:   args.Settings,
		broker:     args.Broker,
		charges:    args.Charges,
		clock:      clock,
		log:        log,
		keptCount:  NewMonitorValue(0),
		opKeyCalls: map[Id]*inferDirectKept{},
	}
	go keeper.run(ctx)
	return keeper, nil
}

// See InferDirectSettlement: the file header's first send.
func (self *InferDirectSettlementKeeper) Keep(ctx context.Context, call *InferDirectCall) *InferDirectCharge {
	if call == nil || call.OpKey == (Id{}) || call.Nonce <= 0 || len(call.SettlementTag) == 0 {
		// no authorization's material: nothing the broker would take
		return nil
	}
	now := self.clock.Now()
	served := call.Usage != nil || 0 < len(call.Receipt)
	if call.StartedAt.IsZero() {
		// its keep's bound runs from when it was kept
		copied := *call
		copied.StartedAt = now
		call = &copied
	}
	kept := func() *inferDirectKept {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if _, ok := self.opKeyCalls[call.OpKey]; ok {
			return nil
		}
		kept := &inferDirectKept{call: call, nextAt: now.Add(self.settings.DirectSettleRetryInterval), sending: served}
		self.opKeyCalls[call.OpKey] = kept
		self.opKeys = append(self.opKeys, call.OpKey)
		for max(self.settings.DirectSettleKeepMaxCount, 1) < len(self.opKeys) {
			delete(self.opKeyCalls, self.opKeys[0])
			self.opKeys = self.opKeys[1:]
		}
		self.keptCount.Set(len(self.opKeys))
		return kept
	}()
	if kept == nil || !served {
		return nil
	}
	sendCtx, cancel := context.WithTimeout(ctx, max(self.settings.DirectSettleAnswerWait, 0))
	defer cancel()
	return self.send(sendCtx, kept)
}

// Sends kept once, its outcome deciding whether it stays: the charge of a settled answer that carries its usage, nil
// otherwise.
func (self *InferDirectSettlementKeeper) send(ctx context.Context, kept *inferDirectKept) *InferDirectCharge {
	call := kept.call
	answer, err := self.broker.Settle(ctx, inferDirectSettleRequest(call))
	now := self.clock.Now()
	drop := false
	var charge *InferDirectCharge
	var refusal *ComputeServiceError
	switch {
	case err == nil && (answer.GetState() == protocol.InferSettleState_INFER_SETTLE_STATE_SETTLED ||
		answer.GetState() == protocol.InferSettleState_INFER_SETTLE_STATE_RELEASED):
		drop = true
		charge = inferDirectChargeOf(answer)
	case errors.As(err, &refusal) && refusal.Code == inferDirectSettleRefusalInvalid:
		// the broker takes this material for no call it admitted: a retry sends the same
		drop = true
		self.log.Warningf("[infer]the broker refused a direct call's settlement: %s", refusal.Reason)
	}
	retryAfter := self.settings.DirectSettleRetryInterval
	if err == nil && 0 < answer.GetRetryAfterMs() {
		retryAfter = max(retryAfter, time.Duration(answer.GetRetryAfterMs())*time.Millisecond)
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		kept.sending = false
		kept.nextAt = now.Add(retryAfter)
		if drop || !now.Before(call.StartedAt.Add(self.settings.DirectSettleKeepMaxAge)) {
			self.forgetWithLock(call.OpKey)
		}
	}()
	if charge != nil {
		// a charge that comes after the call ended is counted here alone
		call.charge.record(charge.Usage.ChargeNanoUsd)
		if self.charges != nil {
			self.charges.Check(ctx, call, charge)
		}
	}
	return charge
}

// Forgets the call of opKey.
func (self *InferDirectSettlementKeeper) forgetWithLock(opKey Id) {
	if _, ok := self.opKeyCalls[opKey]; !ok {
		return
	}
	delete(self.opKeyCalls, opKey)
	self.opKeys = slices.DeleteFunc(self.opKeys, func(kept Id) bool {
		return kept == opKey
	})
	self.keptCount.Set(len(self.opKeys))
}

// The calls kept, by operation key, oldest first.
func (self *InferDirectSettlementKeeper) Kept() []Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.opKeys)
}

// Returns once count calls are kept, or ctx ends: how a host waits for what it kept to settle, and a test for the
// loop's sends to have been answered.
func (self *InferDirectSettlementKeeper) AwaitKept(ctx context.Context, count int) error {
	for {
		kept, changed := self.keptCount.Get()
		if kept == count {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		}
	}
}

// Sends every kept call that is due, every DirectSettleRetryInterval while any is kept, until ctx ends; a call past
// DirectSettleKeepMaxAge from its start is dropped unsent. With none kept it waits for one, arming no timer.
func (self *InferDirectSettlementKeeper) run(ctx context.Context) {
	for {
		for {
			kept, changed := self.keptCount.Get()
			if 0 < kept {
				break
			}
			select {
			case <-ctx.Done():
				return
			case <-changed:
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-self.clock.After(self.settings.DirectSettleRetryInterval):
		}
		now := self.clock.Now()
		due := func() []*inferDirectKept {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			due := []*inferDirectKept{}
			for _, opKey := range slices.Clone(self.opKeys) {
				kept := self.opKeyCalls[opKey]
				switch {
				case kept == nil || kept.sending:
				case !now.Before(kept.call.StartedAt.Add(self.settings.DirectSettleKeepMaxAge)):
					self.forgetWithLock(opKey)
				case !now.Before(kept.nextAt):
					kept.sending = true
					due = append(due, kept)
				}
			}
			return due
		}()
		for _, kept := range due {
			if ctx.Err() != nil {
				return
			}
			self.send(ctx, kept)
		}
	}
}

// The settlement request of call: what it kept, as the broker takes it.
func inferDirectSettleRequest(call *InferDirectCall) *protocol.InferSettleRequest {
	return &protocol.InferSettleRequest{
		Model:           call.Name,
		CatalogVersion:  call.CatalogVersion,
		RequestId:       call.RequestId.Bytes(),
		OpKey:           call.OpKey.Bytes(),
		Nonce:           call.Nonce,
		BodySha256:      slices.Clone(call.BodySha256),
		SettlementTag:   slices.Clone(call.SettlementTag),
		SettlementEpoch: call.SettlementEpoch,
		Receipt:         slices.Clone(call.Receipt),
	}
}

// The charge a settled answer carries, nil for one released, or settled with no usage to show.
func inferDirectChargeOf(answer *protocol.InferSettleAnswer) *InferDirectCharge {
	usage := answer.GetUsage()
	if answer.GetState() != protocol.InferSettleState_INFER_SETTLE_STATE_SETTLED || usage == nil {
		return nil
	}
	amount := func(nanoUsd int64) uint64 {
		return uint64(max(nanoUsd, 0))
	}
	return &InferDirectCharge{
		Usage: &InferUsage{
			InputTokens:     usage.GetInputTokens(),
			OutputTokens:    usage.GetOutputTokens(),
			CachedTokens:    usage.GetCachedTokens(),
			ReasoningTokens: usage.GetReasoningTokens(),
			// the cache writes the charge priced by lifetime (entry 25 §50.11, QD-1884), the longer one's never more
			// than all of them
			CacheWriteTokens:      usage.GetCacheWriteTokens(),
			CacheWriteLongTokens:  min(usage.GetCacheWriteLongTokens(), usage.GetCacheWriteTokens()),
			ChargeNanoUsd:         amount(answer.GetChargeNanoUsd()),
			ProviderChargeNanoUsd: amount(answer.GetProviderChargeNanoUsd()),
			CoveredNanoUsd:        amount(answer.GetCoveredNanoUsd()),
			OverrunNanoUsd:        min(amount(answer.GetOverrunNanoUsd()), amount(answer.GetChargeNanoUsd())),
			BindingBudget:         inferDirectBindingBudget(answer),
		},
		ServedModelId: answer.GetServedModel(),
	}
}

// The budget answer's overrun ran past: one of the categories and periods the design names, and nothing else a broker
// may write.
func inferDirectBindingBudget(answer *protocol.InferSettleAnswer) string {
	binding := answer.GetBindingBudget()
	if answer.GetOverrunNanoUsd() <= 0 || !computeBindingBudgetValid(binding) {
		return ""
	}
	return binding
}

// The name the keeper registers its component under.
const inferDirectSettlementComponentName = "infer_direct_settlement"

// Registers the keeper, which every Sidecar on a compute leg constructs, and the direct path's use of it.
func init() {
	registerComputeComponent(inferDirectSettlementComponentName, newSidecarInferDirectSettlementKeeper, nil)
	registerInferDirectSettlement(func(sidecar *Sidecar) InferDirectSettlement {
		return &inferSidecarDirectSettlement{sidecar: sidecar}
	})
}

// The keeper on one Sidecar, its retries on the Sidecar's lifetime, its broker the Sidecar's compute service client and
// its check the Sidecar's charge watch, each looked up at use.
func newSidecarInferDirectSettlementKeeper(sidecar *Sidecar) (*InferDirectSettlementKeeper, error) {
	settings := sidecar.settings.Infer
	if settings == nil {
		settings = DefaultInferSettings()
	}
	ctx := sidecar.ctx
	if ctx == nil {
		// a Sidecar with no lifetime runs no retries: each call is sent once, as it ends
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(context.Background())
		cancel()
	}
	return NewInferDirectSettlementKeeper(ctx, &InferDirectSettlementKeeperArgs{
		Settings: settings,
		Broker:   &inferSidecarDirectSettleBroker{sidecar: sidecar, settings: settings},
		Charges:  &inferSidecarChargeCheck{sidecar: sidecar},
		Clock:    sidecar.clock,
		Log:      sidecar.log,
	})
}

// The direct path's settlement on a Sidecar: its keeper, looked up at use, since the router builds the path before the
// compute components construct.
type inferSidecarDirectSettlement struct {
	sidecar *Sidecar
}

// See InferDirectSettlement.
func (self *inferSidecarDirectSettlement) Keep(ctx context.Context, call *InferDirectCall) *InferDirectCharge {
	keeper, err := sidecarComputeComponent[InferDirectSettlementKeeper](self.sidecar, inferDirectSettlementComponentName)
	if err != nil {
		self.sidecar.log.Warningf("[infer]a direct call's settlement is not kept, so the broker's own lookups settle it: %s", err)
		return nil
	}
	return keeper.Keep(ctx, call)
}

// The broker over a Sidecar's compute service client.
type inferSidecarDirectSettleBroker struct {
	sidecar  *Sidecar
	settings *InferSettings
}

// See InferDirectSettleBroker.
func (self *inferSidecarDirectSettleBroker) Settle(ctx context.Context, request *protocol.InferSettleRequest) (*protocol.InferSettleAnswer, error) {
	client, err := self.sidecar.ComputeServiceClient()
	if err != nil {
		return nil, err
	}
	answer := &protocol.InferSettleAnswer{}
	if err := client.Post(ctx, inferDirectSettlePath, request, answer, self.settings.DirectSettleAnswerMaxByteCount); err != nil {
		return nil, err
	}
	return answer, nil
}

//go:build !ios_extension && !sidecar_http

// Checking a remote call's charge on the device (DESIGN-COMPUTE §6.7, §9.7's step 5, D-BAL-3; R-INFER-6, compute-8;
// INFER-M12-06). inferCheckCharge compares the usage a charge was made from with the usage the device saw: inside the
// ciphertext on the TEE path (INFER-M15-01 calls it) and in the clear on the direct path (the settlement keeper's
// settled answers). A count differs when it is off by more than ChargeMismatchTokenCount tokens and by more than
// ChargeMismatchBasisPoints of the device's count, so a call is raised past the larger of 50 tokens and 2%: a small
// call is not raised for a tokenizer's few tokens, nor a large one below §9.7's "beyond 2%" (a reading of §6.7's "over
// 2% or 50 tokens"). Input, cached input, the input written to the provider's cache and its longer lifetime's part,
// each priced apart (DESIGN-SECOND-PASS.md entry 25 §50.11, QD-1884), and output, reasoning included, are each
// compared.
//
// On a difference InferChargeWatch, one per Sidecar:
//
//   - raises charge_mismatch, a SidecarEvent naming the call's request id, which the apps show (§6.7);
//   - keeps it, the newest ChargeMismatchKeepMaxCount for ChargeMismatchKeepMaxAge, for `ur status`'s inference lines
//     (infer_charge_daemon.go) and Sidecar.InferChargeMismatches, which the apps' compute view reads;
//   - reports the request id with both numbers and the provider to POST compute/v1/infer/dispute (InferDispute), which
//     holds the charge for review: a claim, never a refund.
//
// The direct path's refused receipts (INFER-M12-03's InferDirectReporter) go to the same route, the request id with
// no numbers of their own, so the review holds the call's charge; the broker counts the receipt itself at settlement.
// A web search charge with no search behind it (§21.8's Check row; SRCH-M13-12), which websearch_charges.go finds, is
// raised, kept and filed here too, by DisputeSearch: its two sides count searches, not tokens.
//
// Nothing here logs or keeps a prompt, a receipt, a hash or a tag: a mismatch names the model, the provider, the request
// id and counts. Safe for concurrent use: the kept mismatches sit under stateLock, and each dispute is filed on a
// goroutine of the watch's lifetime, outside it.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A remote call's charge did not match the usage the device saw (§6.7): RequestId names the call, and
// Sidecar.InferChargeMismatches gives its model and both numbers.
const SidecarEventChargeMismatch SidecarEventKind = "charge_mismatch"

// The broker's route a dispute is filed on (§14.3).
const inferDisputePath = "/v1/infer/dispute"

// Whether charged differs from device past settings' tolerance (see the file header): false where either is nil.
func inferCheckCharge(settings *InferSettings, device *InferUsage, charged *InferUsage) bool {
	if device == nil || charged == nil {
		return false
	}
	differs := func(deviceCount uint64, chargedCount uint64) bool {
		difference := max(deviceCount, chargedCount) - min(deviceCount, chargedCount)
		share := deviceCount / 10_000 * settings.ChargeMismatchBasisPoints
		share += deviceCount % 10_000 * settings.ChargeMismatchBasisPoints / 10_000
		return max(settings.ChargeMismatchTokenCount, share) < difference
	}
	return differs(device.InputTokens, charged.InputTokens) || differs(device.CachedTokens, charged.CachedTokens) ||
		differs(device.CacheWriteTokens, charged.CacheWriteTokens) ||
		differs(device.CacheWriteLongTokens, charged.CacheWriteLongTokens) ||
		differs(device.OutputTokens, charged.OutputTokens)
}

// One charge_mismatch as the device keeps it.
type InferChargeMismatch struct {
	// The call's request id, its canonical name and its provider.
	RequestId Id
	Name      string
	Provider  string
	// The usage the device saw, and the usage the charge was made from, with the charge.
	Device  InferUsage
	Charged InferUsage
	// For a web search charge, which counts no tokens: the searches charged; the member's records hold none of them.
	ChargedSearches uint64
	At              time.Time
	// Whether the broker recorded the dispute; and why not, where it did not or has not answered yet.
	Disputed     bool
	DisputeError string
}

// The broker's dispute route. Safe for concurrent use.
type InferDisputeBroker interface {
	// POST compute/v1/infer/dispute: the broker's answer, or its refusal as a *ComputeServiceError.
	Dispute(ctx context.Context, dispute *protocol.InferDispute) (*protocol.InferDisputeAnswer, error)
}

// What NewInferChargeWatch builds on.
type InferChargeWatchArgs struct {
	// Required.
	Settings *InferSettings
	// Required: the dispute route.
	Disputes InferDisputeBroker
	// Raises an event, the Sidecar's; nil raises none.
	Emit func(event SidecarEvent)
	// Nil reads real time.
	Clock Clock
	// Nil logs nothing.
	Log Logger
}

// §6.7's check on one Sidecar. See the file header.
type InferChargeWatch struct {
	ctx      context.Context
	settings *InferSettings
	disputes InferDisputeBroker
	emit     func(event SidecarEvent)
	clock    Clock
	log      Logger

	stateLock sync.Mutex
	// newest last
	mismatches []*InferChargeMismatch
	// disputes under way, which Wait joins
	filing sync.WaitGroup
}

var (
	_ InferDirectChargeCheck = (*InferChargeWatch)(nil)
	_ InferDirectReporter    = (*InferChargeWatch)(nil)
)

// A watch over args, its disputes filed until ctx ends.
func NewInferChargeWatch(ctx context.Context, args *InferChargeWatchArgs) (*InferChargeWatch, error) {
	if args == nil || args.Settings == nil || args.Disputes == nil {
		return nil, errors.New("charge watch: settings and a dispute route")
	}
	clock := args.Clock
	if clock == nil {
		clock = RealClock{}
	}
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	return &InferChargeWatch{
		ctx:      ctx,
		settings: args.Settings,
		disputes: args.Disputes,
		emit:     args.Emit,
		clock:    clock,
		log:      log,
	}, nil
}

// See InferDirectChargeCheck: a direct call's settled charge against the usage the device saw, in the clear.
func (self *InferChargeWatch) Check(ctx context.Context, call *InferDirectCall, charge *InferDirectCharge) {
	if call == nil || charge == nil {
		return
	}
	self.CheckCharge(call.RequestId, call.Name, call.Provider, call.OpKey, call.Usage, charge.Usage)
}

// Checks one remote call's charge (see the file header): device is what the device saw, charged what the charge was
// made from, with its charge; chargeId the charge's operation key, zero where the device holds none. Whether it raised a
// mismatch.
func (self *InferChargeWatch) CheckCharge(requestId Id, name string, provider string, chargeId Id, device *InferUsage, charged *InferUsage) bool {
	if !inferCheckCharge(self.settings, device, charged) {
		return false
	}
	mismatch := &InferChargeMismatch{
		RequestId:    requestId,
		Name:         name,
		Provider:     provider,
		Device:       *device,
		Charged:      *charged,
		At:           self.clock.Now(),
		DisputeError: "not answered yet",
	}
	self.keep(mismatch)
	self.log.Warningf("[infer]charge_mismatch on %s: charged %d in, %d cached, %d written (%d long), %d out; this device saw %d in, %d cached, %d written (%d long), %d out",
		name, charged.InputTokens, charged.CachedTokens, charged.CacheWriteTokens, charged.CacheWriteLongTokens, charged.OutputTokens,
		device.InputTokens, device.CachedTokens, device.CacheWriteTokens, device.CacheWriteLongTokens, device.OutputTokens)
	if self.emit != nil {
		eventRequestId := requestId
		self.emit(SidecarEvent{Kind: SidecarEventChargeMismatch, RequestId: &eventRequestId})
	}
	dispute := &protocol.InferDispute{
		RequestId:     requestId.Bytes(),
		Provider:      provider,
		DeviceUsage:   inferDisputeUsage(device),
		ProviderUsage: inferDisputeUsage(charged),
	}
	if chargeId != (Id{}) {
		dispute.ChargeId = chargeId.Bytes()
	}
	self.file(dispute, mismatch)
	return true
}

// Raises charge_mismatch for one web search charge no search stands behind (§21.8's Check row), once by its request id,
// and files its dispute on ctx: the searches charged against none the member's records hold. A surplus raised before,
// its dispute refused, is only filed again. The broker's refusal is the error.
func (self *InferChargeWatch) DisputeSearch(ctx context.Context, requestId Id, chargeId Id, provider string, chargedSearches uint64) error {
	mismatch, first := self.keepSearch(&InferChargeMismatch{
		RequestId:       requestId,
		Name:            WebSearchToolName,
		Provider:        provider,
		ChargedSearches: chargedSearches,
		At:              self.clock.Now(),
		DisputeError:    "not answered yet",
	})
	if first {
		self.log.Warningf("[infer]charge_mismatch on %s: charged %d searches, and this member's records hold none of them", WebSearchToolName, chargedSearches)
		if self.emit != nil {
			self.emit(SidecarEvent{Kind: SidecarEventChargeMismatch, RequestId: &requestId})
		}
	}
	_, err := self.disputes.Dispute(ctx, &protocol.InferDispute{
		RequestId:     requestId.Bytes(),
		Provider:      provider,
		ChargeId:      chargeId.Bytes(),
		DeviceUsage:   &protocol.InferDisputeUsage{},
		ProviderUsage: &protocol.InferDisputeUsage{Searches: chargedSearches},
	})
	if err != nil {
		self.note(mismatch, false, err.Error())
		return err
	}
	self.note(mismatch, true, "")
	return nil
}

// See InferDirectReporter: a receipt the device refused, reported with its request id so the review holds the call's
// charge. It carries no numbers of its own.
func (self *InferChargeWatch) ReportReceipt(ctx context.Context, report *InferDirectReceiptReport) {
	if report == nil {
		return
	}
	self.log.Warningf("[infer]a receipt from %s failed the device's check and is reported: %s", report.Provider, report.Reason)
	self.file(&protocol.InferDispute{
		RequestId:     report.RequestId.Bytes(),
		Provider:      report.Provider,
		DeviceUsage:   &protocol.InferDisputeUsage{},
		ProviderUsage: &protocol.InferDisputeUsage{},
	}, nil)
}

// Keeps mismatch, the oldest dropped past ChargeMismatchKeepMaxCount.
func (self *InferChargeWatch) keep(mismatch *InferChargeMismatch) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.keepWithLock(mismatch)
}

// Keeps a web search's mismatch unless its request's stands: the one that stands, and whether it is mismatch.
func (self *InferChargeWatch) keepSearch(mismatch *InferChargeMismatch) (*InferChargeMismatch, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, kept := range self.mismatches {
		if 0 < kept.ChargedSearches && kept.RequestId == mismatch.RequestId {
			return kept, false
		}
	}
	self.keepWithLock(mismatch)
	return mismatch, true
}

// See keep; stateLock held.
func (self *InferChargeWatch) keepWithLock(mismatch *InferChargeMismatch) {
	self.mismatches = append(self.mismatches, mismatch)
	if keepCount := max(self.settings.ChargeMismatchKeepMaxCount, 1); keepCount < len(self.mismatches) {
		self.mismatches = slices.Clone(self.mismatches[len(self.mismatches)-keepCount:])
	}
}

// Files dispute on a goroutine of the watch's lifetime, noting its outcome on mismatch where one is given.
func (self *InferChargeWatch) file(dispute *protocol.InferDispute, mismatch *InferChargeMismatch) {
	ctx := self.ctx
	if ctx == nil || ctx.Err() != nil {
		self.note(mismatch, false, "the sidecar is closing")
		return
	}
	self.filing.Add(1)
	go func() {
		defer self.filing.Done()
		if _, err := self.disputes.Dispute(ctx, dispute); err != nil {
			self.log.Warningf("[infer]a dispute was not filed: %s", err)
			self.note(mismatch, false, err.Error())
			return
		}
		self.note(mismatch, true, "")
	}()
}

// Notes a dispute's outcome on mismatch.
func (self *InferChargeWatch) note(mismatch *InferChargeMismatch, disputed bool, disputeError string) {
	if mismatch == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	mismatch.Disputed = disputed
	mismatch.DisputeError = disputeError
}

// Waits for the disputes under way: a test's, and a Sidecar's close.
func (self *InferChargeWatch) Wait() {
	self.filing.Wait()
}

// The mismatches kept within ChargeMismatchKeepMaxAge, newest first, each a copy.
func (self *InferChargeWatch) Mismatches() []*InferChargeMismatch {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	mismatches := []*InferChargeMismatch{}
	for index := len(self.mismatches) - 1; 0 <= index; index -= 1 {
		mismatch := self.mismatches[index]
		if 0 < self.settings.ChargeMismatchKeepMaxAge && self.settings.ChargeMismatchKeepMaxAge <= now.Sub(mismatch.At) {
			continue
		}
		copied := *mismatch
		mismatches = append(mismatches, &copied)
	}
	return mismatches
}

// A usage's numbers as a dispute carries them, none for nil: its cache writes by lifetime among them (QD-1884), the
// longer one's never more than all of them, as the broker refuses a dispute whose are.
func inferDisputeUsage(usage *InferUsage) *protocol.InferDisputeUsage {
	if usage == nil {
		return &protocol.InferDisputeUsage{}
	}
	return &protocol.InferDisputeUsage{
		InputTokens:          usage.InputTokens,
		OutputTokens:         usage.OutputTokens,
		CachedTokens:         usage.CachedTokens,
		CacheWriteTokens:     usage.CacheWriteTokens,
		CacheWriteLongTokens: min(usage.CacheWriteLongTokens, usage.CacheWriteTokens),
	}
}

// The name the watch registers its component under.
const inferChargeWatchComponentName = "infer_charge_watch"

// Registers the watch, which every Sidecar on a compute leg constructs, and the direct path's reporter on it.
func init() {
	registerComputeComponent(inferChargeWatchComponentName, newSidecarInferChargeWatch, func(watch *InferChargeWatch) {
		watch.Wait()
	})
	registerInferDirectReporter(func(sidecar *Sidecar) InferDirectReporter {
		return &inferSidecarChargeCheck{sidecar: sidecar}
	})
}

// The watch on one Sidecar: its disputes through the Sidecar's compute service client, its events the Sidecar's.
func newSidecarInferChargeWatch(sidecar *Sidecar) (*InferChargeWatch, error) {
	settings := sidecar.settings.Infer
	if settings == nil {
		settings = DefaultInferSettings()
	}
	return NewInferChargeWatch(sidecar.ctx, &InferChargeWatchArgs{
		Settings: settings,
		Disputes: &inferSidecarDisputeBroker{sidecar: sidecar, settings: settings},
		Emit:     sidecar.emitEvent,
		Clock:    sidecar.clock,
		Log:      sidecar.log,
	})
}

// This Sidecar's charge watch, or an error wrapping ErrComputeComponentUnavailable that says why there is none.
func (self *Sidecar) InferChargeWatch() (*InferChargeWatch, error) {
	return sidecarComputeComponent[InferChargeWatch](self, inferChargeWatchComponentName)
}

// The charge mismatches this Sidecar kept, newest first (§6.7): what `ur status` and the apps' compute view show.
func (self *Sidecar) InferChargeMismatches() ([]*InferChargeMismatch, error) {
	watch, err := self.InferChargeWatch()
	if err != nil {
		return nil, err
	}
	return watch.Mismatches(), nil
}

// The dispute route over a Sidecar's compute service client.
type inferSidecarDisputeBroker struct {
	sidecar  *Sidecar
	settings *InferSettings
}

// See InferDisputeBroker.
func (self *inferSidecarDisputeBroker) Dispute(ctx context.Context, dispute *protocol.InferDispute) (*protocol.InferDisputeAnswer, error) {
	client, err := self.sidecar.ComputeServiceClient()
	if err != nil {
		return nil, err
	}
	answer := &protocol.InferDisputeAnswer{}
	if err := client.Post(ctx, inferDisputePath, dispute, answer, self.settings.DisputeAnswerMaxByteCount); err != nil {
		return nil, err
	}
	return answer, nil
}

// The settlement keeper's check and the direct path's reporter over a Sidecar's watch, looked up at use.
type inferSidecarChargeCheck struct {
	sidecar *Sidecar
}

// See InferDirectChargeCheck.
func (self *inferSidecarChargeCheck) Check(ctx context.Context, call *InferDirectCall, charge *InferDirectCharge) {
	watch, err := self.sidecar.InferChargeWatch()
	if err != nil {
		self.sidecar.log.Warningf("[infer]a direct call's charge is not checked: %s", err)
		return
	}
	watch.Check(ctx, call, charge)
}

// See InferDirectReporter.
func (self *inferSidecarChargeCheck) ReportReceipt(ctx context.Context, report *InferDirectReceiptReport) {
	watch, err := self.sidecar.InferChargeWatch()
	if err != nil {
		self.sidecar.log.Warningf("[infer]a refused receipt is not reported: %s", err)
		return
	}
	watch.ReportReceipt(ctx, report)
}

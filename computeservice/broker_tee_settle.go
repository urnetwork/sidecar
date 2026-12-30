// Private orchestration of a single streaming attempt. No route, retry, credentials or charge wire.
// Every ambiguous handoff leaves the durable operation for its recovery owner (§9.7).
package computeservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Only an independently authenticated terminal record can release a dispatched request or establish
// what was billed. An unknown usage lookup is never evidence of non-execution. A finished record
// binds provider billing, token counts and the exact admitted operation, including its lookup id.
type computeTeeRecord struct {
	operation computeTeeOperation
	unserved  bool
	usage     ComputeUsage
	billing   computeUsdcRequestUsage
}

// A durable decision. A release before account admission has no account hold to drop.
type computeTeeOutcome struct {
	release       bool
	accountHeld   bool
	usage         ComputeUsage
	units         computeUsdcUnits
	chargeNanoUsd int64
}

// The internal result available to the future broker-owned usage encoder after both ledgers confirm.
type computeTeeCharge struct {
	opKey         sidecar.Id
	usage         ComputeUsage
	chargeNanoUsd int64
}

// A read-only extension supplied by the account owner. It must read a committed account row,
// including its original reservation amount after release. An absent row, a served request or a
// failed lookup cannot prove release. No existing store is assumed to provide this capability.
type computeTeeAccountHistory interface {
	disposition(context.Context, computeUsdcAccountRef, sidecar.Id) (computeTeeReservation, error)
}

// The account's own identity includes provider, configured account and unit. Unknown states refuse.
type computeTeeReservation struct {
	account      computeUsdcAccountRef
	requestId    sidecar.Id
	reserveUnits computeUsdcUnits
	state        string
}

const (
	computeTeeReservationHeld     = "held"
	computeTeeReservationReleased = "released"
)

// A call that nothing ran for: it never went out, or the provider refused it. Both holds went back.
type computeTeeRefusal struct {
	// The provider's status, or a 503 where the broker didn't send the call.
	status int
}

// See error.
func (self *computeTeeRefusal) Error() string {
	return fmt.Sprintf("%v: %d", errComputeTeeRefused, self.status)
}

// Every such call is errComputeTeeRefused.
func (self *computeTeeRefusal) Is(target error) bool {
	return target == errComputeTeeRefused
}

// The status some serving stacks answer at capacity with, which net/http does not name.
const computeTeeStatusOverloaded = 529

// Whether a provider's status says that it refused the call before it ran: every 4xx, and the two of a full instance.
// Any other failure may have come after the call ran.
func computeTeeRefusedStatus(status int) bool {
	return 400 <= status && status < 500 || status == http.StatusServiceUnavailable || status == computeTeeStatusOverloaded
}

// The status the device is told: the provider's, but a 502 for one about URnetwork's own account there, which the
// person can do nothing about. The device moves a call on from a 503, an instance at capacity, and there is one account
// for every instance, so the next ones would refuse it as well.
func (self *computeTeeRefusal) deviceStatus() int {
	switch self.status {
	case http.StatusUnauthorized, http.StatusPaymentRequired, http.StatusForbidden, http.StatusProxyAuthRequired:
		return http.StatusBadGateway
	}
	return self.status
}

// Whether request is the guarded network's and device's.
func (self computeTeeRequest) names(request *ComputeRequest) bool {
	if request == nil || request.writer == nil || request.Ctx == nil {
		return false
	}
	caller := request.Caller
	return caller != nil && caller.NetworkId == self.networkId && caller.SidecarId == self.sidecarId
}

// A hold belongs to the guarded network and device before the HTTP response is committed.
func (self computeTeeRequest) ownsRequest(request *ComputeRequest) bool {
	return self.names(request) && request.Ctx.Err() == nil
}

// A stream must still carry the exact guarded request whose two holds were confirmed.
func (self computeTeeRequest) owns(stream *ComputeStream) bool {
	return self.carries(stream) && stream.request.Ctx.Err() == nil
}

// owns for a call that went out: a device that left since still pays for it, so its request need not be live.
func (self computeTeeRequest) carries(stream *ComputeStream) bool {
	if stream == nil || !self.names(stream.request) || stream.request.stream != stream {
		return false
	}
	writer, ok := stream.request.writer.ResponseWriter.(*computeInferWriter)
	return ok && writer != nil && writer.request == stream.request
}

// The caller's authenticated selection must match the existing nine-field header. Informational
// token maxima can never reduce a hold. A streamed call has the bounded frame relay and a buffered one
// (stream false) the whole-answer carriage of QD-1832.
func (self computeTeeRequest) matches(header *protocol.ComputeInferHeader) bool {
	return header != nil && header.Model == self.model && header.CatalogVersion == self.catalogVersion &&
		bytes.Equal(header.RequestId, self.requestId[:]) &&
		((self.agentId == (sidecar.Id{}) && len(header.AgentId) == 0) ||
			(self.agentId != (sidecar.Id{}) && bytes.Equal(header.AgentId, self.agentId[:])))
}

// Accept only the very grant checked inside the transaction. A confirmed hold without a working
// pre-send lookup can be released locally, but can never authorize an invoke.
func (self *computeTeeBroker) consume(ctx context.Context, pick computeTeePick) (computeTeeOperation, error) {
	var empty computeTeeOperation
	hold, err := pick.terms.hold()
	if err != nil || hold <= 0 {
		return empty, errComputeTeeRefused
	}
	var locked computeTeeGrant
	op, err := self.operations.consumeAndHold(ctx, pick, hold, func(grant computeTeeGrant, now time.Time) bool {
		if ctx.Err() != nil || !pick.valid(grant, now) {
			return false
		}
		locked = grant
		return true
	})
	if refused := (*computeTeeHoldRefused)(nil); errors.As(err, &refused) && locked != (computeTeeGrant{}) {
		return empty, refused
	}
	if err != nil || locked == (computeTeeGrant{}) || op.grant != locked || op.opKey == (sidecar.Id{}) || op.holdNanoUsd != hold {
		// Never release an operation the store failed to identify as this invocation's fresh claim.
		return empty, errComputeTeePending
	}
	if !computePrepareTokenValid(op.lookupId, self.settings.IdMaxByteCount) || !pick.valid(locked, self.now()) ||
		ctx.Err() != nil {
		return empty, self.beforeSend(ctx, op, false)
	}
	confirmed, err := self.authority.canRecover(ctx, op)
	if err != nil || confirmed != op.dispatch() {
		return empty, self.beforeSend(ctx, op, false)
	}
	return op, nil
}

// A failure here precedes any possible provider execution. Allow bounded cleanup even when the
// device canceled. An unresolved account or ledger write remains visible for reconciliation.
// Once both holds are back the request id is too, so that the device can go to its next instance with it. A failed
// reopen leaves the request spent, which refuses that next call and loses nothing else.
func (self *computeTeeBroker) beforeSend(ctx context.Context, op computeTeeOperation, accountHeld bool) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), self.settings.SettleTimeout)
	defer cancel()
	if self.release(ctx, op, accountHeld) != nil {
		return errComputeTeePending
	}
	_ = self.operations.reopen(ctx, op, computeTeeOutcome{release: true, accountHeld: accountHeld})
	return errComputeTeeRefused
}

// beforeSend for a dispatched call that nothing ran for: the refusal the device is told, once both holds are back.
func (self *computeTeeBroker) refuse(ctx context.Context, op computeTeeOperation, status int) error {
	if err := self.beforeSend(ctx, op, true); err != errComputeTeeRefused {
		return err
	}
	return &computeTeeRefusal{status: status}
}

// Persist the release decision before touching either balance. A conflicting terminal decision,
// lost acknowledgment or missing reservation requires reconciliation.
func (self *computeTeeBroker) release(ctx context.Context, op computeTeeOperation, accountHeld bool) error {
	outcome := computeTeeOutcome{release: true, accountHeld: accountHeld}
	finished, err := self.operations.record(ctx, op, outcome)
	if err != nil {
		return errComputeTeePending
	}
	if finished {
		return nil
	}
	if (accountHeld && !self.released(ctx, op)) ||
		self.operations.finish(ctx, op, outcome) != nil {
		return errComputeTeePending
	}
	return nil
}

// Do not repeat an account release after a lost finish acknowledgment. If the release itself
// lost its reply, only an exact durable released row can confirm it. Missing is never released.
func (self *computeTeeBroker) released(ctx context.Context, op computeTeeOperation) bool {
	terms := op.grant.pick.terms
	history, ok := self.account.store.(computeTeeAccountHistory)
	if !ok || terms.account != self.account.account() || terms.reserveUnits <= 0 || op.opKey == (sidecar.Id{}) {
		return false
	}
	want := computeTeeReservation{account: terms.account, requestId: op.opKey, reserveUnits: terms.reserveUnits}
	row, err := history.disposition(ctx, want.account, want.requestId)
	if err != nil || ctx.Err() != nil {
		return false
	}
	want.state = computeTeeReservationHeld
	if row == want {
		// A failed write acknowledgment does not establish either disposition. Read the primary.
		_ = self.account.release(ctx, op.opKey)
		row, err = history.disposition(ctx, want.account, want.requestId)
	}
	want.state = computeTeeReservationReleased
	return err == nil && ctx.Err() == nil && row == want
}

// Resume a frozen release by exact operation identity, including a definite failure *before* a
// usable provider lookup was assigned. A blank lookup alone never authorizes a refund. The store
// must have committed this release decision and must confirm it again on the idempotent record.
func (self *computeTeeBroker) resumeRelease(ctx context.Context, op computeTeeOperation) error {
	if !self.ready() || ctx.Err() != nil || op.opKey == (sidecar.Id{}) ||
		op.grant.pick.terms.account != self.account.account() {
		return errComputeTeePending
	}
	ctx, cancel := context.WithTimeout(ctx, self.settings.SettleTimeout)
	defer cancel()
	stored, decision, err := self.operations.recorded(ctx, op.opKey)
	if err != nil || ctx.Err() != nil || stored != op ||
		decision != (computeTeeOutcome{release: true, accountHeld: decision.accountHeld}) {
		return errComputeTeePending
	}
	return self.release(ctx, op, decision.accountHeld)
}

// The relay must observe a real EOF. At the exact bound, probe one byte without ever forwarding
// the excess byte or fabricating EOF for a prefix of the provider's response.
type computeTeeAnswer struct {
	io.ReadCloser
	remaining int64
	read      bool
}

// Count the complete answer as well as bounding each frame independently.
func (self *computeTeeAnswer) Read(p []byte) (int, error) {
	if self.remaining == 0 && len(p) != 0 {
		var extra [1]byte
		n, err := self.ReadCloser.Read(extra[:])
		if n != 0 {
			return 0, errComputeTeePending
		}
		return 0, err
	}
	n, err := self.ReadCloser.Read(p[:min(int64(len(p)), self.remaining)])
	self.remaining -= int64(n)
	self.read = self.read || n > 0
	return n, err
}

// The provider answered a dispatched call with this status and no answer, after which the call may have run (a refusal
// after which nothing ran is a computeTeeRefused). The status is relayed to the device
// (computeInferStatusEvent), which decides whether its call moves. It proves nothing of what ran: the holds stay for the
// authenticated lookup, as after any other failure.
type computeTeeProviderStatus struct {
	status int
}

// See error.
func (self *computeTeeProviderStatus) Error() string {
	return "the provider answered " + strconv.Itoa(self.status)
}

// The customer's ledger refused the hold of a call whose grant this invocation spent. Only that winner reads which of
// the balance and the budgets ran out (§6.6).
type computeTeeHoldRefused struct {
	refusal *ComputeRefusal
}

// See error.
func (self *computeTeeHoldRefused) Error() string {
	return "the ledger refused the hold: " + string(self.refusal.Code)
}

// Opening the downstream stream transfers responsibility for both holds from the route to the dispatcher.
type computeTeeInvocation struct {
	request *ComputeRequest
	op      computeTeeOperation
	call    ComputeInvoke
}

// Reserve before the first header flush so the caller can distinguish an unfunded account from
// a successful empty stream. A replay or an ambiguous claim carries no new capacity information.
func (self *computeTeeBroker) admitInvocation(ctx context.Context, request computeTeeRequest, header *protocol.ComputeInferHeader,
	envelope []byte, guarded *ComputeRequest) (*computeTeeInvocation, *ComputeRefusal, error) {
	if !self.ready() || !request.matches(header) || len(envelope) == 0 || len(envelope) > self.settings.EnvelopeMaxByteCount ||
		!computePrepareTokenValid(header.InstanceId, self.settings.Instances.InstanceIdMaxByteCount) ||
		!computePrepareTokenValid(header.E2ENonce, self.settings.Instances.NonceMaxByteCount) ||
		!request.ownsRequest(guarded) || guarded.answered {
		return nil, nil, errComputeTeeRefused
	}
	call := ComputeInvoke{InstanceId: header.InstanceId, E2eNonce: header.E2ENonce,
		Envelope: slices.Clone(envelope), Stream: header.Stream}
	terms, ok := self.authorized(ctx, request)
	if !ok || !request.ownsRequest(guarded) {
		return nil, nil, errComputeTeeRefused
	}
	if refusal := guarded.Engine().paymentPause(ctx); refusal != nil {
		return nil, refusal, errComputeTeeRefused
	}
	call.ModelId = terms.route.modelId
	pick := computeTeePick{terms: terms, instance: call.InstanceId, nonceHash: sha256.Sum256([]byte(call.E2eNonce))}
	op, err := self.consume(ctx, pick)
	if refused := (*computeTeeHoldRefused)(nil); errors.As(err, &refused) {
		return nil, refused.refusal, errComputeTeeRefused
	}
	if err != nil {
		return nil, nil, err
	}
	if ctx.Err() != nil || !pick.valid(op.grant, self.now()) || !request.ownsRequest(guarded) {
		return nil, nil, self.beforeSend(ctx, op, false)
	}
	if refused := self.account.admit(ctx, request.networkId, op.opKey, terms.reserveUnits); refused != nil {
		if refused.Code != ComputeRefusalCapacity && refused.Code != ComputeRefusalHeld {
			return nil, nil, errComputeTeePending
		}
		if err := self.beforeSend(ctx, op, false); err != errComputeTeeRefused {
			return nil, nil, err
		}
		if refused.Code == ComputeRefusalHeld {
			return nil, refused, errComputeTeeRefused
		}
		return nil, self.capacity(), errComputeTeeRefused
	}
	if refusal := guarded.Engine().paymentPause(ctx); refusal != nil {
		return nil, refusal, self.beforeSend(ctx, op, true)
	}
	if limited, ok := self.adapter.(computeTeeSpendAdapter); ok {
		if err := limited.permitSpend(ctx, op.dispatch()); err != nil {
			guarded.Engine().log.Warningf("[compute] a Chutes call was refused before it was sent, at no charge: %v", err)
			return nil, self.capacity(), self.beforeSend(ctx, op, true)
		}
	}
	return &computeTeeInvocation{request: guarded, op: op, call: call}, nil, nil
}

// The sole dispatch point. No alternative provider is consulted. After handoff even a transport
// error can mean the call ran. Recheck identity, deadlines and the stop after any blocking admission.
// From the send on, the provider runs the call and is paid for it whether the device stays or not, so what follows
// the send takes no notice of a device that left: the answer is read on where it alone says what the call used, until
// the same deadline or the engine's end, and the call is settled by what was made (owner decision 1283).
func (self *computeTeeBroker) invoke(ctx context.Context, admitted *computeTeeInvocation, stream *ComputeStream) (*computeTeeCharge, error) {
	op, call := admitted.op, admitted.call
	pick := op.grant.pick
	terms := pick.terms
	request := terms.request
	if !request.owns(stream) || stream.request != admitted.request || !pick.valid(op.grant, self.now()) || ctx.Err() != nil {
		return nil, self.beforeSend(ctx, op, true)
	}
	if self.operations.beginDispatch(ctx, op) != nil {
		return nil, errComputeTeePending
	}
	deadline := self.sendUntil(ctx, terms, op.grant.expires)
	if deadline.IsZero() || admitted.request.Engine().paymentPause(ctx) != nil || !pick.valid(op.grant, self.now()) || !request.owns(stream) {
		return nil, self.refuse(ctx, op, http.StatusServiceUnavailable)
	}
	select {
	case <-stream.closed:
		return nil, self.refuse(ctx, op, http.StatusServiceUnavailable)
	case <-stream.Done():
		return nil, self.refuse(ctx, op, http.StatusServiceUnavailable)
	case <-ctx.Done():
		return nil, self.refuse(ctx, op, http.StatusServiceUnavailable)
	default:
	}
	ctx, cancel := self.sent(ctx, admitted.request.Engine())
	defer cancel()
	dispatch := op.dispatch()
	reply, submitted, err := self.adapter.invoke(ctx, dispatch, deadline, call)
	// An explicit refusal, before submission or as the provider's own answer, leaves both holds with the broker. A
	// transport error or an inconsistent dispatch receipt always requires reconciliation.
	if errors.Is(err, errComputeTeeRefused) && submitted == (computeTeeDispatch{}) && reply == nil {
		status := http.StatusServiceUnavailable
		var refusal *computeTeeRefusal
		if errors.As(err, &refusal) {
			status = refusal.status
			admitted.request.Engine().log.Warningf("[compute] Chutes refused a call, at no charge: %v", err)
		} else {
			admitted.request.Engine().log.Warningf("[compute] a Chutes call was refused before it was sent, at no charge: %v", err)
		}
		return nil, self.refuse(ctx, op, status)
	}
	if refused := (*computeTeeProviderStatus)(nil); errors.As(err, &refused) && submitted == dispatch && request.owns(stream) {
		// the hold's disposition does not wait on whether the device read this
		_ = stream.Send(computeInferStatusEvent, []byte(strconv.Itoa(refused.status)))
		return nil, errComputeTeePending
	}
	if err != nil || submitted != dispatch || !request.carries(stream) || reply == nil || reply.Body == nil ||
		!computePrepareTokenValid(reply.RequestId, self.settings.IdMaxByteCount) {
		if reply != nil && reply.Body != nil {
			reply.Body.Close()
		}
		return nil, errComputeTeePending
	}
	answer := &computeTeeAnswer{ReadCloser: reply.Body, remaining: self.settings.AnswerMaxByteCount}
	if reply.meter != nil {
		cut := relayComputeInferMetered(ctx, stream, answer, computeInferChutesSseLf, self.settings.FrameMaxByteCount, reply.meter,
			uint64(terms.contextWindow), uint64(terms.maxOutput))
		// the read may have taken the whole deadline, so the settlement has its own
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*self.settings.SettleTimeout)
		defer cancel()
		if err := self.relayed(ctx, op, reply, cut, admitted.request.Engine()); err != nil {
			return nil, err
		}
		return self.settle(ctx, op, reply.RequestId)
	} else if call.Stream {
		if relayComputeInferBody(ctx, stream, answer, computeInferChutesSseLf, self.settings.FrameMaxByteCount) != nil || !answer.read {
			return nil, errComputeTeePending
		}
	} else if relayComputeInferBuffered(ctx, stream, answer) != nil || !answer.read {
		return nil, errComputeTeePending
	}
	return self.settle(ctx, op, reply.RequestId)
}

// ctx without the request's own end, under its deadline, and ended with every request when the engine's drain is over,
// so that a deployment too leaves time to settle by what was made.
func (self *computeTeeBroker) sent(ctx context.Context, engine *ComputeEngine) (context.Context, context.CancelFunc) {
	var cancel context.CancelFunc
	if until, ok := ctx.Deadline(); ok {
		ctx, cancel = context.WithDeadline(context.WithoutCancel(ctx), until)
	} else {
		ctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), self.settings.InvokeTimeout)
	}
	if engine.endCtx == nil {
		return ctx, cancel
	}
	stop := context.AfterFunc(engine.endCtx, cancel)
	return ctx, func() {
		stop()
		cancel()
	}
}

// Gives the authority what an answer that alone says it used, read as far as cut says: the last count of an answer read
// to its end, and of one that was cut off what was made of it (owner decision 1283), whether the person, the deadline, a
// limit or a deployment ended it, so that cutting answers off is never cheaper than reading them. The counts are held to
// the admitted limits, past which the relay ends the answer, so nobody pays more than the hold they saw. Nothing is
// charged for an answer without a count, of which the device got nothing either, nor, unless ChargeBrokenOff says so,
// for one the provider broke off: both holds go back at once. That isn't told as a refusal, since the call may have run,
// so nothing repeats it by itself (owner decision 1246). An error leaves nothing to settle.
func (self *computeTeeBroker) relayed(ctx context.Context, op computeTeeOperation, reply *ComputeInvokeStream, cut error, engine *ComputeEngine) error {
	log := engine.log
	authority, ok := self.authority.(computeTeeServedAuthority)
	if !ok {
		log.Warningf("[compute] nothing here settles a Chutes call by its answer: %s", op.opKey)
		return errComputeTeePending
	}
	usage, counted := reply.meter.counted()
	if cut != nil {
		usage, counted = reply.meter.made()
	}
	brokenOff := errors.Is(cut, errComputeInferBrokenOff) && !self.settings.ChargeBrokenOff
	if !counted || brokenOff {
		switch {
		case errors.Is(cut, errComputeInferUncounted):
			// Chutes writes a count before every piece: its form changed, or an app asked for an answer that hides its count
			engine.alarm("chutes_usage", "a Chutes answer came without a count, so none of it went on and it costs nothing: %s", op.opKey)
		case counted:
			log.Warningf("[compute] Chutes broke an answer off, so it costs nothing: %s: %v", op.opKey, cut)
		default:
			log.Warningf("[compute] nothing came of a Chutes answer, so it costs nothing: %s: %v", op.opKey, cut)
		}
		engine.teeUnpaid.note(op.grant.pick.terms.request.networkId, self.now(), self.settings.UnpaidCallWindow)
		if self.release(ctx, op, true) != nil {
			return errComputeTeePending
		}
		return errComputeTeeUnserved
	}
	if cut != nil {
		log.Warningf("[compute] a Chutes answer was cut off, so it costs what was made of it: %s: %v", op.opKey, cut)
	}
	terms := op.grant.pick.terms
	if uint64(terms.contextWindow) < usage.InputTokens || uint64(terms.maxOutput) < usage.OutputTokens {
		log.Warningf("[compute] a Chutes call used more than its model's limits, so it is settled at them: %s", op.opKey)
		usage.InputTokens, usage.OutputTokens = min(usage.InputTokens, uint64(terms.contextWindow)), min(usage.OutputTokens, uint64(terms.maxOutput))
		usage.CachedInputTokens = min(usage.CachedInputTokens, usage.InputTokens)
		usage.ReasoningTokens = min(usage.ReasoningTokens, usage.OutputTokens)
	}
	usage.RequestId, usage.ModelId = reply.RequestId, terms.route.modelId
	if err := authority.served(ctx, op, usage); err != nil {
		log.Warningf("[compute] a Chutes call stays open: %s: %v", op.opKey, err)
		return errComputeTeePending
	}
	return nil
}

// Source the actual charge only from the authenticated lookup. The stream's request id is an
// additional cross-check, never the recovery authority. Reconciliation may have no reply id.
// The ledger compares the entire operation to its committed admission before recording a decision.
func (self *computeTeeBroker) settle(ctx context.Context, op computeTeeOperation, replyId string) (*computeTeeCharge, error) {
	if !self.canSettle() || ctx.Err() != nil || op.opKey == (sidecar.Id{}) {
		return nil, errComputeTeePending
	}
	if !computePrepareTokenValid(op.lookupId, self.settings.IdMaxByteCount) {
		if replyId == "" && self.resumeRelease(ctx, op) == nil {
			return nil, errComputeTeeUnserved
		}
		return nil, errComputeTeePending
	}
	ctx, cancel := context.WithTimeout(ctx, self.settings.SettleTimeout)
	defer cancel()
	terms := op.grant.pick.terms
	hold, err := terms.hold()
	if err != nil || hold <= 0 || hold != op.holdNanoUsd || terms.account != self.account.account() {
		return nil, errComputeTeePending
	}
	record, err := self.authority.authenticate(ctx, op)
	if err != nil || ctx.Err() != nil || record.operation != op {
		return nil, errComputeTeePending
	}
	if record.unserved {
		if replyId != "" || record.usage != (ComputeUsage{}) || record.billing != (computeUsdcRequestUsage{}) ||
			self.release(ctx, op, true) != nil {
			return nil, errComputeTeePending
		}
		return nil, errComputeTeeUnserved
	}
	usage := record.usage
	if usage.State != ComputeUsageFinished || usage.ModelId != terms.route.modelId ||
		!computePrepareTokenValid(usage.RequestId, self.settings.IdMaxByteCount) ||
		(replyId != "" && usage.RequestId != replyId) || usage.InputTokens > uint64(terms.contextWindow) ||
		usage.OutputTokens > uint64(terms.maxOutput) || usage.CachedInputTokens > usage.InputTokens ||
		usage.CacheWriteTokens > usage.InputTokens-usage.CachedInputTokens || usage.CacheWriteLongTokens > usage.CacheWriteTokens ||
		usage.ReasoningTokens > usage.OutputTokens {
		return nil, errComputeTeePending
	}
	charge, err := computeDirectUsageCharge(&usage, &protocol.InferCatalogModel{
		InputNanoUsdPerMillion:       terms.inputPrice,
		CachedInputNanoUsdPerMillion: terms.cachedPrice,
		OutputNanoUsdPerMillion:      terms.outputPrice,
	})
	if err != nil || charge < 0 || charge > hold {
		return nil, errComputeTeePending
	}
	units, err := self.authority.priceUnits(ctx, terms, usage)
	key := computeUsdcRequestRef{account: terms.account, railId: terms.billingScope,
		requestId: op.opKey, providerRequestId: usage.RequestId}
	if err != nil || units < 0 || units > terms.reserveUnits || ctx.Err() != nil ||
		record.billing != (computeUsdcRequestUsage{key: key, state: ComputeUsageFinished, units: units}) {
		return nil, errComputeTeePending
	}
	outcome := computeTeeOutcome{accountHeld: true, usage: usage, units: units, chargeNanoUsd: charge}
	finished, err := self.operations.record(ctx, op, outcome)
	if err != nil {
		return nil, errComputeTeePending
	}
	if !finished {
		result, err := self.account.settle(ctx, computeUsdcRequestCharge{key: key, units: units}, &record.billing)
		if err != nil || result != computeUsdcReconcileMatched || self.operations.finish(ctx, op, outcome) != nil {
			return nil, errComputeTeePending
		}
	}
	return &computeTeeCharge{opKey: op.opKey, usage: usage, chargeNanoUsd: charge}, nil
}

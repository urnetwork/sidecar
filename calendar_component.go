//go:build !ios_extension && !sidecar_http

// The calendar component, kind 25's effect (DESIGN-COMPUTE §23.9's At dispatch and Receipts and its read table, §16.3's
// kind 25 rows; R-MAILCAL-6, D-MAILCAL-11, IC-18, D-MCP-11, AU3, AU4; MAILCAL-M13-07). It registers kind 25's Lookup on
// its Sidecar as it starts, since a kind without one is refused before its Reserve (DESIGN §5.4), and the calendar
// tools hand the gate its effect (CalendarComponent.Effect). One use of an approval is one effect of up to 20 writes,
// each under a receipt of its own (calendar_receipt.go), and the effect's Run and its Lookup run the same dispatch, so
// a restart, a retry and a first run each pick up where the receipts stand:
//
//	selected  the events every decision the use spends on selects (ApprovalDecision.selected; an approver's device
//	          signs at least one), in index order; an index left out gets no receipt and is never sent, its event
//	          answering declined. One a later decision leaves out once it was sent is settled by its receipt, as any is,
//	          but never sent again: what a read does not settle is uncertain
//	recheck   before its first write, and before any it resumes, it reads the link from field 54's repo, recomputes its
//	          target and reads the calendar's sharing and publishing again, and writes nothing, answering
//	          destination_changed for every event still to send, unless the repo id is field 54's, the target field
//	          55's and the audience field 52's: the use is then spent with nothing more written, and the model's next
//	          call files a new request. So is a use whose link the provider refuses (link_rejected): nothing goes until
//	          the person sets the link again. Any other read that fails writes nothing and leaves the use uncertain for
//	          a retry, as a refused link leaves an event already sending
//	send      each selected event without a receipt, one at a time in index order, within the use's expiry (the
//	          decisions' not_after): its receipt fsynced as sending, then its request, then its result fsynced, done
//	          with the revision written and the resource's reference, not_done with a code, or conflict. An addition
//	          goes only where its UID is absent (If-None-Match: *), a change or removal only at the revision the
//	          action names (If-Match), each rebuilt from the action as stored, never from the agent's call; a write to
//	          one occurrence is an override, or an EXDATE, in its series at the series' revision. A lost answer (a
//	          timeout, a broken connection, a 5xx, an answer past its cap) leaves it sending, and the dispatch stops
//	          there, so a crash or a loss leaves at most one sending; a refusal the provider answered (a 4xx) proves
//	          nothing was written. Past the use's expiry an unsent event gets not_done
//	settle    a receipt left sending is settled by a read no sooner than SendingReceiptReadAfter after it, by §23.9's
//	          CalDAV row: an addition whose UID stands is done, and one absent is sent again under If-None-Match: *
//	          where it has no attendees, uncertain where it has; a change found at the revision named is sent again
//	          under the same If-Match, at another revision holding what was approved done, else uncertain; a removal
//	          at the revision named sent again, at another conflict, gone uncertain. What is sent again and finds the
//	          event moved is read once more, since its first request may have applied late, never taken as a conflict
//	          of its own. Google's and Microsoft's rows are MAILCAL-M13-12's; a link of their forms is no client here
//	          yet, so it never reaches a write
//	again     the effect's Run waits out a lost answer's time and settles it, at most SendingSettleMaxCount times a
//	          call, then sends what was left; a later write call on the link settles what an earlier use left sending
//	          (SettleDue); and a restart's or a retry's Lookup does both
//	outcome   every selected event final: done where any was written, else not_done (ErrSidecarEffectNotDone); any
//	          uncertain or sending: uncertain (AU3), the uncertain ones waiting for the person (calendar_reconcile.go)
//
// The effect's reference is the events' answers as JSON (CalendarWriteAnswers), which the tool reads back into its
// per-event answers. The link's secret is held for one dispatch alone and cleared after; no receipt, answer, error or
// log names an address, a user name or a secret (IC-18). One use dispatches at a time, under its own lock, held across
// its requests; a lock per use, so one stuck provider holds no other use. Barriers calendar.dispatch.<point>, keyed by
// the use's action id in hex and the event's index, around each receipt and request. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The component's name (compute_sidecar.go).
const calendarComponentName = "calendar"

// The barriers around each receipt and request: identifiers.
const (
	calendarDispatchReceiptBefore = "calendar.dispatch.receipt.before"
	calendarDispatchRequestBefore = "calendar.dispatch.request.before"
	calendarDispatchRequestAfter  = "calendar.dispatch.request.after"
	calendarDispatchResultAfter   = "calendar.dispatch.result.after"
)

var (
	// A write reached outside an approval's spend, or a spend that does not hold a calendar write: nothing is sent.
	ErrCalendarComponentSpend = errors.New("calendar: a write runs only under an approval of a calendar write")
	// A dispatch whose lost answer, unsettled read or uncertain event leaves the use uncertain (AU3).
	errCalendarDispatchUncertain = errors.New("calendar: an event's write is uncertain")
	// A receipt left sending too recently to settle by a read.
	errCalendarDispatchTooSoon = errors.New("calendar: a write still sending is read only after its request's time")
)

// One event's answer after a dispatch: its receipt's state, or declined for an event the decision left out.
type CalendarWriteAnswer struct {
	Index uint32 `json:"index"`
	// done, not_done, conflict, uncertain, sending, unsent (it goes on a later dispatch within the use's expiry), or
	// declined.
	State string            `json:"state"`
	Code  CalendarErrorCode `json:"code,omitempty"`
	Uid   string            `json:"uid,omitempty"`
	// done's revision and reference, relative to the collection.
	Revision string `json:"revision,omitempty"`
	Ref      string `json:"ref,omitempty"`
}

// The answers of a use's events, in index order: the effect's reference.
type CalendarWriteAnswers struct {
	Events []*CalendarWriteAnswer `json:"events"`
}

const (
	// An event the decision left out.
	calendarWriteDeclined = "declined"
	// A selected event with no receipt yet, behind one whose answer was lost.
	calendarWriteUnsent = "unsent"
)

// What the component is built on, each read at use.
type CalendarComponentArgs struct {
	// Nil takes DefaultCalendarSettings.
	Settings *CalendarSettings
	// The member's links. Required.
	Links func() (CalendarToolLinks, error)
	// The transport every request leaves through. Required.
	Transport func() (*CalendarTransport, error)
	// The approval ledger the receipts are rows of. Required.
	Ledger func() (*ApprovalLedger, error)
	// Nil reads real time.
	Clock Clock
	// Nil logs nothing.
	Log Logger
	// Optional support log for the dispatch's saved write outcomes.
	SupportLog SupportLogWriter
}

// See the file header.
type CalendarComponent struct {
	settings   *CalendarSettings
	links      func() (CalendarToolLinks, error)
	transport  func() (*CalendarTransport, error)
	ledger     func() (*ApprovalLedger, error)
	clock      Clock
	log        Logger
	supportLog SupportLogWriter

	stateLock sync.Mutex
	// one dispatch a use at a time, by its action id; a lock is dropped once no dispatch holds or waits on it
	useLocks map[[32]byte]*calendarUseLock

	// ends kind 25's Lookup registration; nil for none
	unregister func()
}

// One use's lock and how many dispatches hold or wait on it.
type calendarUseLock struct {
	lock  sync.Mutex
	count int
}

// The component over args.
func NewCalendarComponent(args *CalendarComponentArgs) (*CalendarComponent, error) {
	if args == nil || args.Links == nil || args.Transport == nil || args.Ledger == nil {
		return nil, errors.New("calendar component: links, a transport and a ledger")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultCalendarSettings()
	}
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	return &CalendarComponent{
		settings:   settings,
		links:      args.Links,
		transport:  args.Transport,
		ledger:     args.Ledger,
		clock:      clockOrReal(args.Clock),
		log:        log,
		supportLog: SupportLogOrNone(args.SupportLog),
		useLocks:   map[[32]byte]*calendarUseLock{},
	}, nil
}

// Registers the component, which every Sidecar on a compute leg constructs, kind 25's Lookup with it.
func init() {
	registerComputeComponent(calendarComponentName, newSidecarCalendarComponent, func(component *CalendarComponent) {
		if component.unregister != nil {
			component.unregister()
		}
	})
}

// The component over sidecar's links, transport and approval ledger, kind 25's Lookup registered on its gate.
func newSidecarCalendarComponent(sidecar *Sidecar) (*CalendarComponent, error) {
	var settings *CalendarSettings
	var supportLog SupportLogWriter
	if sidecar.settings != nil {
		settings = sidecar.settings.Calendar
		supportLog = sidecar.settings.SupportLog
	}
	component, err := NewCalendarComponent(&CalendarComponentArgs{
		Settings: settings,
		Links: func() (CalendarToolLinks, error) {
			return sidecar.CalendarLinkStore()
		},
		Transport:  sidecar.CalendarTransport,
		Ledger:     sidecar.ApprovalLedger,
		Clock:      sidecar.clock,
		SupportLog: supportLog,
	})
	if err != nil {
		return nil, err
	}
	component.unregister = sidecar.RegisterEffectLookup(SidecarActionCalendarWrite, component.Lookup)
	return component, nil
}

// This Sidecar's calendar component (§23.9), or an error wrapping ErrComputeComponentUnavailable that says why there is
// none.
func (self *Sidecar) CalendarComponent() (*CalendarComponent, error) {
	return sidecarComputeComponent[CalendarComponent](self, calendarComponentName)
}

// Takes actionId's use lock; the answer releases it.
func (self *CalendarComponent) lockUse(actionId [32]byte) func() {
	useLock := func() *calendarUseLock {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		useLock := self.useLocks[actionId]
		if useLock == nil {
			useLock = &calendarUseLock{}
			self.useLocks[actionId] = useLock
		}
		useLock.count += 1
		return useLock
	}()
	useLock.lock.Lock()
	return func() {
		useLock.lock.Unlock()
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		useLock.count -= 1
		if useLock.count == 0 {
			delete(self.useLocks, actionId)
		}
	}
}

// One use as a dispatch reads it: its approval, the action as stored, the events every decision selects, and the
// decisions' earliest expiry.
type calendarUse struct {
	approvalId Id
	stored     *StoredCanonicalAction
	actionId   [32]byte
	selected   []uint32
	notAfter   time.Time
}

// The use spend and canonical name, its key held to them: ErrCalendarComponentSpend for no spend, an action that is no
// calendar write, a key that is not the use's, or no decision that approves it. Decisions that select no event alike
// select none, so nothing is sent.
func calendarUseOf(spend *ApprovalSpend, canonical []byte, effectKey []byte) (*calendarUse, error) {
	if spend == nil {
		return nil, ErrCalendarComponentSpend
	}
	if len(canonical) == 0 {
		canonical = spend.Action
	}
	stored, err := ParseStoredCanonicalAction(canonical)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCalendarComponentSpend, err)
	}
	if SidecarActionKind(stored.Action.GetKind()) != SidecarActionCalendarWrite {
		return nil, fmt.Errorf("%w: an action of kind %d", ErrCalendarComponentSpend, stored.Action.GetKind())
	}
	use := &calendarUse{approvalId: spend.ApprovalId, stored: stored, actionId: stored.ActionId(spend.ApprovalId)}
	if key := ApprovalEffectKey(spend.ApprovalId, use.actionId); !bytes.Equal(key[:], effectKey) {
		return nil, fmt.Errorf("%w: an effect key that is not the use's", ErrCalendarComponentSpend)
	}
	// the events every decision selects; an approver's device signs at least one, and the spend check held each to
	// the action's count (CheckApprovalDecisionSelection)
	var selected []uint32
	notAfter := int64(0)
	for i, storedSigned := range spend.Decisions {
		decision, err := ParseStoredApprovalDecision(storedSigned)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrCalendarComponentSpend, err)
		}
		if protocol.ApprovalVerdict(decision.Decision.GetDecision()) != protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE {
			continue
		}
		if err := CheckApprovalDecisionSelection(decision, stored); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrCalendarComponentSpend, err)
		}
		chosen := decision.Decision.GetSelected()
		if i == 0 || selected == nil {
			selected = slices.Clone(chosen)
		} else {
			selected = slices.DeleteFunc(selected, func(index uint32) bool { return !slices.Contains(chosen, index) })
		}
		if notAfter == 0 || decision.Decision.GetNotAfterMillis() < notAfter {
			notAfter = decision.Decision.GetNotAfterMillis()
		}
	}
	if selected == nil {
		return nil, fmt.Errorf("%w: no decision approves it", ErrCalendarComponentSpend)
	}
	eventCount := len(stored.Action.GetCalendarEvents())
	selected = slices.DeleteFunc(selected, func(index uint32) bool { return eventCount <= int(index) })
	slices.Sort(selected)
	use.selected = slices.Compact(selected)
	use.notAfter = time.UnixMilli(notAfter)
	return use, nil
}

// The events a dispatch of the use takes up, in index order: the ones every decision selects, and any its receipts say
// was sent before a later decision left it out.
func (self *calendarUse) dispatched(receipts map[uint32]*CalendarReceipt) []uint32 {
	indexes := slices.Clone(self.selected)
	for index := range receipts {
		if !slices.Contains(indexes, index) {
			indexes = append(indexes, index)
		}
	}
	slices.Sort(indexes)
	return indexes
}

// The barrier key of use's event index.
func (self *calendarUse) barrierKey(index uint32) string {
	return hex.EncodeToString(self.actionId[:]) + "/" + strconv.FormatUint(uint64(index), 10)
}

// What the gate runs for one call's calendar write (see SidecarEffect): the tools hand it as the action's effect, and
// read each event's answer from it once the gate answers.
func (self *CalendarComponent) Effect() *CalendarWriteEffect {
	return &CalendarWriteEffect{component: self}
}

// One call's kind-25 effect: the component's dispatch, and the answers it left. Safe for concurrent use.
type CalendarWriteEffect struct {
	component *CalendarComponent

	stateLock sync.Mutex
	answers   *CalendarWriteAnswers
}

// The answers the effect's last dispatch left, nil where it ran none.
func (self *CalendarWriteEffect) Answers() *CalendarWriteAnswers {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.answers
}

// See SidecarEffect: the use's dispatch, its answers the reference where it is done.
func (self *CalendarWriteEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	spend, ok := ApprovalSpendFromContext(ctx)
	if !ok {
		return nil, errors.Join(ErrSidecarEffectNotDone, ErrCalendarComponentSpend)
	}
	use, err := calendarUseOf(spend, nil, effectKey)
	if err != nil {
		return nil, errors.Join(ErrSidecarEffectNotDone, err)
	}
	outcome, readAt, err := self.component.dispatchUse(ctx, use)
	if err != nil {
		return nil, err
	}
	for settled := 0; !readAt.IsZero() && settled < self.component.settings.SendingSettleMaxCount; settled += 1 {
		// a lost answer: settled by a read once its request's time has passed, what was left sent after it
		if !self.component.waitUntil(ctx, readAt) {
			break
		}
		next, nextReadAt, err := self.component.dispatchUse(ctx, use)
		if err != nil {
			// the read failed: the use stays uncertain, for a later one
			break
		}
		outcome, readAt = next, nextReadAt
	}
	answers := &CalendarWriteAnswers{}
	if json.Unmarshal(outcome.EffectRef, answers) == nil {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.answers = answers
		}()
	}
	switch outcome.State {
	case ApprovalOutcomeDone:
		return outcome.EffectRef, nil
	case ApprovalOutcomeNotDone:
		return nil, errors.Join(ErrSidecarEffectNotDone, errors.New("calendar: no event was written"))
	}
	return nil, errCalendarDispatchUncertain
}

// Kind 25's SidecarEffectLookup: the same dispatch, from the stored action and the use's receipts (§16.3's Lookup
// row): an unsent event sent within the use's expiry after the recheck, a final one standing, one left sending settled
// by a read, and uncertain where any is.
func (self *CalendarComponent) Lookup(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
	spend, ok := ApprovalSpendFromContext(ctx)
	if !ok {
		return nil, ErrCalendarComponentSpend
	}
	use, err := calendarUseOf(spend, canonical, effectKey)
	if err != nil {
		return nil, err
	}
	outcome, _, err := self.dispatchUse(ctx, use)
	return outcome, err
}

// Waits until at, when a write whose answer was lost may be read, false where ctx ends first.
func (self *CalendarComponent) waitUntil(ctx context.Context, at time.Time) bool {
	wait := &HarnessWait{Row: "K-70", Cause: HarnessWaitProvider, Holds: HarnessWaitHoldsCall,
		On: "the calendar, to read whether it took a change", Deadline: at}
	return WaitRegistered(ctx, self.clock, wait, nil, func() error { return nil }) == nil
}

// When a receipt left sending may be read (the file header's settle row).
func (self *CalendarComponent) readAt(receipt *CalendarReceipt) time.Time {
	return time.UnixMilli(receipt.Millis).Add(self.settings.SendingReceiptReadAfter)
}

// The link opened for one dispatch after its recheck: its client and the zone events without one take.
type calendarDispatchCall struct {
	call *calendarToolCall
	zone *time.Location
}

// Ends the dispatch's path and clears the link's secret.
func (self *calendarDispatchCall) close() {
	if self != nil && self.call != nil {
		self.call.close()
	}
}

// The recheck (the file header's recheck row): the link opened where its repo id, target and audience are the
// action's; destination_changed, with nothing opened, where any is not; an error where a read failed.
func (self *CalendarComponent) recheck(ctx context.Context, use *calendarUse) (*calendarDispatchCall, CalendarErrorCode, error) {
	call, _, code, err := self.openAction(ctx, use.stored.Action)
	if err != nil || code != "" {
		return nil, code, err
	}
	if caldav, ok := call.client.(*CalendarCaldavClient); ok {
		// the person's own addresses, which a write to an event with attendees names: read before any receipt, so a
		// read that fails leaves none sending
		if _, err := caldav.ownAddresses(ctx); err != nil {
			call.close()
			return nil, "", err
		}
	}
	return &calendarDispatchCall{call: call, zone: calendarToolZone(call.entry.Link)}, "", nil
}

// The link action names, opened where its repo id, target and audience are still the action's, with the audience the
// provider reports now; destination_changed, with nothing opened, where any is not; an error where a read failed.
func (self *CalendarComponent) openAction(ctx context.Context, action *protocol.CanonicalAction) (*calendarToolCall, *CalendarAudience, CalendarErrorCode, error) {
	repoId, err := IdFromBytes(action.GetCalendarLink())
	if err != nil {
		return nil, nil, CalendarCodeDestinationChanged, nil
	}
	links, err := self.links()
	if err != nil {
		return nil, nil, "", err
	}
	entries, err := links.List(ctx)
	if err != nil {
		return nil, nil, "", err
	}
	var entry *CalendarLinkEntry
	for _, each := range entries {
		if each.RepoId == repoId {
			entry = each
		}
	}
	if entry == nil {
		return nil, nil, CalendarCodeDestinationChanged, nil
	}
	transport, err := self.transport()
	if err != nil {
		return nil, nil, "", err
	}
	// an OAuth form's target binds its connection's issuer and subject, read from the member's record
	target, err := calendarLinkTargetOf(ctx, transport, entry.Link)
	if err != nil || !bytes.Equal(target, action.GetCalendarTarget()) {
		return nil, nil, CalendarCodeDestinationChanged, nil
	}
	// this asks no one: the write's own call opened the connection here before it filed the action
	call, err := calendarToolOpen(ctx, links, transport, entry, nil)
	if err != nil {
		return nil, nil, "", err
	}
	audience, err := call.client.Audience(ctx)
	if err != nil {
		call.close()
		return nil, nil, "", err
	}
	if audience.Text() != action.GetCalendarAudience() {
		call.close()
		return nil, nil, CalendarCodeDestinationChanged, nil
	}
	return call, audience, "", nil
}

// One dispatch of use (see the file header): the outcome, its answers the reference where done, and when the receipt it
// left sending may be read, zero where it left none.
func (self *CalendarComponent) dispatchUse(ctx context.Context, use *calendarUse) (*SidecarOutcome, time.Time, error) {
	unlock := self.lockUse(use.actionId)
	defer unlock()
	receipts, err := self.dispatchWithUseLock(ctx, use)
	if err != nil {
		return nil, time.Time{}, err
	}
	outcome, err := self.outcome(use, receipts)
	if err != nil {
		return nil, time.Time{}, err
	}
	readAt := time.Time{}
	for _, index := range use.dispatched(receipts) {
		if receipt := receipts[index]; receipt != nil && receipt.State == CalendarReceiptSending {
			readAt = self.readAt(receipt)
			break
		}
	}
	return outcome, readAt, nil
}

// use's events sent and settled under its lock, held by the caller: its latest receipts.
func (self *CalendarComponent) dispatchWithUseLock(ctx context.Context, use *calendarUse) (map[uint32]*CalendarReceipt, error) {
	ledger, err := self.ledger()
	if err != nil {
		return nil, err
	}
	state, err := ledger.State(use.approvalId)
	if err != nil {
		return nil, err
	}
	receipts, err := CalendarReceiptsOf(state, use.actionId[:], len(use.stored.Action.GetCalendarEvents()))
	if err != nil {
		return nil, err
	}
	events := use.stored.Action.GetCalendarEvents()
	var call *calendarDispatchCall
	defer func() {
		call.close()
	}()
	// the recheck, once a dispatch, before its first write; changed where the destination is not the action's, rejected
	// where the provider refuses the link
	changed := CalendarErrorCode("")
	var rejected error
	opened := func() (*calendarDispatchCall, error) {
		if call != nil || changed != "" || rejected != nil {
			return call, rejected
		}
		var err error
		call, changed, err = self.recheck(ctx, use)
		if CalendarErrorCodeOf(err) == CalendarCodeLinkRejected {
			rejected = err
		}
		return call, err
	}
	stopped := false
	for _, index := range use.dispatched(receipts) {
		if stopped {
			break
		}
		event := events[index]
		receipt := receipts[index]
		switch {
		case receipt == nil:
			if self.clock.Now().After(use.notAfter) {
				// never sent, and the use's time is over: nothing goes now
				receipts[index], err = self.result(ledger, use, index, event, CalendarReceiptNotDone, "", nil, "")
				if err != nil {
					return nil, err
				}
				continue
			}
			if _, err := opened(); err != nil && rejected == nil {
				// nothing was sent: the use stays uncertain for a retry, which rechecks
				return nil, err
			}
			unsent := changed
			if rejected != nil {
				unsent = CalendarCodeLinkRejected
			}
			if unsent != "" {
				receipts[index], err = self.result(ledger, use, index, event, CalendarReceiptNotDone, unsent, nil, "")
				if err != nil {
					return nil, err
				}
				continue
			}
			receipts[index], _, err = self.send(ctx, ledger, use, index, event, call, "", false)
			if err != nil {
				return nil, err
			}
			stopped = receipts[index].State == CalendarReceiptSending
		case receipt.State == CalendarReceiptSending:
			if self.clock.Now().Before(self.readAt(receipt)) {
				// too soon to read it as lost: a retry settles it
				stopped = true
				continue
			}
			if _, err := opened(); err != nil {
				return nil, err
			}
			if changed != "" {
				// a read from another destination would settle nothing: the person checks it
				receipts[index], err = self.result(ledger, use, index, event, CalendarReceiptUncertain, "", nil, receipt.Answer)
			} else {
				receipts[index], err = self.settle(ctx, ledger, use, index, event, call, receipt)
			}
			if err != nil {
				return nil, err
			}
			stopped = receipts[index].State == CalendarReceiptSending
		default:
			continue
		}
		// A pending reply waits for settlement. Only a newly saved outcome about a dispatched write reaches here.
		switch receipts[index].State {
		case CalendarReceiptDone:
			self.supportLog.Event(SupportLogCodeCalendarWriteDone)
		case CalendarReceiptNotDone:
			self.supportLog.Event(SupportLogCodeCalendarWriteNotDone)
		case CalendarReceiptConflict:
			self.supportLog.Event(SupportLogCodeCalendarWriteConflict)
		case CalendarReceiptUncertain:
			self.supportLog.Event(SupportLogCodeCalendarWriteUncertain)
		}
	}
	return receipts, nil
}

// The outcome of use's receipts (the file header's outcome row), its answers the reference.
func (self *CalendarComponent) outcome(use *calendarUse, receipts map[uint32]*CalendarReceipt) (*SidecarOutcome, error) {
	answers := &CalendarWriteAnswers{Events: []*CalendarWriteAnswer{}}
	state := ApprovalOutcomeNotDone
	for index, event := range use.stored.Action.GetCalendarEvents() {
		answer := &CalendarWriteAnswer{Index: uint32(index), State: calendarWriteDeclined, Uid: event.GetUid()}
		receipt := receipts[uint32(index)]
		switch {
		case receipt != nil:
			answer.State, answer.Code, answer.Revision, answer.Ref = string(receipt.State), receipt.Code, receipt.Revision, receipt.Ref
		case slices.Contains(use.selected, uint32(index)):
			answer.State = calendarWriteUnsent
		}
		switch {
		case answer.State == calendarWriteDeclined:
		case receipt == nil || !receipt.State.final():
			state = ApprovalOutcomeUncertain
		case receipt.State == CalendarReceiptDone && state == ApprovalOutcomeNotDone:
			state = ApprovalOutcomeDone
		}
		answers.Events = append(answers.Events, answer)
	}
	ref, err := json.Marshal(answers)
	if err != nil {
		return nil, err
	}
	return &SidecarOutcome{State: state, EffectRef: ref}, nil
}

// A receipt of index's event in state, appended and fsynced: its code, or its write's revision and reference.
func (self *CalendarComponent) result(ledger *ApprovalLedger, use *calendarUse, index uint32, event *protocol.CalendarEventAction,
	state CalendarReceiptState, code CalendarErrorCode, recorded *calendarRecordedResponse, answer string) (*CalendarReceipt, error) {
	receipt := &CalendarReceipt{
		ActionId:   slices.Clone(use.actionId[:]),
		Index:      index,
		Operation:  event.GetOperation(),
		Uid:        event.GetUid(),
		Occurrence: event.GetOccurrence(),
		Expected:   event.GetExpected(),
		State:      state,
		Code:       code,
		Answer:     answer,
		Millis:     self.clock.Now().UnixMilli(),
	}
	if recorded != nil {
		receipt.Revision, receipt.Ref = recorded.revision, recorded.ref
	}
	if err := ledger.Append(use.approvalId, receipt); err != nil {
		return nil, err
	}
	return receipt, nil
}

// One event sent under its receipt (the file header's send row), answer the person's where they asked it sent once
// more. The latest receipt: done, not_done, conflict, or sending where the answer was lost. again is a settle's send of
// an event an earlier request may yet have applied: where it finds the event moved or gone its receipt stays sending,
// and the second answer is true, for the settle to read once more.
func (self *CalendarComponent) send(ctx context.Context, ledger *ApprovalLedger, use *calendarUse, index uint32,
	event *protocol.CalendarEventAction, call *calendarDispatchCall, answer string, again bool) (*CalendarReceipt, bool, error) {
	key := use.barrierKey(index)
	testHookBarrier(calendarDispatchReceiptBefore, key)
	sending, err := self.result(ledger, use, index, event, CalendarReceiptSending, "", nil, answer)
	if err != nil {
		return nil, false, err
	}
	testHookBarrier(calendarDispatchRequestBefore, key)
	written, writeErr := self.write(ctx, call, event)
	testHookBarrier(calendarDispatchRequestAfter, key)
	state, code := calendarDispatchResult(writeErr)
	if state == CalendarReceiptSending {
		if self.log.V(1).Enabled() {
			self.log.Infof("[calendar]event %d of a write left sending: %s", calendarEventNumber(index), code)
		}
		return sending, false, nil
	}
	if again && (code == CalendarCodeConflict || code == CalendarCodeNotFound || code == CalendarCodeDeleted) {
		return sending, true, nil
	}
	var recorded *calendarRecordedResponse
	if state == CalendarReceiptDone {
		recorded = calendarRecordedResponseOf(call.call.opened, written, self.settings.ResponseMaxByteCount)
	}
	receipt, err := self.result(ledger, use, index, event, state, code, recorded, answer)
	testHookBarrier(calendarDispatchResultAfter, key)
	return receipt, false, err
}

// What a write's error makes of its receipt: done for none; conflict where the revision or the UID's absence did not
// hold; sending where the answer may have been lost (a timeout, a broken connection, a 5xx, an answer past its cap);
// not_done with its code for a refusal that proves nothing was written, a 4xx and a redirect the link does not follow
// among them.
func calendarDispatchResult(err error) (CalendarReceiptState, CalendarErrorCode) {
	if err == nil {
		return CalendarReceiptDone, ""
	}
	code := calendarErrorOf(err).Code
	switch {
	case code == CalendarCodeConflict:
		return CalendarReceiptConflict, code
	case errors.Is(err, errCalendarHttpRefused), errors.Is(err, errCalendarHttpRedirect):
		return CalendarReceiptNotDone, code
	case code == CalendarCodeTimeout, code == CalendarCodeUnreachable, errors.Is(err, errCalendarHttpTooLarge):
		return CalendarReceiptSending, code
	}
	return CalendarReceiptNotDone, code
}

// The event action names, as a write leaves it: an addition's whole event, or a change applied to standing, the event
// as read, keeping what the action does not name (an attendee's own parameters among them, by address).
func calendarEventOfAction(action *protocol.CalendarEventAction, standing *CalendarEvent, zone *time.Location) (*CalendarEvent, error) {
	event := &CalendarEvent{}
	if standing != nil {
		copied := *standing
		event = &copied
	}
	eventZone := zone
	if action.GetZone() != "" {
		if loaded, err := time.LoadLocation(action.GetZone()); err == nil {
			eventZone = loaded
		}
	}
	start, startAllDay, err := calendarToolTime(action.GetStart(), eventZone)
	if err != nil {
		return nil, calendarRefusal(CalendarCodeInvalidEvent, err)
	}
	end, endAllDay, err := calendarToolTime(action.GetEnd(), eventZone)
	if err != nil || startAllDay != action.GetAllDay() || endAllDay != action.GetAllDay() {
		return nil, calendarRefusal(CalendarCodeInvalidEvent, err)
	}
	event.Uid = action.GetUid()
	event.Title = action.GetTitle()
	event.Start, event.End = start.In(eventZone), end.In(eventZone)
	event.AllDay = action.GetAllDay()
	event.Zone = action.GetZone()
	event.Location = action.GetLocation()
	event.Description = action.GetDescription()
	event.Recurrence = action.GetRecurrence()
	event.Reminders = []int{}
	for _, reminder := range action.GetReminders() {
		minutes, err := strconv.Atoi(reminder)
		if err != nil {
			return nil, calendarRefusal(CalendarCodeInvalidEvent, err)
		}
		event.Reminders = append(event.Reminders, minutes)
	}
	attendees := []*CalendarAttendee{}
	for _, address := range action.GetAttendees() {
		attendee := &CalendarAttendee{Address: address}
		if standing != nil {
			for _, kept := range standing.Attendees {
				if kept != nil && strings.EqualFold(calendarActionAttendee(kept.Address), address) {
					copied := *kept
					attendee = &copied
					break
				}
			}
		}
		attendees = append(attendees, attendee)
	}
	event.Attendees = attendees
	return event, nil
}

// A text as it is compared: its line endings alike, its outer space gone.
func calendarHeldText(text string) string {
	return strings.TrimSpace(strings.ReplaceAll(text, "\r\n", "\n"))
}

// A rule as it is compared: its parts uppercase, in order.
func calendarHeldRule(rule string) string {
	parts := strings.Split(strings.ToUpper(strings.TrimSpace(rule)), ";")
	slices.Sort(parts)
	return strings.Join(parts, ";")
}

// Whether read holds what action approved: its title, times, all-day, location, description and rule; its zone where it
// recurs, whose instances the zone places; every attendee approved, and no other but its organizer; and each reminder
// approved, none the change took away. A value a provider wrote in another way reads as not held, the closed reading.
func calendarEventHolds(read *CalendarEvent, action *protocol.CalendarEventAction, zone *time.Location) bool {
	return read != nil && len(calendarEventDifferences(read, action, zone)) == 0
}

// What of the event read does not hold what action approved (calendarEventHolds), named in URnetwork's words and never
// in the provider's; empty where it holds all of it.
func calendarEventDifferences(read *CalendarEvent, action *protocol.CalendarEventAction, zone *time.Location) []string {
	approved, err := calendarEventOfAction(action, nil, zone)
	if err != nil {
		return []string{"details"}
	}
	differences := []string{}
	differs := func(name string, holds bool) {
		if !holds {
			differences = append(differences, name)
		}
	}
	differs("title", calendarHeldText(read.Title) == calendarHeldText(approved.Title))
	differs("start", read.Start.Equal(approved.Start))
	differs("end", read.End.Equal(approved.End))
	differs("all-day setting", read.AllDay == approved.AllDay)
	differs("location", calendarHeldText(read.Location) == calendarHeldText(approved.Location))
	differs("description", calendarHeldText(read.Description) == calendarHeldText(approved.Description))
	differs("repeat rule", calendarHeldRule(read.Recurrence) == calendarHeldRule(approved.Recurrence))
	differs("time zone", approved.Recurrence == "" || approved.Zone == "" || read.Zone == approved.Zone)
	differs("guests", calendarHeldGuests(read, action))
	differs("reminders", calendarHeldReminders(read, action))
	return differences
}

// Whether read invites everybody action approved, and nobody else but its organizer.
func calendarHeldGuests(read *CalendarEvent, action *protocol.CalendarEventAction) bool {
	organizer := ""
	if read.Organizer != nil {
		organizer = strings.ToLower(calendarActionAttendee(read.Organizer.Address))
	}
	attendees := []string{}
	for _, address := range calendarActionAttendees(read) {
		attendees = append(attendees, strings.ToLower(address))
	}
	approvedAttendees := []string{}
	for _, address := range action.GetAttendees() {
		approvedAttendees = append(approvedAttendees, strings.ToLower(address))
		if !slices.Contains(attendees, strings.ToLower(address)) {
			return false
		}
	}
	for _, address := range attendees {
		if address != organizer && !slices.Contains(approvedAttendees, address) {
			return false
		}
	}
	return true
}

// Whether read holds each reminder action approved, and none it took away.
func calendarHeldReminders(read *CalendarEvent, action *protocol.CalendarEventAction) bool {
	reminders := calendarActionReminders(read.Reminders)
	for _, reminder := range action.GetReminders() {
		if !slices.Contains(reminders, reminder) {
			return false
		}
	}
	for _, reminder := range action.GetBefore().GetReminders() {
		if !slices.Contains(action.GetReminders(), reminder) && slices.Contains(reminders, reminder) {
			return false
		}
	}
	return true
}

// The start of the instance of a series an occurrence names; false where it does not read.
func calendarOccurrenceAt(text string, zone *time.Location) (time.Time, bool) {
	at, _, err := calendarToolTime(text, zone)
	return at, err == nil
}

// The override standing for series' instance at at; nil for none.
func calendarOverrideAt(series *CalendarEvent, at time.Time) *CalendarEvent {
	for _, override := range series.Overrides {
		if override != nil && override.RecurrenceId.Equal(at) {
			return override
		}
	}
	return nil
}

// One write of event, rebuilt from the action as stored (the file header's send row): an addition where its UID is
// absent; a change or removal read first and written only at the revision the action names, else conflict.
func (self *CalendarComponent) write(ctx context.Context, call *calendarDispatchCall, event *protocol.CalendarEventAction) (*CalendarWritten, error) {
	client := call.call.client
	if event.GetOperation() == approvalComputeEventOperationAdd {
		added, err := calendarEventOfAction(event, nil, call.zone)
		if err != nil {
			return nil, err
		}
		return client.Add(ctx, added, nil)
	}
	read, err := client.Get(ctx, event.GetUid())
	if err != nil {
		return nil, err
	}
	if event.GetOccurrence() != "" {
		occurrence, ok := calendarOccurrenceAt(event.GetOccurrence(), call.zone)
		if !ok {
			return nil, calendarRefusal(CalendarCodeInvalidEvent, nil)
		}
		if read, err = calendarOccurrenceRead(ctx, client, read, occurrence); err != nil {
			return nil, err
		}
	}
	if read.Revision != event.GetExpected() {
		return nil, calendarRefusal(CalendarCodeConflict, nil)
	}
	return self.writeAt(ctx, call, event, read)
}

// A change or removal of event written over read, the event at the revision the action names.
func (self *CalendarComponent) writeAt(ctx context.Context, call *calendarDispatchCall, event *protocol.CalendarEventAction, read *CalendarEvent) (*CalendarWritten, error) {
	client := call.call.client
	expected := event.GetExpected()
	if event.GetOccurrence() == "" {
		if event.GetOperation() == approvalComputeEventOperationRemove {
			if err := client.Delete(ctx, read, expected, nil); err != nil {
				return nil, err
			}
			return &CalendarWritten{Uid: read.Uid}, nil
		}
		changed, err := calendarEventOfAction(event, read, call.zone)
		if err != nil {
			return nil, err
		}
		calendarSeriesMove(read, changed, NewCalendarIcsCaps(self.settings, 0, 0))
		changed.Ref, changed.Revision = read.Ref, read.Revision
		return client.Update(ctx, changed, expected, nil)
	}
	occurrence, ok := calendarOccurrenceAt(event.GetOccurrence(), call.zone)
	if !ok {
		return nil, calendarRefusal(CalendarCodeInvalidEvent, nil)
	}
	series := *read
	series.Overrides = calendarSeriesOtherOverrides(read, occurrence)
	if event.GetOperation() == approvalComputeEventOperationRemove {
		// an occurrence's removal is an EXDATE written into its series, and no override in its place
		series.ExceptionDates = append(slices.Clone(read.ExceptionDates), occurrence)
		return calendarOccurrenceWrite(ctx, client, event.GetOperation(), &series, calendarSeriesInstance(read, occurrence, occurrence), expected)
	}
	// the instance as it stands, its organizer and its attendees' answers among what the action does not name, the
	// action's values over it
	instance, err := calendarEventOfAction(event, calendarSeriesInstance(read, occurrence, occurrence), call.zone)
	if err != nil {
		return nil, err
	}
	instance.Recurrence = ""
	series.Overrides = append(series.Overrides, instance)
	return calendarOccurrenceWrite(ctx, client, event.GetOperation(), &series, instance, expected)
}

// What a read makes of an event left sending (§23.9's table: CalDAV's row, and Google's and Microsoft's by
// calendarSettleReader).
type calendarSettled int

const (
	// Nothing settles it: the person answers.
	calendarSettledUncertain calendarSettled = iota
	// It applied.
	calendarSettledDone
	// It did not apply, and goes again under the same precondition.
	calendarSettledAgain
	// It did not apply, and now cannot.
	calendarSettledConflict
)

// A client whose provider a read after a lost answer reads its own way (§23.9's Google and Microsoft rows).
type calendarSettleReader interface {
	// The event a write of event left, as the provider holds it now: not_found where none stands.
	settleRead(ctx context.Context, event *protocol.CalendarEventAction, zone *time.Location) (*CalendarEvent, error)
	// Whether the provider holds a change to the revision it names (If-Match); false for Graph, which documents none.
	conditionalWrites() bool
}

// What a read after a lost answer finds of event (§23.9's table): the provider's own read where its client has one,
// else the event by its uid; and whether the provider's changes are conditional.
func calendarSettleRead(ctx context.Context, client CalendarClient, event *protocol.CalendarEventAction, zone *time.Location) (*CalendarEvent, bool, error) {
	if reader, ok := client.(calendarSettleReader); ok {
		read, err := reader.settleRead(ctx, event, zone)
		return read, reader.conditionalWrites(), err
	}
	read, err := client.Get(ctx, event.GetUid())
	return read, true, err
}

// What read, the event as it stands now, nil where none does, makes of event's write left sending; conditional where
// the provider holds a change to the revision it names.
func calendarSettledOf(event *protocol.CalendarEventAction, read *CalendarEvent, zone *time.Location, conditional bool) calendarSettled {
	if event.GetOperation() == approvalComputeEventOperationAdd {
		switch {
		case read != nil:
			return calendarSettledDone
		case 0 < len(event.GetAttendees()):
			// a person may have removed the first, and the server would invite them again
			return calendarSettledUncertain
		}
		return calendarSettledAgain
	}
	switch {
	case read == nil:
		// a removal's: removed by this write or another, with nothing left to send
		return calendarSettledUncertain
	case read.Revision == event.GetExpected() && !conditional && event.GetOperation() == approvalComputeEventOperationChange &&
		0 < len(event.GetAttendees()):
		// Graph's: with no conditional write, nothing would stop a late first request applying and mailing too
		return calendarSettledUncertain
	case read.Revision == event.GetExpected():
		// not applied: sent again under the same If-Match, so at most one of the two applies and mails; for Graph after
		// the same read of its changeKey
		return calendarSettledAgain
	}
	holds := false
	switch occurrence, ok := calendarOccurrenceAt(event.GetOccurrence(), zone); {
	case event.GetOccurrence() == "" && event.GetOperation() == approvalComputeEventOperationRemove:
		return calendarSettledConflict
	case event.GetOccurrence() == "":
		holds = calendarEventHolds(read, event, zone)
	case !ok:
	case event.GetOperation() == approvalComputeEventOperationRemove:
		holds = slices.ContainsFunc(read.ExceptionDates, func(excluded time.Time) bool { return excluded.Equal(occurrence) })
	default:
		holds = calendarEventHolds(calendarOverrideAt(read, occurrence), event, zone)
	}
	if holds {
		return calendarSettledDone
	}
	return calendarSettledUncertain
}

// A receipt left sending settled by a read (the file header's settle row), the event sent again where the read shows
// it did not apply and §23.9's row allows, and read once more where that finds it moved. The latest receipt.
func (self *CalendarComponent) settle(ctx context.Context, ledger *ApprovalLedger, use *calendarUse, index uint32,
	event *protocol.CalendarEventAction, call *calendarDispatchCall, receipt *CalendarReceipt) (*CalendarReceipt, error) {
	for sentAgain := false; ; {
		read, conditional, err := calendarSettleRead(ctx, call.call.client, event, call.zone)
		if err != nil {
			if CalendarErrorCodeOf(err) != CalendarCodeNotFound {
				// the read itself failed: still sending, for a later read
				return receipt, nil
			}
			read = nil
		}
		switch calendarSettledOf(event, read, call.zone, conditional) {
		case calendarSettledDone:
			written := &CalendarWritten{Revision: read.Revision, Ref: read.Ref}
			recorded := calendarRecordedResponseOf(call.call.opened, written, self.settings.ResponseMaxByteCount)
			return self.result(ledger, use, index, event, CalendarReceiptDone, "", recorded, receipt.Answer)
		case calendarSettledConflict:
			return self.result(ledger, use, index, event, CalendarReceiptConflict, CalendarCodeConflict, nil, receipt.Answer)
		case calendarSettledAgain:
			if !slices.Contains(use.selected, index) {
				// a later decision left it out: nothing of it goes again, and whether its first request applies is the
				// person's to say
				return self.result(ledger, use, index, event, CalendarReceiptUncertain, "", nil, receipt.Answer)
			}
			if sentAgain {
				// what was sent again found it moved, and it reads as it was: still sending, for a later read
				return receipt, nil
			}
			sent, moved, err := self.send(ctx, ledger, use, index, event, call, receipt.Answer, true)
			if err != nil || !moved {
				return sent, err
			}
			receipt, sentAgain = sent, true
		default:
			return self.result(ledger, use, index, event, CalendarReceiptUncertain, "", nil, receipt.Answer)
		}
	}
}

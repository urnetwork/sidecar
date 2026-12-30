//go:build !ios_extension && !sidecar_http

// New enclave in one tap (DESIGN-THIRD-PASS.md entry 5, part D, D-UI-S5; BR-ENC-1). A person who made an enclave through
// the form (T3) makes the next one on the same terms from what stands beside the button, with the device's own
// confirmation, kind 19, as every approval there.
//
//	terms      those of the newest enclave this person made: its machine, seller, way out and month, the price it was
//	           made at and the version of the seller's text they had read. They are in its settings file, which only a
//	           launch that a person confirmed writes them to. A start, an agent's enclave, the network's indexer and one
//	           that was never admitted give none
//	the form   opens instead, and nothing is made: the first time, once the price is higher or the seller's text another,
//	           where the seller has no such machine now, where the credit left wouldn't last the day, where the person
//	           or the network turned the seller's tier off, and where any of this can't be read
//	when       each of these is read again as the person taps, and once more after the approval, before anything is
//	           asked of the seller. What stood beside the button must be exactly what holds then
//	who        a person's confirmed act. No tool, hook or command reaches it, and the daemon refuses a caller with a
//	           harness above it
//
// Safe for concurrent use.

package sidecar

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Why New enclave opens the form (EnclaveAgainOffer.Form).
const (
	// This person has made no enclave yet, or none that is left.
	EnclaveFormFirst = "first"
	// The price is higher than the one they accepted.
	EnclaveFormPrice = "price"
	// The seller's own text is another than the one they read.
	EnclaveFormDisclosure = "disclosure"
	// The seller has no such machine now.
	EnclaveFormNoMachine = "no_machine"
	// The credit left doesn't last a day with this one running too.
	EnclaveFormBalance = "balance"
	// Its privacy tier is off.
	EnclaveFormTier = "tier"
	// The terms, the price or the balance couldn't be read.
	EnclaveFormUnread = "unread"
)

// Where a launch stands that has no settings file yet (EnclaveSummary.State, EnclaveAgainState.State).
const (
	// It waits for the person's approval.
	EnclaveStartRequested = "requested"
	// Approved: the seller was asked for the machine.
	EnclaveStartCreating = "creating"
	// It ended after the seller was asked, and something may have been made: its settings file, where one was saved, says
	// more. Or nothing was, and only the list can say so (enclaveStarts.end).
	EnclaveStartFailed = "failed"
	// Nothing was made.
	EnclaveStartRefused = "refused"
	// It runs. Its settings file holds it from here on.
	EnclaveStartMade = "made"
)

const (
	// What "wouldn't last the day" means, in hours.
	enclaveDayHours = 24
	// How long an ended start stays readable for the caller that waits on it, and one that failed among the cards.
	enclaveStartKeptFor = 10 * time.Minute
)

// The terms a person accepted as they made an enclave: what stood on the page they confirmed.
type EnclaveAcceptedTerms struct {
	HourNanoUsd int64 `json:"hour_nano_usd"`
	// Whether 30 days were set aside, and how much.
	ReserveMonth   bool   `json:"reserve_month,omitempty"`
	ReserveNanoUsd uint64 `json:"reserve_nano_usd,omitempty"`
	// The version of the seller's own text.
	DisclosureVersion uint32 `json:"disclosure_version"`
	// The way out it was made with. The file's own may have changed since.
	Egress string `json:"egress"`
	// When, ms since the epoch. The newest one is what the next enclave is made on.
	AtMs int64 `json:"at_ms"`
}

// Terms in their form, or why not.
func (self *EnclaveAcceptedTerms) check() error {
	if self.HourNanoUsd <= 0 || self.DisclosureVersion == 0 || self.AtMs <= 0 || self.ReserveMonth != (0 < self.ReserveNanoUsd) {
		return fmt.Errorf("%w: accepted terms", ErrEnclaveSettingsInvalid)
	}
	if _, err := enclaveLaunchEgress(self.Egress); err != nil {
		return fmt.Errorf("%w: accepted egress", ErrEnclaveSettingsInvalid)
	}
	return nil
}

// What stands beside New enclave. Two are equal where a person who read one would read the same in the other.
type EnclaveAgainOffer struct {
	// Why a tap opens the form, empty where one tap makes an enclave on what follows.
	Form string `json:"form,omitempty"`
	// Whether the page of the privacy tiers has to be accepted first.
	NeedsTiers bool `json:"needs_tiers,omitempty"`
	// The next free name.
	Name     string `json:"name,omitempty"`
	Shape    string `json:"shape,omitempty"`
	Provider string `json:"provider,omitempty"`
	// The seller's privacy tier. Where none is known, a tap opens the form.
	Tier        ModelTier `json:"tier,omitempty"`
	RegionClaim string    `json:"region_claim,omitempty"`
	Egress      string    `json:"egress,omitempty"`
	// The seller's price now, which is never above the one accepted.
	HourNanoUsd int64 `json:"hour_nano_usd,omitempty"`
	// What the tap sets aside at once for 30 days, 0 for nothing.
	ReserveNanoUsd    uint64 `json:"reserve_nano_usd,omitempty"`
	DisclosureVersion uint32 `json:"disclosure_version,omitempty"`
}

// The request a tap filed, for the person's approval on this device or another.
type EnclaveAgainStart struct {
	EnclaveId     Id     `json:"enclave_id"`
	Name          string `json:"name"`
	ApprovalId    Id     `json:"approval_id"`
	RequestSha256 string `json:"request_sha256"`
}

// How far a start came.
type EnclaveAgainState struct {
	State string `json:"state"`
	// Under refused: why the next tap opens the form, empty where it doesn't.
	Form string `json:"form,omitempty"`
}

// New enclave needs the form: nothing was made.
type EnclaveFormError struct {
	// An EnclaveForm constant.
	Form string
}

// The reason, by its name.
func (self *EnclaveFormError) Error() string {
	return "a new enclave needs its form: " + self.Form
}

// A launch between its approval request and its settings file.
type enclaveStart struct {
	review EnclaveLaunchReview
	state  string
	form   string
	// The request a tap on New enclave filed; none for a launch whose caller waits for its end.
	approvalId Id
	request    [sha256.Size]byte
	endMs      int64
	// closed at the next change
	changed chan struct{}
}

// Whether it ended so long ago that nothing shows it any more.
func (self *enclaveStart) over(nowMs int64) bool {
	return self.endMs != 0 && self.endMs+enclaveStartKeptFor.Milliseconds() <= nowMs
}

// The launches of one launcher that no settings file holds yet, by enclave.
type enclaveStarts struct {
	stateLock sync.Mutex
	starts    map[Id]*enclaveStart
}

// Adds a launch of review, and drops those that ended a while ago.
func (self *enclaveStarts) add(review EnclaveLaunchReview, nowMs int64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.starts == nil {
		self.starts = map[Id]*enclaveStart{}
	}
	for id, start := range self.starts {
		if start.over(nowMs) {
			delete(self.starts, id)
		}
	}
	self.starts[review.EnclaveId] = &enclaveStart{review: review, state: EnclaveStartRequested, changed: make(chan struct{})}
}

// Changes a launch and wakes who waits on it. A launch that isn't here is left alone.
func (self *enclaveStarts) update(id Id, change func(start *enclaveStart)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	start, ok := self.starts[id]
	if !ok {
		return
	}
	change(start)
	close(start.changed)
	start.changed = make(chan struct{})
}

// A copy of a launch as it stands now.
func (self *enclaveStarts) get(id Id) (enclaveStart, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	start, ok := self.starts[id]
	if !ok {
		return enclaveStart{}, false
	}
	return *start, true
}

// Copies of the launches that a list shows: under way, or failed after the seller was asked. A failed one leaves the list
// by itself: no settings file holds it, so nobody could remove it.
func (self *enclaveStarts) shown(nowMs int64) []enclaveStart {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	starts := []enclaveStart{}
	for _, start := range self.starts {
		if start.over(nowMs) {
			continue
		}
		switch start.state {
		case EnclaveStartRequested, EnclaveStartCreating, EnclaveStartFailed:
			starts = append(starts, *start)
		}
	}
	return starts
}

// Ends a launch by its outcome. An effect that wasn't done made nothing: the seller said no, or was never asked
// (EnclaveSellerAsked), as by a device that finds itself without a ticket once the approval is spent. Whoever launched
// hears that from the launch itself, so no card stays of an enclave that never was. A tap on New enclave was answered as
// its request was filed, so where its seller said no the list says for a while that it failed.
func (self *enclaveStarts) end(id Id, err error, form string, nowMs int64) {
	self.update(id, func(start *enclaveStart) {
		start.endMs = nowMs
		switch {
		case err == nil:
			start.state = EnclaveStartMade
		case start.state == EnclaveStartCreating && (start.approvalId != (Id{}) || !errors.Is(err, ErrSidecarEffectNotDone)):
			start.state = EnclaveStartFailed
		default:
			start.state, start.form = EnclaveStartRefused, form
		}
	})
}

// Marks the launch a person confirmed, whose terms its settings file keeps.
type enclaveAcceptedContextKey struct{}

// The terms to keep in the new file of review, nil where no person confirmed them.
func enclaveAcceptedTerms(ctx context.Context, review EnclaveLaunchReview, nowMs int64) *EnclaveAcceptedTerms {
	if ctx.Value(enclaveAcceptedContextKey{}) == nil || review.Role != "agents" || review.Incarnation != 1 {
		return nil
	}
	return &EnclaveAcceptedTerms{
		HourNanoUsd: review.HourNanoUsd, ReserveMonth: review.ReserveMonth, ReserveNanoUsd: review.ReserveNanoUsd,
		DisclosureVersion: review.DisclosureVersion, Egress: review.Egress, AtMs: nowMs,
	}
}

// Tells a launch that its seller is asked now.
type enclaveAskedContextKey struct{}

// Tells the launch that ctx is of, if any, that its seller is asked now. An EnclaveLaunchHost's Run calls it once nothing
// on this device refuses the launch any more, just before it asks the seller: one that ends without it made nothing, and
// no list shows it.
func EnclaveSellerAsked(ctx context.Context) {
	if asked, ok := ctx.Value(enclaveAskedContextKey{}).(func()); ok {
		asked()
	}
}

// Tells a launch which request its approval was filed as.
type enclaveFiledContextKey struct{}

// Calls the launch's own function, where ctx carries one.
func enclaveRequestFiled(ctx context.Context, approvalId Id, requestSha256 [sha256.Size]byte) {
	if filed, ok := ctx.Value(enclaveFiledContextKey{}).(func(Id, [sha256.Size]byte)); ok {
		filed(approvalId, requestSha256)
	}
}

// The next free name on from name: a number already at its end counts on, so box and box-2 both lead to box-3.
func enclaveNextName(name string, taken func(string) bool) string {
	base := name
	if i := strings.LastIndexByte(name, '-'); 0 < i {
		digits := name[i+1:]
		if n, err := strconv.Atoi(digits); err == nil && 2 <= n && strconv.Itoa(n) == digits {
			base = name[:i]
		}
	}
	for n := 2; ; n += 1 {
		if next := base + "-" + strconv.Itoa(n); !taken(next) {
			return next
		}
	}
}

// What the last enclave this person made was made on, and every name in use.
type enclaveAgainTerms struct {
	last     *EnclaveSettingsFile
	names    map[string]bool
	accepted map[Id]int64
}

// Reads the person's own files. The newest accepted terms win, and the lower id between two of one moment.
func (self *EnclaveLauncher) againTerms(ctx context.Context) (*enclaveAgainTerms, error) {
	terms := &enclaveAgainTerms{names: map[string]bool{}, accepted: map[Id]int64{}}
	err := self.store.walk(ctx, func(file *EnclaveSettingsFile) error {
		terms.names[file.Name] = true
		if file.Accepted == nil {
			return nil
		}
		terms.accepted[file.EnclaveId] = file.Accepted.HourNanoUsd
		if file.Role != "agents" || enclaveLastAdmitted(file) == nil {
			return nil
		}
		last := terms.last
		if last == nil || last.Accepted.AtMs < file.Accepted.AtMs ||
			last.Accepted.AtMs == file.Accepted.AtMs && file.EnclaveId.Cmp(last.EnclaveId) < 0 {
			terms.last = file
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, start := range self.starts.shown(self.device.clock.Now().UnixMilli()) {
		if start.state != EnclaveStartFailed {
			terms.names[start.review.Name] = true
		}
	}
	return terms, nil
}

// Why err from a review leads to the form, and whether it is only the page of the tiers that is missing.
func enclaveFormOf(err error) (form string, needsTiers bool) {
	var disclosure *DisclosureRequiredError
	switch {
	case errors.As(err, &disclosure) && disclosure.Id == ComputeDisclosureIdModelTiers:
		return "", true
	case errors.Is(err, ErrComputeModelRefused):
		return EnclaveFormTier, false
	case errors.Is(err, ErrDisclosureRequired):
		return EnclaveFormDisclosure, false
	case errors.Is(err, ErrEnclaveShapeUnoffered), errors.Is(err, ErrEnclaveNoProvider):
		return EnclaveFormNoMachine, false
	}
	return EnclaveFormUnread, false
}

// What stands beside the button now. It files nothing and asks no seller for anything. An error is only this device's
// own: it may make no enclave at all, or ctx ended.
func (self *EnclaveLauncher) AgainOffer(ctx context.Context) (*EnclaveAgainOffer, error) {
	offer, _, _, err := self.again(ctx, NewEnclaveId())
	return offer, err
}

// The offer for enclave id, with the spec and the review behind it where one tap would do.
func (self *EnclaveLauncher) again(ctx context.Context, id Id) (*EnclaveAgainOffer, EnclaveLaunchSpec, *EnclaveLaunchReview, error) {
	none := EnclaveLaunchSpec{}
	if self == nil || self.host == nil || self.device == nil || self.store == nil || self.state == nil || self.check == nil {
		return nil, none, nil, ErrEnclaveNoProvider
	}
	if err := self.actor(&EnclaveLaunchReview{Role: "agents"}); err != nil {
		return nil, none, nil, err
	}
	form := func(offer EnclaveAgainOffer, reason string) (*EnclaveAgainOffer, EnclaveLaunchSpec, *EnclaveLaunchReview, error) {
		if err := ctx.Err(); err != nil {
			return nil, none, nil, err
		}
		offer.Form = reason
		return &offer, none, nil, nil
	}
	terms, err := self.againTerms(ctx)
	if err != nil {
		return form(EnclaveAgainOffer{}, EnclaveFormUnread)
	}
	if terms.last == nil {
		return form(EnclaveAgainOffer{}, EnclaveFormFirst)
	}
	last, accepted := terms.last, terms.last.Accepted
	reserveMonth := accepted.ReserveMonth
	spec := EnclaveLaunchSpec{
		Name:  enclaveNextName(last.Name, func(name string) bool { return terms.names[name] }),
		Shape: last.Shape, Provider: last.Provider, Role: "agents", Egress: accepted.Egress, ReserveMonth: &reserveMonth,
	}
	offer := EnclaveAgainOffer{Name: spec.Name, Shape: spec.Shape, Provider: spec.Provider, Egress: spec.Egress}
	review, err := self.plan(ctx, spec, id)
	if err != nil {
		reason, needsTiers := enclaveFormOf(err)
		if !needsTiers {
			return form(offer, reason)
		}
		// the price stands beside the button while the page is still to be read
		if review, err = self.againQuote(ctx, spec, id); err != nil {
			reason, _ := enclaveFormOf(err)
			return form(offer, cmp.Or(reason, EnclaveFormUnread))
		}
		review.DisclosureVersion = accepted.DisclosureVersion
		offer.NeedsTiers = true
	}
	offer.RegionClaim, offer.HourNanoUsd, offer.ReserveNanoUsd = review.RegionClaim, review.HourNanoUsd, review.ReserveNanoUsd
	offer.DisclosureVersion, offer.Tier = review.DisclosureVersion, review.Tier
	switch {
	case !offer.Tier.Valid():
		// no switch and no pill stands for it, so the person reads the seller's own terms
		return form(offer, EnclaveFormUnread)
	case review.NeedsDisclosure || review.DisclosureVersion != accepted.DisclosureVersion:
		return form(offer, EnclaveFormDisclosure)
	case accepted.HourNanoUsd < review.HourNanoUsd || accepted.ReserveNanoUsd < review.ReserveNanoUsd:
		return form(offer, EnclaveFormPrice)
	}
	lasts, err := self.lastsTheDay(ctx, *review, terms.accepted)
	switch {
	case err != nil:
		return form(offer, EnclaveFormUnread)
	case !lasts:
		return form(offer, EnclaveFormBalance)
	}
	if err := ctx.Err(); err != nil {
		return nil, none, nil, err
	}
	return &offer, spec, review, nil
}

// The seller's price for spec, without the checks a review makes: for display alone.
func (self *EnclaveLauncher) againQuote(ctx context.Context, spec EnclaveLaunchSpec, id Id) (*EnclaveLaunchReview, error) {
	review, err := self.resolve(ctx, spec, id)
	if err != nil {
		return nil, err
	}
	quote, err := self.host.Quote(ctx, *review)
	if err != nil {
		return nil, err
	}
	if quote.Provider != spec.Provider || !enclaveRegionClaim(quote.RegionClaim) {
		return nil, ErrEnclaveLaunchChanged
	}
	review.Label, review.RegionClaim, review.HourNanoUsd = quote.Label, quote.RegionClaim, quote.HourNanoUsd
	review.ReserveMonth = spec.ReserveMonth != nil && *spec.ReserveMonth
	fields, err := review.fields()
	if err != nil {
		return nil, err
	}
	review.ReserveNanoUsd = fields.GetReserveNanoUsd()
	review.Tier = enclaveTierOf(self.device.inferCurrentPolicy(), quote.Provider, ComputeLabel(quote.Label))
	return review, nil
}

// Whether the credit left lasts a day with review's enclave running beside this person's others: what is available,
// which leaves out every hold and month set aside, against the month this one sets aside or a day of it, and a day of
// each other one that has no month of its own. A renewal that is still to be charged counts for nothing. accepted are
// the prices known for enclaves whose own can't be read now.
func (self *EnclaveLauncher) lastsTheDay(ctx context.Context, review EnclaveLaunchReview, accepted map[Id]int64) (bool, error) {
	if self.balance == nil {
		return false, ErrEnclaveNoProvider
	}
	balance, err := self.balance(ctx)
	if err != nil {
		return false, err
	}
	if balance == nil || !balance.State.CanPay() || balance.AvailableNanoUsd <= 0 {
		return false, nil
	}
	left := balance.AvailableNanoUsd
	take := func(amount int64, hours int64) bool {
		if amount <= 0 || math.MaxInt64/hours < amount || left < amount*hours {
			return false
		}
		left -= amount * hours
		return true
	}
	if review.ReserveMonth {
		if math.MaxInt64 < review.ReserveNanoUsd || !take(int64(review.ReserveNanoUsd), 1) {
			return false, nil
		}
	} else if !take(review.HourNanoUsd, enclaveDayHours) {
		return false, nil
	}
	setAside := map[Id]bool{}
	for _, reserve := range balance.Reserves {
		if reserve != nil && reserve.Open {
			setAside[reserve.EnclaveId] = true
		}
	}
	inspector, _ := self.host.(EnclaveInspector)
	cards, err := self.store.summaries(ctx, "", "", inspector, nil, nil)
	if err != nil {
		return false, err
	}
	saved := map[Id]bool{}
	for _, card := range cards {
		saved[card.EnclaveId] = true
		// one that was never started costs nothing
		if card.EnclaveId == review.EnclaveId || card.Incarnation == 0 || setAside[card.EnclaveId] {
			continue
		}
		switch card.State {
		case "stopping", "stopped", "failed":
			continue
		}
		// a state that can't be read counts as running
		if !take(cmp.Or(card.HourNanoUsd, accepted[card.EnclaveId]), enclaveDayHours) {
			return false, nil
		}
	}
	for _, start := range self.starts.shown(self.device.clock.Now().UnixMilli()) {
		other := start.review
		if other.EnclaveId == review.EnclaveId || saved[other.EnclaveId] || setAside[other.EnclaveId] || start.state == EnclaveStartFailed {
			continue
		}
		if other.ReserveMonth {
			if math.MaxInt64 < other.ReserveNanoUsd || !take(int64(other.ReserveNanoUsd), 1) {
				return false, nil
			}
		} else if !take(other.HourNanoUsd, enclaveDayHours) {
			return false, nil
		}
	}
	return true, nil
}

// Makes one more enclave on exactly what stood beside the button: a person's confirmed act. It answers once the request
// for their approval is filed, and the launch goes on by itself, here, until the enclave runs. EnclaveFormError where
// the form is needed and ErrEnclaveLaunchChanged where shown isn't what holds now: nothing is made then. shown names the
// next free name, so the same tap sent twice makes one.
func (self *EnclaveLauncher) Again(ctx context.Context, shown EnclaveAgainOffer, origin SidecarActOrigin) (*EnclaveAgainStart, error) {
	if self == nil || origin != SidecarActConfirmed {
		return nil, ErrSidecarGateDenied
	}
	self.againLock.Lock()
	defer self.againLock.Unlock()
	id := NewEnclaveId()
	offer, spec, review, err := self.again(ctx, id)
	if err != nil {
		return nil, err
	}
	switch {
	case offer.Form != "":
		return nil, &EnclaveFormError{Form: offer.Form}
	case offer.NeedsTiers:
		return nil, &DisclosureRequiredError{Id: ComputeDisclosureIdModelTiers, Scope: ComputeDisclosureScopePerson}
	case *offer != shown || review == nil:
		return nil, ErrEnclaveLaunchChanged
	}
	type filing struct {
		approvalId Id
		request    [sha256.Size]byte
	}
	filed := make(chan filing, 1)
	ended := make(chan error, 1)
	// the launch outlives the call that asked for it, and ends with the device
	launchCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	release := func() bool { return false }
	if self.device.ctx != nil {
		release = context.AfterFunc(self.device.ctx, cancel)
	}
	launchCtx = context.WithValue(launchCtx, enclaveFiledContextKey{}, func(approvalId Id, request [sha256.Size]byte) {
		self.starts.update(id, func(start *enclaveStart) { start.approvalId, start.request = approvalId, request })
		select {
		case filed <- filing{approvalId: approvalId, request: request}:
		default:
		}
	})
	reviewed := *review
	// once more after the approval: what was read as the person tapped may have been spent since
	guard := func(ctx context.Context) error {
		terms, err := self.againTerms(ctx)
		if err != nil {
			return err
		}
		lasts, err := self.lastsTheDay(ctx, reviewed, terms.accepted)
		if err != nil {
			return err
		}
		if !lasts {
			return &EnclaveFormError{Form: EnclaveFormBalance}
		}
		return nil
	}
	go func() {
		defer cancel()
		defer release()
		err := self.launch(launchCtx, spec, reviewed, guard)
		if start, ok := self.starts.get(id); err != nil && launchCtx.Err() != nil && ok && start.state == EnclaveStartRefused {
			// nothing waits for the answer any more, so the person isn't asked for one: the caller left, or the device
			// closes, as the request was on its way
			err = errors.Join(err, self.withdrawRequest(start.approvalId))
		}
		ended <- err
	}()
	select {
	case request := <-filed:
		return &EnclaveAgainStart{EnclaveId: id, Name: spec.Name, ApprovalId: request.approvalId, RequestSha256: fmt.Sprintf("%x", request.request)}, nil
	case err := <-ended:
		if err == nil {
			// a host that approves by itself files no request, and none here may
			err = ErrSidecarGateDenied
		}
		return nil, err
	case <-ctx.Done():
		// the person left before anything was asked of them
		cancel()
		return nil, errors.Join(ctx.Err(), self.takeBack(id))
	}
}

// What a tap came to, in the form that crosses to an app: the request that waits for the person, or why there is none.
type EnclaveAgainAnswer struct {
	Start *EnclaveAgainStart `json:"start,omitempty"`
	// The form opens instead: an EnclaveForm constant.
	Form string `json:"form,omitempty"`
	// The page of the privacy tiers comes first.
	NeedsTiers bool `json:"needs_tiers,omitempty"`
	// What was shown isn't what holds now: read the offer again.
	Changed bool `json:"changed,omitempty"`
}

// Again, with what makes nothing for a known reason as an answer rather than an error.
func (self *EnclaveLauncher) AgainAnswer(ctx context.Context, shown EnclaveAgainOffer, origin SidecarActOrigin) (*EnclaveAgainAnswer, error) {
	start, err := self.Again(ctx, shown, origin)
	var form *EnclaveFormError
	var disclosure *DisclosureRequiredError
	switch {
	case err == nil:
		return &EnclaveAgainAnswer{Start: start}, nil
	case errors.As(err, &form):
		return &EnclaveAgainAnswer{Form: form.Form}, nil
	case errors.As(err, &disclosure) && disclosure.Id == ComputeDisclosureIdModelTiers:
		return &EnclaveAgainAnswer{NeedsTiers: true}, nil
	case errors.Is(err, ErrEnclaveLaunchChanged), errors.Is(err, ErrDisclosureRequired):
		return &EnclaveAgainAnswer{Changed: true}, nil
	}
	return nil, err
}

// Waits until a start of Again is approved or ended, and says which. An approval on another of the person's devices
// counts as one here.
func (self *EnclaveLauncher) AgainWait(ctx context.Context, id Id) (*EnclaveAgainState, error) {
	if self == nil {
		return nil, ErrEnclaveNoProvider
	}
	for {
		start, ok := self.starts.get(id)
		if !ok {
			return nil, ErrEnclaveLaunchChanged
		}
		if start.state != EnclaveStartRequested {
			return &EnclaveAgainState{State: start.state, Form: start.form}, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-start.changed:
		}
	}
}

// Takes back the request of a start that nobody approved yet: the person closed the device's own confirmation, or
// changed their mind while another device was to answer. One that was approved goes on.
func (self *EnclaveLauncher) AgainCancel(id Id, origin SidecarActOrigin) error {
	if self == nil || origin != SidecarActConfirmed {
		return ErrSidecarGateDenied
	}
	return self.takeBack(id)
}

// See AgainCancel. A withdrawn request reads as refused to the launch that waits on it, which ends by itself.
func (self *EnclaveLauncher) takeBack(id Id) error {
	start, ok := self.starts.get(id)
	if !ok || start.state != EnclaveStartRequested {
		return nil
	}
	return self.withdrawRequest(start.approvalId)
}

// Withdraws the request of approvalId, if one was filed.
func (self *EnclaveLauncher) withdrawRequest(approvalId Id) error {
	if approvalId == (Id{}) || self.withdraw == nil {
		return nil
	}
	return self.withdraw(approvalId)
}

// Takes back one request of this device's own, on every device that would have answered it.
func (self *Sidecar) withdrawEnclaveRequest(approvalId Id) error {
	gate, err := self.ApprovalGate()
	if err != nil {
		return err
	}
	return gate.inbox.withdrawWhere(true, func(id Id, indexed *approvalIndexed) bool { return id == approvalId })
}

// The network's balance as its service answers it now.
func (self *Sidecar) enclaveBalance(ctx context.Context) (*ComputeBalance, error) {
	compute, err := self.ComputeClient()
	if err != nil {
		return nil, err
	}
	return compute.Balance(ctx)
}

// The cards of the launches that cards doesn't hold yet, so that a new enclave is in the list from the tap on.
func (self *EnclaveLauncher) startCards(cards []*EnclaveSummary, name string) []*EnclaveSummary {
	starts := []*EnclaveSummary{}
	for _, start := range self.starts.shown(self.device.clock.Now().UnixMilli()) {
		review := start.review
		if name != "" && review.Name != name {
			continue
		}
		if i := slices.IndexFunc(cards, func(card *EnclaveSummary) bool { return card.EnclaveId == review.EnclaveId }); 0 <= i {
			// saved just before the broker is asked, which has no answer for a moment
			if card := cards[i]; card.unsaved && card.State == "unavailable" && start.endMs == 0 {
				card.State = EnclaveStartCreating
			}
			continue
		}
		card := &EnclaveSummary{
			EnclaveId: review.EnclaveId, Name: review.Name, Incarnation: review.Incarnation, State: start.state, Role: review.Role,
			Shape: review.Shape, Provider: review.Provider, Label: review.Label, HourNanoUsd: review.HourNanoUsd, Egress: review.Egress,
		}
		card.badge()
		starts = append(starts, card)
	}
	return starts
}

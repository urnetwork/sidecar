//go:build !ios_extension && !sidecar_http

// The seller a run starts at (DESIGN-COMPUTE §6.6.1, D-TEE-9, QD-2130; INTEGRATION's TEE-7 and TEE-8). Where the
// person turned on Any verified seller for the model, the run's first call of it compares the verified sellers of the
// same weights, and the run keeps the one it chose to its end.
//
//	off      nothing is compared unless this build reads a seller's own price (infer_tee_seller_price.go), and no signed
//	         policy has the weights, scores and price lists a choice needs while SellerPolicySignable is false
//	consent  models.any_seller names the model. It is read again at each call, so turning it off ends the choice
//	budget   a seller whose worst case is higher than the picked one's is no offer, and the run's budgets admit each call
//	         as the picked seller's. So no choice lets a refused call through. A run stays where it started though the
//	         picked seller becomes the cheaper one; its calls then hold their own seller's worst case, and where a
//	         budget has no room for that the run goes back
//	refused  a call that the chosen seller could not take, with nothing charged, goes to the picked seller under an
//	         admission of its own, and the run stays there. One that may have been charged is repeated nowhere: it ends
//	         with its error, and the run's next call goes to the picked seller
//	restart  the choice is this process's. A run that already called a model, and has no choice here, goes on at the
//	         picked seller
//
// Safe for concurrent use.
package sidecar

import (
	"context"
	"math/big"
	"slices"
	"sync"
	"time"
)

// One run and the model its calls are rendered for, by the name the person picked.
type inferTeeSellerKey struct {
	runId Id
	name  string
}

// What a run decided at its first call of a model.
type inferTeeRunSeller struct {
	// The name the person picked, and the exact offer the run took instead of it.
	picked string
	offer  inferTeeOffer
	run    *inferTeeSellerRun
	// False where the turn that was choosing ended first. The next call then chooses.
	decided bool
	// Closed once the choice is made. The fields above don't change after it.
	ready chan struct{}

	// Under the table's lock: the runs that began at this seller, that they went back to the picked one for good, and the
	// use that last read this.
	callers map[Id]bool
	left    bool
	lastUse uint64
}

// The choices of this process's runs, at most InferTeeSettings.PinMaxCount, the one used longest ago forgotten past it.
type inferTeeSellers struct {
	settings *InferTeeSettings
	clock    Clock
	price    inferTeeSellerPrice
	// Told of a seller whose own price differs from the broker's.
	mismatch func(provider string)

	stateLock sync.Mutex
	useCount  uint64
	runs      map[inferTeeSellerKey]*inferTeeRunSeller
}

// An empty table over price; nil without one.
func newInferTeeSellers(settings *InferTeeSettings, clock Clock, price inferTeeSellerPrice, mismatch func(provider string)) *inferTeeSellers {
	if settings == nil || clock == nil || price == nil || settings.PinMaxCount <= 0 {
		return nil
	}
	return &inferTeeSellers{settings: settings, clock: clock, price: price, mismatch: mismatch, runs: map[inferTeeSellerKey]*inferTeeRunSeller{}}
}

// The key's choice, and whether the caller has to make it.
func (self *inferTeeSellers) take(key inferTeeSellerKey) (*inferTeeRunSeller, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.useCount += 1
	seller, ok := self.runs[key]
	if !ok {
		for self.settings.PinMaxCount <= len(self.runs) {
			self.dropOldestWithLock()
		}
		seller = &inferTeeRunSeller{picked: key.name, ready: make(chan struct{}), callers: map[Id]bool{}}
		self.runs[key] = seller
	}
	seller.lastUse = self.useCount
	return seller, !ok
}

// Forgets the choice used longest ago. Its run goes on at the picked seller.
func (self *inferTeeSellers) dropOldestWithLock() {
	var oldest inferTeeSellerKey
	var found *inferTeeRunSeller
	for key, seller := range self.runs {
		if found == nil || seller.lastUse < found.lastUse {
			oldest, found = key, seller
		}
	}
	delete(self.runs, oldest)
}

// Forgets a choice its caller could not finish, so the run's next call makes it.
func (self *inferTeeSellers) forget(key inferTeeSellerKey, seller *inferTeeRunSeller) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.runs[key] == seller {
		delete(self.runs, key)
	}
}

// Ends the choice: the run's calls go to the picked seller from here.
func (self *inferTeeSellers) leave(seller *inferTeeRunSeller) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	seller.left = true
}

// Whether the caller's call goes to the seller that was chosen. A run that was under way before it met this choice
// stays where it was: only one that began here keeps it.
func (self *inferTeeSellers) moved(seller *inferTeeRunSeller, start *inferTeeSellerStart) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if seller.run == nil || seller.left || start.started && !seller.callers[start.callerId] {
		return false
	}
	seller.callers[start.callerId] = true
	return true
}

// What the run's first call of a model gives the choice.
type inferTeeSellerStart struct {
	// The root run whose calls share a prefix, the run among them that calls, and the model as the person picked it.
	runId    Id
	callerId Id
	primary  *InferCatalogResolution
	// The calling run has called a model before.
	started bool
	// A person waits for the answers.
	attended bool
	// The bench's row for the run's kind of task.
	task     string
	strength HarnessStrength
	// The first-token time this device measured, or the signed policy's figure; 0 where neither knows.
	firstToken func(entry *InferCatalogEntry) time.Duration
	// The most one call can be charged; false where it doesn't read.
	worstCase func(entry *InferCatalogEntry) (uint64, bool)
}

// One call's way to the seller its run chose.
type inferTeeSellerMove struct {
	sellers   *inferTeeSellers
	seller    *inferTeeRunSeller
	selection *InferCatalogResolution
	// The picked seller's worst case no longer covers this one's, so the call needs a hold of its own.
	dearer bool
}

// The alternate the router checks and dispatches the call under.
func (self *inferTeeSellerMove) alternate() *inferAlternate {
	return &inferAlternate{name: self.selection.Name, seller: self.seller}
}

// Sends the run back to the picked seller for good.
func (self *inferTeeSellerMove) leave() {
	self.sellers.leave(self.seller)
}

// Where the run's call goes instead of the seller its model names; nil for that seller. The run's first call makes the
// choice, and a call beside it waits for the same one.
func (self *inferRouter) runSeller(ctx context.Context, start *inferTeeSellerStart) *inferTeeSellerMove {
	checker, ok := self.checker.(*inferSourceChecker)
	if !ok || self.sellers == nil || start == nil || start.runId == (Id{}) || start.primary == nil || start.primary.Entry == nil ||
		start.primary.Entry.Kind != InferCatalogKindTee || start.primary.Entry.Remote == nil || start.worstCase == nil || start.firstToken == nil {
		return nil
	}
	facts := checker.read(ctx, true)
	if !inferTeeAnySeller(facts.key, start.primary.Name, self.settings) {
		return nil
	}
	key := inferTeeSellerKey{runId: start.runId, name: start.primary.Name}
	var seller *inferTeeRunSeller
	for seller == nil || !seller.decided {
		var choosing bool
		if seller, choosing = self.sellers.take(key); choosing {
			if !start.started {
				seller.run, seller.offer = checker.chooseSeller(ctx, self.brokerCatalog(ctx), facts, self.sellers, start)
			}
			if seller.decided = ctx.Err() == nil; !seller.decided {
				// a turn that ended while it chose decided nothing for the run
				self.sellers.forget(key, seller)
			}
			close(seller.ready)
		}
		select {
		case <-seller.ready:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			return nil
		}
	}
	if !self.sellers.moved(seller, start) {
		return nil
	}
	move := &inferTeeSellerMove{sellers: self.sellers, seller: seller}
	move.selection = checker.sellerSelection(self.brokerCatalog(ctx), facts, seller, start)
	if move.selection == nil {
		move.leave()
		return nil
	}
	move.dearer = !start.covers(move.selection.Entry)
	return move
}

// Whether the picked seller's worst case, which a budget admitted, is at least entry's.
func (self *inferTeeSellerStart) covers(entry *InferCatalogEntry) bool {
	most, ok := self.worstCase(self.primary.Entry)
	worst, read := self.worstCase(entry)
	return ok && read && worst <= most
}

// Whether the person turned on Any verified seller for the model name names, at any of its efforts.
func inferTeeAnySeller(key *HarnessModelsKeyRead, name string, settings *InferSettings) bool {
	if key == nil || key.Unreadable || key.Key == nil {
		return false
	}
	model, err := InferParseModelName(name, settings)
	if err != nil || model.IsAlias() {
		return false
	}
	return slices.ContainsFunc(key.Key.AnySeller, func(chosen string) bool {
		other, err := InferParseModelName(chosen, settings)
		return err == nil && !other.IsAlias() && other.Provider == model.Provider && other.Model == model.Model
	})
}

// One catalog entry as a seller's offer of its weights at effort. False for one that no run could start at now: it is
// unavailable, asks no price, was not measured by the bench, or its seller has no price of its own to check against.
func inferTeeOfferOf(entry *InferCatalogEntry, effort InferEffort, policy *ComputePolicy, now time.Time) (inferTeeOffer, bool) {
	if entry == nil || policy == nil || entry.Kind != InferCatalogKindTee || entry.Unavailable != "" || entry.Remote == nil || entry.Remote.Weights == "" ||
		!slices.Contains(entry.Efforts, effort) || inferTeePlaceRefusal(entry.Remote.RegionClaim) != "" ||
		len(inferModelsPublicationProfiles(entry, policy, now)) == 0 {
		return inferTeeOffer{}, false
	}
	seller := policy.Provider(entry.Provider)
	model := seller.Model(entry.Model)
	if seller.PriceList == nil && seller.PriceKey == "" || model == nil || model.Weights != entry.Remote.Weights || model.BenchScore == nil {
		return inferTeeOffer{}, false
	}
	tier := slices.IndexFunc(entry.Remote.Tiers, func(tier InferOfferTier) bool { return tier.Name == inferTierInteractive })
	if tier < 0 || entry.Remote.Tiers[tier].InputNanoUsdPerMillion <= 0 || entry.Remote.Tiers[tier].OutputNanoUsdPerMillion <= 0 {
		return inferTeeOffer{}, false
	}
	return inferTeeOffer{
		name: entry.Name(effort), provider: entry.Provider, model: entry.Model, weights: entry.Remote.Weights, label: entry.Label,
		holder: seller.Holder, verified: true, allowed: true, bench: model.BenchTasks, score: int(*model.BenchScore), tier: entry.Remote.Tiers[tier],
	}, true
}

// The choice at the run's start. Nil keeps the picked seller.
func (self *inferSourceChecker) chooseSeller(ctx context.Context, catalog *InferCatalog, facts *inferCheckFacts, sellers *inferTeeSellers, start *inferTeeSellerStart) (*inferTeeSellerRun, inferTeeOffer) {
	now := sellers.clock.Now()
	if facts.policy == nil || !facts.policy.Current(now) {
		return nil, inferTeeOffer{}
	}
	primary := start.primary
	picked, ok := inferTeeOfferOf(primary.Entry, primary.Effort, facts.policy, now)
	if !ok || !self.sellerAllowed(facts, start, primary.Entry) {
		return nil, inferTeeOffer{}
	}
	picked.latency = start.firstToken(primary.Entry)
	estimate, measured := inferTeeStartEstimate(primary.Entry.BenchCache, start.task, start.strength)
	offers := []inferTeeOffer{}
	for _, entry := range catalog.Entries() {
		offer, ok := inferTeeOfferOf(entry, primary.Effort, facts.policy, now)
		if !ok || offer.provider == picked.provider || offer.weights != picked.weights {
			continue
		}
		offer.latency = start.firstToken(entry)
		offer.allowed = self.sellerAllowed(facts, start, entry) && start.covers(entry)
		offer.excluded = !sellers.settings.savesAtAnyMix(picked.tier, offer.tier, measured)
		offers = append(offers, offer)
	}
	choice := &inferTeeSellerChoice{settings: sellers.settings, anySeller: true, attended: start.attended, now: now, estimate: estimate,
		sellerPrice: sellers.price, mismatch: sellers.mismatch}
	run, chosen := choice.begin(ctx, picked, offers)
	if chosen == picked || ctx.Err() != nil {
		return nil, inferTeeOffer{}
	}
	return run, chosen
}

// The bench's token mix for the run's kind of task, and whether it has one. A run at its start has none of its own.
func inferTeeStartEstimate(rows []InferBenchCache, task string, strength HarnessStrength) (inferTeeEstimate, bool) {
	for _, row := range rows {
		if row.Valid() && row.TaskType == task && row.Strength == string(strength) {
			return inferTeeEstimate{input: row.InputTokens, cached: row.CachedTokens}, true
		}
	}
	return inferTeeEstimate{input: 1}, false
}

// Whether an offer saves enough on each price that the estimate leaves open. The bench counts no output, so the output
// price must save by itself, and without the bench's cached share the cached price must too. Then the run saves at
// least that much, however many tokens of each it comes to.
func (self *InferTeeSettings) savesAtAnyMix(picked InferOfferTier, offer InferOfferTier, measured bool) bool {
	saves := func(before int64, after int64) bool {
		left := new(big.Int).Mul(big.NewInt(before), big.NewInt(int64(100-self.MinimumSavingPercent)))
		return new(big.Int).Mul(big.NewInt(after), big.NewInt(100)).Cmp(left) <= 0
	}
	return saves(picked.OutputNanoUsdPerMillion, offer.OutputNanoUsdPerMillion) &&
		(measured || saves(picked.CachedInputNanoUsdPerMillion, offer.CachedInputNanoUsdPerMillion))
}

// Whether the person, the network and the device allow the run at entry, and it can take what is rendered for the
// picked model. The picked model's own entry passes where it may be called.
func (self *inferSourceChecker) sellerAllowed(facts *inferCheckFacts, start *inferTeeSellerStart, entry *InferCatalogEntry) bool {
	primary := start.primary
	if !primary.Entry.sameRendering(entry) || primary.Entry.modelTier() != entry.modelTier() {
		return false
	}
	call := &InferCall{Entry: entry, Name: entry.Name(primary.Effort), Effort: primary.Effort}
	if _, _, _, refused := self.remoteRefusal(call, facts, false); refused != nil {
		return false
	}
	if facts.key.Key.ModelEgressFor(primary.Entry.Provider, false) != facts.key.Key.ModelEgressFor(entry.Provider, false) {
		return false
	}
	// A custodian's place is proved at each call. An anonymous holder has none to prove.
	return facts.policy.Provider(entry.Provider).Holder == inferTeeCustodian || inferTeePlacementOf(facts.network, facts.key).refusal(nil) == ""
}

// Whether a request rendered for this entry can go to other as it is.
func (self *InferCatalogEntry) sameRendering(other *InferCatalogEntry) bool {
	return self.HarnessStrength == other.HarnessStrength && self.ContextWindow <= other.ContextWindow && self.MaxOutput <= other.MaxOutput &&
		(!self.Tools || other.Tools) && (!self.StructuredOutput || other.StructuredOutput)
}

// The run's seller as the current catalog lists it; nil where the run can't go on there.
func (self *inferSourceChecker) sellerSelection(catalog *InferCatalog, facts *inferCheckFacts, seller *inferTeeRunSeller, start *inferTeeSellerStart) *InferCatalogResolution {
	resolution, err := catalog.Resolve(seller.offer.name, "")
	if err != nil || resolution.Alias || resolution.Entry.Unavailable != "" || !self.sellerAllowed(facts, start, resolution.Entry) {
		return nil
	}
	call := &InferCall{Entry: resolution.Entry, Name: resolution.Name, Effort: resolution.Effort,
		Request: &InferRequest{Model: start.primary.Name, alternate: &inferAlternate{name: resolution.Name, seller: seller}}}
	if _, _, _, refused := self.remoteRefusal(call, facts, false); refused != nil {
		return nil
	}
	return &InferCatalogResolution{Name: resolution.Name, Entry: resolution.Entry, Effort: resolution.Effort}
}

// Checks a call the run's choice sends to another seller, through the last access check: the person's switch is still
// on, and the seller still sells the same weights at the price that was checked.
func (self *inferTeeRunSeller) refusal(call *InferCall, key *HarnessModelsKeyRead, settings *InferSettings) *InferError {
	if self.run == nil || call.Request.Model != self.picked || call.Name != self.offer.name || call.Request.alternate.name != call.Name ||
		!inferTeeAnySeller(key, self.picked, settings) {
		return inferRefused(call, "any_seller", "this run may not start at another seller of this model")
	}
	if call.Entry.Kind != InferCatalogKindTee || call.Entry.Provider != self.offer.provider || call.Entry.Remote == nil ||
		call.Entry.Remote.Weights != self.offer.weights || !slices.Contains(call.Entry.Remote.Tiers, self.offer.tier) {
		return inferRefused(call, "any_seller", "the seller this run started at has changed its offer")
	}
	return nil
}

// Binds the call to the verified instance it is about to be sealed for. See inferTeeSellerRun.bind.
func (self *inferTeeRunSeller) bind(call *InferCall, invocation *inferTeeVerifiedInvocation, now time.Time) error {
	if self.run == nil {
		return ErrInferModelCallInvalid
	}
	return self.run.bind(call, invocation, self.offer, now)
}

//go:build !ios_extension && !sidecar_http

// What a call on a person's own provider key holds to before anything is sent (DESIGN-THIRD-PASS §56.8, §56.9; R-OWN-5,
// R-OWN-6, R-OWN-8), in this order, the first refusal ending it:
//
//	the caller      another program, through the gateway, only where the person turned it on for this key, asked of the
//	                live grant each time (gateway_key.go)
//	the provider    not one a verified policy took away. No policy vouches for a key, and none is needed
//	the rules       the person's allow; the network's floor, providers and residency, with TEE only; its rule on exits
//	the run         not one that read a connected service under limited use
//	the key         still the one the row was made from, one a call may use, and the model still picked for it
//	the money       a price where the key has a limit, and room in the month. A run nobody watches and another program
//	                need both a limit and a price
//	the disclosure  key:<provider>, by the person's own yes. A person at the run is asked, once the rest holds
//
// The router asks this before it chooses a route, and the path again before every request, once the exit is open: what
// changed while a call waited stops it. The broker is asked nothing, and no budget of the compute balance is read.
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"slices"
)

// What stands for a call that passed.
type providerKeyAdmitted struct {
	keys     *ProviderKeyStore
	spending *providerKeySpending
	entry    *ProviderKeyEntry
	model    *ProviderKeyModel
}

// See inferChecker, for a key's model.
func (self *inferSourceChecker) checkKey(ctx context.Context, call *InferCall) error {
	_, err := self.admitKey(ctx, call, false)
	return err
}

// Judges call: see the file header. held says that the call's most is held against the key's limit already, so only what
// the person changed since can stand in its way. Sets the call's floor and exit.
func (self *inferSourceChecker) admitKey(ctx context.Context, call *InferCall, held bool) (*providerKeyAdmitted, error) {
	path, selection, sources := self.keyPath, call.Entry.key, self.sources
	if path == nil || selection == nil || call.Entry.Key == nil || self.sourcesErr != nil || sources.Policy == nil || sources.ModelsKey == nil ||
		sources.ComputeBlock == nil || sources.Marks == nil || sources.Acknowledgments == nil {
		return nil, inferRefused(call, InferRefusedRuleSource, "this device can't use a person's own key")
	}
	stopped := func(err error) error {
		return providerKeyInferError(err, call.Name, call.Entry.Key.Name, path.clock.Now())
	}
	gateway := call.Request != nil && call.Request.Binding != nil
	notAllowed := func() error {
		return inferRefused(call, InferRefusedRuleSource, "this gateway has no permission to use a person's own key")
	}
	if gateway && call.Request.gatewayKey == nil {
		return nil, notAllowed()
	}
	if err := path.allowed(call.Entry.Key.Provider); err != nil {
		return nil, stopped(err)
	}
	gate, choice, err := self.checkPersonal(ctx, call)
	if err != nil {
		return nil, err
	}
	policy, err := sources.Policy.PolicyCurrent()
	if err != nil {
		// this build's own texts count then, and no company is named for limited_use data
		policy = nil
	}
	if err := self.checkMarks(ctx, call, policy); err != nil {
		return nil, err
	}
	keys, err := path.keys()
	if err != nil {
		return nil, stopped(ErrProviderKeyDevice)
	}
	entry, err := inferPersonalReadsOf(ctx).providerKey(ctx, keys, call.Entry.Provider)
	if err != nil {
		return nil, stopped(err)
	}
	if entry.RepoId != selection.repoId || entry.Generation != selection.generation {
		return nil, inferSelectionRefused(call)
	}
	if gateway && !call.Request.gatewayKey(entry) {
		return nil, notAllowed()
	}
	if err := entry.Usable(); err != nil {
		return nil, stopped(err)
	}
	if err := keys.copied(entry); err != nil {
		if ctx.Value(inferPersonalReadsKey{}) == nil {
			// a call wants it now; a list leaves the ask to the keeper's own rounds
			keys.poke()
		}
		return nil, stopped(err)
	}
	model := entry.selected(call, keys.settings, self.settings)
	if model == nil {
		return nil, inferSelectionRefused(call)
	}
	spending, err := self.admitKeyMoney(ctx, call, path, entry, model, held)
	if err != nil {
		return nil, stopped(err)
	}
	if err := self.checkDisclosure(ctx, call, policy); err != nil {
		return nil, err
	}
	if err := self.checkLimitedUseYes(ctx, call, policy); err != nil {
		return nil, err
	}
	call.Floor = gate.Assurance().EffectiveFloor()
	call.Egress = choice
	return &providerKeyAdmitted{keys: keys, spending: spending, entry: entry, model: model}, nil
}

// The money's part, and what counts it.
func (self *inferSourceChecker) admitKeyMoney(ctx context.Context, call *InferCall, path *providerKeyPath, entry *ProviderKeyEntry, model *ProviderKeyModel, held bool) (*providerKeySpending, error) {
	run, _ := ctx.Value(approvalScheduleContextKey{}).(*programScheduledRun)
	unwatched := run != nil || call.Request != nil && call.Request.Binding != nil
	switch {
	case unwatched && entry.Choices.NoLimit:
		return nil, ErrProviderKeyNoLimit
	case model.Price == nil && (unwatched || !entry.Choices.NoLimit):
		return nil, ErrProviderKeyPriceUnknown
	}
	spending, err := path.spending()
	if err != nil {
		return nil, ErrProviderKeyMeterUnreadable
	}
	least := int64(0)
	if !held && model.Price != nil {
		// the smallest call there is; the path holds the call's own most
		least = model.Price.worst(1, 1)
	}
	return spending, spending.fits(entry, least)
}

// The key of slug as a list read it already, else as it is now.
func (self *inferPersonalReads) providerKey(ctx context.Context, keys *ProviderKeyStore, slug string) (*ProviderKeyEntry, error) {
	if entry, err := self.keys[slug], self.keyErrs[slug]; entry != nil || err != nil {
		return entry, err
	}
	entry, err := keys.Get(ctx, slug)
	self.keys[slug], self.keyErrs[slug] = entry, err
	return entry, err
}

// The picked model call runs, nil where the key has no such row any more: another name, window or length, or an effort
// that is gone. A price may have changed: what holds now is counted.
func (self *ProviderKeyEntry) selected(call *InferCall, settings *ProviderKeySettings, infer *InferSettings) *ProviderKeyModel {
	for _, row := range self.catalogEntries(settings, infer) {
		if *row.key != *call.Entry.key || row.Model != call.Entry.Model || row.ContextWindow != call.Entry.ContextWindow ||
			row.MaxOutput != call.Entry.MaxOutput || !slices.Contains(row.Efforts, call.Effort) {
			continue
		}
		if index := slices.IndexFunc(self.Choices.Models, func(model *ProviderKeyModel) bool { return model.Id == row.key.modelId }); 0 <= index {
			return self.Choices.Models[index]
		}
	}
	return nil
}

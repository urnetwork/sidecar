//go:build !ios_extension && !sidecar_http

// The route of a call on a person's own provider key (DESIGN-THIRD-PASS §56.6 to §56.8; R-OWN-4 to R-OWN-9): from this
// device to the provider, by the exit the person chose, and through nothing of URnetwork's. No ticket is asked for, no
// balance is held and no budget of it is spent.
//
// One request, in order:
//
//	checked    everything a call holds to (provider_key_admission.go)
//	held       the most it can cost, against the key's limit; one that doesn't fit is not sent
//	opened     the key, for this request alone; it is cleared when the answer ends
//	checked    again, once the exit is open and the provider's addresses are known
//	sent       and its answer read as it comes
//	settled    at what it cost, on every way out: nothing where nothing was sent or the provider answered with an error,
//	           what the provider said or its counts at the price for a whole answer, and the most it could have cost for
//	           any other
//
// The same call is sent a second time in two cases only, both before any of an answer was heard and both after the
// provider refused it unpaid: it has too many requests and says to wait, at most the settings' while in all; or it
// refused the key, and the free check, asked once, says the key is good. A key the check refuses too stops on every
// device. Everything else is the caller's error, and no other model, key or account is tried for it.
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// The inference path for calls that use a person's own provider key.
type providerKeyPath struct {
	clock Clock
	log   Logger
	// The router's checks, bound as it is assembled, before anyone can make a call.
	checker *inferSourceChecker

	keys     func() (*ProviderKeyStore, error)
	spending func() (*providerKeySpending, error)
	// Whether a verified policy lets the provider's keys be used.
	allowed func(provider string) error
}

// Registers the provider key path for key entries of the catalog.
func init() {
	registerInferRemotePath(InferCatalogKindKey, newProviderKeyPath)
}

// The path of a call on a person's own provider key, which reads the key, its spending and what is allowed from this Sidecar.
func newProviderKeyPath(local *Sidecar, settings *InferSettings) (InferRemotePath, error) {
	if local == nil {
		return nil, errComputeComponentNil
	}
	return &providerKeyPath{clock: clockOrReal(local.clock), log: local.log, keys: local.ProviderKeyStore, spending: local.providerKeySpending, allowed: local.providerKeyAllowed}, nil
}

// In a catalog's context: which keys the program that asks through the gateway may use, a func(*ProviderKeyEntry) bool.
type providerKeyCatalogGrantKey struct{}

// base with the models of the person's keys, or of slug's alone where slug is not empty. Another program's list has
// those of the keys it was turned on for that have a limit.
func (self *providerKeyPath) join(ctx context.Context, base *InferCatalog, slug string) *InferCatalog {
	granted, _ := ctx.Value(providerKeyCatalogGrantKey{}).(func(*ProviderKeyEntry) bool)
	if granted == nil && ctx.Value(planCatalogGrantKey{}) != nil {
		return base
	}
	keys, err := self.keys()
	if err != nil {
		return base
	}
	entries, err := keys.List(ctx)
	if err != nil {
		return base
	}
	if granted != nil {
		entries = slices.DeleteFunc(slices.Clone(entries), func(entry *ProviderKeyEntry) bool { return entry.Choices.NoLimit || !granted(entry) })
	}
	return providerKeyJoin(base, entries, slug, keys.settings)
}

// See InferRemotePath and the file header.
func (self *providerKeyPath) Infer(ctx context.Context, call *InferCall, emit InferEmit) error {
	if self.checker == nil || call.Request == nil || call.Entry == nil || call.Entry.key == nil || call.Entry.Key == nil {
		return inferRefused(call, InferRefusedRuleSource, "this device can't use a person's own key")
	}
	// the caller may keep the call for its record, so the checks of each request write on a copy
	checked := *call
	unspent, err := self.run(inferCheckWithoutAsking(ctx), &checked, emit)
	if err == nil {
		return nil
	}
	failed := providerKeyInferError(err, checked.Name, checked.Entry.Key.Name, self.clock.Now())
	failed.unspent, failed.taken = unspent, !unspent
	if answered := (*ProviderKeyError)(nil); errors.As(err, &answered) && inferStatusFailedInside(answered.Status) {
		// the key's month counts nothing for it, but no provider's answer of this kind says that it wasn't charged
		failed.taken = true
	}
	return failed
}

// Sends call until it is answered or refused for good. An error says whether the call cost nothing.
func (self *providerKeyPath) run(ctx context.Context, call *InferCall, emit InferEmit) (bool, error) {
	waited, checked := time.Duration(0), false
	for {
		request := &providerKeyPathRequest{path: self, call: call, emit: emit}
		err := request.send(ctx)
		answered := (*ProviderKeyError)(nil)
		if err == nil || !errors.As(err, &answered) || request.streamed {
			return !request.spent, err
		}
		settings := request.admitted.keys.settings
		switch {
		case answered.Fault == ProviderKeyFaultRefused && !checked:
			checked = true
			if _, err := request.admitted.keys.CheckSaved(ctx, request.admitted.entry.RepoId); err != nil {
				if ctx.Err() != nil {
					return true, ctx.Err()
				}
				return true, answered
			}
		case answered.Fault == ProviderKeyFaultBusy && 0 < answered.RetryAfter:
			if settings.BusyWaitMax < answered.RetryAfter {
				// nobody waits that long without being asked
				limit := *answered
				limit.Fault = ProviderKeyFaultLimit
				return true, &limit
			}
			waited += answered.RetryAfter
			if settings.BusyWaitMax < waited {
				return true, answered
			}
			select {
			case <-ctx.Done():
				return true, ctx.Err()
			case <-self.clock.After(answered.RetryAfter):
			}
		default:
			return true, answered
		}
	}
}

// One request of a call and what became of it. Not safe for concurrent use.
type providerKeyPathRequest struct {
	path *providerKeyPath
	call *InferCall
	emit InferEmit

	// what its checks found, nil until they passed
	admitted *providerKeyAdmitted
	// whether the provider began to answer with a stream, so events went out
	streamed bool
	// whether it may have cost something
	spent bool
}

// The whole request: see the file header.
func (self *providerKeyPathRequest) send(ctx context.Context) error {
	admitted, err := self.path.checker.admitKey(ctx, self.call, false)
	if err != nil {
		return err
	}
	self.admitted = admitted
	entry, model, settings := admitted.entry, admitted.model, admitted.keys.settings
	made := &providerKeyCall{definition: ProviderKeyDefinitionOf(entry.Source.Provider), slug: entry.Slug, model: model, effort: self.call.Effort, request: self.call.Request}
	if len(model.Efforts) == 0 {
		// the row says off, and the provider was never said to know the word
		made.effort = ""
	}
	body, err := made.body(settings)
	if err != nil {
		return err
	}
	defer clear(body)
	most, cost := int64(0), int64(0)
	if model.Price != nil {
		most = model.Price.worst(made.inputTokensMax(body, settings), made.maxOutput(settings))
	}
	hold, err := admitted.spending.hold(ctx, entry, most)
	if err != nil {
		return err
	}
	defer func() {
		if err := admitted.spending.settle(entry.RepoId, hold, cost); err != nil {
			// it stays held at its most, which the key's page shows, until the next write
			self.path.log.Warningf("[provider-key]a call's cost was not counted for %s: %s", entry.RepoId, err)
		}
	}()
	opened, err := admitted.keys.Open(ctx, entry.RepoId, false)
	if err != nil {
		return err
	}
	defer opened.Clear()
	if opened.Entry.Generation != entry.Generation {
		return inferSelectionRefused(self.call)
	}

	watch := newProviderKeyWatch(ctx, self.path.clock)
	defer watch.stop()
	watch.within(settings.ConnectTimeout)
	left := atomic.Bool{}
	response, err := admitted.keys.client(opened.Entry.Source, opened.Entry).send(watch.ctx, &providerKeyRequest{
		method: http.MethodPost, path: made.definition.CallPath, key: opened.Key(), body: body, stream: true,
		ready: func(ctx context.Context) error {
			_, err := self.path.checker.admitKey(ctx, self.call, true)
			return err
		},
		leaving: func() {
			left.Store(true)
			watch.within(settings.AnswerIdleTimeout)
		},
	})
	if err != nil {
		if left.Load() {
			cost, self.spent = most, true
			self.count(nil, cost)
		}
		return watch.judged(ctx, err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return readProviderKeyRefusal(ctx, watch, response, made.definition.Id, opened.Key(), settings)
	}
	self.streamed, self.spent = true, true
	var usage *InferUsage
	answer, err := made.read(watch.ctx, &providerKeyWatchedReader{reader: response.Body, watch: watch, timeout: settings.AnswerIdleTimeout}, opened.Key(), settings, func(event *InferEvent) {
		if event.Kind == InferEventUsage {
			// it goes out with what the call cost
			usage = event.Usage
			return
		}
		self.emit(event)
	})
	cost, _ = answer.cost(model.Price, most)
	if usage == nil && !answer.partial {
		usage = answer.usage
	}
	self.count(usage, cost)
	if err != nil {
		return watch.judged(ctx, err)
	}
	return nil
}

// Emits what the call used, nil for not reported, with what it cost and the exit it left by.
func (self *providerKeyPathRequest) count(usage *InferUsage, costNanoUsd int64) {
	counted := InferUsage{}
	if usage != nil {
		counted = *usage
	}
	counted.ChargeNanoUsd, counted.modelExit = uint64(max(0, costNanoUsd)), self.call.Egress
	self.emit(&InferEvent{Kind: InferEventUsage, Usage: &counted})
}

// What an answer that is no stream says, its words cleaned of key. Its status alone says it where the words are too long,
// are cut off or take too long, since that status decides whether the call may have been charged.
func readProviderKeyRefusal(ctx context.Context, watch *providerKeyWatch, response *http.Response, provider string, key []byte, settings *ProviderKeySettings) error {
	content, err := readProviderKeyBody(watch.ctx, response, settings.CheckErrorMaxByteCount)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		content = nil
	}
	if judged := judgeProviderKeyAnswer(provider, response.StatusCode, response.Header, content, key); judged != nil {
		return judged
	}
	return &ProviderKeyError{Fault: ProviderKeyFaultServer, Provider: provider, Status: response.StatusCode}
}

// The time a request may take between two signs of life. Safe for concurrent use.
type providerKeyWatch struct {
	// ends with the caller's, or once a wait took too long
	ctx    context.Context
	cancel context.CancelFunc
	clock  Clock

	stateLock sync.Mutex
	disarm    func() bool
	late      bool
	stopped   bool
}

// A watch under ctx, with no timer running yet.
func newProviderKeyWatch(ctx context.Context, clock Clock) *providerKeyWatch {
	bounded, cancel := context.WithCancel(ctx)
	return &providerKeyWatch{ctx: bounded, cancel: cancel, clock: clock}
}

// Ends the request unless it is called again, or stopped, within timeout. One that isn't positive waits for good.
func (self *providerKeyWatch) within(timeout time.Duration) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.disarm != nil {
		self.disarm()
		self.disarm = nil
	}
	if timeout <= 0 || self.stopped || self.late {
		return
	}
	self.disarm = self.clock.AfterFunc(timeout, func() {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.late = !self.stopped
		}()
		self.cancel()
	})
}

// Disarms the timer and ends the watch's context.
func (self *providerKeyWatch) stop() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.stopped = true
		if self.disarm != nil {
			self.disarm()
		}
	}()
	self.cancel()
}

// err as the caller hears it: a wait that took too long is the provider's failure, not the caller's end. ctx is the
// caller's.
func (self *providerKeyWatch) judged(ctx context.Context, err error) error {
	if self.tookTooLong(ctx) {
		return fmt.Errorf("%w: it took too long", ErrProviderKeyUnreachable)
	}
	return err
}

// Whether a wait that took too long ended the request, and not its caller, whose context ctx is.
func (self *providerKeyWatch) tookTooLong(ctx context.Context) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.late && ctx.Err() == nil && self.ctx.Err() != nil
}

// An answer whose every piece gives the next one timeout again. Not safe for concurrent use.
type providerKeyWatchedReader struct {
	reader  io.Reader
	watch   *providerKeyWatch
	timeout time.Duration
}

// Reads, giving the request more time whenever bytes arrive.
func (self *providerKeyWatchedReader) Read(buffer []byte) (int, error) {
	n, err := self.reader.Read(buffer)
	if 0 < n {
		self.watch.within(self.timeout)
	}
	return n, err
}

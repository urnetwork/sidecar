//go:build !ios_extension && !sidecar_http

// Device-only cache history and the member's §50.13 retention setting.
// Neither raw text nor an identifier derived from a prefix goes into a record.
package sidecar

import (
	"context"
	"encoding/json"
	"time"
)

// Settings for the member's harness, including provider retention guidance.
const (
	harnessCacheLongerKey  = "cache_longer"
	HarnessCacheLongerAuto = "auto"
	HarnessCacheLongerOff  = "off"
	HarnessCacheLongerLine = "Keeps a cached prompt at a provider up to an hour where that saves money. OpenAI may keep it up to 24 hours in GPU-local storage and Gemini up to 12 hours on SSD on their own; Off asks them for the shortest."
)

// Unknown values and unreadable settings allow only the shortest retention.
func harnessCacheLongerMode(config *MemberHarnessConfigRead) string {
	if config == nil || config.Source == MemberHarnessConfigSourceUnreadable {
		return HarnessCacheLongerOff
	}
	if parent, present := config.Key("harness"); present {
		var entries map[string]json.RawMessage
		if json.Unmarshal(parent, &entries) != nil || entries == nil {
			return HarnessCacheLongerOff
		}
	}
	if raw, present := config.Key("harness", harnessCacheLongerKey); present {
		var mode string
		if json.Unmarshal(raw, &mode) != nil || mode != HarnessCacheLongerAuto {
			return HarnessCacheLongerOff
		}
	}
	return HarnessCacheLongerAuto
}

// The current member's choice. An absent file has its normal default.
func (self *Sidecar) HarnessCacheLonger(ctx context.Context) string {
	store, err := self.MemberHarnessConfig()
	if err != nil {
		return HarnessCacheLongerOff
	}
	config, err := store.ReadKept(ctx)
	if err != nil {
		return HarnessCacheLongerOff
	}
	return harnessCacheLongerMode(config)
}

// Only the confirmed app or terminal edit may change provider retention.
// Updating the nested key preserves any other harness settings.
func (self *Sidecar) SetHarnessCacheLonger(ctx context.Context, mode string, args *MemberHarnessConfigUpdateArgs) error {
	if mode != HarnessCacheLongerAuto && mode != HarnessCacheLongerOff {
		return ErrModelsKeyInvalid
	}
	if err := checkHarnessConfigConfirmation(args); err != nil {
		return err
	}
	store, err := self.MemberHarnessConfig()
	if err != nil {
		return err
	}
	raw, err := json.Marshal(mode)
	if err != nil {
		return err
	}
	saving := &harnessSaving{save: HarnessSaveModels, content: append([]byte(harnessCacheLongerKey+":"), raw...), needed: func(read *MemberHarnessConfigRead) bool {
		return harnessCacheLongerMode(read) != mode
	}, facts: harnessSaveFact(func(facts *harnessSaveFacts) { facts.setTo(harnessCacheLongerKey, raw) })}
	_, err = store.Update(ctx, args.of(saving), func(read *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		return []*MemberHarnessConfigEdit{{Path: []string{"harness", harnessCacheLongerKey}, Value: raw}}, nil
	})
	return err
}

// One bounded history of start-to-start gaps. This is separate from
// the in-flight table, where the first token releases all followers.
type inferCacheHistory struct {
	last time.Time
	gaps []time.Duration
}

// Forget old runs before using additional memory. The frequency of
// one head is never used as a prior for an unrelated head.
func (self *inferCacheFanout) observe(key inferCacheHead, now time.Time) []time.Duration {
	history := self.history[key]
	if history == nil {
		if len(self.history) >= self.settings.ActiveHeadCount {
			var oldest inferCacheHead
			var first time.Time
			for head, entry := range self.history {
				if first.IsZero() || entry.last.Before(first) {
					oldest, first = head, entry.last
				}
			}
			delete(self.history, oldest)
		}
		history = &inferCacheHistory{}
		self.history[key] = history
	}
	if !history.last.IsZero() && now.After(history.last) {
		if len(history.gaps) == self.settings.GapCount {
			history.gaps = history.gaps[:copy(history.gaps, history.gaps[1:])]
		}
		history.gaps = append(history.gaps, now.Sub(history.last))
	}
	history.last = now
	return history.gaps
}

// Price just the head, at the moment the route is about to receive
// the admitted call. A one-shot, a personal or gateway-supplied request,
// or an unmeasured TEE, never opts into a paid extension here. Nor does a
// route whose usage, in api's form, would not show what the extension cost.
func (self *inferCacheFanout) retention(call *InferCall, api InferApiForm, mode func(context.Context) string, ctx context.Context) time.Duration {
	if self == nil || mode == nil || self.settings.ActiveHeadCount <= 0 || self.settings.GapCount <= 0 || call == nil || call.Request == nil {
		return 0
	}
	request := call.Request
	if request.cacheOneShot || request.Binding != nil || request.gatewayForm != "" {
		return 0
	}
	quote := inferQuoteCache(call.Entry, false, false)
	if quote.short <= 0 || quote.long <= quote.short || !quote.settlesLonger(api) {
		return 0
	}
	key, ok := self.head(call, 0)
	if !ok || mode(ctx) != HarnessCacheLongerAuto {
		return 0
	}
	self.lock.Lock()
	defer self.lock.Unlock()
	now := self.clock.Now()
	run := self.observe(key, now)
	var program []time.Duration
	if request.cacheProgramId != (Id{}) && request.cacheProgramId != key.run {
		key.program = true
		key.run = request.cacheProgramId
		program = self.observe(key, now)
	}
	if quote.extend(quote.estimate(run, program, call.Policy.cachePrior(now, request.cacheTaskType, false))) {
		return quote.long
	}
	return 0
}

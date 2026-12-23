//go:build !ios_extension && !sidecar_http

// Kind 23, fetch_unlisted_url (DESIGN-COMPUTE §16.3, §22.5, §27.7, §27.9; D-FETCH-3, I-8, I-9, IC-16; Q-FETCH-4;
// FETCH-M13-04): the outward action a tainted run's fetch of a URL it may not fetch without approval files, and the
// GET as its effect.
//
//	action   CanonicalAction version 5 with CACL's fields: 44 the whole URL as the agent composed it, 5 its host in
//	         punycode as an approver's device shows it (ApprovalUntrustedUrlHost), 48 the run's taint reasons and 70
//	         field AutoFields as SAFE's builder makes it from the URL alone (secret where it matches the record's
//	         redaction patterns or a credential the daemon holds, hidden_text for hidden characters); CACL's renderer
//	         shows the whole URL with bidirectional and invisible characters escaped, the agent and run, and that the
//	         URL appeared in nothing the run may fetch from. Nothing in it reads a clock or the member's history, so a
//	         retry builds it byte for byte (§27.7)
//	effect   the GET, once under its effect key: a key already recorded answers its reference and fetches nothing; a
//	         fetch refused before its request left (the URL, the policy, a rate, the address or port checks,
//	         robots.txt) is not_done; one whose request may have left and failed is uncertain; a page is recorded
//	         under the key before the effect answers
//	lookup   kind 23's Lookup answers done from the key's entry and uncertain without one, never sending again
//	entries  where a run's fetch records its key: the run's tool_call entry (HARN C§7.7), which the run's record does
//	         not carry yet, so FetchEffectEntries is this process's memory until it does; a restart loses it, and a
//	         use reconciled then reads uncertain, never sent again, which fails closed
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/urnetwork/sidecar/protocol"
)

// What FetchUnlistedUrlAction builds kind 23's action from.
type FetchUnlistedUrlActionArgs struct {
	// The whole URL as the agent composed it.
	Url string
	// The run's taint reasons, each once: field 48.
	TaintReasons []RunTaintReason
	// The daemon's credentials, which field 70's secret rule reads; nil holds it.
	Secrets SafetySecretMatcher
	// The request would carry a value the person redacted, put back in place of its marker (§37.8): it holds field 70's
	// secret rule, so a person decides, whatever the check says. Url shows the marker, which no pattern finds.
	Fills bool
	// Nil takes DefaultSafetySettings.
	Safety *SafetySettings
}

// Kind 23's action for args (see the file header), held to version 5's rules by NewCanonicalAction: refused where the
// URL names no host an approver's device can show in punycode.
func FetchUnlistedUrlAction(args *FetchUnlistedUrlActionArgs) (*StoredCanonicalAction, error) {
	if args == nil || args.Url == "" {
		return nil, fmt.Errorf("%w: a fetch with no URL", ErrCanonicalActionInvalid)
	}
	host, converted := ApprovalUntrustedUrlHost(args.Url)
	if host == "" || !converted {
		return nil, fmt.Errorf("%w: a URL whose host an approver's device cannot show in punycode", ErrCanonicalActionInvalid)
	}
	reasons := []string{}
	for _, reason := range args.TaintReasons {
		if reason != "" {
			reasons = append(reasons, string(reason))
		}
	}
	if len(reasons) == 0 {
		// tainted, its reasons unread: what a run whose file does not read is
		reasons = append(reasons, string(RunTaintFileMissing))
	}
	action := &protocol.CanonicalAction{
		Kind:         uint32(SidecarActionFetchUnlistedUrl),
		Url:          args.Url,
		Host:         host,
		TaintReasons: reasons,
	}
	action.Auto = SafetyAutoFields(SidecarActionFetchUnlistedUrl, &SafetyAutoFacts{
		Text:    args.Url,
		Secrets: args.Secrets,
		Fills:   args.Fills,
	}, args.Safety)
	return NewCanonicalAction(action)
}

// Where a run's fetch records the effect key it ran under, and kind 23's Lookup reads it back: the run's tool_call
// entry once HARN's record carries the key (C§7.7); this process's memory until then. Implementations are safe for
// concurrent use.
type FetchEffectEntries interface {
	// Records effectRef under effectKey, before the effect answers.
	Record(effectKey []byte, effectRef []byte) error
	// The reference recorded under effectKey, and whether one was.
	Find(effectKey []byte) ([]byte, bool, error)
}

// FetchEffectEntries in this process's memory, at most maxCount keys, the oldest going first.
type fetchMemoryEffectEntries struct {
	maxCount int

	stateLock sync.Mutex
	keyRefs   map[string][]byte
	order     []string
}

// Entries of at most maxCount keys.
func newFetchMemoryEffectEntries(maxCount int) *fetchMemoryEffectEntries {
	return &fetchMemoryEffectEntries{maxCount: maxCount, keyRefs: map[string][]byte{}}
}

// See FetchEffectEntries.
func (self *fetchMemoryEffectEntries) Record(effectKey []byte, effectRef []byte) error {
	if len(effectKey) == 0 {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	key := string(effectKey)
	if _, ok := self.keyRefs[key]; !ok {
		for self.maxCount <= len(self.order) && 0 < len(self.order) {
			delete(self.keyRefs, self.order[0])
			self.order = self.order[1:]
		}
		self.order = append(self.order, key)
	}
	self.keyRefs[key] = append([]byte{}, effectRef...)
	return nil
}

// See FetchEffectEntries.
func (self *fetchMemoryEffectEntries) Find(effectKey []byte) ([]byte, bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	effectRef, ok := self.keyRefs[string(effectKey)]
	if !ok {
		return nil, false, nil
	}
	return append([]byte{}, effectRef...), true, nil
}

// What a recorded fetch's reference holds: the page's status and its bytes on the wire, nothing of its URL or text.
type fetchEffectRef struct {
	Status int   `json:"status"`
	Bytes  int64 `json:"bytes"`
}

// Kind 23's effect for one call: the GET, once under its key (see the file header).
type fetchUnlistedUrlEffect struct {
	// the fetch, as the tool makes it: policy, rates and the fetcher
	fetch   func(ctx context.Context) (*FetchedPage, error)
	entries FetchEffectEntries
	// called once the effect ran, so its call's Execute finds it; nil for none. A call whose action was refused never
	// runs its effect, so it leaves nothing behind
	ran func(effect *fetchUnlistedUrlEffect)

	stateLock sync.Mutex
	page      *FetchedPage
	err       error
}

var _ SidecarEffect = (*fetchUnlistedUrlEffect)(nil)

// See SidecarEffect and the file header's effect row.
func (self *fetchUnlistedUrlEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	if self.ran != nil {
		defer self.ran(self)
	}
	if self.entries != nil && 0 < len(effectKey) {
		effectRef, found, err := self.entries.Find(effectKey)
		if err != nil {
			return nil, err
		}
		if found {
			// the GET already went under this key: nothing is sent again
			return effectRef, nil
		}
	}
	testHookBarrier("fetch_action.effect.before", "")
	page, err := self.fetch(ctx)
	testHookBarrier("fetch_action.effect.after", "")
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.page, self.err = page, err
	}()
	if err != nil {
		if !FetchSent(err) {
			return nil, errors.Join(ErrSidecarEffectNotDone, err)
		}
		return nil, err
	}
	effectRef, err := json.Marshal(&fetchEffectRef{Status: page.Status, Bytes: page.Bytes})
	if err != nil {
		return nil, err
	}
	if self.entries != nil {
		if err := self.entries.Record(effectKey, effectRef); err != nil {
			return nil, err
		}
	}
	return effectRef, nil
}

// The page the effect fetched in this call, or its error; nil and nil where it did not run in this call.
func (self *fetchUnlistedUrlEffect) result() (*FetchedPage, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.page, self.err
}

// Kind 23's Lookup over entries (see the file header's lookup row): done with the reference recorded under the key,
// uncertain without one; it never fetches.
func FetchUnlistedUrlLookup(entries FetchEffectEntries) SidecarEffectLookup {
	return func(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
		if entries == nil || len(effectKey) == 0 {
			return &SidecarOutcome{State: ApprovalOutcomeUncertain}, nil
		}
		effectRef, found, err := entries.Find(effectKey)
		if err != nil {
			return &SidecarOutcome{State: ApprovalOutcomeUncertain, Err: err}, nil
		}
		if !found {
			return &SidecarOutcome{State: ApprovalOutcomeUncertain}, nil
		}
		return &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: effectRef}, nil
	}
}

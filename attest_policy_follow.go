//go:build !ios_extension && !sidecar_http

// How a service follows the newest verified compute policy (DESIGN-COMPUTE §5.4's Distribution and Community builds,
// QD-1882; §14.5's compute_provider_prices; IC-9): the broker, the api and the taskworker each read it, to say which
// models may be listed and at which provider, over the store, the verifier, the gate and the fetcher a device runs. So
// a service trusts what a device trusts, the release key's certified signature, and never the host it fetched from.
//
//   - Memory alone. A service keeps no sealed store, so the newest policy, the highest version named and the clock's
//     floor end with the process. A process that starts therefore answers no policy, its release's copy included,
//     until one pass has taken a freshness ticket that is current and holds the version that ticket names: a host
//     that withholds a revocation from a restarted service gains at most the ticket's 72 hours, as from a device.
//   - Only forward. From the moment a newer version is named than the one held, no policy is answered until that version
//     is held. A pass that only failed to fetch, or did not finish, changes nothing: what was held stays held, and the
//     schedule goes on.
//   - Its own not_after. Once confirmed, the policy is read as PolicyCurrent reads it, by its own not_after, so a
//     later lapse of tickets does not close what §5.4 leaves open without one. Every device still asks for its ticket.
//   - Off is silent. Open is asked before each pass and each answer: while it answers false nothing is fetched and no
//     policy is answered, and a policy found closed must be confirmed again after the service opens.
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/urnetwork/connect"
)

// Why a follower answers no policy whatever it holds: its service is closed, no pass has confirmed the policy yet, or
// a newer version is named than the one held. The policy may be standing, so a reader changes nothing it published.
var ErrComputePolicyUnconfirmed = errors.New("the compute policy is not confirmed")

// What NewComputePolicyFollower builds on.
type ComputePolicyFollowerArgs struct {
	// Nil: DefaultAttestSettings. FetchInterval is how often a confirmed policy is fetched again, and FetchMinInterval
	// how soon an unconfirmed one is.
	Settings *AttestSettings
	// Where policies and tickets come from. Nil: the serving paths Settings.FetchBaseUrls names.
	Sources []ComputePolicySource
	// Whether the service this process runs is open, asked before each pass and each answer, so it must answer at once.
	// Nil is always open.
	Open func(ctx context.Context) bool
	// Nil reads real time.
	Clock Clock
	// Nil logs nothing.
	Log Logger
}

// A service's view of the newest verified compute policy.
type ComputePolicyFollower struct {
	settings *AttestSettings
	store    *ComputePolicyStore
	gate     *ComputePolicyGate
	fetcher  *ComputePolicyFetcher
	open     func(ctx context.Context) bool
	clock    Clock
	log      Logger

	// One pass at a time, held across its fetches.
	passLock sync.Mutex

	stateLock sync.Mutex
	// Why no policy is answered; nil once a pass confirmed the one held.
	unconfirmed error

	// Holds one value once an answer found the service closed, so Run asks again each FetchMinInterval from then on.
	foundClosed chan struct{}
}

// A follower over args, which has fetched nothing and answers no policy until its first Pass.
func NewComputePolicyFollower(args *ComputePolicyFollowerArgs) (*ComputePolicyFollower, error) {
	// a sidecar_testhooks build's test release where the settings carry one; nothing in any other build
	return newComputePolicyFollower(args, func(storeArgs *ComputePolicyStoreArgs) {
		computeAttestTestStoreArgs(storeArgs.Settings, storeArgs)
	})
}

// NewComputePolicyFollower, its store built from what release makes of the store's args: a test stands its keys in.
func newComputePolicyFollower(args *ComputePolicyFollowerArgs, release func(storeArgs *ComputePolicyStoreArgs)) (*ComputePolicyFollower, error) {
	if args == nil {
		args = &ComputePolicyFollowerArgs{}
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultAttestSettings()
	}
	clock := args.Clock
	if clock == nil {
		clock = RealClock{}
	}
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	open := args.Open
	if open == nil {
		open = func(context.Context) bool { return true }
	}
	storeArgs := &ComputePolicyStoreArgs{
		Store:    newSearchMemoryStore(),
		Verifier: NewComputePolicyVerifier(settings),
		Settings: settings,
		Clock:    clock,
		Log:      log,
	}
	release(storeArgs)
	store, err := NewComputePolicyStore(storeArgs)
	if err != nil {
		return nil, err
	}
	gate, err := NewComputePolicyGate(&ComputePolicyGateArgs{Store: store, Verifier: storeArgs.Verifier, Settings: settings, Log: log})
	if err != nil {
		return nil, err
	}
	sources := args.Sources
	if sources == nil {
		for _, base := range settings.FetchBaseUrls {
			source, err := NewComputePolicyHttpSource(base, nil, settings)
			if err != nil {
				return nil, err
			}
			sources = append(sources, source)
		}
	}
	fetcher, err := NewComputePolicyFetcher(&ComputePolicyFetcherArgs{Store: store, Gate: gate, Sources: sources, Settings: settings, Log: log})
	if err != nil {
		return nil, err
	}
	return &ComputePolicyFollower{
		settings:    settings,
		store:       store,
		gate:        gate,
		fetcher:     fetcher,
		open:        open,
		clock:       clock,
		log:         log,
		unconfirmed: fmt.Errorf("%w: nothing has been fetched yet", ErrComputePolicyUnconfirmed),
		foundClosed: make(chan struct{}, 1),
	}, nil
}

// One pass: the newest ticket and the policy it names fetched, then what is held judged. Answers what could not be
// fetched, and why the policy is not confirmed where it is not. A closed service fetches nothing.
func (self *ComputePolicyFollower) Pass(ctx context.Context) error {
	self.passLock.Lock()
	defer self.passLock.Unlock()
	if !self.open(ctx) {
		return self.judgedClosed()
	}
	fetched := self.fetcher.Fetch(ctx)
	unconfirmed := self.judge()
	self.judged(unconfirmed)
	return errors.Join(fetched, unconfirmed)
}

// Why the policy held is not confirmed, or nil where it is, or was and nothing newer has been named since.
func (self *ComputePolicyFollower) judge() error {
	now, state := self.store.judged()
	switch {
	case state.newest == nil:
		return fmt.Errorf("%w: none is held", ErrComputePolicyUnconfirmed)
	case state.newest.Version < state.highestSeen:
		return computePolicyNamedNotHeld(state)
	case self.confirmation() == nil:
		return nil
	case state.ticket == nil || !state.ticket.Current(now, self.settings):
		return fmt.Errorf("%w: no current freshness ticket names it", ErrComputePolicyUnconfirmed)
	}
	return nil
}

// The refusal where a version above the one held has been named.
func computePolicyNamedNotHeld(state computePolicyState) error {
	return fmt.Errorf("%w: version %d is named and version %d is held", ErrComputePolicyUnconfirmed, state.highestSeen, state.newest.Version)
}

// Keeps that the service was found closed, and answers so.
func (self *ComputePolicyFollower) judgedClosed() error {
	unconfirmed := fmt.Errorf("%w: the service is closed here", ErrComputePolicyUnconfirmed)
	self.judged(unconfirmed)
	return unconfirmed
}

// Keeps what a pass judged.
func (self *ComputePolicyFollower) judged(unconfirmed error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.unconfirmed = unconfirmed
}

// Why no policy is answered, or nil.
func (self *ComputePolicyFollower) confirmation() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.unconfirmed
}

// The newest verified policy, confirmed and within its own not_after. Otherwise an error: ErrComputePolicyUnconfirmed
// where the newest policy is not known here, ErrComputePolicyNotCurrent where it is known to have ended.
func (self *ComputePolicyFollower) Current() (*ComputePolicy, error) {
	if err := self.confirmation(); err != nil {
		return nil, err
	}
	if !self.open(context.Background()) {
		select {
		case self.foundClosed <- struct{}{}:
		default:
		}
		return nil, self.judgedClosed()
	}
	// a pass under way may have named a newer version it does not hold yet
	if _, state := self.store.judged(); state.newest != nil && state.newest.Version < state.highestSeen {
		return nil, computePolicyNamedNotHeld(state)
	}
	return self.gate.PolicyCurrent()
}

// Current's policy, nil where it answers none: the form the broker, its catalog and the price list read.
func (self *ComputePolicyFollower) Policy() *ComputePolicy {
	policy, err := self.Current()
	if err != nil {
		return nil
	}
	return policy
}

// Follows the policy until ctx ends: a pass at once, then one each FetchInterval while the policy is confirmed and
// each FetchMinInterval while it is not, or once an answer found the service closed. Non-positive FetchInterval runs no
// schedule, leaving passes to the caller.
func (self *ComputePolicyFollower) Run(ctx context.Context) {
	if self.settings.FetchInterval <= 0 {
		return
	}
	said := ""
	for {
		var err error
		// one answer of a serving path that no code foresaw must not end the schedule, which carries revocations
		if failed := connect.HandleError(func() { err = self.Pass(ctx) }); failed != nil {
			err = errors.New("a pass did not finish")
		}
		if ctx.Err() != nil {
			return
		}
		// said when it changes: an unconfirmed policy is asked for every minute
		if words := errorWords(err); words != said {
			said = words
			if words == "" {
				self.log.Infof("[attest]following compute policy %d", self.store.Newest().Version)
			} else {
				self.log.Warningf("[attest]following the compute policy: %s", words)
			}
		}
		wait := self.settings.FetchInterval
		if self.confirmation() != nil && 0 < self.settings.FetchMinInterval {
			wait = min(wait, self.settings.FetchMinInterval)
		}
		select {
		case <-self.clock.After(wait):
		case <-self.foundClosed:
		case <-ctx.Done():
			return
		}
	}
}

// An error's words, empty for none.
func errorWords(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

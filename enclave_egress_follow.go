//go:build !ios_extension && !sidecar_http

// The enclave's daemon following its egress mode (DESIGN-COMPUTE §11.8's Effective egress and Default egress rows,
// D-ENC-3, IC-8; ENC-1, IMP-10, IMP-11, PAR-15): what turns the config's BridgeEgress rows and the sponsor's settings
// file into the plan in force (EnclaveEgressPlan), from the join until the daemon ends.
//
//	reads     each pass reads the rows at the config's newest verified state and the sponsor's file as the agents' role
//	          may (Sidecar.EnclaveDaemonSponsorReader), and takes the mode of the two (enclaveEgressStateIn), never
//	          anything of the provider's or of the enclave's own
//	applies   a mode that is not the one standing, closing before it opens
//	closed    a read that fails, a file that is not there or a mode that does not apply leaves none in force, at once,
//	          and the pass runs again RetryInterval later; a mode that stood is not kept on a read that failed, since
//	          what could not be read may be the move to none
//	direct    opens from a file alone that names this incarnation last: an older version still served says what was
//	          approved for the one before, so none stands until the newer one arrives (§11.8)
//	indexer   the network's indexer enclave reads no member's settings file, so none of it can say whether it was made
//	          with none: it opens for a row that names an exit alone, and is none without one
//	when      at once, at each Wake (the config moved, or what the bridge enforces did) and every FollowInterval, for a
//	          version of the sponsor's file, which no config change tells of; after a pass that failed, no Wake brings the
//	          next before its RetryInterval, since applying a mode moves what the bridge enforces, so each failure would
//	          wake the next without end
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

// What NewEnclaveEgressFollower takes.
type EnclaveEgressFollowerArgs struct {
	// Nil is DefaultEnclaveEgressSettings.
	Settings *EnclaveEgressSettings
	// The enclave and its running incarnation's sidecar, whose own row is read first (QD-1704).
	EnclaveId     Id
	IncarnationId Id
	// The config's egress rows at its newest verified state (BridgeFiler.EgressSpecs).
	Specs func(ctx context.Context) ([]*BridgeLedgerEgress, error)
	// The sponsor's settings file as this incarnation may read it; nil for the indexer's role, which reads none.
	File func(ctx context.Context) (*EnclaveSettingsFile, error)
	// What applies the mode.
	Plan *EnclaveEgressPlan
	// The agents' role's watch of its offline input, told of every move that ends at none; nil for the indexer's.
	Input *EnclaveInputWatch
	// Nil is real time.
	Clock Clock
	// Nil is no logging.
	Log Logger
}

// See the file header.
type EnclaveEgressFollower struct {
	args     *EnclaveEgressFollowerArgs
	settings *EnclaveEgressSettings
	clock    Clock
	log      Logger
	// wakes a pass, never blocking
	wake chan struct{}

	// serializes passes
	passLock sync.Mutex

	stateLock sync.Mutex
	// why the last pass left none in force, nil where it did not fail, and which half of it failed
	// (EnclaveEgressReport.Reason)
	failure error
	reason  string
}

// A follower that has read and applied nothing, refusing args missing a part.
func NewEnclaveEgressFollower(args *EnclaveEgressFollowerArgs) (*EnclaveEgressFollower, error) {
	if args == nil || args.EnclaveId == (Id{}) || args.IncarnationId == (Id{}) || args.Specs == nil || args.Plan == nil {
		return nil, fmt.Errorf("%w: a follower with no enclave, rows or plan", ErrEnclaveEgressNotApplied)
	}
	self := &EnclaveEgressFollower{args: args, settings: args.Settings, clock: args.Clock, log: loggerOrDefault(args.Log), wake: make(chan struct{}, 1)}
	if self.settings == nil {
		self.settings = DefaultEnclaveEgressSettings()
	}
	if self.clock == nil {
		self.clock = RealClock{}
	}
	return self, nil
}

// Asks for a pass now, coalescing with one already asked for. Never blocks.
func (self *EnclaveEgressFollower) Wake() {
	select {
	case self.wake <- struct{}{}:
	default:
	}
}

// Follows until ctx ends, and leaves none in force as it does.
func (self *EnclaveEgressFollower) Run(ctx context.Context) {
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), self.settings.ApplyTimeout)
		defer cancel()
		self.closeEgress(closeCtx)
	}()
	for ctx.Err() == nil {
		interval, wake := self.settings.FollowInterval, self.wake
		if err := self.Pass(ctx); err != nil {
			// a wake kept meanwhile brings a pass after the retry, never the retry itself (the file header's when row)
			interval, wake = self.settings.RetryInterval, nil
		}
		select {
		case <-ctx.Done():
		case <-wake:
		case <-self.clock.After(interval):
		}
	}
}

// One pass: the mode read and, where it does not stand already, applied. An error is why none is in force instead.
func (self *EnclaveEgressFollower) Pass(ctx context.Context) error {
	self.passLock.Lock()
	defer self.passLock.Unlock()
	state, err := self.read(ctx)
	reason := ""
	switch {
	case err != nil:
		reason = EnclaveEgressReasonUnread
		self.closeEgress(ctx)
	case !self.args.Plan.Stands(state):
		closed := self.args.Input.closing()
		// the plan closes by itself where a step fails
		if err = self.args.Plan.Apply(ctx, state); err != nil || state.Mode == EnclaveEgressNone {
			closed()
		}
		if err != nil {
			reason = EnclaveEgressReasonNotApplied
		}
	}
	changed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		changed := (self.failure == nil) != (err == nil)
		self.failure, self.reason = err, reason
		return changed
	}()
	if changed {
		if err != nil {
			self.log.Warningf("[enclave]the egress mode is held at none until it reads and applies: %v", err)
		} else {
			self.log.Infof("[enclave]the egress mode is in force: %s", state.Mode)
		}
	}
	return err
}

// Why the last pass left none in force, nil where the mode it read stands.
func (self *EnclaveEgressFollower) Failure() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.failure
}

// What this incarnation says of its egress to its sponsor: the state its table and its tun hold now, and why that is none
// where a pass failed. The zero report while it is between two.
func (self *EnclaveEgressFollower) Report() *EnclaveEgressReport {
	held, ok := self.args.Plan.Held()
	if !ok {
		return &EnclaveEgressReport{}
	}
	report := &EnclaveEgressReport{Mode: held.Mode, Exit: held.Exit}
	if held.Mode == EnclaveEgressNone {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		report.Reason = self.reason
	}
	return report
}

// Applies none where it does not stand.
func (self *EnclaveEgressFollower) closeEgress(ctx context.Context) {
	none := &EnclaveEgressState{Mode: EnclaveEgressNone}
	if self.args.Plan.Stands(none) {
		return
	}
	defer self.args.Input.closing()()
	if err := self.args.Plan.Apply(ctx, none); err != nil && !errors.Is(err, context.Canceled) {
		self.log.Errorf("[enclave]the egress did not close cleanly: %v", err)
	}
}

// The enclave's mode as its rows and its file give it now (the file header's reads and indexer rows).
func (self *EnclaveEgressFollower) read(ctx context.Context) (*EnclaveEgressState, error) {
	ctx, cancel := context.WithTimeout(ctx, self.settings.ReadTimeout)
	defer cancel()
	specs, err := self.args.Specs(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: the config's egress rows: %w", ErrEnclaveEgressNotApplied, err)
	}
	if self.args.File == nil {
		if enclaveEgressSpecOf(specs, self.args.EnclaveId, self.args.IncarnationId) == nil {
			return &EnclaveEgressState{Mode: EnclaveEgressNone}, nil
		}
		return enclaveEgressStateIn(specs, self.args.EnclaveId, self.args.IncarnationId, nil), nil
	}
	file, err := self.args.File(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: the sponsor's settings: %w", ErrEnclaveEgressNotApplied, err)
	}
	if file == nil {
		return nil, fmt.Errorf("%w: the sponsor's settings hold no file for this enclave", ErrEnclaveEgressNotApplied)
	}
	if EnclaveEgressMode(file.Egress) == EnclaveEgressDirect && !file.newestIncarnationIs(self.args.IncarnationId) {
		return nil, fmt.Errorf("%w: the settings' direct is another incarnation's", ErrEnclaveEgressNotApplied)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return enclaveEgressStateIn(specs, self.args.EnclaveId, self.args.IncarnationId, file), nil
}

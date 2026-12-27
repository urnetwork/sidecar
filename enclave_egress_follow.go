//go:build !ios_extension && !sidecar_http

// An incarnation's egress kept at what its network and its sponsor say now (DESIGN-COMPUTE §11.8, QD-1704): the
// verified config's row in force for its own sidecar, the network's tag:enclave or its own tag, and direct from the
// sponsor's settings file alone, whose none stands before any row (EnclaveEgressStateOf). Each reading is applied whole
// (EnclaveEgressPlan). What can't be read is never the wider answer: without the config's rows, and before the settings
// file was read once, none holds, and direct ends once the file has not been read for FileHold.
//
// The rows are this device's own verified state, read at every turn. The file is a request to the network's storage: it
// is read at every turn while direct is in force, so that its end holds as soon as another mode's, and every
// FileInterval otherwise.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// What FollowEnclaveEgress reads and applies.
type EnclaveEgressFollowArgs struct {
	EnclaveId Id
	// The incarnation's own sidecar.
	IncarnationId Id
	Plan          *EnclaveEgressPlan
	// The egress rows of the verified config in force (BridgeFiler.EgressSpecs).
	Specs func(ctx context.Context) ([]*BridgeLedgerEgress, error)
	// The sponsor's settings file.
	File func(ctx context.Context) (*EnclaveSettingsFile, error)
	// Whether the tun still holds the mode that was applied: one that was built again starts closed. Nil is always.
	Stands func(mode EnclaveEgressMode) bool
	// Nil is DefaultEnclaveEgressSettings.
	Settings *EnclaveEgressSettings
	Clock    Clock
	Log      Logger
}

// Applies the egress in force before it answers, then follows it every FollowInterval until ctx ends. The answer closes
// once nothing more is applied. An egress that can't be applied is none, and is tried again at the next reading.
func FollowEnclaveEgress(ctx context.Context, args *EnclaveEgressFollowArgs) (<-chan struct{}, error) {
	if args == nil || args.EnclaveId == (Id{}) || args.IncarnationId == (Id{}) || args.Plan == nil || args.Specs == nil || args.File == nil {
		return nil, fmt.Errorf("%w: nothing to follow", ErrEnclaveEgressNotApplied)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultEnclaveEgressSettings()
	}
	if settings.FollowInterval <= 0 || settings.FileInterval <= 0 || settings.FileHold < 0 {
		return nil, fmt.Errorf("%w: no interval to follow at", ErrEnclaveEgressNotApplied)
	}
	clock, log := clockOrReal(args.Clock), loggerOrDefault(args.Log)
	reader := &enclaveEgressReader{args: args, settings: settings, clock: clock}
	apply := func() error {
		state, readErr := reader.read(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if applied, ok := args.Plan.Applied(); ok && *applied == *state && (args.Stands == nil || args.Stands(state.Mode)) {
			return readErr
		}
		return errors.Join(readErr, args.Plan.Apply(ctx, state))
	}
	if err := apply(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// none holds, which is no reason to keep the enclave from its network
		log.Warningf("[enclave]the egress in force could not be read or applied: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			case <-clock.After(settings.FollowInterval):
			}
			if err := apply(); err != nil && ctx.Err() == nil {
				log.Warningf("[enclave]the egress in force could not be read or applied: %v", err)
			}
		}
	}()
	return done, nil
}

// The follower's readings, on its one goroutine.
type enclaveEgressReader struct {
	args     *EnclaveEgressFollowArgs
	settings *EnclaveEgressSettings
	clock    Clock

	// the sponsor's file as last read, and when
	file   *EnclaveSettingsFile
	readAt time.Time
}

// The egress in force now, the narrower one with an error where a part can't be read.
func (self *enclaveEgressReader) read(ctx context.Context) (*EnclaveEgressState, error) {
	none := &EnclaveEgressState{Mode: EnclaveEgressNone}
	specs, err := self.args.Specs(ctx)
	if err != nil {
		return none, err
	}
	fileErr := self.readFile(ctx)
	if self.file == nil {
		return none, errors.Join(fileErr, ErrEnclaveSettingsUnavailable)
	}
	spec := enclaveEgressSpecOf(specs, self.args.EnclaveId, self.args.IncarnationId)
	// a requirement on any row of the enclave's keeps it from direct (owner decision 607), and so does a file that can't
	// be read for long
	stale := fileErr != nil && self.settings.FileHold <= self.clock.Now().Sub(self.readAt)
	if stale || EnclaveEgressStateOf(enclaveEgressSpecOf(specs, self.args.EnclaveId, Id{}), nil).RequireDefaultEgress {
		return enclaveEgressUnderDirect(spec, self.file), fileErr
	}
	return EnclaveEgressStateOf(spec, self.file), fileErr
}

// Reads the sponsor's file where it is due. One that was read stays until the next: only its direct can be wider than what
// a person chose since.
func (self *enclaveEgressReader) readFile(ctx context.Context) error {
	now := self.clock.Now()
	if self.file != nil && EnclaveEgressMode(self.file.Egress) != EnclaveEgressDirect && now.Sub(self.readAt) < self.settings.FileInterval {
		return nil
	}
	file, err := self.args.File(ctx)
	if err == nil && file == nil {
		err = ErrEnclaveSettingsUnavailable
	}
	if err != nil {
		return fmt.Errorf("the sponsor's settings: %w", err)
	}
	self.file, self.readAt = file, now
	return nil
}

// The mode an indexer was made with, from the settings its bundle carried, which it can't read again: only the config's
// rows change it from there, and direct is never in force.
func EnclaveIndexerEgressFile(joined *EnclaveGuestJoined, settings *EnclaveSettings) (*EnclaveSettingsFile, error) {
	enclaveId, err := IdFromBytes(joined.Bootstrap.GetEnclaveId())
	if err != nil {
		return nil, err
	}
	file, err := ParseEnclaveSettingsFile(joined.EnclaveSettings, enclaveId, settings)
	if err != nil {
		return nil, err
	}
	if EnclaveEgressMode(file.Egress) == EnclaveEgressDirect {
		file.Egress, file.EgressOffEffectKey = "", ""
	}
	return file, nil
}

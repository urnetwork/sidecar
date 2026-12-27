//go:build !sidecar_http && !ios_extension

// The authorization log's handover to another holder of the same store (§7.9's handoff row; D-TEAM-36, D-EVS-77): a
// whole move's first step, before the config repo and every other repo.
//
//	read     the new holder reads the log from the holder that sequences it now, over the route every device follows
//	         it by, from its Genesis to its tip (TakeOverLog). Nobody can put a log into another device's store: the
//	         new holder asks for it, and takes only a log its own verified pin lies on
//	check    every chain, signature and signer rule from the first retained base, and the config head's descent from
//	         C_0 over the config repo's pushes, as an adoption is checked (storage_log_adopt.go)
//	write    create-once, the checkpoint naming it arriving: the store serves its reads and takes no append, answering
//	         503 unavailable, until the old holder has stopped
//	stop     POST /network/config/handoff {tip} at the old holder (HandOff): under the gate every append takes, it
//	         stops where its tip is exactly the one the new holder has written, and records the new holder in its
//	         checkpoint. From then on it answers each append 409 local_store_moved naming that holder. A tip that moved
//	         meanwhile answers 409 config_tip_moved, and the new holder reads on and asks again
//	who      a standing, unpaired, unsuspended device for itself alone, and only while a whole move to it that the
//	         person started runs on the old holder (ConfigLogRouteSettings.HandoffTo): else 409 handoff_not_started
//	go on    the new holder drops the arriving mark and appends at tip + 1
//
//	back     a store whose log went away takes it back the same way, into the entries it still has. Until the holder of
//	         then has stopped, it goes on naming that one
//	anew     an arriving log, or one that went away and comes back, whose entries end before the first one the source
//	         still keeps is dropped and written whole: no holder's appends stand in it alone
//
// So at most one holder appends at any time. A cut before the stop leaves the old holder as it was, and the arriving
// log is read on by the next run. A cut after the stop, or a lost answer, leaves the old holder answering the same ask
// the same way, and the next run goes on from it. While neither appends, a device's statement waits.
//
// What this file does not do: a device that only reads learns of the new holder from the designation in the log, which
// has to stand there before the handover, since the old holder answers reads up to the tip it stopped at and nothing
// past it. And a new holder whose old one is lost between the stop and its answer waits for it, answering each append
// 503 unavailable.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// The log was written here and its former holder still sequences it.
	ErrConfigLogArriving = errors.New("the log is arriving and its former holder has not stopped")
	// The holder's log, or the one this store sequences, is another than this device's own verified one.
	ErrConfigHandoffLog = errors.New("the holder's log is not the one this device verified")
)

// Where a log went: the move it went by, its new holder, zero for the hosted store, and the last entry it was held at.
type ConfigSequencerHandoff struct {
	MigrationId Id              `json:"migration_id"`
	HolderId    Id              `json:"holder_id"`
	Tip         *bridge.AuthPin `json:"tip"`
	// The hosted store said that it has the log.
	Hosted bool `json:"hosted,omitempty"`
	// The new holder's own tip where it holds this log's start already, so it is handed what follows alone
	// (storage_log_moved.go); nil for a holder that takes the whole log.
	From *bridge.AuthPin `json:"from,omitempty"`
}

// Why the log takes no append whatever the append is, nil where it takes one: it went to another holder, a restore is
// due, or it is still arriving.
func (self ConfigSequencerCheckpoint) refusal() error {
	switch {
	case self.Moved != nil:
		return self.movedRefusal()
	case self.restoring():
		return configSequencerRestoreRequired()
	case self.Held != nil:
		return configSequencerUnavailable(self.Held.Tip, ErrConfigLogHeld)
	case self.Arriving != nil:
		return configSequencerUnavailable(self.Arriving, ErrConfigLogArriving)
	}
	return nil
}

// Where the log went, nil while this holder has it.
func (self *ConfigSequencer) HandedOff(ctx context.Context, id Id) (*ConfigSequencerHandoff, error) {
	checkpoint, err := self.checkpointNow(ctx, id)
	if err != nil || checkpoint.Moved == nil {
		return nil, err
	}
	moved := *checkpoint.Moved
	return &moved, nil
}

// Whether the log is written here and waits for its former holder to stop.
func (self *ConfigSequencer) Arriving(ctx context.Context, id Id) (bool, error) {
	checkpoint, err := self.checkpointNow(ctx, id)
	return checkpoint.Arriving != nil, err
}

// The network's checkpoint, read under its gate.
func (self *ConfigSequencer) checkpointNow(ctx context.Context, id Id) (ConfigSequencerCheckpoint, error) {
	network, err := self.acquire(ctx, id)
	if err != nil {
		return ConfigSequencerCheckpoint{}, err
	}
	defer self.release(network, true)
	if err := self.checkpointRead(ctx, network); err != nil {
		return ConfigSequencerCheckpoint{}, err
	}
	return network.checkpoint, nil
}

// Stops this holder's log for holderId, the zero id for the hosted store, durably, where its tip is tip: every later
// append answers 409 local_store_moved. authorize judges the caller against the state at this store's tip, and started
// then names the running move the log goes by, or refuses; neither may call the sequencer. The same ask again answers
// nil, whatever became of the move's record since, but for the hosted store, where it must name the same move
// (storage_log_hosted.go); a log that went elsewhere answers where it went. A holder's alone, since the stop lives in its
// control files.
func (self *ConfigSequencer) HandOff(ctx context.Context, id Id, holderId Id, tip *bridge.AuthPin, authorize func(*ConfigState) error, started func(context.Context) (Id, error)) error {
	return self.stopFor(ctx, id, holderId, tip, false, authorize, started)
}

// HandOff, and Hold where holds says so (storage_log_held.go).
func (self *ConfigSequencer) stopFor(ctx context.Context, id Id, holderId Id, tip *bridge.AuthPin, holds bool, authorize func(*ConfigState) error, started func(context.Context) (Id, error)) error {
	if self.settings.Control == nil || authorize == nil || started == nil {
		return errors.New("a log's handoff requires durable control and its judges")
	}
	if !validConfigAdoptionPin(tip) {
		return configLogBadRequest(errors.New("a handoff names the tip the new holder has written"))
	}
	network, err := self.acquire(ctx, id)
	if err != nil {
		return configSequencerUnavailable(nil, err)
	}
	defer self.release(network, true)
	if err := self.checkpointRead(ctx, network); err != nil {
		return configSequencerUnavailable(nil, err)
	}
	checkpoint := network.checkpoint
	if checkpoint.Moved == nil && (checkpoint.Held == nil || !holds) {
		if err := checkpoint.refusal(); err != nil {
			return err
		}
	}
	if err := self.catchUp(ctx, network); err != nil {
		return configSequencerUnavailable(nil, err)
	}
	if network.log == nil {
		return &ConfigSequencerError{Status: http.StatusForbidden, Code: "config_no_log", Err: errors.New("no log to hand off")}
	}
	held := network.log.Pin()
	if err := authorize(network.log.State()); err != nil {
		return configSequencerRefused(held, err)
	}
	if checkpoint.Moved != nil {
		if checkpoint.Moved.HolderId == holderId && equalConfigAdoptionPin(checkpoint.Moved.Tip, tip) {
			if holderId != (Id{}) {
				// the answer to the first ask was lost
				return nil
			}
			// a stop for the hosted store is taken back by the move it names, so it never stands for another
			if migrationId, err := started(ctx); err == nil && migrationId == checkpoint.Moved.MigrationId {
				return nil
			}
		}
		return checkpoint.refusal()
	}
	if held := checkpoint.Held; held != nil {
		if held.HolderId != holderId || !equalConfigAdoptionPin(held.Tip, tip) {
			return checkpoint.refusal()
		}
		// asked again, or the answer to the first ask was lost
		return nil
	}
	migrationId, err := started(ctx)
	if errors.Is(err, ErrConfigHandoffNotStarted) {
		return &ConfigSequencerError{Status: http.StatusConflict, Code: configHandoffNotStartedCode, Err: err}
	}
	if err != nil {
		return configSequencerUnavailable(held, err)
	}
	if !equalConfigAdoptionPin(held, tip) {
		return &ConfigSequencerError{Status: http.StatusConflict, Code: "config_tip_moved", Tip: held, Err: ErrConfigTipMoved}
	}
	testHookBarrier("config_sequencer.handoff.before", id.String())
	if err := self.barrier(ctx, "handoff.before", id, held.GetVersion()); err != nil {
		return configSequencerUnavailable(held, err)
	}
	stopped := &ConfigSequencerHandoff{MigrationId: migrationId, HolderId: holderId, Tip: proto.Clone(held).(*bridge.AuthPin)}
	if holds {
		checkpoint.Held = stopped
	} else {
		checkpoint.Moved = stopped
	}
	if err := self.checkpointWrite(ctx, network, checkpoint); err != nil {
		return configSequencerUnavailable(held, err)
	}
	testHookBarrier("config_sequencer.handoff.after", id.String())
	if err := self.barrier(ctx, "handoff.after", id, held.GetVersion()); err != nil {
		return configSequencerUnavailable(held, err)
	}
	return nil
}

// §7.9's handoff row for a caller: the device that takes this store's log over, for itself alone (the file header's who
// row).
func (self *ConfigLogRoutes) PostConfigHandoff(ctx context.Context, caller ConfigLogCaller, tip *bridge.AuthPin) error {
	if caller.InProcess {
		// the holder has the log already
		return configLogUnadmitted()
	}
	thisId := Id{}
	if self.settings.HolderId != nil {
		thisId = self.settings.HolderId()
	}
	return self.sequencer.stopFor(ctx, self.networkId, caller.SidecarId, tip, self.settings.HandoffHolds, func(state *ConfigState) error {
		admitted, err := self.admitted(state, caller)
		if err != nil {
			return err
		}
		if !admitted || !storageMoveDestinationStanding(state, caller.SidecarId, thisId, self.sequencer.settings.Clock.Now()) {
			return configLogUnadmitted()
		}
		return nil
	}, func(ctx context.Context) (Id, error) {
		if self.settings.HandoffTo == nil {
			return Id{}, ErrConfigHandoffNotStarted
		}
		return self.settings.HandoffTo(ctx, caller.SidecarId)
	})
}

// Drops the arriving mark once the former holder stopped at tip, which must be this store's own tip, and with it the
// record of where the log went before it came back.
func (self *ConfigSequencer) finishArrival(ctx context.Context, id Id, tip *bridge.AuthPin) (*ConfigState, error) {
	network, err := self.acquire(ctx, id)
	if err != nil {
		return nil, err
	}
	defer self.release(network, true)
	if err := self.checkpointRead(ctx, network); err != nil {
		return nil, err
	}
	checkpoint := network.checkpoint
	if checkpoint.restoring() {
		return nil, configSequencerRestoreRequired()
	}
	if err := self.catchUp(ctx, network); err != nil {
		return nil, err
	}
	if network.log == nil || checkpoint.Arriving == nil || !equalConfigAdoptionPin(checkpoint.Arriving, tip) || !equalConfigAdoptionPin(network.log.Pin(), tip) {
		return nil, ErrConfigAdoptDisagrees
	}
	checkpoint.Arriving, checkpoint.Restarts, checkpoint.Moved = nil, false, nil
	if err := self.checkpointWrite(ctx, network, checkpoint); err != nil {
		return nil, err
	}
	return network.log.State(), nil
}

// The holder a log is taken over from: its reads, and the ask to stop.
type ConfigLogHandoffSource interface {
	ConfigProjectionReader
	PostConfigHandoff(ctx context.Context, tip *bridge.AuthPin) error
}

// What a new holder takes a log over with.
type ConfigLogTakeOverArgs struct {
	// The holder that sequences the log now. Required.
	Source ConfigLogHandoffSource
	// The Genesis's SHA-256 and a pin of the log that this device verified itself: a log on another Genesis, or one this
	// pin does not lie on, is refused, whoever serves it. Required.
	GenesisSha256 []byte
	Floor         *bridge.AuthPin
	// Every Signed EvsPush of the config repo from its version 1 through the version base names, oldest first, which its
	// head's descent is checked by. Required.
	ConfigPushes func(ctx context.Context, base *bridge.ProjectionHeader) ([][]byte, error)
	// The source holds the log for this store, whose restart is due (storage_log_held.go): it stays arriving, and
	// FinishRestart goes on with it.
	Restarts bool
	// How often a tip that moved between the read and the ask is read again before the call gives up; 0 is 8.
	AttemptCount int
}

const configLogTakeOverAttemptCount = 8

// Takes the network's log over from args.Source, as the file header says, and answers the state it goes on from. Any
// error leaves the former holder sequencing, or stopped for this device, and the next call goes on. A store that
// sequences its log already answers its state and asks nobody, where that log is the one args names.
func (self *ConfigSequencer) TakeOverLog(ctx context.Context, id Id, args *ConfigLogTakeOverArgs) (*ConfigState, error) {
	if self.settings.Control == nil {
		return nil, errors.New("a log's arrival requires durable control")
	}
	if args == nil || args.Source == nil || args.ConfigPushes == nil || len(args.GenesisSha256) != sha256.Size || !validConfigAdoptionPin(args.Floor) {
		return nil, errors.New("a log's arrival needs its source, its genesis and this device's own pin")
	}
	attemptCount := args.AttemptCount
	if attemptCount <= 0 {
		attemptCount = configLogTakeOverAttemptCount
	}
	checkpoint, err := self.checkpointNow(ctx, id)
	if err != nil {
		return nil, err
	}
	if checkpoint.Arriving == nil && checkpoint.Moved == nil {
		if err := checkpoint.refusal(); err != nil {
			return nil, err
		}
		if state, err := self.ownLog(ctx, id, args); err != nil || state != nil {
			return state, err
		}
	}
	for range attemptCount {
		run, err := self.readHandoff(ctx, id, args)
		if err != nil {
			return nil, err
		}
		if err := self.writeRun(ctx, id, run, configAdoptArriving, nil); err != nil {
			return nil, err
		}
		if err := args.Source.PostConfigHandoff(ctx, run.Tip()); errors.Is(err, ErrConfigTipMoved) {
			continue
		} else if err != nil {
			return nil, err
		}
		if args.Restarts {
			return self.awaitRestart(ctx, id, run.Tip())
		}
		return self.finishArrival(ctx, id, run.Tip())
	}
	return nil, fmt.Errorf("%w: at each of %d reads", ErrConfigTipMoved, attemptCount)
}

// The state of the log this store sequences, nil with none: refused where it is on another Genesis than args', or
// args' pin does not lie on it, since another holder then has the log that this device verified.
func (self *ConfigSequencer) ownLog(ctx context.Context, id Id, args *ConfigLogTakeOverArgs) (*ConfigState, error) {
	var state *ConfigState
	err := self.WithNetwork(ctx, id, func(log *ConfigLog) error {
		if log == nil {
			return nil
		}
		if digest := sha256.Sum256(log.signedGenesis); !bytes.Equal(digest[:], args.GenesisSha256) || !log.State().OnChain(args.Floor) {
			return ErrConfigHandoffLog
		}
		state = log.State()
		return nil
	})
	return state, err
}

// The source's whole log, verified as a handoff's and held to this device's own Genesis and pin.
func (self *ConfigSequencer) readHandoff(ctx context.Context, id Id, args *ConfigLogTakeOverArgs) (*ConfigAdoptedRun, error) {
	var genesis []byte
	var entries, rows [][]byte
	var after uint64
	for {
		page, err := args.Source.ReadConfigProjection(ctx, after)
		if err != nil {
			return nil, err
		}
		if after == 0 {
			genesis = page.SignedGenesis
			if digest := sha256.Sum256(genesis); string(digest[:]) != string(args.GenesisSha256) {
				return nil, ErrConfigHandoffLog
			}
		}
		entries = append(entries, page.Entries...)
		rows = append(rows, page.Rows...)
		if !page.More {
			break
		}
		if page.Tip.GetVersion() <= after {
			return nil, fmt.Errorf("%w: the log's reads stall after position %d", ErrSidecarApiReply, after)
		}
		after = page.Tip.GetVersion()
	}
	run, err := verifyConfigAdoptRun(self.settings.Verifier, genesis, entries, configAdoptRows(rows))
	if err != nil {
		return nil, err
	}
	if run.state.NetworkId() != id || run.Tip().GetVersion() < args.Floor.GetVersion() || !run.onChain(args.Floor) {
		return nil, ErrConfigHandoffLog
	}
	repoId, err := IdFromBytes(run.state.Genesis().GetConfigRepoId())
	if err != nil {
		return nil, err
	}
	configPushes, err := args.ConfigPushes(ctx, run.state.Base())
	if err != nil {
		return nil, err
	}
	if err := checkConfigPushesWalk(repoId, nil, run.state.Base(), configPushes); err != nil {
		return nil, err
	}
	run.descended = true
	return run, nil
}

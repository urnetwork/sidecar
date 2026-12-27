//go:build !sidecar_http && !ios_extension

// The authorization log's way from a store a device holds to the hosted store (§7.9's upgrade row; owner decision
// 1322), seen from the device: what storage_log_handoff.go is between two devices.
//
//	stop     api reserves the log's arrival at one tip under the move's id, writing nothing of the log. The device then
//	         stops its log at exactly that tip (StopForHosted), only where the log names this device as the one the
//	         network's storage comes from, and sends api the same run to adopt
//	back     the stop is taken back only for the reservation it names, once api says that reservation has ended
//	         (TakeBackFromHosted). An adopt that is still on its way finds it ended
//	ask      a disk brought back from a backup knows nothing of the stop. So each store asks api whether the log is
//	         there once it opened (AskHosted), and before its first append at the latest (ConfigSequencerHooks.Hosted): a
//	         log that is there is marked as gone, one that is being written there takes nothing. An api that can't be
//	         reached refuses nothing, since a network that keeps its own storage works without it, and is asked again a
//	         minute later
//	follow   the stopped log goes on at the hosted store, and the store that still holds the network's repos judges by
//	         it: FollowHosted reads on from there, checked as any handoff, and writes the entries behind its own. The
//	         stop stands, so this store appends nothing whatever it holds. A hosted log that this store's own is no part
//	         of is a second log, which the person is told of (ConfigHostedForkError)
//
// So the log has at most one writer: this store until its stop, nobody until api has the whole log, and api from then
// on.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// The hosted store is writing the log's arrival, which this device finishes or ends before its own log goes on.
	ErrConfigLogAtHosted = errors.New("the log is arriving at the hosted store")
	// The hosted store's log does not continue this store's, or did not stop for the reservation named.
	ErrConfigHostedLog = errors.New("the hosted store's log is not this store's log's continuation")
	// The hosted store has no log of the network yet, so this store's own, which stopped for it, is the newest there is.
	ErrConfigNotYetHosted = errors.New("the hosted store does not have the log yet")
	// ConfigSequencerHooks.Hosted's answer while this device has not connected to api since its start.
	ErrConfigHostedNotConnected = errors.New("not connected to the hosted store yet")
)

const (
	// How long an unanswered question whether the hosted store has the log waits for the next append that asks it again,
	// and for how long after its store opened an append waits for this device's first connection.
	configHostedAskInterval = time.Minute
	// How long the question holds up an append.
	configHostedAskTimeout = 5 * time.Second
)

// The hosted store's log and this store's hold different entries, each at the pins given: the log was forked.
type ConfigHostedForkError struct {
	Own, Hosted *bridge.AuthPin
}

// See error.
func (self *ConfigHostedForkError) Error() string {
	return fmt.Sprintf("%s: %d here, %d there", ErrConfigFork, self.Own.GetVersion(), self.Hosted.GetVersion())
}

// The refusal beneath, where one is.
func (self *ConfigHostedForkError) Unwrap() error {
	return ErrConfigFork
}

// Where the hosted store stands with a log, as api says it.
type ConfigHostedLogState int

const (
	// It has no log of this Genesis, and no reservation of one stands.
	ConfigHostedLogNone ConfigHostedLogState = iota
	// It is writing it, or a reservation that could not be ended still stands.
	ConfigHostedLogArriving
	// It has it, and appends to it.
	ConfigHostedLogHeld
	// It had it, up to Tip, where a store of the network's own took it (storage_log_hosted_again.go).
	ConfigHostedLogReleased
)

// Api's answer about a log, and the move it came or comes by, zero where none is known.
type ConfigHostedLog struct {
	State       ConfigHostedLogState
	MigrationId Id
	// Where the log stopped there, for ConfigHostedLogReleased.
	Tip *bridge.AuthPin
}

// Stops this store's log for the hosted store, durably, at tip, the one reserved there for the move migrationId: every
// later append answers 409 local_store_moved with no holder. sourceId is this device, which the log must name as the
// one whose storage moves now (ConfigState.HostedStorageSource). The same stop again answers nil; one that stands for
// another move refuses, and that move's reservation has to be settled first.
func (self *ConfigSequencer) StopForHosted(ctx context.Context, id Id, sourceId Id, migrationId Id, tip *bridge.AuthPin) error {
	if migrationId == (Id{}) || sourceId == (Id{}) {
		return configLogBadRequest(errors.New("a stop for the hosted store names its move and its device"))
	}
	return self.HandOff(ctx, id, Id{}, tip, func(state *ConfigState) error {
		if source, moving := state.HostedStorageSource(); !moving || source.SidecarId != sourceId {
			return ErrConfigHandoffNotStarted
		}
		return nil
	}, func(context.Context) (Id, error) { return migrationId, nil })
}

// Lets this store's log go on at the tip it stopped at for migrationId, whose reservation api has ended: the caller
// heard that from api, and never takes a missing answer for it. Nil where the log is not stopped; refused where it is
// stopped for another move, or the hosted store was once seen to have it.
func (self *ConfigSequencer) TakeBackFromHosted(ctx context.Context, id Id, migrationId Id) error {
	if migrationId == (Id{}) {
		return configLogBadRequest(errors.New("a stop for the hosted store is taken back by the move it names"))
	}
	network, err := self.acquire(ctx, id)
	if err != nil {
		return err
	}
	defer self.release(network, true)
	if err := self.checkpointRead(ctx, network); err != nil {
		return err
	}
	checkpoint := network.checkpoint
	if checkpoint.Moved == nil {
		return nil
	}
	if checkpoint.Moved.HolderId != (Id{}) || checkpoint.Moved.MigrationId != migrationId || checkpoint.Moved.Hosted ||
		checkpoint.Arriving != nil || checkpoint.restoring() {
		return ErrConfigHostedLog
	}
	if err := self.catchUp(ctx, network); err != nil {
		return err
	}
	if network.log == nil || !equalConfigAdoptionPin(network.log.Pin(), checkpoint.Moved.Tip) {
		return ErrConfigHostedLog
	}
	checkpoint.Moved = nil
	return self.checkpointWrite(ctx, network, checkpoint)
}

// The file header's ask row, at an append and under its gate: nil where the log may take it.
func (self *ConfigSequencer) askHosted(ctx context.Context, network *configSequencerNetwork) error {
	now := self.settings.Clock.Now()
	if self.hooks.Hosted == nil || network.hostedAsked || now.Before(network.hostedAskAt) {
		return nil
	}
	hosted, err := self.hostedAnswer(ctx, network.id, sha256.Sum256(network.genesis))
	if err != nil && ctx.Err() != nil {
		// the caller left, which says nothing of api
		return configSequencerUnavailable(network.log.Pin(), ctx.Err())
	}
	switch {
	case errors.Is(err, ErrConfigHostedNotConnected) && now.Before(self.openedAt.Add(configHostedAskInterval)):
		return configSequencerUnavailable(network.log.Pin(), err)
	case err != nil:
		network.hostedAskAt = now.Add(configHostedAskInterval)
		return nil
	}
	return self.keepHostedAnswer(ctx, network, hosted)
}

// Asks the hosted service, for a while, whether it has the network's log.
func (self *ConfigSequencer) hostedAnswer(ctx context.Context, id Id, genesisSha256 [sha256.Size]byte) (ConfigHostedLog, error) {
	ctx, cancel := context.WithTimeout(ctx, configHostedAskTimeout)
	defer cancel()
	return self.hooks.Hosted(ctx, id, genesisSha256)
}

// Keeps the hosted store's answer on the network's slot, whose log is caught up, and durably where the log is there:
// nil where the log may take an append.
func (self *ConfigSequencer) keepHostedAnswer(ctx context.Context, network *configSequencerNetwork, hosted ConfigHostedLog) error {
	switch hosted.State {
	case ConfigHostedLogNone:
		network.hostedAsked = true
		return nil
	case ConfigHostedLogHeld, ConfigHostedLogReleased:
		if err := self.catchUp(ctx, network); err != nil {
			return configSequencerUnavailable(nil, err)
		}
		if hosted.State == ConfigHostedLogReleased && configLogWentOnFrom(network.log.State(), hosted.Tip) {
			// this store took it from there
			network.hostedAsked = true
			return nil
		}
		checkpoint := network.checkpoint
		checkpoint.Moved = &ConfigSequencerHandoff{
			MigrationId: hosted.MigrationId, Tip: proto.Clone(network.log.Pin()).(*bridge.AuthPin), Hosted: true,
		}
		if err := self.checkpointWrite(ctx, network, checkpoint); err != nil {
			return configSequencerUnavailable(network.log.Pin(), err)
		}
		return network.checkpoint.refusal()
	default:
		return configSequencerUnavailable(network.log.Pin(), ErrConfigLogAtHosted)
	}
}

// Asks where the log is without an append, for a store that may only serve: nil once it is known, here or there. The
// log's gate is free meanwhile.
func (self *ConfigSequencer) AskHosted(ctx context.Context, id Id) error {
	if self.hooks.Hosted == nil {
		return nil
	}
	known, genesisSha256 := false, [sha256.Size]byte{}
	withLog := func(act func(network *configSequencerNetwork) error) error {
		network, err := self.acquire(ctx, id)
		if err != nil {
			return err
		}
		defer self.release(network, true)
		if err := self.checkpointRead(ctx, network); err != nil {
			return err
		}
		known = network.hostedAsked || network.checkpoint.Moved != nil || network.checkpoint.Arriving != nil
		if known {
			return nil
		}
		if network.checkpoint.restoring() {
			return configSequencerRestoreRequired()
		}
		if err := self.catchUp(ctx, network); err != nil {
			return err
		}
		if network.log == nil {
			// a log begins with a Genesis, which no question holds up, and its first entry after that asks
			known = true
			return nil
		}
		return act(network)
	}
	if err := withLog(func(network *configSequencerNetwork) error {
		genesisSha256 = sha256.Sum256(network.genesis)
		return nil
	}); err != nil || known {
		return err
	}
	hosted, err := self.hostedAnswer(ctx, id, genesisSha256)
	if err != nil {
		return err
	}
	return withLog(func(network *configSequencerNetwork) error {
		err := self.keepHostedAnswer(ctx, network, hosted)
		if network.checkpoint.Moved != nil {
			return nil
		}
		return err
	})
}

// What a stopped log is followed at the hosted store with.
type ConfigLogFollowArgs struct {
	// The hosted store's log. Required.
	Source ConfigProjectionReader
	// SHA-256 of the Signed Genesis this device verified, and a pin of the log that it verified itself, which what is read
	// has to hold. Required.
	GenesisSha256 []byte
	Floor         *bridge.AuthPin
	// The Signed EvsPushes of the config repo's versions after `after` through the one base names, oldest first.
	// Required.
	ConfigPushes func(ctx context.Context, after uint64, base *bridge.ProjectionHeader) ([][]byte, error)
}

// Reads on where the hosted store's log went since this store's stopped, and answers the state at its tip, which the
// store's gates judge by from then on (the file header's follow row). It reads what comes after this store's own tip,
// with that entry itself until the hosted store was seen to have it, and the whole log where that store no longer keeps
// it or has another there, or a cut left this store's half written. Refused for a log that is not stopped for the hosted
// store, and ErrConfigNotYetHosted before that store has it. One call at a time.
func (self *ConfigSequencer) FollowHosted(ctx context.Context, id Id, args *ConfigLogFollowArgs) (*ConfigState, error) {
	if args == nil || args.Source == nil || args.ConfigPushes == nil || len(args.GenesisSha256) != sha256.Size || !validConfigAdoptionPin(args.Floor) {
		return nil, errors.New("following the hosted log needs its source, the config repo and this device's own Genesis and pin")
	}
	checkpoint, err := self.checkpointNow(ctx, id)
	if err != nil {
		return nil, err
	}
	if checkpoint.Moved == nil || checkpoint.Moved.HolderId != (Id{}) {
		return nil, ErrConfigHandoffNotStarted
	}
	run, err := self.followRun(ctx, id, args, checkpoint)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err != nil {
		delete(self.hostedTips, id)
		return nil, err
	}
	if self.hostedTips == nil {
		self.hostedTips = map[Id]*bridge.AuthPin{}
	}
	self.hostedTips[id] = run.Tip()
	return run.State(), nil
}

// The run that FollowHosted read and wrote.
func (self *ConfigSequencer) followRun(ctx context.Context, id Id, args *ConfigLogFollowArgs, checkpoint ConfigSequencerCheckpoint) (*ConfigAdoptedRun, error) {
	var own *bridge.AuthPin
	if !checkpoint.restoring() {
		var run *ConfigAdoptedRun
		var err error
		run, own, err = self.readHostedOn(ctx, id, args)
		if storageLogNotAtHosted(err) && checkpoint.Arriving == nil && !checkpoint.Moved.Hosted && args.Floor.GetVersion() <= own.GetVersion() {
			return nil, ErrConfigNotYetHosted
		}
		if err == nil {
			err = self.writeRun(ctx, id, run, configAdoptArriving, nil)
		}
		if err == nil {
			return run, nil
		}
		if !errors.Is(err, ErrConfigAdoptDisagrees) {
			return nil, err
		}
	}
	// held to this device's pin below: on a forked log's device that pin lies on the fork too
	run, err := self.readHandoff(ctx, id, &ConfigLogTakeOverArgs{
		Source: configHostedLogSource{ConfigProjectionReader: args.Source}, GenesisSha256: args.GenesisSha256, Floor: &bridge.AuthPin{Chain: args.GenesisSha256},
		ConfigPushes: func(ctx context.Context, base *bridge.ProjectionHeader) ([][]byte, error) {
			return args.ConfigPushes(ctx, 0, base)
		},
	})
	if err != nil {
		return nil, err
	}
	if own != nil {
		forked := run.entries[0].position <= own.GetVersion() && !run.onChain(own)
		if run.Tip().GetVersion() < own.GetVersion() {
			// that store went on from the tip this store stopped at, so a log that ends before is an old answer, but for one
			// that this store went on with on a disk that knew of no stop
			forked = checkpoint.Moved.Hosted
		}
		if forked {
			return nil, &ConfigHostedForkError{Own: own, Hosted: run.Tip()}
		}
	}
	if !run.holds(args.Floor) {
		return nil, ErrConfigHandoffLog
	}
	return run, self.writeRun(ctx, id, run, configAdoptArriving, nil)
}

// Whether the run reaches pin and has it.
func (self *ConfigAdoptedRun) holds(pin *bridge.AuthPin) bool {
	return pin.GetVersion() <= self.Tip().GetVersion() && self.onChain(pin)
}

// The hosted log from this store's tip on, verified on this store's own verifier, and that tip.
// ErrConfigAdoptDisagrees where the hosted store doesn't have this store's last entry.
func (self *ConfigSequencer) readHostedOn(ctx context.Context, id Id, args *ConfigLogFollowArgs) (*ConfigAdoptedRun, *bridge.AuthPin, error) {
	var from *bridge.AuthPin
	var oldBase *bridge.ProjectionHeader
	if err := self.WithNetwork(ctx, id, func(log *ConfigLog) error {
		if log == nil {
			return ErrConfigAdoptDisagrees
		}
		from, oldBase = log.Pin(), log.State().Base()
		return nil
	}); err != nil {
		return nil, nil, err
	}
	self.stateLock.Lock()
	seen := equalConfigAdoptionPin(self.hostedTips[id], from)
	self.stateLock.Unlock()
	after := from.GetVersion()
	if !seen {
		// this store's own last entry too, so that a log which is another one shows
		after -= 1
	}
	first := after + 1
	var entries, rows [][]byte
	for {
		page, err := args.Source.ReadConfigProjection(ctx, after)
		if err != nil {
			return nil, from, err
		}
		entries = append(entries, page.Entries...)
		rows = append(rows, page.Rows...)
		if !page.More {
			break
		}
		if page.Tip.GetVersion() <= after {
			return nil, from, fmt.Errorf("%w: the log's reads stall after position %d", ErrSidecarApiReply, after)
		}
		after = page.Tip.GetVersion()
	}
	if len(entries) == 0 && !seen {
		return nil, from, ErrConfigAdoptDisagrees
	}
	var newest *bridge.ProjectionHeader
	for i, body := range entries {
		entry, err := parseConfigSequencerEntry(id, body)
		if err != nil {
			return nil, from, err
		}
		if i == 0 && first < entry.pin.GetVersion() {
			return nil, from, ErrConfigAdoptDisagrees
		}
		if entry.header != nil && from.GetVersion() < entry.pin.GetVersion() {
			newest = entry.header
		}
	}
	var configPushes [][]byte
	if newest != nil && oldBase.GetConfigVersion() < newest.GetConfigVersion() {
		var err error
		if configPushes, err = args.ConfigPushes(ctx, oldBase.GetConfigVersion(), newest); err != nil {
			return nil, from, err
		}
	}
	var run *ConfigAdoptedRun
	if err := self.WithNetwork(ctx, id, func(log *ConfigLog) error {
		if log == nil {
			return ErrConfigAdoptDisagrees
		}
		var err error
		run, err = log.VerifyContinuation(entries, rows, configPushes)
		return err
	}); err != nil {
		return nil, from, err
	}
	if !run.holds(args.Floor) {
		// an answer from before what this device has seen itself
		return nil, from, ErrConfigHandoffLog
	}
	return run, from, nil
}

// The hosted log as a handover's source, which nobody asks to stop.
type configHostedLogSource struct {
	ConfigProjectionReader
}

// Refused: a log that the hosted service has is handed over there.
func (self configHostedLogSource) PostConfigHandoff(context.Context, *bridge.AuthPin) error {
	return &ConfigSequencerError{Status: http.StatusConflict, Code: configHandoffNotStartedCode, Err: ErrConfigHandoffNotStarted}
}

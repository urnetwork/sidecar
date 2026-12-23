//go:build !sidecar_http && !sidecar_page && !ios_extension

// A held log stopped for its handoff (§7.9's handoff and upgrade rows; D-TEAM-36; §11.13.1's copy row): the source
// sequences until the destination holds every entry, then stops at its tip, and two sequencers never append to one
// log. The stop comes first here, durably and under the network's gate, so what is handed over is the whole log
// whatever happens next:
//
//	stop      StopMoved records the new holder in the sequencer's checkpoint, the zero id for api, and answers the tip.
//	          Every append, adoption and re-seed then answers 409 local_store_moved with that holder; reads go on. A
//	          second stop for the same holder answers the same tip, one for another holder is refused
//	continue  ContinueMoved takes the stop away, only for a handover its destination refused while it held no entry of
//	          the log (the caller's check): a log whose destination may have taken it stays stopped
//	release   a device the store moves to asks for the stop itself, naming the tip it has read and verified the log to
//	          (ReleaseMoved): a log past that tip goes on and answers its own, so nothing is left behind the stop
//	past      a destination that holds the log's start already, api after a renewal, is recorded with its tip in the
//	          first stop, and is handed what follows that tip alone (StopMovedPast)
//	hand over readConfigHandoff reads the stopped log's whole run, the Signed Genesis, the entries from the retention
//	          point and each base's rows, a page at a time
//
// The stop is a control file beside the store's objects, which no export or move carries.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// The log is stopped for its handoff to another holder.
	ErrConfigLogMoved = errors.New("the config log moved to another holder")
	// The store holds no log to hand over, or a page of it does not follow the last.
	errConfigHandoffRun = errors.New("the held config log has no whole run to hand over")
)

// Who sequences a stopped log now.
type ConfigSequencerMoved struct {
	// The new holder's sidecar_id, the zero id for api.
	Holder Id `json:"holder"`
	// The tip the log stopped at.
	Tip *bridge.AuthPin `json:"tip"`
	// The new holder's own tip where it holds this log's start already, so it is handed what follows alone; nil for a
	// holder that takes the whole log.
	From *bridge.AuthPin `json:"from,omitempty"`
}

// The refusal of a stopped log, nil for one that stands.
func (self ConfigSequencerCheckpoint) movedRefusal() error {
	if self.Moved == nil {
		return nil
	}
	return &ConfigSequencerError{
		Status: http.StatusConflict, Code: storageLogMovedCode, Tip: self.Moved.Tip, Holder: self.Moved.Holder, Err: ErrConfigLogMoved,
	}
}

// Whether err is a stopped log's refusal.
func configLogMoved(err error) bool {
	return errors.Is(err, ErrConfigLogMoved)
}

// Stops the network's log for its handoff to holder, the zero id for api, and answers the tip it stopped at. The stop
// is durable before this answers.
func (self *ConfigSequencer) StopMoved(ctx context.Context, id Id, holder Id) (*bridge.AuthPin, error) {
	moved, err := self.StopMovedPast(ctx, id, holder, nil)
	if err != nil {
		return nil, err
	}
	return moved.Tip, nil
}

// Stops the log as StopMoved does for a holder whose own copy of it ends at from, an entry of this log, and answers
// the stop. The first stop keeps its from: a second answers it whatever from is, so a handover sent again is the same.
func (self *ConfigSequencer) StopMovedPast(ctx context.Context, id Id, holder Id, from *bridge.AuthPin) (*ConfigSequencerMoved, error) {
	if self.settings.Control == nil {
		return nil, fmt.Errorf("%w: a handoff needs durable control", ErrConfigAdoptNoRun)
	}
	network, err := self.acquire(ctx, id)
	if err != nil {
		return nil, err
	}
	defer self.release(network, true)
	if err := self.checkpointRead(ctx, network); err != nil {
		return nil, configSequencerUnavailable(nil, err)
	}
	checkpoint := network.checkpoint
	if checkpoint.restoring() {
		return nil, configSequencerRestoreRequired()
	}
	if checkpoint.Moved != nil {
		if checkpoint.Moved.Holder != holder {
			return nil, checkpoint.movedRefusal()
		}
		return checkpoint.Moved.clone(), nil
	}
	if err := self.catchUp(ctx, network); err != nil {
		return nil, configSequencerUnavailable(nil, err)
	}
	if network.log == nil {
		return nil, errConfigHandoffRun
	}
	tip := proto.Clone(network.log.Pin()).(*bridge.AuthPin)
	if !validConfigAdoptionPin(tip) {
		return nil, errConfigHandoffRun
	}
	if from != nil && (!validConfigAdoptionPin(from) || !network.log.State().OnChain(from)) {
		return nil, fmt.Errorf("%w: the new holder's log is not this one's start", ErrConfigAdoptDisagrees)
	}
	checkpoint.Moved = (&ConfigSequencerMoved{Holder: holder, Tip: tip, From: from}).clone()
	if err := self.checkpointWrite(ctx, network, checkpoint); err != nil {
		return nil, err
	}
	return checkpoint.Moved.clone(), nil
}

// Stops the log at tip, its newest entry, for holder, a device that has read it that far and asks itself; authorize
// judges the asking at the log's own newest state, under the same gate. A log past tip refuses with its own
// (ErrConfigTipMoved) and goes on. A log stopped for holder already answers the tip it stopped at.
func (self *ConfigSequencer) ReleaseMoved(ctx context.Context, id Id, holder Id, tip *bridge.AuthPin, authorize func(*ConfigState) error) (*bridge.AuthPin, error) {
	if self.settings.Control == nil || holder == (Id{}) {
		return nil, configSequencerRefused(nil, fmt.Errorf("%w: a handoff needs durable control and a holder", ErrConfigAdoptNoRun))
	}
	network, err := self.acquire(ctx, id)
	if err != nil {
		return nil, err
	}
	defer self.release(network, true)
	if err := self.checkpointRead(ctx, network); err != nil {
		return nil, configSequencerUnavailable(nil, err)
	}
	checkpoint := network.checkpoint
	if checkpoint.restoring() {
		return nil, configSequencerRestoreRequired()
	}
	if err := self.catchUp(ctx, network); err != nil {
		return nil, configSequencerUnavailable(nil, err)
	}
	if network.log == nil {
		return nil, configSequencerRefused(nil, errConfigHandoffRun)
	}
	if checkpoint.Moved != nil {
		if checkpoint.Moved.Holder != holder {
			return nil, checkpoint.movedRefusal()
		}
		return checkpoint.Moved.clone().Tip, nil
	}
	if err := authorize(network.log.State()); err != nil {
		return nil, err
	}
	if !equalConfigAdoptionPin(network.log.Pin(), tip) {
		return nil, configSequencerRefused(network.log.Pin(), ErrConfigTipMoved)
	}
	checkpoint.Moved = (&ConfigSequencerMoved{Holder: holder, Tip: tip}).clone()
	if err := self.checkpointWrite(ctx, network, checkpoint); err != nil {
		return nil, configSequencerUnavailable(nil, err)
	}
	return checkpoint.Moved.clone().Tip, nil
}

// A copy that shares no pin.
func (self *ConfigSequencerMoved) clone() *ConfigSequencerMoved {
	moved := &ConfigSequencerMoved{Holder: self.Holder, Tip: proto.Clone(self.Tip).(*bridge.AuthPin)}
	if self.From != nil {
		moved.From = proto.Clone(self.From).(*bridge.AuthPin)
	}
	return moved
}

// Sequences a stopped log again at the tip it stopped at (the file header's continue row). Nothing for one that stands.
func (self *ConfigSequencer) ContinueMoved(ctx context.Context, id Id) error {
	network, err := self.acquire(ctx, id)
	if err != nil {
		return err
	}
	defer self.release(network, true)
	if err := self.checkpointRead(ctx, network); err != nil {
		return configSequencerUnavailable(nil, err)
	}
	checkpoint := network.checkpoint
	if checkpoint.Moved == nil {
		return nil
	}
	checkpoint.Moved = nil
	return self.checkpointWrite(ctx, network, checkpoint)
}

// Who the log was handed to, nil for one this store sequences.
func (self *ConfigSequencer) MovedTo(ctx context.Context, id Id) (*ConfigSequencerMoved, error) {
	network, err := self.acquire(ctx, id)
	if err != nil {
		return nil, err
	}
	defer self.release(network, true)
	if err := self.checkpointRead(ctx, network); err != nil {
		return nil, configSequencerUnavailable(nil, err)
	}
	return network.checkpoint.Moved, nil
}

// The run of a stopped log for its destination to adopt, whole or what follows the destination's own tip; the caller
// adds the config pushes. A destination that already holds every entry is given the tip alone (Pin).
func readConfigHandoff(ctx context.Context, sequencer *ConfigSequencer, id Id, moved *ConfigSequencerMoved) (*ConfigAdoption, error) {
	read := func(ctx context.Context, after uint64) (*ConfigProjection, error) {
		return sequencer.Read(ctx, id, after)
	}
	if moved.From == nil {
		return readConfigHandoffPages(ctx, read, 0, moved.Tip)
	}
	first, err := read(ctx, 0)
	if err != nil {
		return nil, err
	}
	if len(first.SignedGenesis) == 0 {
		return nil, errConfigHandoffRun
	}
	if equalConfigAdoptionPin(moved.From, moved.Tip) {
		return &ConfigAdoption{SignedGenesis: first.SignedGenesis, Pin: moved.Tip}, nil
	}
	adoption, err := readConfigHandoffPages(ctx, read, moved.From.GetVersion(), moved.Tip)
	if err != nil {
		return nil, err
	}
	adoption.SignedGenesis = first.SignedGenesis
	return adoption, nil
}

// The run up to tip of a log that takes no entry, past from or whole at 0, read a page at a time.
func readConfigHandoffPages(ctx context.Context, read func(ctx context.Context, after uint64) (*ConfigProjection, error), from uint64, tip *bridge.AuthPin) (*ConfigAdoption, error) {
	adoption := &ConfigAdoption{}
	for after := from; ; {
		page, err := read(ctx, after)
		if err != nil {
			return nil, err
		}
		if after == 0 {
			adoption.SignedGenesis = page.SignedGenesis
		}
		if from == 0 && len(adoption.SignedGenesis) == 0 || len(page.Entries) == 0 {
			return nil, errConfigHandoffRun
		}
		last := &bridge.AuthEntry{}
		if err := proto.Unmarshal(page.Entries[len(page.Entries)-1], last); err != nil {
			return nil, errConfigHandoffRun
		}
		if last.GetN() <= after {
			return nil, errConfigHandoffRun
		}
		after = last.GetN()
		adoption.Entries = append(adoption.Entries, page.Entries...)
		adoption.Rows = append(adoption.Rows, page.Rows...)
		if page.More {
			continue
		}
		if after != tip.GetVersion() {
			return nil, fmt.Errorf("%w: it ends at %d, not at %d", errConfigHandoffRun, after, tip.GetVersion())
		}
		return adoption, nil
	}
}

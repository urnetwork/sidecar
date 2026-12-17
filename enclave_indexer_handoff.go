//go:build !ios_extension && !sidecar_http

// A planned indexer replacement (§11.10). The owner device follows the
// signed designation, not the order in which the two daemons answer.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// An observation could not be matched to the two standing indexers.
var ErrEnclaveIndexerHandoff = errors.New("cannot confirm both indexer incarnations")

// One pass by the owner or admin's device. Next is step 9 from the
// device's verified provisioning record. Reception reads that exact
// incarnation's live status. No reply is an error, never a negative answer.
// The effects must be idempotent and conditional on the named sidecar id.
type EnclaveIndexerHandoff struct {
	EnclaveId Id
	DeviceId  Id
	OldId     Id
	Next      *EnclaveProvisionState
	State     func() (*ConfigState, error)
	Services  MailIndexerServices
	Reception func(ctx context.Context, sidecarId Id) (*MailReceiverStatus, error)
	Drain     func(ctx context.Context, sidecarId Id) error
	Stop      func(ctx context.Context, sidecarId Id, cause EnclaveIndexerStopCause) error
	Clock     Clock
	Settings  *EnclaveSettings
}

// The cause the stop must record for the named incarnation.
type EnclaveIndexerStopCause string

// The predecessor drained, or the replacement failed to receive in time.
const (
	EnclaveIndexerReplaced       EnclaveIndexerStopCause = "replaced"
	EnclaveIndexerReceiveTimeout EnclaveIndexerStopCause = "receive_timeout"
)

// A successful pass leaves both running until one has stopped. A replacement
// that timed out may use another try under this approval only if Retry is set.
type EnclaveIndexerProgress struct {
	ReceivingId Id
	StoppedId   Id
	Retry       bool
}

// Reads the indexer's own receiver on a verified status request. A key
// already live cannot stand in for a grant which has since expired.
func (self *MailReceiver) IndexerReception(sidecarId Id) (*MailReceiverStatus, error) {
	gate := self.args.Indexer
	if gate == nil || gate.SidecarId != sidecarId {
		return nil, ErrEnclaveIndexerHandoff
	}
	status := self.Status()
	allowed, _, err := gate.reception(self.clock.Now())
	if err != nil {
		return nil, err
	}
	if !allowed {
		status.Serving = false
	}
	return &status, nil
}

// The pair must be current and in admission order. A third incarnation,
// retirement, change of mode or loss of the actor's role cancels the pass.
func (self *EnclaveIndexerHandoff) pair(nextId Id) (*ConfigState, *ConfigEnclaveIndexer, error) {
	state, err := self.State()
	if err != nil {
		return nil, nil, err
	}
	now := self.Clock.Now().UnixMilli()
	if state == nil || !state.IsConfigWriter(self.DeviceId) || state.Suspended(self.DeviceId) {
		return nil, nil, ErrEnclaveIndexerHandoff
	}
	if _, ok := state.standingSidecar(self.DeviceId, now); !ok {
		return nil, nil, ErrEnclaveIndexerHandoff
	}
	indexer, ok := enclaveMailDesignation(state, nextId, self.Services, now, self.Settings.IndexerTeamReceptionDelay)
	if !ok || indexer.EnclaveId != self.EnclaveId || len(indexer.Incarnations) != 2 ||
		indexer.Incarnations[0] != self.OldId || indexer.Incarnations[1] != nextId {
		return nil, nil, ErrEnclaveIndexerHandoff
	}
	return state, indexer, nil
}

// Advances one planned restart. The old receiver drains only once its
// successor serves. Silence leaves the original and its successor alone.
func (self *EnclaveIndexerHandoff) Advance(ctx context.Context) (*EnclaveIndexerProgress, error) {
	if self == nil || self.Next == nil || self.Next.SidecarId == nil || self.Next.Step != EnclaveStepRunning ||
		self.Next.StepMs <= 0 || self.Next.Tries < 1 || self.State == nil || self.Reception == nil ||
		self.Drain == nil || self.Stop == nil || self.Clock == nil || self.Settings == nil ||
		self.Settings.IndexerReceiveTimeout <= 0 || self.Settings.IndexerTeamReceptionDelay <= 0 {
		return nil, ErrEnclaveIndexerHandoff
	}
	nextId := *self.Next.SidecarId
	state, indexer, err := self.pair(nextId)
	if err != nil {
		return nil, err
	}
	bootstrap, err := ParseEnclaveBootstrap(self.Next.Bootstrap, self.Settings.Formats)
	if err != nil || bootstrap.GetRole() != protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER ||
		bootstrap.GetIncarnation() != self.Next.Incarnation || !bytes.Equal(bootstrap.GetNetworkId(), state.NetworkId().Bytes()) ||
		!bytes.Equal(bootstrap.GetSidecarId(), nextId.Bytes()) || !bytes.Equal(bootstrap.GetEnclaveId(), self.EnclaveId.Bytes()) ||
		self.Next.StepMs > self.Clock.Now().UnixMilli() {
		return nil, ErrEnclaveIndexerHandoff
	}
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		current, err := self.State()
		if err != nil {
			return err
		}
		if current == nil || current.n != state.n || current.chain != state.chain {
			return ErrEnclaveIndexerHandoff
		}
		return nil
	}
	status, err := self.Reception(ctx, nextId)
	if err != nil {
		return nil, err
	}
	if status == nil {
		return nil, ErrEnclaveIndexerHandoff
	}
	if err := check(); err != nil {
		return nil, err
	}
	progress := &EnclaveIndexerProgress{ReceivingId: self.OldId}
	if !indexer.Receiving || !status.Listening || !status.Serving {
		deadline := time.UnixMilli(self.Next.StepMs).Add(self.Settings.IndexerReceiveTimeout)
		if !self.Clock.Now().Before(deadline) {
			if err := self.Stop(ctx, nextId, EnclaveIndexerReceiveTimeout); err != nil {
				return nil, err
			}
			progress.StoppedId = nextId
			progress.Retry = self.Settings.TryAllowed(self.Next.Tries)
		}
		return progress, nil
	}
	if err := self.Drain(ctx, self.OldId); err != nil {
		return nil, err
	}
	if err := check(); err != nil {
		return nil, err
	}
	if err := self.Stop(ctx, self.OldId, EnclaveIndexerReplaced); err != nil {
		return nil, err
	}
	progress.ReceivingId = nextId
	progress.StoppedId = self.OldId
	return progress, nil
}

// Finishes admitted mail on the older incarnation. The receiver's ordinary
// retry loop waits out the drain and resumes only if it was interrupted.
func (self *MailReceiver) DrainIndexer(ctx context.Context, sidecarId Id) error {
	gate := self.args.Indexer
	if gate == nil || gate.SidecarId != sidecarId || gate.State == nil || gate.Settings == nil {
		return ErrEnclaveIndexerHandoff
	}
	state, err := gate.State()
	if err != nil {
		return err
	}
	indexer, ok := enclaveMailDesignation(state, sidecarId, gate.Services, self.clock.Now().UnixMilli(), gate.Settings.IndexerTeamReceptionDelay)
	if !ok || len(indexer.Incarnations) != 2 || indexer.Incarnations[0] != sidecarId {
		return ErrEnclaveIndexerHandoff
	}
	type drainer interface {
		Drain(context.Context) error
	}
	listener, done, err := func() (drainer, chan struct{}, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.indexerDrained {
			return nil, nil, nil
		}
		listener, ok := self.listener.(drainer)
		if !ok || self.indexerDraining != nil {
			return nil, nil, ErrEnclaveIndexerHandoff
		}
		self.indexerDraining = make(chan struct{})
		return listener, self.indexerDraining, nil
	}()
	if err != nil || done == nil {
		return err
	}
	err = listener.Drain(ctx)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.indexerDrained = err == nil
	self.indexerDraining = nil
	close(done)
	return err
}

// A drained predecessor must not relisten while the keeper finishes its stop.
func (self *MailReceiver) indexerRetired(ctx context.Context) bool {
	done := func() chan struct{} {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.indexerDraining
	}()
	if done != nil {
		select {
		case <-ctx.Done():
			return true
		case <-done:
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.indexerDrained
}

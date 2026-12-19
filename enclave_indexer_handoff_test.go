//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A registration with the real listener's drain contract. No external
// listener or clock is involved.
type testIndexerDrainingListener struct {
	*mailReceiverTestListener
	drained bool
}

// Returns only when no further delivery can use the old registration.
func (self *testIndexerDrainingListener) Drain(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	self.SetServing(false)
	self.drained = true
	return self.Close()
}

// Two independent registrations and mail host keys under the same signed
// designation. Key passes use the manual clock, leaving timing to the test.
func testIndexerReplacement(t *testing.T) (*EnclaveIndexerHandoff, *mailReceiverTestWorld, *testIndexerDrainingListener) {
	t.Helper()
	net, gate, old := testEnclaveMailGate(t, false)
	designation, ok := net.log.State().EnclaveIndexer(net.timeMs, gate.Settings.IndexerTeamReceptionDelay, nil)
	if !ok {
		t.Fatal("no designation")
	}
	listener := &testIndexerDrainingListener{mailReceiverTestListener: old.listener}
	old.receiver.listener = listener
	old.receiver.keyPass(old.ctx, listener, false)
	old.clock.Advance(600 * time.Second)
	old.receiver.keyPass(old.ctx, listener, false)
	if !old.receiver.Status().Serving {
		t.Fatal("the predecessor did not serve")
	}

	next := net.incarnation("new mail host")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.indexerEnclaveAdmission(next, designation.EnclaveId))
	nextGate := *gate
	nextGate.SidecarId = next.sidecarId
	world := newMailReceiverTestWorld(t, nil)
	world.clock.now = old.clock.Now()
	world.newReceiver(func(args *MailReceiverArgs) { args.Indexer = &nextGate })
	world.receiver.listener = world.listener
	world.receiver.keyPass(world.ctx, world.listener, false)
	_, args := testEnclaveBootstrap(t)
	args.NetworkId, args.SidecarId, args.EnclaveId = net.log.State().NetworkId(), net.owner.sidecarId, designation.EnclaveId
	args.Role, args.Incarnation = protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER, 2
	bootstrap, err := NewEnclaveBootstrap(args, gate.Settings.Formats)
	if err != nil {
		t.Fatal(err)
	}
	handoff := &EnclaveIndexerHandoff{
		EnclaveId: designation.EnclaveId, DeviceId: net.owner.sidecarId, OldId: gate.SidecarId,
		Next: &EnclaveProvisionState{
			Step: EnclaveStepRunning, Incarnation: 2, Bootstrap: bootstrap, StepMs: world.clock.Now().UnixMilli(),
			SidecarId: &next.sidecarId, Tries: 1,
		},
		State: gate.State, Services: gate.Services, Clock: world.clock, Settings: gate.Settings,
		Reception: func(ctx context.Context, sidecarId Id) (*MailReceiverStatus, error) {
			return world.receiver.IndexerReception(sidecarId)
		},
		Drain: old.receiver.DrainIndexer,
		Stop: func(ctx context.Context, sidecarId Id, cause EnclaveIndexerStopCause) error {
			switch cause {
			case EnclaveIndexerReplaced:
				if sidecarId != gate.SidecarId || !listener.drained || !old.receiver.indexerRetired(ctx) || !world.receiver.Status().Serving {
					t.Fatal("stopped before the old drained and the new received")
				}
			case EnclaveIndexerReceiveTimeout:
				if sidecarId != next.sidecarId || listener.drained || !old.receiver.Status().Serving {
					t.Fatal("lost the predecessor on timeout")
				}
			default:
				t.Fatal("unexpected cause", cause)
			}
			return nil
		},
	}
	return handoff, world, listener
}

// No cutover during either lifetime of the new key or during a delayed
// listen. The old listener drains before the stop can end its charge.
func TestIndexerHandoffLosesNoMail(t *testing.T) {
	handoff, world, old := testIndexerReplacement(t)
	world.clock.Advance(600*time.Second - time.Millisecond)
	world.receiver.keyPass(world.ctx, world.listener, false)
	waiting, err := handoff.Advance(t.Context())
	if err != nil || waiting.ReceivingId != handoff.OldId || waiting.StoppedId != (Id{}) || old.drained {
		t.Fatalf("before publication: %+v, %v", waiting, err)
	}
	world.clock.Advance(time.Millisecond)
	world.receiver.keyPass(world.ctx, world.listener, false)
	granted := false
	world.receiver.args.Indexer.MayListen = func() bool { return granted }
	waiting, err = handoff.Advance(t.Context())
	if err != nil || waiting.ReceivingId != handoff.OldId || waiting.StoppedId != (Id{}) || old.drained {
		t.Fatalf("before the grant: %+v, %v", waiting, err)
	}
	granted = true
	ready, err := handoff.Advance(t.Context())
	if err != nil || ready.ReceivingId != *handoff.Next.SidecarId || ready.StoppedId != handoff.OldId || !old.drained {
		t.Fatalf("handoff: %+v, %v", ready, err)
	}
}

// A verified non-serving response after the deadline stops only that new
// incarnation. A third try uses up the approval.
func TestIndexerHandoffReceiveTimeoutKeepsServing(t *testing.T) {
	for _, tries := range []int{1, 3} {
		handoff, world, old := testIndexerReplacement(t)
		handoff.Next.Tries = tries
		world.clock.Advance(30*time.Minute - time.Millisecond)
		waiting, err := handoff.Advance(t.Context())
		if err != nil || waiting.StoppedId != (Id{}) || old.drained {
			t.Fatalf("early stop: %+v, %v", waiting, err)
		}
		world.clock.Advance(time.Millisecond)
		failed, err := handoff.Advance(t.Context())
		if err != nil || failed.ReceivingId != handoff.OldId || failed.StoppedId != *handoff.Next.SidecarId ||
			failed.Retry != (tries < 3) || old.drained {
			t.Fatalf("try %d: %+v, %v", tries, failed, err)
		}
	}
}

// Silence is no negative response. Neither a caller outside the AdminSet
// nor a request naming some other sidecar can order the old one stopped.
func TestIndexerHandoffBrokerOutageFailsNothing(t *testing.T) {
	handoff, world, old := testIndexerReplacement(t)
	world.clock.Advance(time.Hour)
	handoff.Stop = func(context.Context, Id, EnclaveIndexerStopCause) error {
		t.Fatal("an unknown answer stopped an incarnation")
		return nil
	}
	handoff.Reception = func(context.Context, Id) (*MailReceiverStatus, error) {
		return nil, context.DeadlineExceeded
	}
	if _, err := handoff.Advance(t.Context()); !errors.Is(err, context.DeadlineExceeded) || old.drained {
		t.Fatalf("outage: %v", err)
	}
	deviceId := handoff.DeviceId
	handoff.DeviceId = handoff.OldId
	if _, err := handoff.Advance(t.Context()); !errors.Is(err, ErrEnclaveIndexerHandoff) || old.drained {
		t.Fatalf("indexer ordered its own replacement: %v", err)
	}
	handoff.DeviceId = deviceId
	handoff.OldId = NewId()
	if _, err := handoff.Advance(t.Context()); !errors.Is(err, ErrEnclaveIndexerHandoff) || old.drained {
		t.Fatalf("acted on another pair: %v", err)
	}
}

// An unreadable designation cannot turn a stale status into a failed
// replacement. The provisioning record must also match the signed pair.
func TestIndexerHandoffUnknownDesignationDoesNotStop(t *testing.T) {
	handoff, world, old := testIndexerReplacement(t)
	world.clock.Advance(time.Hour)
	world.receiver.args.Indexer.State = func() (*ConfigState, error) { return nil, context.DeadlineExceeded }
	if _, err := handoff.Advance(t.Context()); !errors.Is(err, context.DeadlineExceeded) || old.drained {
		t.Fatalf("unreadable designation: %v", err)
	}
	handoff.Next.Incarnation++
	if _, err := handoff.Advance(t.Context()); !errors.Is(err, ErrEnclaveIndexerHandoff) || old.drained {
		t.Fatalf("stale provisioning: %v", err)
	}
}

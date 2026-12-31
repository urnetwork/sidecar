//go:build !sidecar_http && !ios_extension && !js

// The receiver's part of MailClient.Status across generations (mail_client.go's runReportsWithLock), as the sender's
// is in mail_sender_status_test.go: a generation another has replaced says nothing over the one that runs. The
// receiver here is mail_receiver_test.go's stand-in on its test listener, and nothing dials.

package sidecar

import (
	"context"
	"crypto/tls"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// An admin's rule lets a device receive, and the device begins at once: the component follows the policy, and the
// receiver's own state, and doesn't wait for its next look, which a clock that never moves never brings. The status then
// says when mail comes in.
func TestMailComponentFollowsThePolicyAndItsReceiver(t *testing.T) {
	world := newMailClientTestWorld(t)
	receivers := newMailReceiverTestWorld(t, nil)
	var granted atomic.Bool
	policyChanged := make(chan struct{})
	world.client.componentSeams = &mailComponentSeams{
		mayReceive: granted.Load,
		policyChanged: func() <-chan struct{} {
			if granted.Load() {
				return nil
			}
			return policyChanged
		},
		factory: func(args *mailReceiverFactoryArgs) (*MailReceiver, func(), error) {
			return receivers.newReceiver(func(receiverArgs *MailReceiverArgs) { receiverArgs.Changed = args.receiverChanged }), func() {}, nil
		},
	}
	world.enable()
	await := func(what string, holds func(status MailClientReceiverStatus) bool) {
		t.Helper()
		for {
			_, changed := world.client.receivingHints.Get()
			status := func() MailClientReceiverStatus {
				world.client.stateLock.Lock()
				defer world.client.stateLock.Unlock()
				return world.client.receiverStatus
			}()
			if holds(status) {
				return
			}
			select {
			case <-changed:
			case <-t.Context().Done():
				t.Fatalf("%s: %+v", what, status)
			}
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := world.client.Attach(&SidecarEnv{Ctx: ctx, Identity: &SidecarIdentity{NetworkId: world.client.networkId}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(world.client.Close)
	await("before the rule", func(status MailClientReceiverStatus) bool {
		return !status.Running && strings.Contains(status.Problem, "no listen")
	})
	start := receivers.clock.Now()
	granted.Store(true)
	close(policyChanged)
	await("under the rule", func(status MailClientReceiverStatus) bool {
		return status.Running && status.Listening && !status.Serving && status.ServeTime.Equal(start.Add(600*time.Second))
	})
	receivers.clock.awaitWaitAt(start.Add(600 * time.Second))
	receivers.clock.Advance(600 * time.Second)
	await("with its key live", func(status MailClientReceiverStatus) bool { return status.Serving && status.ServeTime.IsZero() })
}

// The new generation's first pass starts its receiver, and the old generation's stop, which closes its own receiver's
// parts and so can end after that pass, leaves the new generation's status standing, where it once cleared it while
// the new receiver ran.
func TestMailReceiverStatusOfAReplacedGenerationDoesNotStand(t *testing.T) {
	world := newMailClientTestWorld(t)
	receivers := newMailReceiverTestWorld(t, nil)
	world.client.componentSeams = &mailComponentSeams{
		mayReceive: func() bool { return true },
		factory: func(args *mailReceiverFactoryArgs) (*MailReceiver, func(), error) {
			return receivers.newReceiver(nil), func() {}, nil
		},
	}
	world.enable()
	binding, _, err := world.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	previousCtx, previousCancel := context.WithCancel(t.Context())
	previous := &mailComponentRun{ctx: previousCtx, cancel: previousCancel}
	// the next generation, installed as Attach installs it before it cancels the one it replaces, and its first pass
	ctx, cancel := context.WithCancel(t.Context())
	next := &mailComponentRun{ctx: ctx, cancel: cancel}
	func() {
		world.client.stateLock.Lock()
		defer world.client.stateLock.Unlock()
		world.client.componentRun = next
	}()
	t.Cleanup(func() {
		cancel()
		world.client.stopRun(next)
	})
	previousCancel()
	world.client.passReceive(next, binding)
	receivers.publisher.awaitCount(1)
	world.client.stopRun(previous)
	status := func() MailClientReceiverStatus {
		world.client.stateLock.Lock()
		defer world.client.stateLock.Unlock()
		return world.client.receiverStatus
	}()
	if next.receiver == nil || !status.Running {
		t.Fatalf("after the replaced generation's stop, a receiver %t and the status %+v", next.receiver != nil, status)
	}
}

// While the service has not answered the first listen, the status says that the receiver starts and what it waits on.
// It once kept saying "mail is off", from the pass before mail was turned on.
func TestMailReceiverStatusWhileItsFirstListenWaits(t *testing.T) {
	world := newMailClientTestWorld(t)
	receivers := newMailReceiverTestWorld(t, nil)
	world.client.componentSeams = &mailComponentSeams{
		mayReceive: func() bool { return true },
		factory: func(args *mailReceiverFactoryArgs) (*MailReceiver, func(), error) {
			return receivers.newReceiver(nil), func() {}, nil
		},
	}
	status := func() MailClientReceiverStatus {
		world.client.stateLock.Lock()
		defer world.client.stateLock.Unlock()
		return world.client.receiverStatus
	}
	var waiting MailClientReceiverStatus
	receivers.listenAnswers = []func() (MailReceiverListener, error){
		func() (MailReceiverListener, error) {
			waiting = status()
			return receivers.listener, nil
		},
	}
	binding, _, err := world.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	run := &mailComponentRun{ctx: ctx, cancel: cancel}
	func() {
		world.client.stateLock.Lock()
		defer world.client.stateLock.Unlock()
		world.client.componentRun = run
	}()
	t.Cleanup(func() {
		cancel()
		world.client.stopRun(run)
	})
	world.client.passReceive(run, binding)
	if off := status(); off.Running || off.Problem != "mail is off" {
		t.Fatalf("before mail is on, the status is %+v", off)
	}
	world.enable()
	world.client.passReceive(run, binding)
	receivers.publisher.awaitCount(1)
	if !waiting.Running || !waiting.Starting || waiting.Listening || waiting.Problem != "its first listen is not answered yet" {
		t.Errorf("while the first listen waited, the status was %+v", waiting)
	}
	if after := status(); !after.Running || after.Starting || after.Problem == waiting.Problem || after.OlderTlsSessionCount != 0 {
		t.Errorf("after the first listen, the status is %+v", after)
	}
	// a sender's session without the post-quantum key exchange is counted there, one with it is not
	run.receiver.noteSenderHandshake(tls.ConnectionState{CurveID: tls.X25519})
	run.receiver.noteSenderHandshake(tls.ConnectionState{CurveID: tls.X25519MLKEM768})
	world.client.passReceive(run, binding)
	if after := status(); after.OlderTlsSessionCount != 1 {
		t.Errorf("after one session of each kind, the status is %+v", after)
	}
}

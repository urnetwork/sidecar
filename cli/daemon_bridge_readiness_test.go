package main

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

type testUrReadinessHeads struct {
	sidecar.ConfigHeadReader
	entered chan struct{}
	release <-chan struct{}
	once    sync.Once
}

func (self *testUrReadinessHeads) ReadConfigHead(ctx context.Context, version uint64, digest []byte) (*sidecar.ConfigHead, error) {
	self.once.Do(func() { close(self.entered) })
	select {
	case <-self.release:
		return self.ConfigHeadReader.ReadConfigHead(ctx, version, digest)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Records when WaitStanding reaches its context select while the signed head is held.
type testUrReadinessWait struct {
	context.Context
	onWait func()
}

func (self testUrReadinessWait) Done() <-chan struct{} {
	self.onWait()
	return self.Context.Done()
}

// The real IPC status can be retried after the signed head is ready. A timed out or canceled wait leaves the
// follower alive, and the backend uses the owner's latest block after the first head read is released.
func TestDaemonBridgeStatusRetriesAfterVerifiedPolicy(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	network := world.networks[0]
	networkId := network.NetworkId()
	world.saveBlock(network, 80)
	entered := make(chan struct{})
	release := make(chan struct{})
	releaseHead := sync.OnceFunc(func() { close(release) })
	defer releaseHead()
	underlying := urDaemonConfigHeads
	urDaemonConfigHeads = func(running *sidecar.Sidecar) sidecar.ConfigHeadReader {
		return &testUrReadinessHeads{ConfigHeadReader: underlying(running), entered: entered, release: release}
	}
	defer func() { urDaemonConfigHeads = underlying }()

	running := world.host(network, nil)
	select {
	case <-entered:
	case <-world.ctx.Done():
		t.Fatal("the follower never requested the first signed head")
	}
	follower := running.ConfigFollower()
	deadline, cancelDeadline := context.WithTimeout(world.ctx, 500*time.Millisecond)
	defer cancelDeadline()
	var deadlinePending bool
	deadlineWait := testUrReadinessWait{Context: deadline, onWait: func() {
		deadlinePending = deadlinePending || deadline.Err() == nil
	}}
	if _, err := follower.WaitStanding(deadlineWait); !errors.Is(err, context.DeadlineExceeded) || !deadlinePending {
		t.Fatalf("waiting on the held head with a live deadline: pending=%t, err=%v", deadlinePending, err)
	}

	request, cancelWait := context.WithCancel(world.ctx)
	defer cancelWait()
	waiting := make(chan struct{})
	requestWait := testUrReadinessWait{Context: request, onWait: sync.OnceFunc(func() { close(waiting) })}
	waitDone := make(chan error, 1)
	go func() {
		_, err := follower.WaitStanding(requestWait)
		waitDone <- err
	}()
	select {
	case <-waiting:
	case err := <-waitDone:
		t.Fatalf("the wait returned before reaching its context select: %v", err)
	case <-world.ctx.Done():
		t.Fatal("the wait never reached its context select")
	}
	cancelWait()
	select {
	case err := <-waitDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("canceling the pending wait on the held head: %v", err)
		}
	case <-world.ctx.Done():
		t.Fatal("the pending wait did not return after cancellation")
	}

	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.AddSidecar(networkId, running); err != nil {
			t.Fatal(err)
		}
		target := &urDaemonNetwork{daemon: daemon, bridges: world.bridges}
		for _, method := range urBridgeMethods(target) {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, out, stderr := newTestUrCli(daemon.socketPath)
	args := []string{"ur", "bridge"}
	if code := cli.main(world.ctx, args); code == urExitOk || !strings.Contains(stderr.String(), "does not stand") {
		t.Fatalf("bridge status during the held read returned %d: %s%s", code, out, stderr)
	}
	if _, err := running.ApprovalGate(); !errors.Is(err, sidecar.ErrApprovalNoState) || len(world.heldBridges()) != 0 {
		t.Fatalf("the unready bridge left an installed backend or approval gate: %v", err)
	}

	prior := network.Tip().GetVersion()
	world.saveBlock(network, 81)
	if tip := network.Tip().GetVersion(); tip <= prior {
		t.Fatalf("the owner's config did not move forward from position %d", prior)
	}
	releaseHead()
	world.standing(running, network)

	out.Reset()
	stderr.Reset()
	if code := cli.main(world.ctx, args); code != urExitOk {
		t.Fatalf("bridge status after verifying policy returned %d: %s", code, stderr)
	}
	built := world.heldBridges()[networkId]
	if built == nil {
		t.Fatal("bridge status installed no backend")
	}
	world.awaitEnforcing(built)
	if _, err := running.ApprovalGate(); err != nil {
		t.Fatalf("the ready bridge has no approval gate: %v", err)
	}

	out.Reset()
	if code := cli.main(world.ctx, args); code != urExitOk ||
		!strings.Contains(out.String(), "ur bridge: network "+networkId.String()+" (") ||
		!strings.Contains(out.String(), "  block      100.81.0.0/16\n") {
		t.Fatalf("retry with the verified current block returned %d: %s%s", code, out, stderr)
	}
}

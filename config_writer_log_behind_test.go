//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The desktop's ref while its log does not reach the entry the config repo's key was made at: each prepare notes whether
// a key call under it would wait for the log, and ends as one does.
type testLogBehindRef struct {
	testCarryBusyRef
	waits []bool
}

func (self *testLogBehindRef) PrepareConfigHead(ctx context.Context, head *sidecar.ConfigHead, version uint64) (*sidecar.ConfigHeadPush, error) {
	self.waits = append(self.waits, !sidecar.GkmPinWaitIsOffForTest(ctx))
	return nil, sidecar.GkmLogBehindForTest(version+1, version)
}

// A save of the network's head whose log does not come waits for it once: the later tries, which are there for a gate
// that has yet to load a revocation, ask at once, or a person's change of a rule stood for a minute at each of them.
func TestSaveBridgeBlockWaitsOnceForALogThatDoesNotCome(t *testing.T) {
	net := newTestCarryNet(t)
	busy := &testLogBehindRef{}
	_, writer := net.busyWriter(&busy.testCarryBusyRef, 3)
	sidecar.SetConfigWriterHeadsForTest(writer, busy)
	pin, err := writer.SaveBridgeBlock(net.world.ctx)
	if !errors.Is(err, sidecar.ErrGkmAuthAhead) || pin != nil {
		t.Fatalf("a save whose log does not come: %v, %v", pin, err)
	}
	if !slices.Equal(busy.waits, []bool{true, false, false}) {
		t.Fatalf("the tries that wait for the log: %v, want the first alone", busy.waits)
	}
}

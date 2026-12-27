//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// Who never waits for the log, and whose log a device's key client asks (gkm_pin_wait.go).

package sidecar

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
)

// The heads of a log, counting the reads under which a key call could wait for that log.
type testConfigPinWaitHeads struct {
	next         ConfigHeadReader
	reads, waits atomic.Int64
}

// Counts, then reads.
func (self *testConfigPinWaitHeads) ReadConfigHead(ctx context.Context, configVersion uint64, configHeadSha256 []byte) (*ConfigHead, error) {
	self.reads.Add(1)
	if ctx.Value(gkmPinWaitOffKey{}) == nil {
		self.waits.Add(1)
	}
	return self.next.ReadConfigHead(ctx, configVersion, configHeadSha256)
}

// A follow applies the entry that a head's key was made at, so no read it makes may wait for that entry: not the head of a
// base on the page, and not the head of the base before it.
func TestAConfigFollowNeverWaitsForAKeysEntry(t *testing.T) {
	world := newTestConfigClientWorld(t)
	heads := &testConfigPinWaitHeads{next: world.heads}
	client := world.clientWith(nil, func(args *ConfigClientArgs) { args.Heads = heads })
	world.publish()
	if err := client.CatchUp(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.net.fold(world.net.owner, world.net.n, 2)
	world.publish()
	if err := client.CatchUp(t.Context()); err != nil {
		t.Fatal(err)
	}
	reads := heads.reads.Load()
	// a base this device keeps no head of
	client.localHead.Store(nil)
	base := client.State().Base()
	if _, err := client.judgedHead(base.GetConfigVersion(), base.GetConfigHeadSha256()); err != nil {
		t.Fatal(err)
	}
	if reads == 0 || heads.reads.Load() == reads || heads.waits.Load() != 0 {
		t.Fatalf("%d heads read by follows, %d with the base before, of which %d could wait for the log", reads, heads.reads.Load(), heads.waits.Load())
	}
}

// A device's key client asks the log its config follower follows, and with no follower it waits for nothing.
func TestADevicesKeyClientAsksItsOwnLog(t *testing.T) {
	device, _, _ := newActTestSidecar(t)
	networkId := device.currentIdentity().NetworkId
	device.networkId = &networkId
	device.instance, _ = newIdentityTestSecrets(t, networkId)
	args, err := device.GkmGroupClientArgs(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if args.AwaitPin == nil {
		t.Fatal("a device's key client waits for no log")
	}
	if err := args.AwaitPin(t.Context(), 1); !errors.Is(err, ErrEvsNoConfig) {
		t.Fatalf("a wait with no follower: %v", err)
	}
}

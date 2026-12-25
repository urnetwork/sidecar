//go:build !sidecar_http && !ios_extension

// A follow whose log goes on under it: a removal lands and a config key is made at it while the head of the base before
// it is being read (§7.9).

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

// The heads of a log that goes on while one is read: outrun runs first and says whether the read meets a later key.
type testConfigOutrunHeads struct {
	heads  *testConfigHeadReader
	outrun func(configVersion uint64) bool
}

// Lets the log go on first; refused where the head then needs a later key.
func (self *testConfigOutrunHeads) ReadConfigHead(ctx context.Context, configVersion uint64, configHeadSha256 []byte) (*ConfigHead, error) {
	if self.outrun(configVersion) {
		return nil, fmt.Errorf("%w: the head's files: %w: pin above the state's", ErrConfigHeadUnavailable, ErrGkmAuthAhead)
	}
	return self.heads.ReadConfigHead(ctx, configVersion, configHeadSha256)
}

// One follow reads on to the entry the key was made at and holds the log there, where a later key is met on a head once
// or on each of two; a key whose entry api never serves ends the follow, which holds what it had.
func TestConfigClientFollowReadsOnPastALaterKey(t *testing.T) {
	world := newTestConfigClientWorld(t)
	net := world.net
	met := map[uint64]int{}
	unserved := false
	version := uint64(1)
	// each next base, under followLock, which every follow of the one client holds
	next := func() {
		version += 1
		net.fold(net.owner, net.n, version)
		world.publish()
	}
	heads := &testConfigOutrunHeads{heads: world.heads, outrun: func(configVersion uint64) bool {
		if unserved {
			return true
		}
		if configVersion < 2 || 3 < configVersion || met[configVersion] != 0 {
			return false
		}
		met[configVersion] += 1
		next()
		return true
	}}
	client := world.clientWith(nil, func(args *ConfigClientArgs) { args.Heads = heads })
	world.publish()
	world.caughtUp(client)
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()

	func() {
		client.followLock.Lock()
		defer client.followLock.Unlock()
		next()
	}()
	if err := client.CatchUp(ctx); err != nil {
		t.Fatalf("a follow the log outran twice: %v", err)
	}
	if len(met) != 2 {
		t.Fatalf("later keys were met at %v", met)
	}
	testConfigStatesEqual(t, client.State(), net.log.State())

	held := client.Pin().GetVersion()
	func() {
		client.followLock.Lock()
		defer client.followLock.Unlock()
		unserved = true
		next()
	}()
	if err := client.CatchUp(ctx); !errors.Is(err, ErrGkmAuthAhead) {
		t.Fatalf("a key of an entry api does not serve: %v", err)
	}
	if client.Pin().GetVersion() != held {
		t.Fatalf("the log moved from %d to %d on an unread head", held, client.Pin().GetVersion())
	}
}

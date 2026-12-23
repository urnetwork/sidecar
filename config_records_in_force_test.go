//go:build !ios_extension

package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A state that opened no config head, a rows-only reader's, can't tell a record a head carries from one it first holds,
// so nothing is saved over it, rather than a head every reader might refuse.
func TestAStateWithNoOpenHeadJudgesNoRecord(t *testing.T) {
	net := newTestConfigNet(t)
	reader, err := NewConfigLogRowsOnly(testConfigLogSettings(), net.signedGenesis)
	if err != nil {
		t.Fatal(err)
	}
	for _, entryBytes := range net.entries {
		if _, err := reader.Apply(entryBytes, net.rowsOnlySource()); err != nil {
			t.Fatal(err)
		}
	}
	state := reader.State()
	if _, known := state.HeadSettings(); known || state.Base() == nil {
		t.Fatalf("a rows-only reader at %d knows its head's settings %t", state.Pin().GetVersion(), known)
	}
	head := testConfigHead(t, net)
	if refused, err := configHeadRecordsRefused(state, head); !errors.Is(err, ErrConfigHeadUnavailable) {
		t.Errorf("%d records refused: %v", len(refused), err)
	}
	if refused, err := configHeadRecordsRefused(net.log.State(), head); err != nil || len(refused) != 0 {
		t.Errorf("a full reader: %d records refused: %v", len(refused), err)
	}
}

// A device that restarts while the config repo answers nothing stands on a base whose head it knows, or on none, so
// its writer never plans over a head it could not judge; neither does the next base, which it can't open.
func TestARestartedDeviceStandsOnNoBaseWhoseHeadItCannotRead(t *testing.T) {
	world := newTestConfigClientWorld(t)
	net := world.net
	net.admitMember(net.owner, testConfigId("a member"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	net.fold(net.owner, net.n, 2)
	world.publish()
	first := world.client(nil)
	world.caughtUp(first)
	first.Close()
	net.admitMember(net.owner, testConfigId("another member"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	net.fold(net.owner, net.n, 3)
	world.publish()
	func() {
		world.heads.stateLock.Lock()
		defer world.heads.stateLock.Unlock()
		world.heads.entries = nil
	}()
	restarted := world.client(nil)
	ctx, cancel := context.WithTimeout(context.Background(), testScaled(10*time.Second))
	defer cancel()
	err := restarted.CatchUp(ctx)
	if state := restarted.State(); state != nil && state.Base() != nil {
		if _, known := state.HeadSettings(); !known || net.n <= state.Base().GetVersion() {
			t.Errorf("the restarted device stands on base %d of %d, its head known %t: %v", state.Base().GetVersion(), net.n, known, err)
		}
	}
	if fork := restarted.Fork(); fork != nil {
		t.Errorf("a head it can't read forked the device: %v", fork)
	}
}

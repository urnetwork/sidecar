//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// The support store scope's capture at the instant between its look and its final recheck, held at the identity
// record's decode, which runs outside the scope's locks (support_reading.go's captureSupportScope).

package sidecar

import (
	"sync/atomic"
	"testing"
)

// A config follow that takes its lock after a writer's capture looked and before the capture's final recheck makes the
// capture try again on the client's clock, as a busy look does, rather than refuse Send or the outbox's pass at once.
func TestSupportWriteOwnerTriesAgainWhenTheRecheckMeetsAFollow(t *testing.T) {
	fixture := newSupportReadingFixture(t)
	fixture.seed(t, supportReadingItems(1, fixture.clock.at))
	authority, _ := fixture.running.authorities.authority.(*ConfigAuthority)
	if authority == nil || authority.client == nil {
		t.Fatal("the fixture installed no config authority")
	}
	follow := authority.client
	var armed, held atomic.Bool
	armed.Store(true)
	release := func() {
		fixture.clock.onWait.Store(nil)
		if held.CompareAndSwap(true, false) {
			follow.followLock.Unlock()
		}
	}
	SetTestHooks(&TestHooks{Secret: func(kind string, secret []byte) {
		clear(secret)
		if kind == "identity_key" && armed.CompareAndSwap(true, false) {
			follow.followLock.Lock()
			held.Store(true)
			fixture.clock.onWait.Store(&release)
		}
	}})
	t.Cleanup(func() {
		SetTestHooks(nil)
		release()
	})
	waits := fixture.clock.waits.Load()
	owner, err := fixture.client.captureSupportWriteOwner(t.Context())
	SetTestHooks(nil)
	if armed.Load() {
		t.Fatal("the follow never took its lock between the capture's look and its recheck")
	}
	if err != nil || held.Load() || owner.author() != (supportDataAuthor{MemberId: fixture.person.memberId}) {
		t.Fatalf("a writer whose recheck met a follow took %+v, %v, without trying again: %t", owner.author(), err, held.Load())
	}
	if waited := fixture.clock.waits.Load() - waits; waited != 1 {
		t.Fatalf("the writer waited %d times, want one retry", waited)
	}
	if err := owner.current(t.Context()); err != nil {
		t.Fatalf("the retried writer's owner is not current: %v", err)
	}
	fixture.requireBadge(t, 1)
}

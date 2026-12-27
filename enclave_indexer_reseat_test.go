//go:build !ios_extension && !sidecar_http && !js

package sidecar

// A granted indexer's next incarnation, let in by the member's device (enclave_indexer_reseat.go).

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The incarnation the network's indexer runs in after a restart, which the member's device has not checked yet.
func (self *testIndexerGrantWorld) restart(label string) Id {
	net := self.net
	next := net.incarnation(label)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.indexerEnclaveAdmission(next, self.consent.EnclaveId))
	self.grant.Receives = func(id Id) bool { return id == next.sidecarId }
	return next.sidecarId
}

// The incarnations that read the member's mailbox.
func (self *testIndexerGrantWorld) readers(t *testing.T) []Id {
	t.Helper()
	access, err := self.grant.access()
	if err != nil {
		t.Fatal(err)
	}
	return access.readers(self.consent.EnclaveId)
}

// One look of the grant at its reseat waits.
func (self *testIndexerGrantWorld) look(t *testing.T, waits *enclaveIndexerReseatWait) time.Duration {
	t.Helper()
	return self.grant.look(t.Context(), waits, NewNoopLogger())
}

// The member granted once. The next incarnation is let in by their device alone, after its own check and not before,
// and one that failed the check is looked at again, later each time.
func TestIndexerGrantLetsTheNextIncarnationIn(t *testing.T) {
	world := newTestIndexerGrantWorld(t)
	testIndexerSeat(t, world)
	clock := world.grant.Clock.(*mailReceiverTestClock)
	waits := &enclaveIndexerReseatWait{settings: DefaultEnclaveSettings()}
	if wait := world.look(t, waits); wait != 0 {
		t.Fatalf("with its one incarnation let in, the device looks again in %s", wait)
	}
	next, writes := world.restart("second search indexer"), world.config.vault.writeCount
	verify, unproved := world.grant.Verify, errors.New("no evidence yet")
	world.grant.Verify = func(context.Context, Id, Id) (EnclaveIndexerConsent, error) { return EnclaveIndexerConsent{}, unproved }
	for _, want := range []time.Duration{15 * time.Second, 30 * time.Second, time.Minute} {
		if wait := world.look(t, waits); wait != want || slices.Contains(world.readers(t), next) {
			t.Fatalf("an incarnation that proved nothing: the next look in %s, readers %v", wait, world.readers(t))
		}
		// a move of the log brings no look before its time
		if wait := world.look(t, waits); wait != want {
			t.Fatalf("a look at once waits %s, wanted %s", wait, want)
		}
		clock.now = clock.now.Add(want)
	}
	world.grant.Verify = verify
	if wait := world.look(t, waits); wait != 0 || !slices.Contains(world.readers(t), next) || world.verified[len(world.verified)-1] != next {
		t.Fatalf("the checked incarnation: the next look in %s, readers %v", wait, world.readers(t))
	}
	if world.config.vault.writeCount != writes {
		t.Error("the member's grant was written again")
	}
	checked, version := len(world.verified), world.net.log.Pin().GetVersion()
	if wait := world.look(t, waits); wait != 0 || len(world.verified) != checked || world.net.log.Pin().GetVersion() != version {
		t.Error("an incarnation that was let in is let in again")
	}
}

// Nothing opens a mailbox its member did not grant, or granted to an indexer at another provider or label, or to one
// whose notice they have not read as it is now.
func TestIndexerReseatNeedsTheStandingGrant(t *testing.T) {
	for _, test := range []struct {
		name    string
		granted bool
		change  func(world *testIndexerGrantWorld)
		asked   bool
	}{
		{name: "no grant", change: func(*testIndexerGrantWorld) {}},
		{name: "another provider", granted: true, asked: true, change: func(world *testIndexerGrantWorld) {
			world.consent.Provider, world.consent.Label = "reference", "AP"
		}},
		{name: "another label", granted: true, asked: true, change: func(world *testIndexerGrantWorld) { world.consent.Label = "AP" }},
		{name: "a newer notice", granted: true, asked: true, change: func(world *testIndexerGrantWorld) { world.verdict.Version = 3 }},
	} {
		world := newTestIndexerGrantWorld(t)
		if test.granted {
			testIndexerSeat(t, world)
		}
		next := world.restart("second search indexer")
		test.change(world)
		checked := len(world.verified)
		waits := &enclaveIndexerReseatWait{settings: DefaultEnclaveSettings()}
		if wait := world.look(t, waits); wait <= 0 || slices.Contains(world.readers(t), next) || (checked < len(world.verified)) != test.asked {
			t.Errorf("%s: the next look in %s, readers %v, the indexer asked %t", test.name, wait, world.readers(t), checked < len(world.verified))
		}
	}
}

// A member who withdraws on another device while this one lets the new incarnation in keeps their word.
func TestIndexerReseatEndsWithAWithdrawal(t *testing.T) {
	world := newTestIndexerGrantWorld(t)
	testIndexerSeat(t, world)
	world.restart("second search indexer")
	share := world.grant.Seats.Share
	world.grant.Seats.Share = func(ctx context.Context, statement *protocol.EvsShare) error {
		err := share(ctx, statement)
		world.config.vault.put(world.net.sponsorDevice.sidecarId, []byte(`{"version":1,"compute":{"disclosures":{"enclave:cathedral":2}}}`))
		return err
	}
	if seated, err := world.grant.Reseat(t.Context()); err != nil || seated || len(world.readers(t)) != 0 {
		t.Fatalf("after the withdrawal the mailbox was opened %t, %v, to %v", seated, err, world.readers(t))
	}
}

// The member's devices look one after another, and another incarnation starts the turns again.
func TestIndexerReseatTakesTurns(t *testing.T) {
	settings := DefaultEnclaveSettings()
	waits, now, first := &enclaveIndexerReseatWait{settings: settings}, time.UnixMilli(1_800_000_000_000), NewId()
	if left := waits.left(first, 2, now); left != 2*settings.IndexerReseatTurn {
		t.Errorf("the third device waits %s", left)
	}
	if left := waits.left(first, 2, now.Add(2*settings.IndexerReseatTurn)); left != 0 {
		t.Errorf("the third device still waits %s in its turn", left)
	}
	waits.again(now)
	if left := waits.left(NewId(), 0, now); left != 0 || waits.failed != 0 {
		t.Errorf("another incarnation waits %s for the one before it", left)
	}
}

// Another statement that lands while the indexer is asked does not end the member's review: the check is made again
// whole. One log that moves at every try ends it after the tries it has.
func TestIndexerGrantReviewIsMadeAgainPastAnotherStatement(t *testing.T) {
	for _, moves := range []int{1, 3} {
		world := newTestIndexerGrantWorld(t)
		world.grant.Tries = DefaultEnclaveSettings().IndexerReviewTryCount
		verify, left := world.grant.Verify, moves
		world.grant.Verify = func(ctx context.Context, enclaveId Id, sidecarId Id) (EnclaveIndexerConsent, error) {
			if 0 < left {
				left -= 1
				world.net.admitMemberDevice(string(rune('a' + left)))
			}
			return verify(ctx, enclaveId, sidecarId)
		}
		review, err := world.grant.Review(t.Context())
		if moves == 1 && (err != nil || review == nil || len(world.verified) != 2) {
			t.Errorf("one statement meanwhile: %+v, %v after %d checks", review, err, len(world.verified))
		}
		if moves == 3 && (!errors.Is(err, ErrEnclaveSettingsConflict) || len(world.verified) != 3) {
			t.Errorf("a statement at each try: %v after %d checks", err, len(world.verified))
		}
	}
}

//go:build !ios_extension && !sidecar_http && !js && !sidecar_page

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// PROG-3. The vault's other writers move an index file under every plan one write makes. Nothing of the claim was sent or
// refused, so a session is still claimed, a claim that is due is still renewed, and one that comes to no write in its
// time is asked again within its term. It ended the start, and the run whose renewal it met.
func TestSessionClaimOutlastsTheVaultsOtherWriters(t *testing.T) {
	runId := NewId()
	writer, claims, _ := testSessionClaimPair(t, runId)
	clock, settings := claims.clock.(*harnessTestClock), claims.settings
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	// how many more plans are overtaken, and how many were
	var left, overtaken atomic.Int64
	writer.test.client.SetWritePlanHook(func(context.Context, *EvsWritePlan) error {
		if left.Add(-1) < 0 {
			return nil
		}
		overtaken.Add(1)
		return errEvsIndexMoved
	})
	t.Cleanup(func() { writer.test.client.SetWritePlanHook(nil) })
	// more than one write plans
	many := int64(2*writer.test.client.settings.PushRebuildCount + 3)

	left.Store(many)
	lease, err := claims.acquire(ctx, runId)
	if err != nil {
		t.Fatalf("a claim whose first %d plans were overtaken: %v", overtaken.Load(), err)
	}
	defer lease.release()
	awaitSessionExpiryTimer(t, ctx, clock, clock.Now().Add(settings.SessionClaimRenewAfter))
	version := lease.version

	left.Store(many)
	clock.Advance(settings.SessionClaimRenewAfter)
	version = awaitSessionClaimRenewal(t, ctx, lease, version)
	if count := overtaken.Load(); count != 2*many {
		t.Fatalf("%d plans were overtaken, not %d", count, 2*many)
	}

	// every plan of one renewal, until its time is over
	awaitSessionExpiryTimer(t, ctx, clock, clock.Now().Add(settings.SessionClaimRenewAfter))
	left.Store(1 << 60)
	clock.Advance(settings.SessionClaimRenewAfter)
	awaitTestState(t, "the renewal's plans are overtaken", func() bool { return 3*many < overtaken.Load() })
	clock.Advance(settings.SessionClaimTimeout)
	awaitSessionExpiryTimer(t, ctx, clock, clock.Now().Add(settings.SessionClaimTimeout))
	if !lease.live() || lease.ctx.Err() != nil {
		t.Fatal("a renewal that came to no write ended the lease within its term")
	}
	left.Store(0)
	clock.Advance(settings.SessionClaimTimeout)
	awaitSessionClaimRenewal(t, ctx, lease, version)

	// another writer's claim of the same session is an answer, however often the plans before it were overtaken
	left.Store(many)
	var held *SessionClaimHeldError
	if _, err := claims.acquire(ctx, runId); !errors.As(err, &held) {
		t.Fatalf("a session that is held was claimed again: %v", err)
	}
}

// PROG-3. The vault's other writers overtake one read that a session's start makes, whichever it is: that of the claim or
// one that plans its write. The start asks again within its time. It ended.
func TestSessionClaimStartsThroughAnOvertakenRead(t *testing.T) {
	for skipped := 0; ; skipped += 1 {
		runId := NewId()
		writer, claims, others := testSessionClaimPair(t, runId)
		hold := &evsTestHold{handler: writer.server}
		client, world := writer.test.client, writer.world
		client.http.transport = wrapSidecarApiTransport(&evsTestTransport{handler: hold})
		client.settings.ReadStaleRetryCount = 0
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		other, err := others.open()
		if err != nil {
			t.Fatal(err)
		}
		writer.server.know("notes.txt")

		reads := 0
		read := hold.arm(func(request *http.Request) bool {
			if !evsTestIsRead(request) {
				return false
			}
			reads += 1
			return skipped < reads
		}, false)
		defer read.let()
		started := make(chan error, 1)
		go func() {
			lease, err := claims.acquire(ctx, runId)
			started <- err
			if err == nil {
				lease.release()
			}
		}()
		select {
		case <-read.held:
		case err := <-started:
			if err != nil {
				t.Fatal("a start nobody overtook failed", err)
			}
			if skipped < 2 {
				t.Fatalf("a start makes %d reads, not one of the claim and one that plans its write", skipped)
			}
			return
		}
		// another device writes, and this one learns of that head before the read's answer reaches it
		if _, err := other.repo.Write(ctx, &EvsWriteArgs{Path: "notes.txt", Content: strings.NewReader("hours"), Size: 5}); err != nil {
			t.Fatal(err)
		}
		version, chain := world.head()
		if err := client.pins.Raise(&EvsPin{RepoId: world.repoId, RefId: world.refId, Version: version, Chain: chain}); err != nil {
			t.Fatal(err)
		}
		read.let()
		if err := <-started; err != nil {
			t.Fatalf("others overtook read %d of a start: %v", skipped+1, err)
		}
	}
}

// PROG-3, QD-2094. A device that holds the store and answers is not away. Where the vault's other writers overtake each
// plan of a claim's renewals until their time is over, the lease asks again within its term and ends with it, before
// another device can take the session. It went on without a term, as under an absent holder.
func TestSessionClaimOvertakenAtAHolderKeepsItsTerm(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	runId := NewId()
	claims, second := testSessionClaimPairOn(t, writer.evsTestWriter, runId)
	clock, settings := claims.clock.(*harnessTestClock), claims.settings
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	// While others write, a renewal's first write is overtaken at each plan, and its time ends as the second is planned.
	var others atomic.Bool
	var plans atomic.Int64
	planned := make(chan struct{})
	writer.test.client.SetWritePlanHook(func(renewal context.Context, plan *EvsWritePlan) error {
		if !others.Load() {
			return nil
		}
		if plans.Add(1)%int64(writer.test.client.settings.PushRebuildCount+2) == 0 {
			select {
			case planned <- struct{}{}:
			case <-ctx.Done():
			}
			<-renewal.Done()
		}
		return errEvsIndexMoved
	})
	defer writer.test.client.SetWritePlanHook(nil)

	lease, err := claims.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.release()
	if _, err := second.acquire(ctx, runId); !errors.Is(err, ErrSessionClaimHeld) {
		t.Fatal("the session was taken at once", err)
	}
	others.Store(true)
	defer others.Store(false)
	begun := clock.Now()
	ends := begun.Add(settings.SessionClaimDuration)
	awaitSessionExpiryTimer(t, ctx, clock, begun.Add(settings.SessionClaimRenewAfter))
	for renewal := begun.Add(settings.SessionClaimRenewAfter); renewal.Before(ends); renewal = renewal.Add(2 * settings.SessionClaimTimeout) {
		clock.Advance(renewal.Sub(clock.Now()))
		select {
		case <-planned:
		case <-ctx.Done():
			t.Fatal("the claim was not written again")
		}
		clock.Advance(settings.SessionClaimTimeout)
		awaitSessionExpiryTimer(t, ctx, clock, clock.Now().Add(settings.SessionClaimTimeout))
		if !lease.live() || lease.ctx.Err() != nil {
			t.Fatal("a renewal that came to no write ended the lease within its term")
		}
	}
	clock.Advance(ends.Sub(clock.Now()))
	select {
	case <-lease.done:
	case <-ctx.Done():
		t.Fatal("a lease nothing renewed outlived its term at a holder that answers")
	}
	if lease.live() {
		t.Fatal("a lease nothing renewed still speaks for the session")
	}
	others.Store(false)
	second.clock.(*harnessTestClock).Advance(second.settings.SessionClaimDuration)
	successor, err := second.acquire(ctx, runId)
	if err != nil {
		t.Fatal("the session's next device was refused after the term", err)
	}
	successor.release()
}

// Another device writes to the vault, which the writer's device does not learn of.
func testSessionClaimOthersWrite(t *testing.T, ctx context.Context, writer *evsTestWriter, others *harnessSessionClaims) {
	t.Helper()
	other, err := others.open()
	if err != nil {
		t.Fatal(err)
	}
	writer.server.know("notes.txt")
	if _, err := other.repo.Write(ctx, &EvsWriteArgs{Path: "notes.txt", Content: strings.NewReader("hours"), Size: 5}); err != nil {
		t.Fatal(err)
	}
}

// Another device writes to the vault, and the writer's device learns of that head before the answer to the read it has
// under way. The answer's own head must be one the device never held (testSessionClaimOthersWrite before the read): one
// it held is placed, and the read stands.
func testSessionClaimOvertakeRead(t *testing.T, ctx context.Context, writer *evsTestWriter, others *harnessSessionClaims) {
	t.Helper()
	testSessionClaimOthersWrite(t, ctx, writer, others)
	world := writer.world
	version, chain := world.head()
	if err := writer.test.client.pins.Raise(&EvsPin{RepoId: world.repoId, RefId: world.refId, Version: version, Chain: chain}); err != nil {
		t.Fatal(err)
	}
}

// Waits until the store has the request that held takes.
func awaitSessionClaimHeld(t *testing.T, ctx context.Context, held *evsTestHeld) {
	t.Helper()
	select {
	case <-held.held:
	case <-ctx.Done():
		t.Fatal("the store was not asked")
	}
}

// PROG-3, QD-2094. A claim whose device is gone lapses for one that waits for the session, though the vault's other
// writers overtake a read of it: the store answered, so its holder could have renewed it. The wait began anew, and the
// start that read again was refused for a full term more.
func TestSessionClaimLapsesThroughAnOvertakenRead(t *testing.T) {
	runId := NewId()
	writer, claims, others := testSessionClaimPair(t, runId)
	hold := &evsTestHold{handler: writer.server}
	client := writer.test.client
	client.http.transport = wrapSidecarApiTransport(&evsTestTransport{handler: hold})
	client.settings.ReadStaleRetryCount = 0
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	gone, err := others.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	defer gone.release()
	gone.cancel()
	<-gone.done
	if _, err := claims.acquire(ctx, runId); !errors.Is(err, ErrSessionClaimHeld) {
		t.Fatal("the session was taken at once", err)
	}
	claims.clock.(*harnessTestClock).Advance(claims.settings.SessionClaimDuration)

	testSessionClaimOthersWrite(t, ctx, writer, others)
	read := hold.arm(evsTestIsRead, false)
	defer read.let()
	observed := make(chan error, 1)
	go func() {
		_, err := claims.holder(ctx, runId)
		observed <- err
	}()
	awaitSessionClaimHeld(t, ctx, read)
	testSessionClaimOvertakeRead(t, ctx, writer, others)
	read.let()
	if err := <-observed; !errors.Is(err, errSessionClaimOvertaken) {
		t.Fatal("nobody overtook the read", err)
	}
	successor, err := claims.acquire(ctx, runId)
	if err != nil {
		t.Fatal("a claim that lapsed still holds the session after a read that others overtook", err)
	}
	successor.release()
}

// PROG-3, QD-2094. A start at another device's store can run out of time as it reads the claim again. That device had
// answered the read before, which others overtook, so nobody is told that it is away.
func TestSessionClaimStartOvertakenAtAHolderIsNotAway(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	hold := &evsTestHold{handler: writer.server}
	writer.holder.next = &evsTestTransport{handler: hold}
	writer.test.client.settings.ReadStaleRetryCount = 0
	runId := NewId()
	claims, others := testSessionClaimPairOn(t, writer.evsTestWriter, runId)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	lease, err := others.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.release()
	if holder, err := claims.holder(ctx, runId); err != nil || holder != lease.claim.Holder {
		t.Fatalf("the session is held by %s, not %s: %v", holder, lease.claim.Holder, err)
	}

	testSessionClaimOthersWrite(t, ctx, writer.evsTestWriter, others)
	overtaken := hold.arm(evsTestIsRead, false)
	defer overtaken.let()
	started := make(chan error, 1)
	go func() {
		_, err := claims.acquire(ctx, runId)
		started <- err
	}()
	awaitSessionClaimHeld(t, ctx, overtaken)
	testSessionClaimOvertakeRead(t, ctx, writer.evsTestWriter, others)
	late := hold.arm(evsTestIsRead, false)
	defer late.let()
	overtaken.let()
	awaitSessionClaimHeld(t, ctx, late)
	claims.clock.(*harnessTestClock).Advance(claims.settings.SessionClaimTimeout)
	late.let()
	if err := <-started; errors.Is(err, errSessionClaimStoreAway) || !errors.Is(err, errSessionClaimOvertaken) {
		t.Fatalf("a start whose read others overtook at a holder that answers: %v", err)
	}
}

// PROG-3, QD-2094. A run sat out its store's holder, past its claim's term. The holder answers again, but the vault's
// other writers overtake each renewal, while another device can see the claim lapse from then on. So the run has one
// more term to renew it in. It went on without one.
func TestSessionClaimOvertakenAsItsHolderReturnsHasATerm(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	runId := NewId()
	claims, _ := testSessionClaimPairOn(t, writer.evsTestWriter, runId)
	clock, settings := claims.clock.(*harnessTestClock), claims.settings
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	// While others write, a renewal's first write is overtaken at each plan, and its time ends as the second is planned.
	var others atomic.Bool
	var plans atomic.Int64
	planned := make(chan struct{})
	writer.test.client.SetWritePlanHook(func(renewal context.Context, plan *EvsWritePlan) error {
		if !others.Load() {
			return nil
		}
		if plans.Add(1)%int64(writer.test.client.settings.PushRebuildCount+2) == 0 {
			select {
			case planned <- struct{}{}:
			case <-renewal.Done():
			}
			<-renewal.Done()
		}
		return errEvsIndexMoved
	})
	defer writer.test.client.SetWritePlanHook(nil)
	lease, err := claims.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.release()
	writer.holder.goAway()
	testSessionClaimHolderAway(t, ctx, lease, 4)

	others.Store(true)
	defer others.Store(false)
	writer.holder.comeBack()
	returned := clock.Now().Add(settings.SessionClaimRenewAfter)
	ends := returned.Add(settings.SessionClaimDuration)
	for renewal := returned; renewal.Before(ends); renewal = renewal.Add(2 * settings.SessionClaimTimeout) {
		awaitSessionExpiryTimer(t, ctx, clock, renewal)
		if !lease.live() || lease.ctx.Err() != nil {
			t.Fatal("a renewal that came to no write ended the lease within its term")
		}
		clock.Advance(renewal.Sub(clock.Now()))
		select {
		case <-planned:
		case <-ctx.Done():
			t.Fatal("the claim was not written again")
		}
		clock.Advance(settings.SessionClaimTimeout)
	}
	clock.Advance(ends.Sub(clock.Now()))
	select {
	case <-lease.done:
	case <-ctx.Done():
		t.Fatal("a lease nothing renewed outlived a term at a holder that answers")
	}
	if lease.live() {
		t.Fatal("a lease nothing renewed still speaks for the session")
	}
}

// PROG-3, QD-2227. An enclave run's companion is written beside its claim, among the same writers. The first writes that
// they overtook refused the run's start. The companion's own path is still held to the version its writer read.
func TestSessionClaimCompanionOutlastsTheVaultsOtherWriters(t *testing.T) {
	runId := NewId()
	writer, claims, _ := testSessionClaimPair(t, runId)
	writer.server.know(sessionEnclaveDirectory + "/" + runId.String())
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var left atomic.Int64
	writer.test.client.SetWritePlanHook(func(context.Context, *EvsWritePlan) error {
		if left.Add(-1) < 0 {
			return nil
		}
		return errEvsIndexMoved
	})
	defer writer.test.client.SetWritePlanHook(nil)
	lease, err := claims.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.release()
	vault := lease.vault
	held := &sessionEnclaveRun{
		Format: 1, Network: testNetworkId, Vault: vault.repo.RepoId(), Member: NewId(), Enclave: NewId(), Incarnation: 1,
		Holder: vault.device, Run: runId, Claim: sessionEnclaveClaim(lease.claim), Agent: NewId(), Card: NewId(), Name: "builder",
		Started: claims.clock.Now(), Model: "test-model", Depth: 1,
	}
	limit := claims.settings.SessionEnclaveRunByteCount
	// more than one write plans
	many := int64(2*writer.test.client.settings.PushRebuildCount + 3)

	left.Store(many)
	version, err := vault.putEnclaveRun(ctx, held, 0, limit)
	if err != nil || 0 < left.Load() {
		t.Fatalf("a companion whose first plans were overtaken, %d of them still to come: %v", left.Load(), err)
	}
	if read, current, err := vault.enclaveRun(ctx, runId, limit); err != nil || read == nil || read.Agent != held.Agent || current != version {
		t.Fatalf("the companion stands as %+v at version %d, not %d: %v", read, current, version, err)
	}
	left.Store(many)
	if _, err := vault.putEnclaveRun(ctx, held, 0, limit); !errors.Is(err, ErrSessionClaimUnavailable) {
		t.Fatalf("a companion was written over one its writer had not read: %v", err)
	}
	if _, current, err := vault.enclaveRun(ctx, runId, limit); err != nil || current != version {
		t.Fatalf("the companion moved from version %d to %d: %v", version, current, err)
	}
}

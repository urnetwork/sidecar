//go:build !ios_extension && !sidecar_http && !js

// A service's view of the newest verified policy (attest_policy_follow.go, DESIGN-COMPUTE §5.4, QD-1882): confirmed by
// a current ticket before it is answered, only forward, silent while its service is closed, and ended by not_after.

package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Policies and tickets in memory, as a serving path holds them, with every question asked of it.
type testFollowSource struct {
	policies map[uint64][2][]byte
	tickets  map[string][]byte
	asked    []string
	failing  error
}

func newTestFollowSource() *testFollowSource {
	return &testFollowSource{policies: map[uint64][2][]byte{}, tickets: map[string][]byte{}}
}

// See ComputePolicySource.
func (self *testFollowSource) Policy(_ context.Context, version uint64) ([]byte, []byte, error) {
	self.asked = append(self.asked, ComputePolicyFileName(version))
	if self.failing != nil {
		return nil, nil, self.failing
	}
	files, ok := self.policies[version]
	if !ok {
		return nil, nil, ErrComputePolicySourceAbsent
	}
	return files[0], files[1], nil
}

// See ComputePolicySource.
func (self *testFollowSource) Ticket(_ context.Context, day time.Time) ([]byte, error) {
	name := ComputePolicyTicketFileName(day)
	self.asked = append(self.asked, name)
	if self.failing != nil {
		return nil, self.failing
	}
	file, ok := self.tickets[name]
	if !ok {
		return nil, ErrComputePolicySourceAbsent
	}
	return file, nil
}

// Publishes the world's policy at version.
func (self *testFollowSource) publish(t *testing.T, world *testAttestGateWorld, version int) {
	t.Helper()
	document, signature := world.policy(t, version)
	self.policies[uint64(version)] = [2][]byte{document, signature}
}

// Releases the batch's ticket of day.
func (self *testFollowSource) release(t *testing.T, batch []*testAttestTicket, day time.Time) {
	t.Helper()
	self.tickets[ComputePolicyTicketFileName(day)] = testAttestTicketAt(t, batch, day).file
}

// A follower of source under the world's keys and clock.
func newTestFollower(t *testing.T, world *testAttestGateWorld, source ComputePolicySource, open func(context.Context) bool) *ComputePolicyFollower {
	t.Helper()
	follower, err := newComputePolicyFollower(&ComputePolicyFollowerArgs{
		Sources: []ComputePolicySource{source}, Open: open, Clock: world.clock,
	}, func(args *ComputePolicyStoreArgs) {
		args.Verifier, args.releaseGiven = world.verifier, true
	})
	if err != nil {
		t.Fatal(err)
	}
	return follower
}

// The version follower answers, or 0 with the error it must refuse with.
func wantFollowed(t *testing.T, phase string, follower *ComputePolicyFollower, version uint64, refusal error) {
	t.Helper()
	policy, err := follower.Current()
	if refusal != nil {
		if policy != nil || follower.Policy() != nil || !errors.Is(err, refusal) {
			t.Fatalf("%s: %v, %v, want %v", phase, policy, err, refusal)
		}
		return
	}
	if err != nil || policy.Version != version || follower.Policy() != policy {
		t.Fatalf("%s: %v, %v, want version %d", phase, policy, err, version)
	}
}

// A service that starts answers nothing until a current ticket confirms the version it holds.
func TestComputePolicyFollowerWaitsForACurrentTicket(t *testing.T) {
	world, source, today := newTestAttestGateWorld(t, false), newTestFollowSource(), time.Date(2026, time.December, 3, 0, 0, 0, 0, time.UTC)
	world.clock.Set(today.Add(time.Hour))
	follower := newTestFollower(t, world, source, nil)
	wantFollowed(t, "before a pass", follower, 0, ErrComputePolicyUnconfirmed)

	// a policy that verifies is not enough: it may be one a newer policy revoked
	for version := 1; version <= 3; version += 1 {
		source.publish(t, world, version)
	}
	if err := follower.Pass(context.Background()); !errors.Is(err, ErrComputePolicyUnconfirmed) {
		t.Fatalf("a pass with no ticket: %v", err)
	}
	wantFollowed(t, "with no ticket", follower, 0, ErrComputePolicyUnconfirmed)

	source.release(t, world.batch(t, testAttestSitting, 3, false), today)
	if err := follower.Pass(context.Background()); err != nil {
		t.Fatal(err)
	}
	wantFollowed(t, "confirmed", follower, 3, nil)
}

// A ticket past its window confirms nothing for a service that starts after it.
func TestComputePolicyFollowerRefusesALapsedTicketAtStart(t *testing.T) {
	world, source, day := newTestAttestGateWorld(t, false), newTestFollowSource(), time.Date(2026, time.December, 3, 0, 0, 0, 0, time.UTC)
	for version := 1; version <= 3; version += 1 {
		source.publish(t, world, version)
	}
	ticket := testAttestTicketAt(t, world.batch(t, testAttestSitting, 3, false), day)
	// a host that answers every day with one old ticket
	for back := range 4 {
		source.tickets[ComputePolicyTicketFileName(day.AddDate(0, 0, 3-back))] = ticket.file
	}
	world.clock.Set(ticket.ticket.NotAfter)
	follower := newTestFollower(t, world, source, nil)
	if err := follower.Pass(context.Background()); !errors.Is(err, ErrComputePolicyTicketLapsed) {
		t.Fatalf("a pass over a lapsed ticket: %v", err)
	}
	wantFollowed(t, "a lapsed ticket", follower, 0, ErrComputePolicyUnconfirmed)
}

// A named newer version closes the older one, and a pass that only fails to fetch does not.
func TestComputePolicyFollowerOnlyMovesForward(t *testing.T) {
	world, source, today := newTestAttestGateWorld(t, false), newTestFollowSource(), time.Date(2026, time.December, 3, 0, 0, 0, 0, time.UTC)
	world.clock.Set(today.Add(time.Hour))
	source.publish(t, world, 3)
	source.release(t, world.batch(t, testAttestSitting, 3, false), today)
	follower := newTestFollower(t, world, source, nil)
	if err := follower.Pass(context.Background()); err != nil {
		t.Fatal(err)
	}
	source.failing = errors.New("the serving path is away")
	if err := follower.Pass(context.Background()); !errors.Is(err, source.failing) || errors.Is(err, ErrComputePolicyUnconfirmed) {
		t.Fatalf("a pass that could not fetch: %v", err)
	}
	wantFollowed(t, "the serving path away", follower, 3, nil)

	source.failing = nil
	revokedAt := today.Add(15 * time.Hour)
	source.tickets[ComputePolicyTicketFileName(today)] = world.batch(t, revokedAt, 4, true)[0].file
	world.clock.Set(revokedAt.Add(time.Minute))
	if err := follower.Pass(context.Background()); !errors.Is(err, ErrComputePolicyUnconfirmed) {
		t.Fatalf("a pass that names a withheld version: %v", err)
	}
	wantFollowed(t, "version 4 named and withheld", follower, 0, ErrComputePolicyUnconfirmed)

	source.publish(t, world, 4)
	if err := follower.Pass(context.Background()); err != nil {
		t.Fatal(err)
	}
	wantFollowed(t, "version 4 held", follower, 4, nil)
}

// A lapse of tickets after the confirmation leaves the policy, and its own not_after ends it.
func TestComputePolicyFollowerEndsAtNotAfter(t *testing.T) {
	world, source, today := newTestAttestGateWorld(t, false), newTestFollowSource(), time.Date(2026, time.December, 3, 0, 0, 0, 0, time.UTC)
	world.clock.Set(today.Add(time.Hour))
	source.publish(t, world, 3)
	ticket := testAttestTicketAt(t, world.batch(t, testAttestSitting, 3, false), today)
	source.tickets[ComputePolicyTicketFileName(today)] = ticket.file
	follower := newTestFollower(t, world, source, nil)
	if err := follower.Pass(context.Background()); err != nil {
		t.Fatal(err)
	}
	notAfter := follower.Policy().NotAfter()
	world.clock.Set(ticket.ticket.NotAfter.Add(time.Hour))
	if err := follower.Pass(context.Background()); err != nil {
		t.Fatal(err)
	}
	wantFollowed(t, "tickets lapsed", follower, 3, nil)
	world.clock.Set(notAfter)
	wantFollowed(t, "past not_after", follower, 0, ErrComputePolicyNotCurrent)
}

// A closed service fetches nothing and answers nothing, and must confirm the policy again once it opens.
func TestComputePolicyFollowerIsSilentWhileClosed(t *testing.T) {
	world, source, today := newTestAttestGateWorld(t, false), newTestFollowSource(), time.Date(2026, time.December, 3, 0, 0, 0, 0, time.UTC)
	world.clock.Set(today.Add(time.Hour))
	source.publish(t, world, 3)
	source.release(t, world.batch(t, testAttestSitting, 3, false), today)
	open := false
	follower := newTestFollower(t, world, source, func(context.Context) bool { return open })
	if err := follower.Pass(context.Background()); !errors.Is(err, ErrComputePolicyUnconfirmed) || len(source.asked) != 0 {
		t.Fatalf("a closed pass: %v, asked %v", err, source.asked)
	}
	open = true
	if err := follower.Pass(context.Background()); err != nil {
		t.Fatal(err)
	}
	wantFollowed(t, "open", follower, 3, nil)
	open = false
	askedCount := len(source.asked)
	if err := follower.Pass(context.Background()); !errors.Is(err, ErrComputePolicyUnconfirmed) || len(source.asked) != askedCount {
		t.Fatalf("closed again: %v, asked %v", err, source.asked[askedCount:])
	}
	wantFollowed(t, "closed again", follower, 0, ErrComputePolicyUnconfirmed)
}

// A clock whose waits a test reads and ends one at a time.
type testFollowClock struct {
	*testAttestClock
	waits chan time.Duration
	ticks chan time.Time
}

// See Clock.
func (self *testFollowClock) After(timeout time.Duration) <-chan time.Time {
	self.waits <- timeout
	return self.ticks
}

// The schedule asks each FetchMinInterval until the policy is confirmed, then each FetchInterval, until ctx ends.
func TestComputePolicyFollowerRunKeepsItsSchedule(t *testing.T) {
	world, source, today := newTestAttestGateWorld(t, false), newTestFollowSource(), time.Date(2026, time.December, 3, 0, 0, 0, 0, time.UTC)
	world.clock.Set(today.Add(time.Hour))
	source.publish(t, world, 3)
	source.release(t, world.batch(t, testAttestSitting, 3, false), today)
	clock := &testFollowClock{testAttestClock: world.clock, waits: make(chan time.Duration), ticks: make(chan time.Time)}
	settings, passCount := DefaultAttestSettings(), 0
	follower, err := newComputePolicyFollower(&ComputePolicyFollowerArgs{Settings: settings, Sources: []ComputePolicySource{source}, Clock: clock,
		// closed for the first two passes
		Open: func(context.Context) bool {
			passCount += 1
			return 2 < passCount
		}}, func(args *ComputePolicyStoreArgs) {
		args.Verifier, args.releaseGiven = world.verifier, true
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		follower.Run(ctx)
	}()
	for pass, want := range []time.Duration{settings.FetchMinInterval, settings.FetchMinInterval, settings.FetchInterval, settings.FetchInterval} {
		if 0 < pass {
			clock.ticks <- time.Time{}
		}
		if wait := <-clock.waits; wait != want {
			t.Fatalf("pass %d waits %v, want %v", pass+1, wait, want)
		}
	}
	wantFollowed(t, "followed", follower, 3, nil)
	cancel()
	<-done
}

//go:build !ios_extension

package sidecar

// Which of a phone's leases stand while its app is closed (evs_subscribe.go's wakes row; sidecar_wake_leases.go).

import (
	"context"
	"slices"
	"testing"
	"time"
)

// A phone's reader of world on store.
func newEvsPhoneSubscribeTest(t *testing.T, world *evsTestWorld, leases *evsTestLeases, store SidecarStore) *evsTestClient {
	t.Helper()
	test := newEvsSubscribeTest(t, world, leases, store)
	test.client.settings.SubscribeWakesOnly = true
	test.client.settings.SubscribeCloseTimeout = 30 * time.Second
	return test
}

// The field of a lease of path on main, "" for the whole ref.
func (self *evsTestWorld) leaseField(path string) string {
	prefix := EvsTokenPath{}
	if path != "" {
		prefix = self.tokens(path)
	}
	return evsTestLeaseField(self.refId.Bytes(), 1, prefix.Bytes())
}

func subscribeEvsTest(t *testing.T, test *evsTestClient, world *evsTestWorld, args *EvsSubscribeArgs) *EvsSubscription {
	t.Helper()
	args.RefName = EvsMainRefName
	subscription, err := test.client.Repo(world.repoId).Subscribe(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	return subscription
}

// A vault leased whole pushes at each model call, so a closed app that left that lease would be woken by its own agents
// (owner decision 573). Close deletes it, and leaves the approvals' notices leased.
func TestAClosedPhoneIsWokenByNothingButWhatItAskedFor(t *testing.T) {
	world := newEvsTestWorld(t)
	leases := newEvsTestLeases(world)
	world.push(&evsTestChange{path: "a/1", content: []byte("a")})
	test := newEvsPhoneSubscribeTest(t, world, leases, newEvsTestStore(t))
	subscribeEvsTest(t, test, world, &EvsSubscribeArgs{})
	subscribeEvsTest(t, test, world, &EvsSubscribeArgs{Paths: []string{"docs"}})
	subscribeEvsTest(t, test, world, &EvsSubscribeArgs{Paths: []string{"a"}, Wakes: true})
	if got := leases.fields(); len(got) != 3 {
		t.Fatalf("an open app holds the leases %q", got)
	}
	test.client.Close()
	if got, want := leases.fields(), []string{world.leaseField("a")}; !slices.Equal(got, want) {
		t.Fatalf("a closed app is woken by the leases %q, want %q", got, want)
	}
}

// A desktop's daemon keeps its subscriptions over a restart, as before.
func TestADaemonKeepsItsLeasesOverARestart(t *testing.T) {
	world := newEvsTestWorld(t)
	leases := newEvsTestLeases(world)
	world.push(&evsTestChange{path: "a/1", content: []byte("a")})
	test := newEvsSubscribeTest(t, world, leases, newEvsTestStore(t))
	subscribeEvsTest(t, test, world, &EvsSubscribeArgs{})
	test.client.Close()
	if got, want := leases.fields(), []string{world.leaseField("")}; !slices.Equal(got, want) {
		t.Fatalf("leases %q after a daemon's close, want %q", got, want)
	}
}

// Android and iOS end an app without telling it. The next start, a wake's among them, deletes what that one left.
func TestAPhonesNextStartEndsWhatAKilledAppLeft(t *testing.T) {
	world := newEvsTestWorld(t)
	leases := newEvsTestLeases(world)
	store := newEvsTestStore(t)
	world.push(&evsTestChange{path: "a/1", content: []byte("a")})
	killed := newEvsPhoneSubscribeTest(t, world, leases, store)
	subscribeEvsTest(t, killed, world, &EvsSubscribeArgs{})
	subscribeEvsTest(t, killed, world, &EvsSubscribeArgs{Paths: []string{"a"}, Wakes: true})

	next := newEvsPhoneSubscribeTest(t, world, leases, store)
	next.client.subscriber.runDue(t.Context())
	if got, want := leases.fields(), []string{world.leaseField("a")}; !slices.Equal(got, want) {
		t.Fatalf("leases %q after the next start, want %q", got, want)
	}
	if count := len(next.client.subscriber.subscriptions); count != 1 {
		t.Errorf("%d subscriptions stand", count)
	}
}

// Each start goes on with the one subscription, and renews its lease only once it is a day old: seven days after the
// last renewal evs lets it go, and nothing would wake the phone.
func TestAPhoneGoesOnWithTheLeaseThatWakesIt(t *testing.T) {
	world := newEvsTestWorld(t)
	leases := newEvsTestLeases(world)
	store := newEvsTestStore(t)
	world.push(&evsTestChange{path: "a/1", content: []byte("a")})
	test := newEvsPhoneSubscribeTest(t, world, leases, store)
	subscribeEvsTest(t, test, world, &EvsSubscribeArgs{Paths: []string{"a"}, Wakes: true})
	test.client.Close()
	posts := leases.postCount()

	age := time.Duration(0)
	reopen := func(after time.Duration) *evsTestClient {
		t.Helper()
		age += after
		next := newEvsPhoneSubscribeTest(t, world, leases, store)
		next.clock.advance(age)
		subscribeEvsTest(t, next, world, &EvsSubscribeArgs{Paths: []string{"a"}, Wakes: true})
		if count := len(next.client.subscriber.subscriptions); count != 1 {
			t.Fatalf("%d subscriptions after a start", count)
		}
		return next
	}
	reopen(time.Hour).client.Close()
	if got := leases.postCount(); got != posts {
		t.Fatalf("a lease of an hour was renewed: %d posts, before %d", got, posts)
	}
	day := reopen(test.client.settings.SubscribeRenewAge)
	defer day.client.Close()
	if got := leases.postCount(); got != posts+1 {
		t.Fatalf("a lease of a day was renewed %d times", got-posts)
	}
	if got, want := leases.fields(), []string{world.leaseField("a")}; !slices.Equal(got, want) {
		t.Fatalf("leases %q, want %q", got, want)
	}
}

// The approvals' part names what an earlier process left to wake the app, and drops what this release doesn't want: an
// older one's lease of the whole vault.
func TestTheApprovalsLeaserNamesAndDropsWhatWasLeft(t *testing.T) {
	world := newEvsTestWorld(t)
	leases := newEvsTestLeases(world)
	store := newEvsTestStore(t)
	world.push(&evsTestChange{path: "a/1", content: []byte("a")})
	before := newEvsPhoneSubscribeTest(t, world, leases, store)
	if _, err := before.client.Repo(world.repoId).Subscribe(t.Context(), &EvsSubscribeArgs{Wakes: true}); err != nil {
		t.Fatal(err)
	}
	subscribeEvsTest(t, before, world, &EvsSubscribeArgs{Paths: []string{"a"}, Wakes: true})
	before.client.Close()

	test := newEvsPhoneSubscribeTest(t, world, leases, store)
	leaser := newApprovalPhoneEvsLeaser(context.Background(), test.client)
	whole, notices := ApprovalPhoneLease{RepoId: world.repoId, EveryRef: true}, approvalPhoneNoticeLease(world.repoId)
	release, err := leaser.Lease(notices, func(ApprovalPhoneLease) {})
	if err != nil {
		t.Fatal(err)
	}
	standing, err := leaser.Standing(world.repoId)
	if err != nil || !slices.Equal(standing, []ApprovalPhoneLease{whole}) {
		t.Fatalf("standing %+v, %v", standing, err)
	}
	if err := leaser.Drop(whole); err != nil {
		t.Fatal(err)
	}
	test.client.subscriber.runDue(t.Context())
	if got, want := leases.fields(), []string{world.leaseField("a")}; !slices.Equal(got, want) {
		t.Fatalf("leases %q, want %q", got, want)
	}
	// a device that may approve nothing any more lets its own go too
	release()
	test.client.subscriber.runDue(t.Context())
	if got := leases.fields(); len(got) != 0 {
		t.Fatalf("leases %q after the release", got)
	}
}

package sidecar

// A phone's lease of its vault's approvals (record_approval_follow.go).

import (
	"slices"
	"testing"
	"time"
)

// An app's lease of its vault's a/ is a subscription of its evs client: it hears a notice's commit and no other, it
// outlives the app at evs, and the next process takes it over, dropping a lease an older release left on the whole vault.
func TestPhoneApprovalLeasesOutliveTheApp(t *testing.T) {
	world := newEvsTestWorld(t)
	leases := newEvsTestLeases(world)
	store := newEvsTestStore(t)
	world.push(&evsTestChange{path: "a/first", content: []byte("a notice")})
	notices := approvalPhoneNoticeLease(world.repoId)
	whole := ApprovalPhoneLease{RepoId: world.repoId, EveryRef: true}
	field := evsTestLeaseField(world.refId.Bytes(), 1, world.tokens("a").Bytes())

	// the rounds a lease starts wait on their timers, and the test runs its own once they ended
	open := func() *evsTestClient {
		app := newEvsSubscribeTest(t, world, leases, store)
		app.client.clock = &evsSubscribeLoopClock{evsTestClock: app.clock, armed: make(chan time.Duration, 1), fire: make(chan time.Time)}
		return app
	}
	older := open()
	if _, err := older.client.Repo(world.repoId).Subscribe(t.Context(), &EvsSubscribeArgs{}); err != nil {
		t.Fatal(err)
	}
	leaser := &approvalPhoneSubscriptions{ctx: t.Context(), evs: older.client}
	hinted := 0
	if _, err := leaser.Lease(notices, func(lease ApprovalPhoneLease) {
		if lease != notices {
			t.Errorf("a hint names the lease %+v", lease)
		}
		hinted += 1
	}); err != nil {
		t.Fatal(err)
	}
	older.client.Close()
	older.client.subscriber.runDue(t.Context())
	hinted = 0
	for index, path := range []string{"s/session", "a/second"} {
		older.clock.advance(time.Second)
		world.push(&evsTestChange{path: path, content: []byte(path)})
		world.hint(older, uint64(2+index))
		older.client.subscriber.runDue(t.Context())
		if hinted != index {
			t.Fatalf("%d hints once %s landed", hinted, path)
		}
	}
	if standing, err := leaser.Standing(world.repoId); err != nil || len(standing) != 0 {
		t.Fatalf("a lease this process holds stands as another's: %+v, %v", standing, err)
	}
	if got := leases.fields(); len(got) != 2 || !slices.Contains(got, field) {
		t.Fatalf("the closed app's leases at evs: %q", got)
	}

	next := open()
	leaser = &approvalPhoneSubscriptions{ctx: t.Context(), evs: next.client}
	standing, err := leaser.Standing(world.repoId)
	if err != nil || len(standing) != 2 || !slices.Contains(standing, notices) || !slices.Contains(standing, whole) {
		t.Fatalf("what the closed app left: %+v, %v", standing, err)
	}
	if _, err := leaser.Lease(notices, func(ApprovalPhoneLease) {}); err != nil {
		t.Fatal(err)
	}
	if standing, err := leaser.Standing(world.repoId); err != nil || !slices.Equal(standing, []ApprovalPhoneLease{whole}) {
		t.Fatalf("what is still the closed app's: %+v, %v", standing, err)
	}
	next.client.Close()
	if err := leaser.Drop(whole); err != nil {
		t.Fatal(err)
	}
	next.client.subscriber.runDue(t.Context())
	if got := leases.fields(); !slices.Equal(got, []string{field}) {
		t.Fatalf("the app leases %q at evs, not its notices alone", got)
	}
	if count := len(next.client.subscriber.subscriptions); count != 1 {
		t.Fatalf("the store holds %d subscriptions of one lease", count)
	}
}

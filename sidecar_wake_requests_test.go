//go:build !ios_extension && !sidecar_http && !js

package sidecar

// What wakes a phone for the requests for access (sidecar_wake_leases.go): beside the approvals and the mail, and never in
// their way.

import (
	"slices"
	"strings"
	"testing"
)

// The notices of a team's directory on world, and what a phone's process holds of them over store.
type evsRequestsWorld struct {
	*evsTestWorld
	notices *evsTestWorld
	leases  *evsTestLeases
	store   SidecarStore
}

func newEvsRequestsWorld(t *testing.T) *evsRequestsWorld {
	t.Helper()
	world := &evsRequestsWorld{evsTestWorld: newEvsTestWorld(t), store: newEvsTestStore(t)}
	world.push(&evsTestChange{path: "a/1", content: []byte("a")})
	world.notices = world.otherRef(DirectoryCardsRefName())
	world.leases = newEvsTestLeases(world.evsTestWorld)
	return world
}

func (self *evsRequestsWorld) process(t *testing.T) (*evsTestClient, *sidecarWakeLeases) {
	t.Helper()
	test := newEvsPhoneSubscribeTest(t, self.evsTestWorld, self.leases, self.store)
	if err := test.client.subscriber.load(); err != nil {
		t.Fatal(err)
	}
	return test, &sidecarWakeLeases{client: test.client}
}

// The leases' fields of paths, beside the approvals' where a is set.
func (self *evsRequestsWorld) fieldsOf(a bool, paths ...string) []string {
	fields := []string{}
	for _, path := range paths {
		fields = append(fields, self.notices.leaseField(strings.TrimSuffix(path, "/")))
	}
	if a {
		fields = append(fields, self.leaseField("a"))
	}
	slices.Sort(fields)
	return fields
}

func testNoticePath(target Id, request *Id) string {
	name := recordChainIdText(target)
	path := "q/" + directoryShard(name) + "/" + name + "/"
	if request != nil {
		path += recordChainIdText(*request)
	}
	return path
}

// A closed app is woken for the targets its person decides and for their own requests, over the starts of the app, and for
// each only while it is wanted. No lease is of the directory whole, which would wake the phone at each run of the team.
func TestAPhoneIsWokenForTheRequestsItIsAskedAndWaitsFor(t *testing.T) {
	world := newEvsRequestsWorld(t)
	directoryId, requestId := world.repoId, NewId()
	decided, asked := testNoticePath(NewId(), nil), testNoticePath(NewId(), &requestId)
	paths := []string{decided, asked}
	slices.Sort(paths)

	first, held := world.process(t)
	subscribeEvsTest(t, first, world.evsTestWorld, &EvsSubscribeArgs{Paths: []string{"a"}, Wakes: true})
	if err := held.holdRequestPaths(t.Context(), directoryId, paths, func() {}); err != nil {
		t.Fatal(err)
	}
	if count := held.requestPathCount(); count != 2 {
		t.Fatalf("%d paths held", count)
	}
	first.client.Close()
	if got, want := world.leases.fields(), world.fieldsOf(true, paths...); !slices.Equal(got, want) {
		t.Fatalf("a closed app is woken by the leases %q, want %q", got, want)
	}

	// the next start goes on with the lease, and asks evs for nothing
	posts := world.leases.postCount()
	next, held := world.process(t)
	if err := held.holdRequestPaths(t.Context(), directoryId, paths, func() {}); err != nil {
		t.Fatal(err)
	}
	if got := world.leases.postCount(); got != posts {
		t.Fatalf("%d posts for a lease that stands", got-posts)
	}
	// their own request was answered and closed: the target's alone stays
	if err := held.holdRequestPaths(t.Context(), directoryId, []string{decided}, func() {}); err != nil {
		t.Fatal(err)
	}
	next.client.subscriber.runDue(t.Context())
	if got, want := world.leases.fields(), world.fieldsOf(true, decided); !slices.Equal(got, want) {
		t.Fatalf("leases %q, want %q", got, want)
	}
	// suspended, or the owner's switch is off: the approvals' lease stays
	held.endRequests()
	next.client.subscriber.runDue(t.Context())
	if got, want := world.leases.fields(), world.fieldsOf(true); !slices.Equal(got, want) {
		t.Fatalf("leases %q, want %q", got, want)
	}
}

// Turning the approvals' lease off or on leaves the requests' to its own word, and the other way round.
func TestTheRequestsLeaseIsNoneOfTheOthers(t *testing.T) {
	paths := []string{testNoticePath(NewId(), nil)}
	for _, c := range []struct {
		paths    []string
		mailbox  bool
		requests bool
	}{
		{paths: []string{approvalNoticeDirectory}},
		{paths: []string{mailMessageFamily}, mailbox: true},
		{paths: nil},
		{paths: []string{strings.TrimSuffix(paths[0], "/")}, requests: true},
		{paths: []string{"q"}},
	} {
		state := &evsSubscriptionState{paths: c.paths}
		if evsLeasesMailbox(state) != c.mailbox || evsLeasesRequests(state) != c.requests {
			t.Errorf("%q: the mailbox's %v, the requests' %v", c.paths, evsLeasesMailbox(state), evsLeasesRequests(state))
		}
	}
	// more than one lease takes: each path is held once
	world := newEvsRequestsWorld(t)
	test, held := world.process(t)
	many := []string{}
	for range test.client.settings.SubscribeMaxPrefixCount + 1 {
		many = append(many, testNoticePath(NewId(), nil))
	}
	slices.Sort(many)
	if err := held.holdRequestPaths(t.Context(), world.repoId, many, func() {}); err != nil {
		t.Fatal(err)
	}
	if got, want := world.leases.fields(), world.fieldsOf(false, many...); !slices.Equal(got, want) || held.requestPathCount() != len(many) {
		t.Fatalf("%d leases of %d paths, %d counted", len(got), len(many), held.requestPathCount())
	}
}

// While members can't ask each other for access, which is the default, a phone holds what it held before and starts no
// directory for it.
func TestAPhoneHoldsNoRequestsLeaseWhileRequestsAreOff(t *testing.T) {
	world := newEvsPhoneWorld(t)
	if world.sidecar.settings.Directory.AccessRequests {
		t.Fatal("the requests are on by default")
	}
	world.holdAll(t)
	if held, _ := world.sidecar.HoldWakeLeases(t.Context(), testWakeLeasesAll); held == nil || held.RequestPathCount != 0 || held.Approvals == nil || !held.Mailbox {
		t.Fatalf("held %+v", held)
	}
	// and where they are on and the directory can't be read, the others stand all the same
	world.sidecar.settings.Directory.AccessRequests = true
	held, err := world.sidecar.HoldWakeLeases(t.Context(), testWakeLeasesAll)
	if err == nil || held == nil || held.Approvals == nil || len(held.Approvals.Leased) != 1 || !held.Mailbox || held.RequestPathCount != 0 {
		t.Fatalf("held %+v, %v", held, err)
	}
	world.leases.await(t, append(world.wakingFields(), world.repo.leaseField("")))
}

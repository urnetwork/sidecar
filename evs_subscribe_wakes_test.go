//go:build !ios_extension && !sidecar_http && !js

package sidecar

// Which of a phone's leases stand while its app is closed (evs_subscribe.go's wakes row; sidecar_wake_leases.go).

import (
	"context"
	"errors"
	"net/http"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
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

// Answers every DELETE so from here on, 0 for as evs does.
func (self *evsTestLeases) answerDeletes(status int, code protocol.EvsRefusalCode) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.deleteStatus, self.deleteCode = status, code
}

func (self *evsTestLeases) deleteCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.deletes)
}

// A phone that closes with no way to evs still owes the delete, in this start and each later one until evs answers it.
func TestAPhoneThatClosesOfflineEndsItsLeasesOnceItIsOnline(t *testing.T) {
	world := newEvsTestWorld(t)
	leases := newEvsTestLeases(world)
	store := newEvsTestStore(t)
	world.push(&evsTestChange{path: "a/1", content: []byte("a")})
	test := newEvsPhoneSubscribeTest(t, world, leases, store)
	subscribeEvsTest(t, test, world, &EvsSubscribeArgs{})
	subscribeEvsTest(t, test, world, &EvsSubscribeArgs{Paths: []string{"a"}, Wakes: true})
	leases.answerDeletes(http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)
	test.client.Close()
	for start := range 2 {
		offline := newEvsPhoneSubscribeTest(t, world, leases, store)
		offline.client.subscriber.runDue(t.Context())
		offline.client.Close()
		if got := leases.fields(); len(got) != 2 {
			t.Fatalf("start %d with no way to evs left the leases %q", start, got)
		}
	}
	leases.answerDeletes(0, 0)
	online := newEvsPhoneSubscribeTest(t, world, leases, store)
	online.client.subscriber.runDue(t.Context())
	if got, want := leases.fields(), []string{world.leaseField("a")}; !slices.Equal(got, want) {
		t.Fatalf("leases %q once online, want %q", got, want)
	}
	// and nothing is owed after it
	deletes := leases.deleteCount()
	online.client.Close()
	after := newEvsPhoneSubscribeTest(t, world, leases, store)
	after.client.subscriber.runDue(t.Context())
	if got := leases.deleteCount(); got != deletes {
		t.Errorf("%d deletes after evs had answered", got-deletes)
	}
}

// While the app is open a delete that fails goes again, waiting longer each time, and is given up once evs has let the
// lease lapse.
func TestAPhoneSendsAFailedDeleteAgain(t *testing.T) {
	world := newEvsTestWorld(t)
	leases := newEvsTestLeases(world)
	world.push(&evsTestChange{path: "docs/a", content: []byte("a")})
	test := newEvsPhoneSubscribeTest(t, world, leases, newEvsTestStore(t))
	subscriber := test.client.subscriber
	subscription := subscribeEvsTest(t, test, world, &EvsSubscribeArgs{Paths: []string{"docs"}})
	leases.answerDeletes(http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)
	subscription.Close()
	subscriber.runDue(t.Context())
	subscriber.runDue(t.Context())
	if got := leases.deleteCount(); got != 1 {
		t.Fatalf("%d deletes at once, want one", got)
	}
	test.clock.advance(test.client.settings.SubscribeRetryMinWait)
	subscriber.runDue(t.Context())
	if got := leases.deleteCount(); got != 2 {
		t.Fatalf("%d deletes after the wait, want two", got)
	}
	test.clock.advance(evsLeaseLife)
	subscriber.runDue(t.Context())
	if next := subscriber.nextDue(); !next.IsZero() || len(subscriber.endedLeases) != 0 {
		t.Fatalf("a lapsed lease is still owed at %v", next)
	}
}

// The process ends between the end of a subscription and evs's answer, or before its lease was ever answered.
func TestAPhoneKilledBeforeADeleteIsAnsweredSendsItAtTheNextStart(t *testing.T) {
	world := newEvsTestWorld(t)
	leases := newEvsTestLeases(world)
	store := newEvsTestStore(t)
	world.push(&evsTestChange{path: "docs/a", content: []byte("a")})
	killed := newEvsPhoneSubscribeTest(t, world, leases, store)
	subscribeEvsTest(t, killed, world, &EvsSubscribeArgs{}).Close()
	// evs wrote these and the phone never heard
	killed.client.settings.SubscribeRetryCount = 0
	leases.writeThenFailPosts = 1
	subscribeEvsTest(t, killed, world, &EvsSubscribeArgs{Paths: []string{"docs"}})
	if got := leases.fields(); len(got) != 2 {
		t.Fatalf("leases %q as the process ends, want both", got)
	}
	next := newEvsPhoneSubscribeTest(t, world, leases, store)
	next.client.subscriber.runDue(t.Context())
	if got := leases.fields(); len(got) != 0 {
		t.Fatalf("leases %q after the next start", got)
	}
}

// A repo that is gone holds no lease: evs's 404, and its answers for one deleted or being shredded, end the matter.
func TestAGoneRepoOwesNoDelete(t *testing.T) {
	for _, code := range []protocol.EvsRefusalCode{protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND,
		protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED, protocol.EvsRefusalCode_EVS_REFUSAL_SHREDDING} {
		world := newEvsTestWorld(t)
		leases := newEvsTestLeases(world)
		store := newEvsTestStore(t)
		world.push(&evsTestChange{path: "docs/a", content: []byte("a")})
		test := newEvsPhoneSubscribeTest(t, world, leases, store)
		subscribeEvsTest(t, test, world, &EvsSubscribeArgs{})
		// a code with another's status is no answer of evs's
		status, ok := EvsRefusalStatus(code)
		if !ok {
			t.Fatalf("%s has no status", code)
		}
		leases.answerDeletes(status, code)
		test.client.Close()
		if files, err := store.List(evsSubscriptionDirectory); err != nil || len(files) != 0 {
			t.Errorf("%s left %d files, %v", code, len(files), err)
		}
	}
}

// A Subscribe under way as the client closes: a POST that is out comes in first and is deleted, and none goes out after.
func TestASubscribeUnderWayAtCloseLeavesNoLease(t *testing.T) {
	world := newEvsTestWorld(t)
	leases := newEvsTestLeases(world)
	store := newEvsTestStore(t)
	world.push(&evsTestChange{path: "docs/a", content: []byte("a")})
	test := newEvsPhoneSubscribeTest(t, world, leases, store)
	posted, answer := make(chan struct{}), make(chan struct{})
	var once sync.Once
	leases.arrived = func(method string) {
		if method == http.MethodPost {
			once.Do(func() { close(posted) })
			<-answer
		}
	}
	subscribed := make(chan error, 1)
	go func() {
		_, err := test.client.Repo(world.repoId).Subscribe(context.Background(), &EvsSubscribeArgs{RefName: EvsMainRefName, Paths: []string{"docs"}})
		subscribed <- err
	}()
	<-posted
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		test.client.Close()
	}()
	// it leases nothing any more, and waits for the POST that is out
	testAwaitParked(t, "select", "(*evsSubscriber).awaitAnswers")
	close(answer)
	<-closed
	<-subscribed
	if got := leases.fields(); len(got) != 0 {
		t.Fatalf("leases %q after Close", got)
	}
	posts := leases.postCount()
	if _, err := test.client.Repo(world.repoId).Subscribe(t.Context(), &EvsSubscribeArgs{RefName: EvsMainRefName, Paths: []string{"docs"}}); !errors.Is(err, ErrSidecarClosed) {
		t.Errorf("a Subscribe after Close: %v", err)
	}
	if got := leases.postCount(); got != posts {
		t.Errorf("%d leases asked for after Close", got-posts)
	}
}

// The approver world's log, which says that its one log is a vault, as a record's does.
type evsTestVaultLog struct {
	testApproverLog
	vaultId Id
}

func (self *evsTestVaultLog) approvalPhoneLogs() ([]ApprovalPhoneLog, error) {
	return []ApprovalPhoneLog{{LogId: self.vaultId, Vault: true}}, nil
}

// A whole enrolled Sidecar as a phone runs it, its evs client on the stand-in, whose repo is the member's vault and
// mailbox in one. Its member may approve on it.
type evsPhoneWorld struct {
	*testEnrollWorld
	repo   *evsTestWorld
	leases *evsTestLeases
	evs    *evsTestClient
}

// A clock that stands, for a client that runs its rounds: they wait for a time ahead until something wakes them, and a
// request's pause before its next try is over at once.
type evsPhoneClock struct {
	*evsTestClock
}

// See ClockAt.
func (self *evsPhoneClock) AfterAt(at time.Time) <-chan time.Time {
	if self.Now().Before(at) {
		return make(chan time.Time)
	}
	return self.After(0)
}

// See ClockAt.
func (self *evsPhoneClock) AfterFuncAt(at time.Time, function func()) (stop func() bool) {
	return self.AfterFunc(max(0, at.Sub(self.Now())), function)
}

// Waits until exactly the leases want stand.
func (self *evsTestLeases) await(t *testing.T, want []string) {
	t.Helper()
	slices.Sort(want)
	deadline := time.After(sidecarTestTimeout)
	for !slices.Equal(self.fields(), want) {
		select {
		case <-deadline:
			t.Fatalf("leases %q, want %q", self.fields(), want)
		default:
			runtime.Gosched()
		}
	}
}

func newEvsPhoneWorld(t *testing.T) *evsPhoneWorld {
	t.Helper()
	world := &evsPhoneWorld{testEnrollWorld: newTestEnrollWorld(t), repo: newEvsTestWorld(t)}
	world.leases = newEvsTestLeases(world.repo)
	world.repo.push(&evsTestChange{path: "a/1", content: []byte("a")})
	world.evs = newEvsPhoneSubscribeTest(t, world.repo, world.leases, newEvsTestStore(t))
	world.evs.client.clock = &evsPhoneClock{evsTestClock: world.evs.clock}
	if err := world.enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.platform.connected.Set(true)
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOnline, 1))
	if _, err := world.sidecar.AddComponent(NewEvsComponent(world.evs.client)); err != nil {
		t.Fatal(err)
	}
	identity := world.sidecar.currentIdentity()
	memberId := NewId()
	authority := world.installAuthority(t, &bridge.SidecarRow{SidecarId: identity.SidecarId.Bytes(), AdmittedAt: 7, MemberId: memberId.Bytes()})
	authority.stateLock.Lock()
	authority.sidecars[identity.SidecarId].MemberId = memberId
	authority.consents[[2]Id{identity.SidecarId, memberId}] = true
	authority.stateLock.Unlock()
	t.Cleanup(world.sidecar.InstallApproverLog(&evsTestVaultLog{testApproverLog: testApproverLog{logIds: []Id{world.repo.repoId}}, vaultId: world.repo.repoId}))
	return world
}

var testWakeLeasesAll = &WakeLeasesArgs{Approvals: true, Mail: true}

// What a phone's app holds while it is open: what wakes it, and its record's vault and its mailbox whole.
func (self *evsPhoneWorld) holdAll(t *testing.T) {
	t.Helper()
	// this world opens no mail, so its mailbox is held beside
	if held, err := self.sidecar.HoldWakeLeases(t.Context(), testWakeLeasesAll); !errors.Is(err, ErrMailUnbound) || len(held.Approvals.Leased) != 1 {
		t.Fatalf("held %+v, %v", held, err)
	}
	if err := self.sidecar.wakeLeasesState().holdMailbox(t.Context(), self.repo.repoId); err != nil {
		t.Fatal(err)
	}
	subscribeEvsTest(t, self.evs, self.repo, &EvsSubscribeArgs{})
	if got := self.leases.fields(); len(got) != 3 {
		t.Fatalf("an open app holds the leases %q", got)
	}
}

func (self *evsPhoneWorld) wakingFields() []string {
	fields := []string{self.repo.leaseField(approvalNoticeDirectory), self.repo.leaseField(mailMessageFamily)}
	slices.Sort(fields)
	return fields
}

// The whole Sidecar closes, as it does each time the app does: this process holds and asks nothing more, and evs keeps
// the two leases that wake the phone.
func TestAClosedSidecarLeavesTheLeasesThatWakeIt(t *testing.T) {
	world := newEvsPhoneWorld(t)
	world.holdAll(t)
	phone := world.sidecar.ApprovalPhone()
	if err := world.sidecar.CloseAndWait(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, want := world.leases.fields(), world.wakingFields(); !slices.Equal(got, want) {
		t.Fatalf("a closed app is woken by the leases %q, want %q", got, want)
	}
	held := world.sidecar.wakeLeasesState()
	testAwaitDone(t, "the closed Sidecar's process to let go of its parts", func() bool {
		held.holdLock.Lock()
		defer held.holdLock.Unlock()
		return held.mailboxLease == nil && phone.isClosed()
	})
	posts, deletes := world.leases.postCount(), world.leases.deleteCount()
	if _, err := world.sidecar.HoldWakeLeases(t.Context(), testWakeLeasesAll); !errors.Is(err, ErrWakeLeasesNoEvs) {
		t.Errorf("a closed Sidecar holds leases: %v", err)
	}
	if world.leases.postCount() != posts || world.leases.deleteCount() != deletes {
		t.Error("a closed Sidecar went on asking evs")
	}
}

// Signing out ends every lease, those that wake the phone among them, before the client that could is gone.
func TestASignedOutPhoneIsWokenByNothing(t *testing.T) {
	world := newEvsPhoneWorld(t)
	world.holdAll(t)
	if err := world.sidecar.Logout(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := world.leases.fields(); len(got) != 0 || len(world.api.removed) != 1 {
		t.Fatalf("leases %q after the sign-out, %d clients removed", got, len(world.api.removed))
	}
}

// evs does not answer while api does: the sign-out goes through all the same, for the server drops the phone's push
// token with its client, and no rounds go on asking.
func TestASignOutWaitsForNoEvs(t *testing.T) {
	world := newEvsPhoneWorld(t)
	world.holdAll(t)
	world.leases.answerDeletes(http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)
	if err := world.sidecar.Logout(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(world.api.removed) != 1 {
		t.Fatalf("%d clients removed", len(world.api.removed))
	}
}

// A person who wants no notifications is woken for nothing, and again once they do: the open app's own leases stay.
func TestAPhoneWithoutNotificationsIsWokenByNothing(t *testing.T) {
	world := newEvsPhoneWorld(t)
	world.holdAll(t)
	open := world.repo.leaseField("")
	if held, err := world.sidecar.HoldWakeLeases(t.Context(), &WakeLeasesArgs{}); err != nil || held.Approvals != nil || held.Mailbox {
		t.Fatalf("held %+v, %v", held, err)
	}
	world.leases.await(t, []string{open})
	if world.sidecar.ApprovalPhone() != nil {
		t.Error("the approvals' part still holds what wakes the phone")
	}
	if held, err := world.sidecar.HoldWakeLeases(t.Context(), testWakeLeasesAll); !errors.Is(err, ErrMailUnbound) || len(held.Approvals.Leased) != 1 {
		t.Fatalf("held %+v, %v", held, err)
	}
	world.leases.await(t, []string{open, world.repo.leaseField(approvalNoticeDirectory)})
}

// Approvals without mail, and mail without approvals: each lease goes by its own word.
func TestAPhoneIsWokenOnlyForWhatItsPersonWants(t *testing.T) {
	world := newEvsPhoneWorld(t)
	// this world has no team's directory, whose requests for access have leases of their own (sidecar_wake_requests_test.go)
	world.sidecar.settings.Directory.AccessRequests = false
	world.holdAll(t)
	open := world.repo.leaseField("")
	// this world opens no mail, so nobody can say that the mailbox isn't to wake it
	if held, err := world.sidecar.HoldWakeLeases(t.Context(), &WakeLeasesArgs{Mail: true}); !errors.Is(err, ErrMailUnbound) || held.Approvals != nil || !held.Mailbox {
		t.Fatalf("held %+v, %v", held, err)
	}
	world.leases.await(t, []string{open, world.repo.leaseField(mailMessageFamily)})
	if held, err := world.sidecar.HoldWakeLeases(t.Context(), &WakeLeasesArgs{Approvals: true}); err != nil || len(held.Approvals.Leased) != 1 || held.Mailbox {
		t.Fatalf("held %+v, %v", held, err)
	}
	world.leases.await(t, []string{open, world.repo.leaseField(approvalNoticeDirectory)})
}

// What an earlier process left goes too, though nothing in this one has taken it over.
func TestAPhoneWithoutNotificationsEndsWhatAnEarlierProcessLeft(t *testing.T) {
	world := newEvsTestWorld(t)
	leases := newEvsTestLeases(world)
	store := newEvsTestStore(t)
	world.push(&evsTestChange{path: "a/1", content: []byte("a")})
	before := newEvsPhoneSubscribeTest(t, world, leases, store)
	subscribeEvsTest(t, before, world, &EvsSubscribeArgs{Paths: []string{"a"}, Wakes: true})
	before.client.Close()

	subscriber := newEvsPhoneSubscribeTest(t, world, leases, store).client.subscriber
	if err := subscriber.load(); err != nil {
		t.Fatal(err)
	}
	subscriber.endEach(func(state *evsSubscriptionState) bool { return state.wakes })
	subscriber.runDue(t.Context())
	if got := leases.fields(); len(got) != 0 {
		t.Fatalf("leases %q still wake the phone", got)
	}
}

// A sign-out that api doesn't answer leaves the person signed in, so the phone is leased, and woken, as before.
func TestASignOutThatIsGivenUpLeavesThePhoneWoken(t *testing.T) {
	world := newEvsPhoneWorld(t)
	world.holdAll(t)
	world.api.deltaAnswers = []string{"lost"}
	if err := world.sidecar.Logout(t.Context()); !errors.Is(err, ErrSidecarLogoutPending) {
		t.Fatalf("a sign-out that wasn't answered: %v", err)
	}
	world.leases.await(t, append(world.wakingFields(), world.repo.leaseField("")))
}

// A device that may approve nothing any more, taken out of its network from another one say, lets go of what an earlier
// process left to wake it.
func TestAPhoneThatMayNotApproveKeepsNoLease(t *testing.T) {
	world := newEvsPhoneWorld(t)
	world.holdAll(t)
	identity := world.sidecar.currentIdentity()
	world.installAuthority(t, testAdmissionRow(identity.SidecarId, 9))
	if held, err := world.sidecar.HoldWakeLeases(t.Context(), testWakeLeasesAll); !errors.Is(err, ErrMailUnbound) || len(held.Approvals.Leased) != 0 {
		t.Fatalf("held %+v, %v", held, err)
	}
	world.sidecar.wakeLeasesState().endMailbox()
	world.leases.await(t, []string{world.repo.leaseField("")})
}

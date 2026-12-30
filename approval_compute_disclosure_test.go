//go:build !ios_extension && !sidecar_http && !js

package sidecar

// An approver that lacks the disclosure which opens a card (DESIGN-COMPUTE §5.4, §16.3): it asks for the policy that has
// the line, once, offers a no alone until that is here, and then offers a yes on the card with the line.

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The lines that an import into a cloud computer of testComputeActions' provider opens with. A cloud computer opens with
// the second alone.
var testDisclosureWantIds = []string{"import:enclave", "enclave:hippius"}

// A source that counts the policies it is asked for.
type testDisclosureWantSource struct {
	*testAttestMemorySource
	askedCount atomic.Int64
	// Called for each, before the answer; nil for nothing.
	onAsked func()
}

// See ComputePolicySource.
func (self *testDisclosureWantSource) Policy(ctx context.Context, version uint64) ([]byte, []byte, error) {
	self.askedCount.Add(1)
	if self.onAsked != nil {
		self.onAsked()
	}
	return self.testAttestMemorySource.Policy(ctx, version)
}

// One wait of the fetcher's schedule.
type testDisclosureWantWait struct {
	timeout time.Duration
	due     chan time.Time
}

// The clock of the fetcher's schedule, whose waits the test ends.
type testDisclosureWantClock struct {
	*identityTestClock
	waits chan *testDisclosureWantWait
}

// See Clock.
func (self *testDisclosureWantClock) After(timeout time.Duration) <-chan time.Time {
	wait := &testDisclosureWantWait{timeout: timeout, due: make(chan time.Time, 1)}
	self.waits <- wait
	return wait.due
}

// An approving device that uses no compute of its own, with the product's own policy parts over a source in memory.
type testDisclosureWantWorld struct {
	*testApproverWorld
	policies *testAttestStoreWorld
	source   *testDisclosureWantSource
	schedule *testDisclosureWantClock
	gate     *ComputePolicyGate
	events   *alarmTestEvents
}

// heldIds are the lines of the policy that the device's release carries, version 1; none is a release that carries none.
func newTestDisclosureWantWorld(t *testing.T, heldIds ...string) *testDisclosureWantWorld {
	t.Helper()
	policies := newTestAttestStoreWorld(t)
	approving := newTestApproverWorld(t)
	world := &testDisclosureWantWorld{
		testApproverWorld: approving,
		policies:          policies,
		source:            &testDisclosureWantSource{testAttestMemorySource: &testAttestMemorySource{policies: map[uint64][2][]byte{}}},
		schedule:          &testDisclosureWantClock{identityTestClock: approving.sidecar.clock.(*identityTestClock), waits: make(chan *testDisclosureWantWait, 4)},
		events:            &alarmTestEvents{},
	}
	core := world.sidecar
	world.schedule.advance(testAttestSitting.Sub(world.schedule.Now()))
	t.Cleanup(core.InstallConfigKeys(&testConfigKeys{key: testConfigSealKey(testActionDetailGeneration)}))
	t.Cleanup(core.AddEventCallback(world.events.add))
	storeArgs := &ComputePolicyStoreArgs{Verifier: policies.verifier, releaseGiven: true}
	if len(heldIds) != 0 {
		storeArgs.releaseDocument, storeArgs.releaseSignature = world.policy(1, heldIds...)
	}
	// with no lifetime the parts run no schedule of their own: the test runs it on its clock
	lifetime := core.ctx
	core.ctx = nil
	attest, err := newComputeAttestOver(core, DefaultAttestSettings(), storeArgs, []ComputePolicySource{world.source})
	core.ctx = lifetime
	if err != nil {
		t.Fatal(err)
	}
	attest.store.store = policies.store
	world.gate = attest.gate
	components := newSidecarComputeComponents(core, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(computeAttestComponentName, func(*Sidecar) (*ComputeAttest, error) { return attest, nil }, nil),
		newSidecarComputeRegistration(computeDisclosureComponentName, newComputeDisclosureComponent, nil),
	})
	core.compute.Store(components)
	t.Cleanup(components.close)

	scheduled, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		attest.fetcher.run(scheduled, world.schedule)
	}()
	t.Cleanup(func() {
		stop()
		<-done
	})
	return world
}

// The vector policy at version with a line for each of ids, signed.
func (self *testDisclosureWantWorld) policy(version int, ids ...string) ([]byte, []byte) {
	self.t.Helper()
	members := map[string]json.RawMessage{}
	if err := json.Unmarshal(testAttestPolicyVersion(self.t, version), &members); err != nil {
		self.t.Fatal(err)
	}
	disclosures := []*ComputePolicyDisclosure{}
	for _, id := range ids {
		disclosures = append(disclosures, &ComputePolicyDisclosure{
			Id: id, Version: 1, SinceMs: testAttestNow.UnixMilli(),
			Locales: []*ComputePolicyDisclosureText{{
				Locale: "en", Summary: testDisclosureWantLine(id), Exposed: []string{"What the machine holds."}, Private: []string{"Every other file."},
			}},
		})
	}
	encoded, err := json.Marshal(disclosures)
	if err != nil {
		self.t.Fatal(err)
	}
	members["disclosures"] = encoded
	document, err := json.Marshal(members)
	if err != nil {
		self.t.Fatal(err)
	}
	return document, testAttestSign(self.t, self.policies.keys.release, ComputePolicyNamespace, document)
}

// The summary line of id in this test's policies.
func testDisclosureWantLine(id string) string {
	return "What " + id + " lets others see."
}

// Publishes the policy at version with a line for each of ids. For while no pass of the fetcher runs.
func (self *testDisclosureWantWorld) publish(version int, ids ...string) {
	self.t.Helper()
	document, signature := self.policy(version, ids...)
	self.source.policies[uint64(version)] = [2][]byte{document, signature}
}

// Another device's request for a cloud computer, or with detail's import for one that an import runs in.
func (self *testDisclosureWantWorld) ask(detail *protocol.CanonicalActionDetail5) *StoredApprovalRequest {
	self.t.Helper()
	action := proto.Clone(testComputeActions(self.t)[SidecarActionEnclaveCreate]).(*protocol.CanonicalAction)
	stored, err := self.sidecar.SealActionDetail5(self.t.Context(), action, detail)
	if err != nil {
		self.t.Fatal(err)
	}
	return self.putUses(self.requesterId, stored, 1)
}

// Fails unless request's card offers a no alone, for want of a disclosure's line and of nothing else, and a yes to it is
// refused.
func (self *testDisclosureWantWorld) offersNoAlone(when string, request *StoredApprovalRequest) {
	self.t.Helper()
	item := self.item(request.ApprovalId())
	if !slices.Equal(item.Decisions, []string{SidecarDecisionDeny}) || !item.Render.AwaitsDisclosure() {
		self.t.Fatalf("%s: the card offers %v, withheld %v", when, item.Decisions, approvalNoteTexts(item.Render.reasons()))
	}
	decided := self.decisionCount()
	yes := &SidecarRequestDecision{Decision: SidecarDecisionApprove, RequestSha256: item.RequestSha256}
	if err := self.approver.Decide(self.t.Context(), request.ApprovalId(), yes, SidecarActConfirmed, nil); !errors.Is(err, ErrApprovalUnshown) || self.decisionCount() != decided {
		self.t.Fatalf("%s: a yes without the line: %v, %d decisions", when, err, self.decisionCount()-decided)
	}
}

// Fails unless request's card shows the line of each of ids and offers a yes, which this device then signs.
func (self *testDisclosureWantWorld) opens(when string, request *StoredApprovalRequest, ids ...string) {
	self.t.Helper()
	item := self.item(request.ApprovalId())
	if !slices.Contains(item.Decisions, SidecarDecisionApprove) || item.Render.AwaitsDisclosure() {
		self.t.Fatalf("%s: the card offers %v, withheld %v", when, item.Decisions, approvalNoteTexts(item.Render.reasons()))
	}
	for _, id := range ids {
		if text := item.Render.Text(); !strings.Contains(text, testDisclosureWantLine(id)) {
			self.t.Fatalf("%s: the card has no line of %s:\n%s", when, id, text)
		}
	}
	decided := self.decisionCount()
	yes := &SidecarRequestDecision{Decision: SidecarDecisionApprove, RequestSha256: item.RequestSha256}
	if err := self.approver.Decide(self.t.Context(), request.ApprovalId(), yes, SidecarActConfirmed, nil); err != nil || self.decisionCount() != decided+1 {
		self.t.Fatalf("%s: a yes with the line: %v, %d decisions", when, err, self.decisionCount()-decided)
	}
}

// Waits for the fetcher's next pass to end, and answers the wait before the one after, which must take timeout.
func (self *testDisclosureWantWorld) awaitPass(which string, timeout time.Duration) *testDisclosureWantWait {
	self.t.Helper()
	select {
	case wait := <-self.schedule.waits:
		if wait.timeout != timeout {
			self.t.Fatalf("%s: the schedule then waits %s, want %s", which, wait.timeout, timeout)
		}
		return wait
	case <-time.After(testScaled(30 * time.Second)):
		self.t.Fatalf("%s: it never came", which)
		return nil
	}
}

// Lets the time of wait pass, and ends it.
func (self *testDisclosureWantWorld) end(wait *testDisclosureWantWait) {
	self.schedule.advance(wait.timeout)
	wait.due <- self.schedule.Now()
}

// Whether anything asked for the policy.
func (self *testDisclosureWantWorld) wanted() bool {
	select {
	case <-self.gate.Wanted():
		return true
	default:
		return false
	}
}

// How often the readers were told of a newer policy.
func (self *testDisclosureWantWorld) changeCount() int {
	return len(self.events.of(SidecarEventComputePolicyChanged))
}

// A phone that uses no compute of its own holds no policy, or its release's copy from before the provider's line. A
// request that no disclosure opens has it fetch nothing. Asked to approve a laptop's cloud computer, it takes a no alone,
// fetches the policy by itself, tells its readers, and the same request's card then opens.
func TestApproverFetchesThePolicyThatOpensACard(t *testing.T) {
	for name, heldIds := range map[string][]string{"no policy": nil, "a policy without this line": {"inference:local"}} {
		t.Run(name, func(t *testing.T) {
			world := newTestDisclosureWantWorld(t, heldIds...)
			version := 1 + min(len(heldIds), 1)
			world.publish(version, append([]string{"inference:local"}, testDisclosureWantIds...)...)

			plain := world.putUses(world.requesterId, testApproverDnsSet(t, "198.51.100.7"), 1)
			if item := world.item(plain.ApprovalId()); !slices.Contains(item.Decisions, SidecarDecisionApprove) || world.wanted() {
				t.Fatalf("a request with no disclosure offers %v, the policy wanted %t", item.Decisions, world.wanted())
			}
			request := world.ask(testComputeDetails()[SidecarActionEnclaveCreate])
			if item := world.item(request.ApprovalId()); !slices.Equal(item.Decisions, []string{SidecarDecisionDeny}) || !item.Render.AwaitsDisclosure() {
				t.Fatalf("the first card offers %v, withheld %v", item.Decisions, approvalNoteTexts(item.Render.reasons()))
			}
			world.awaitPass("the fetch that the request asks for", DefaultAttestSettings().FetchInterval)
			if world.changeCount() != 1 {
				t.Fatalf("the readers were told %d times of the newer policy", world.changeCount())
			}
			world.opens("once the policy is here", request, "enclave:hippius")
		})
	}
}

// Two requests, read again and again, ask for the policy once. A fetch that fails leaves both with a no alone, and the
// next comes by itself after a minute: no reading of a card fetches.
func TestApproversAskForThePolicyOnce(t *testing.T) {
	settings := DefaultAttestSettings()
	world := newTestDisclosureWantWorld(t, "inference:local")
	world.publish(2, testDisclosureWantIds...)
	world.source.failure = errors.New("unreachable")
	computer, imported := world.ask(testComputeDetails()[SidecarActionEnclaveCreate]), world.ask(testComputeImportDetail())
	world.offersNoAlone("before the fetch", computer)
	wait := world.awaitPass("the first fetch", settings.FetchMinInterval)
	askedCount := world.source.askedCount.Load()
	for range 5 {
		world.offersNoAlone("after a fetch that failed", computer)
		world.offersNoAlone("after a fetch that failed", imported)
	}
	if asked := world.source.askedCount.Load(); asked != askedCount || len(world.schedule.waits) != 0 || world.changeCount() != 0 {
		t.Fatalf("reading the cards asked for %d policies more, and the readers were told %d times", asked-askedCount, world.changeCount())
	}
	world.source.failure = nil
	world.end(wait)
	world.awaitPass("the schedule's next fetch", settings.FetchInterval)
	if world.changeCount() != 1 {
		t.Fatalf("the readers were told %d times of the newer policy", world.changeCount())
	}
	world.opens("after the next fetch", computer, "enclave:hippius")
	world.opens("after the next fetch", imported, testDisclosureWantIds...)
}

// A device that has fetched the policy for hours, for something else, and waits for its next turn gets a card's line at
// once, and one whose last pass was a moment ago a minute after that pass.
func TestApproverThatFetchesAlreadyGetsACardsLineSoon(t *testing.T) {
	settings := DefaultAttestSettings()
	for name, test := range map[string]struct{ after, rest time.Duration }{
		"hours after its last pass": {after: 2 * time.Hour},
		"20 s after its last pass":  {after: 20 * time.Second, rest: 40 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			world := newTestDisclosureWantWorld(t, "inference:local")
			world.gate.Want()
			world.awaitPass("the fetch for something else", settings.FetchInterval)
			world.publish(2, testDisclosureWantIds...)
			world.schedule.advance(test.after)
			request := world.ask(testComputeDetails()[SidecarActionEnclaveCreate])
			if item := world.item(request.ApprovalId()); !slices.Equal(item.Decisions, []string{SidecarDecisionDeny}) || !item.Render.AwaitsDisclosure() {
				t.Fatalf("the first card offers %v, withheld %v", item.Decisions, approvalNoteTexts(item.Render.reasons()))
			}
			if test.rest != 0 {
				world.end(world.awaitPass("the card", test.rest))
			}
			world.awaitPass("the fetch that the card brings on", settings.FetchInterval)
			if world.changeCount() != 1 {
				t.Fatalf("the readers were told %d times of the newer policy", world.changeCount())
			}
			world.opens("soon after the card", request, "enclave:hippius")
		})
	}
}

// However often a card is read, passes that bring no line come after a minute, then after twice as long each time, up to
// 15 minutes. A newer policy without the line begins the pauses anew.
func TestApproverPausesLongerBetweenPassesWithoutALine(t *testing.T) {
	world := newTestDisclosureWantWorld(t, "inference:local")
	request := world.ask(testComputeDetails()[SidecarActionEnclaveCreate])
	world.offersNoAlone("before the fetch", request)
	for pass, minutes := range []int{1, 2, 4, 8, 15, 15, 1, 2} {
		wait := world.awaitPass("a pass without the line", time.Duration(minutes)*time.Minute)
		askedCount := world.source.askedCount.Load()
		for range 20 {
			world.item(request.ApprovalId())
		}
		world.offersNoAlone("between two passes", request)
		if asked := world.source.askedCount.Load(); asked != askedCount || len(world.schedule.waits) != 0 {
			t.Fatalf("pass %d: reading the card asked for %d policies more", pass, asked-askedCount)
		}
		if pass == 5 {
			world.publish(2, "inference:local")
		}
		world.end(wait)
	}
	if world.changeCount() != 1 {
		t.Fatalf("the readers were told %d times of the newer policy", world.changeCount())
	}
}

// A card that is shown once and stays gets its passes for a day without another reading, and one whose line no policy has
// costs no more than 100. After the day the schedule's own interval holds again, until the card is read again.
func TestApproverLooksADayForACardShownOnce(t *testing.T) {
	settings := DefaultAttestSettings()
	world := newTestDisclosureWantWorld(t, "inference:local")
	request := world.ask(testComputeDetails()[SidecarActionEnclaveCreate])
	shownAt := world.schedule.Now()
	world.item(request.ApprovalId())
	passCount := 0
	for {
		wait := (*testDisclosureWantWait)(nil)
		select {
		case wait = <-world.schedule.waits:
		case <-time.After(testScaled(30 * time.Second)):
			t.Fatalf("the pass after %d others: it never came", passCount)
		}
		passCount += 1
		if settings.FetchUndisclosedMaxPause < wait.timeout {
			if shown := world.schedule.Now().Sub(shownAt); wait.timeout != settings.FetchInterval || shown != settings.FetchUndisclosedWindow || 100 < passCount {
				t.Fatalf("%s after the card was shown, and after %d passes, the schedule waits %s", shown, passCount, wait.timeout)
			}
			break
		}
		if 100 < passCount {
			t.Fatalf("%d passes for one card", passCount)
		}
		world.end(wait)
	}
	again := world.ask(testComputeDetails()[SidecarActionEnclaveCreate])
	world.item(again.ApprovalId())
	world.awaitPass("the card read again", settings.FetchMinInterval)
}

// ur.io's page waits for its cards with no call in between: the newer policy alone has them drawn again.
func TestPageCardOpensOnceThePolicyIsHere(t *testing.T) {
	world := newTestDisclosureWantWorld(t, "inference:local")
	world.publish(2, testDisclosureWantIds...)
	world.source.failure = errors.New("unreachable")
	t.Cleanup(world.sidecar.InstallApproverLog(world.log))
	settings := DefaultPageApprovalSettings()
	// longer than the test, so that nothing but the event ends the wait
	settings.WatchTimeout = 24 * time.Hour
	channel, err := newPageApprovalChannel(t.Context(), world.sidecar, func() error { return nil }, settings)
	if err != nil {
		t.Fatal(err)
	}
	defer channel.Close()
	request := world.ask(testComputeDetails()[SidecarActionEnclaveCreate])
	offers := func(view *PageApprovalView, err error) []string {
		t.Helper()
		if err != nil || len(view.Items) != 1 || view.Items[0].Id != request.ApprovalId().String() {
			t.Fatalf("the page's cards: %+v, %v", view, err)
		}
		return view.Items[0].Decisions
	}
	view, err := channel.Pending(t.Context(), "")
	if decisions := offers(view, err); slices.Contains(decisions, SidecarDecisionApprove) {
		t.Fatalf("the page's card without the line offers %v", decisions)
	}
	wait := world.awaitPass("the first fetch", DefaultAttestSettings().FetchMinInterval)
	type answer struct {
		view *PageApprovalView
		err  error
	}
	answered := make(chan answer, 1)
	go func() {
		next, err := channel.Pending(t.Context(), view.Revision)
		answered <- answer{view: next, err: err}
	}()
	awaitTestParked(t, "the page waits for its cards to change", "select", "sidecar.(*PageApprovalChannel).Pending", answered)
	world.source.failure = nil
	world.end(wait)
	select {
	case next := <-answered:
		if decisions := offers(next.view, next.err); !slices.Contains(decisions, SidecarDecisionApprove) {
			t.Fatalf("the page's card with the line offers %v", decisions)
		}
	case <-time.After(testScaled(30 * time.Second)):
		t.Fatal("the page's cards drawn again for the newer policy: it never came")
	}
}

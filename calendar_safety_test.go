//go:build !ios_extension && !sidecar_http

// Kind 25's facts for the automatic decision (calendar_safety.go; DESIGN-COMPUTE §27.4, §27.7) over
// computetest.FakeCalendarServer: an unshared calendar is one the classifier may decide, a shared, a published and an
// unreported one are not, and neither is a repointed link; an event naming a URL its run may not name is counted, one
// its run listed is not.

package sidecar_test

import (
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// The URLs one run listed.
type testCalendarListedUrls struct {
	runId sidecar.Id
	urls  []string
}

// Whether the one run listed rawUrl.
func (self *testCalendarListedUrls) UrlListed(runId sidecar.Id, rawUrl string) bool {
	return runId == self.runId && slices.Contains(self.urls, rawUrl)
}

// What the provider reports of the personal calendar's sharing from now on; nil reports nothing.
func (self *testCalendarDispatch) share(sharing *computetest.FakeCalendarSharing) {
	self.t.Helper()
	if err := self.stand.fake.SetSharing(testCalendarUser, "personal", sharing); err != nil {
		self.t.Fatal(err)
	}
}

// The facts of stored as runId's request.
func (self *testCalendarDispatch) safetyFacts(stored *sidecar.StoredCanonicalAction, runId sidecar.Id, listed ...string) (*sidecar.SafetyCalendarFacts, error) {
	self.t.Helper()
	return self.component.SafetyFacts(self.t.Context(), &sidecar.StoredApprovalRequest{
		Request: &protocol.ApprovalRequest{RunId: runId.Bytes(), Tainted: true}, Action: stored,
	}, &testCalendarListedUrls{runId: runId, urls: listed})
}

// A calendar nobody shares reads as unshared, with the URLs of its events that the run never listed counted. Reading
// the facts writes nothing.
func TestCalendarSafetyFactsUnshared(t *testing.T) {
	world := newTestCalendarDispatch(t)
	world.share(&computetest.FakeCalendarSharing{Dialect: computetest.FakeCalendarSharingNextcloud})
	runId := sidecar.NewId()
	plain := testCalendarAddition(world.stand, "aaaaaaaaaaaaaaaa3333333333333333@uid.calendar.example", "Lunch", 12)
	link := testCalendarAddition(world.stand, "aaaaaaaaaaaaaaaa4444444444444444@uid.calendar.example", "Dinner", 19)
	link.Event.Description = "See https://menu.example/today."
	stored := world.action(plain, link)

	facts, err := world.safetyFacts(stored, runId, "https://menu.example/today")
	if err != nil || !facts.Unshared || facts.FlaggedUrlCount != 0 {
		t.Fatalf("an unshared calendar and a listed URL: %+v, %v", facts, err)
	}
	facts, err = world.safetyFacts(stored, runId)
	if err != nil || !facts.Unshared || facts.FlaggedUrlCount != 1 {
		t.Fatalf("one event with a URL the run never listed: %+v, %v", facts, err)
	}
	if len(world.stand.fake.Writes()) != 0 {
		t.Fatal("reading the facts wrote to the calendar")
	}
}

// A calendar with a sharee, one that is published and one whose provider reports nothing never read as unshared.
func TestCalendarSafetyFactsShared(t *testing.T) {
	for _, sharing := range []*computetest.FakeCalendarSharing{
		{Dialect: computetest.FakeCalendarSharingNextcloud,
			Sharees: []*computetest.FakeCalendarSharee{{Href: "mailto:bo@calendar.example", Accepted: true}}},
		{Dialect: computetest.FakeCalendarSharingNextcloud, PublishUrl: "https://calendar.example/public/personal"},
		// a provider that reports nothing
		nil,
	} {
		world := newTestCalendarDispatch(t)
		world.share(sharing)
		stored := world.action(testCalendarAddition(world.stand, "aaaaaaaaaaaaaaaa5555555555555555@uid.calendar.example", "Lunch", 12))
		facts, err := world.safetyFacts(stored, sidecar.NewId())
		if err != nil || facts.Unshared {
			t.Fatalf("sharing %+v: %+v, %v", sharing, facts, err)
		}
	}
}

// A calendar shared after the action was built has no facts, so the person decides.
func TestCalendarSafetyFactsAudienceChanged(t *testing.T) {
	world := newTestCalendarDispatch(t)
	world.share(&computetest.FakeCalendarSharing{Dialect: computetest.FakeCalendarSharingNextcloud})
	stored := world.action(testCalendarAddition(world.stand, "aaaaaaaaaaaaaaaa6666666666666666@uid.calendar.example", "Lunch", 12))
	world.share(&computetest.FakeCalendarSharing{Dialect: computetest.FakeCalendarSharingNextcloud,
		Sharees: []*computetest.FakeCalendarSharee{{Href: "mailto:bo@calendar.example", Accepted: true}}})
	if facts, err := world.safetyFacts(stored, sidecar.NewId()); err == nil {
		t.Fatalf("a calendar shared since the action was built: %+v", facts)
	}
}

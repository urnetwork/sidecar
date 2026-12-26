//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar_test

// No question leaves the device before the network accepted the terms published now and our service said that searches
// are open (websearch_terms.go; DESIGN-COMPUTE §21.5, §21.9), on the gateway that counts every request it gets, one for
// the price included: by the client alone and by each way a search starts.

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The terms our service answers, or its failure.
type testWebSearchTerms struct {
	stateLock sync.Mutex
	terms     *sidecar.ComputeTerms
	err       error
	reads     int
}

func (self *testWebSearchTerms) Terms(ctx context.Context) (*sidecar.ComputeTerms, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.reads += 1
	return self.terms, self.err
}

func (self *testWebSearchTerms) set(terms *sidecar.ComputeTerms, err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.terms, self.err = terms, err
}

// The terms of a network that accepted version accepted of a clause published at version 2, 0 for none, its searches
// open or not.
func testWebSearchTermsAt(accepted int64, open bool) *sidecar.ComputeTerms {
	terms := &sidecar.ComputeTerms{
		TermsVersion:    1,
		WebSearchClause: &sidecar.ComputeTermsClause{Version: 2, Text: "synthetic terms"},
		MayAccept:       true,
		SearchAccepted:  0 < accepted,
		SearchCurrent:   accepted == 2,
		SearchOpen:      open,
	}
	if 0 < accepted {
		terms.Accepted = []*sidecar.ComputeTermsAcceptance{{Clause: sidecar.ComputeTermsClauseWebSearch, Version: accepted, MemberId: sidecar.NewId()}}
	}
	return terms
}

// The states in which no search may leave, the code each answers and words its text holds.
func testWebSearchTermsRefusals() map[string]struct {
	terms *sidecar.ComputeTerms
	err   error
	code  string
	says  string
} {
	return map[string]struct {
		terms *sidecar.ComputeTerms
		err   error
		code  string
		says  string
	}{
		"none published":         {terms: &sidecar.ComputeTerms{TermsVersion: 1, SearchAccepted: true, SearchOpen: true}, code: sidecar.WebSearchCodeSearchOff, says: "isn't open yet"},
		"none accepted":          {terms: testWebSearchTermsAt(0, true), code: sidecar.WebSearchCodeTermsRequired, says: "hasn't accepted the terms"},
		"an older one accepted":  {terms: testWebSearchTermsAt(1, true), code: sidecar.WebSearchCodeTermsRequired, says: "changed since this network accepted version 1"},
		"accepted, not yet open": {terms: testWebSearchTermsAt(2, false), code: sidecar.WebSearchCodeSearchOff, says: "isn't open for this network now"},
		"unread":                 {err: errors.New("no answer"), code: sidecar.WebSearchCodeUnavailable, says: "can't be read now"},
		"our service failed": {err: &sidecar.SidecarApiError{Route: "GET /compute/terms", Status: http.StatusInternalServerError, Code: "internal"},
			code: sidecar.WebSearchCodeUnavailable, says: "can't be read now"},
		"a device signed in with a network key": {err: &sidecar.SidecarApiError{Route: "GET /compute/terms", Status: http.StatusForbidden, Code: "credential_refused"},
			code: sidecar.WebSearchCodeDeviceRefused, says: "doesn't work from this device"},
	}
}

// Nothing went to the gateway, no connection to it was asked for, nothing was asked of the broker or held.
func (self *testWebSearchWorld) checkNothingLeft(label string) {
	self.t.Helper()
	self.dialer.stateLock.Lock()
	sessions := len(self.dialer.asked)
	self.dialer.stateLock.Unlock()
	if requests := len(self.parallel.Requests()); requests != 0 || sessions != 0 || len(self.broker.received(self.t)) != 0 ||
		len(self.budget.holds) != 0 || len(self.budget.settled) != 0 || self.budget.released != 0 {
		self.t.Fatalf("%s: the gateway got %d requests over %d sessions, the broker %d; held %d, settled %d, released %d", label, requests, sessions,
			len(self.broker.received(self.t)), len(self.budget.holds), len(self.budget.settled), self.budget.released)
	}
}

// One search went: the price asked, the answer paid, once.
func (self *testWebSearchWorld) checkOneSearch(label string) {
	self.t.Helper()
	requests := self.parallel.Requests()
	if len(requests) != 2 || requests[0].Status != http.StatusPaymentRequired || requests[1].Status != http.StatusOK || len(self.parallel.Settlements()) != 1 {
		self.t.Fatalf("%s: the gateway got %d requests and settled %d payments, want 2 and 1", label, len(requests), len(self.parallel.Settlements()))
	}
}

// The client sends nothing before the terms that count are accepted and searches are open, reads them again at each
// search, and then sends the one search.
func TestWebSearchSendsNothingBeforeTheTerms(t *testing.T) {
	world := newTestWebSearchWorld(t, nil)
	for label, refusal := range testWebSearchTermsRefusals() {
		world.terms.set(refusal.terms, refusal.err)
		answer, err := world.client.Search(t.Context(), testWebSearchQuery())
		if answer != nil || sidecar.WebSearchErrorCode(err) != refusal.code || !strings.Contains(err.Error(), refusal.says) || !strings.Contains(err.Error(), "nothing was sent") {
			t.Fatalf("%s: %v, want %s saying %q", label, err, refusal.code, refusal.says)
		}
		var required *sidecar.WebSearchTermsError
		if errors.As(err, &required) != (refusal.code == sidecar.WebSearchCodeTermsRequired) || required != nil && required.Terms != refusal.terms {
			t.Fatalf("%s: the refusal carries the terms %+v", label, required)
		}
		world.checkNothingLeft(label)
	}
	world.terms.set(testWebSearchTermsAt(2, true), nil)
	if _, err := world.client.Search(t.Context(), testWebSearchQuery()); err != nil {
		t.Fatal(err)
	}
	world.checkOneSearch("after the terms were accepted")
	if want := len(testWebSearchTermsRefusals()) + 1; world.terms.reads != want {
		t.Fatalf("the terms were read %d times for %d searches", world.terms.reads, want)
	}
	// a new version published while the app runs stops the next search
	world.terms.set(testWebSearchTermsAt(1, true), nil)
	if _, err := world.client.Search(t.Context(), testWebSearchQuery()); sidecar.WebSearchErrorCode(err) != sidecar.WebSearchCodeTermsRequired {
		t.Fatalf("after new terms were published: %v", err)
	}
	world.checkOneSearch("after new terms were published")
}

// The Harness's tool, MCP and ur's method go by the same client: each sends nothing before the terms, and one search
// after. Only ur's, at a terminal no harness runs, turns the terms into an ask, for a person who may accept them.
func TestWebSearchEveryWayWaitsForTheTerms(t *testing.T) {
	names := []string{}
	for name := range sidecar.WebSearchWaysForTest(t, newTestWebSearchWorld(t, nil).client) {
		names = append(names, name)
	}
	for _, name := range names {
		world := newTestWebSearchWorld(t, nil)
		search := sidecar.WebSearchWaysForTest(t, world.client)[name]
		for label, refusal := range testWebSearchTermsRefusals() {
			label = name + ", " + label
			world.terms.set(refusal.terms, refusal.err)
			ask, err := search()
			if name == "ur" && refusal.code == sidecar.WebSearchCodeTermsRequired {
				if err != nil || ask == nil || ask.Code != sidecar.DaemonWebSearchAskTerms || ask.TermsVersion != 2 {
					t.Fatalf("%s: asked %+v, %v", label, ask, err)
				}
				unable := testWebSearchTermsAt(0, true)
				unable.MayAccept = false
				world.terms.set(unable, nil)
				ask, err = search()
			}
			if ask != nil || sidecar.WebSearchErrorCode(err) != refusal.code {
				t.Fatalf("%s: asked %+v, %v, want %s", label, ask, err, refusal.code)
			}
			world.checkNothingLeft(label)
		}
		world.terms.set(testWebSearchTermsAt(2, true), nil)
		if ask, err := search(); ask != nil || err != nil {
			t.Fatalf("%s, accepted and open: asked %+v, %v", name, ask, err)
		}
		world.checkOneSearch(name)
	}
}

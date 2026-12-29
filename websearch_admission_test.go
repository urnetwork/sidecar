//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

// How long the broker's yes to a device's searches stands (websearch_client.go's broker step; DESIGN-COMPUTE §21.5): past
// a sleep of the computer, and past a refusal that came while the yes was on its way.

import (
	"context"
	"testing"
	"time"
)

// A clock that reads what the test sets.
type testWebSearchAdmissionClock struct {
	RealClock
	now time.Time
}

func (self *testWebSearchAdmissionClock) Now() time.Time {
	return self.now
}

// A broker that says yes, counting how often it was asked, with asking run before each answer, nil for nothing.
type testWebSearchAdmissionBroker struct {
	testWebSearchEnclaveBroker
	askedCount int
	asking     func()
}

func (self *testWebSearchAdmissionBroker) CheckAdmission(ctx context.Context) error {
	self.askedCount += 1
	if self.asking != nil {
		self.asking()
	}
	return nil
}

// A client whose searches end at the egress, past the broker's yes, and a search of it.
func newTestWebSearchAdmission(t *testing.T) (*WebSearchClient, *testWebSearchAdmissionClock, *testWebSearchAdmissionBroker, func()) {
	t.Helper()
	clock, broker := &testWebSearchAdmissionClock{now: RealClock{}.Now()}, &testWebSearchAdmissionBroker{}
	client, err := NewWebSearchClient(&WebSearchClientArgs{
		Policy: &testWebSearchToolPolicy{offered: true},
		Terms:  testWebSearchOpenTerms{},
		Broker: broker,
		Dialer: &testWebSearchEnclaveDialer{},
		Budget: &testWebSearchEnclaveBudget{},
		Clock:  clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	search := func() {
		t.Helper()
		if _, err := client.Search(t.Context(), &WebSearchQuery{Queries: []string{"synthetic query"}}); WebSearchErrorCode(err) != WebSearchCodeUnavailable {
			t.Fatalf("a search with no egress: %v", err)
		}
	}
	return client, clock, broker, search
}

// The broker is asked again once its yes is AdmissionCheckRetention old, the time the computer slept counted: on a laptop
// opened hours later the query would leave on a yes from before the clause was withdrawn.
func TestWebSearchAsksTheBrokerAgainAfterASleep(t *testing.T) {
	client, clock, broker, search := newTestWebSearchAdmission(t)
	start, retention := clock.now, client.Settings().AdmissionCheckRetention
	search()
	clock.now = testClockSlept(t, start, time.Second, retention-2*time.Second)
	if search(); broker.askedCount != 1 {
		t.Fatalf("asked %d times within the yes", broker.askedCount)
	}
	clock.now = testClockSlept(t, start, 2*time.Second, retention)
	if search(); broker.askedCount != 2 {
		t.Fatalf("asked %d times after the computer slept past the yes", broker.askedCount)
	}
}

// Another search's authorization is refused while the broker is asked: its yes may be older than that refusal, so the
// next search asks again.
func TestWebSearchKeepsNoYesThatARefusalOvertook(t *testing.T) {
	client, _, broker, search := newTestWebSearchAdmission(t)
	broker.asking = client.dropAdmission
	search()
	broker.asking = nil
	if search(); broker.askedCount != 2 {
		t.Fatalf("asked %d times, the yes overtaken by a refusal", broker.askedCount)
	}
	if search(); broker.askedCount != 2 {
		t.Fatalf("asked %d times, the last yes standing", broker.askedCount)
	}
}

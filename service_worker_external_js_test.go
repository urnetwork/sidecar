//go:build js && sidecar_page && !ios_extension && !sidecar_http

// The page's production clients and tools run under the Worker globals.
// Real HTTP and TLS go only to their named in-memory services.
package sidecar_test

import (
	"bytes"
	"net/http"
	"syscall/js"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Fail even on a browser attempt that would have been refused.
func requirePageServiceCarrier(t *testing.T) {
	t.Helper()
	calls := js.Global().Get("workerFetchCalls")
	if calls.IsUndefined() {
		t.Skip("needs the Worker harness")
	}
	calls.Set("length", 0)
	t.Cleanup(func() {
		if calls.Length() != 0 {
			t.Fatalf("browser saw %d service requests", calls.Length())
		}
	})
}

// The paid client receives no call until the person acknowledges the
// exact search disclosure. One challenge and response settle one charge.
func TestWebSearchOnPageLeg(t *testing.T) {
	requirePageServiceCarrier(t)
	world := newTestWebSearchWorld(t, nil)
	sidecar.SearchOnPageForTest(t, world.client, func() int { return len(world.parallel.Requests()) })
	requests := world.parallel.Requests()
	if len(requests) != 2 || requests[0].Status != http.StatusPaymentRequired || requests[1].Status != http.StatusOK ||
		len(world.parallel.Settlements()) != 1 || len(world.budget.settled) != 1 || world.budget.settled[0] != 12000000 || world.budget.released != 0 {
		t.Fatal("wrong search request or settlement count")
	}
}

// The receipt commits to the single model request actually delivered
// over the carrier, and the final event reports that provider's usage.
func TestDirectCallOnPageLeg(t *testing.T) {
	requirePageServiceCarrier(t)
	world := newTestDirectPathWorld(t, nil)
	world.provider.Script(testDirectTurn())
	events, err := world.infer(world.call("page"))
	if err != nil || len(events) < 2 || events[0].Kind != sidecar.InferEventStart || events[len(events)-1].Kind != sidecar.InferEventUsage {
		t.Fatal("incomplete direct turn", err)
	}
	calls, asked, settled := world.provider.Calls(), world.broker.asked(), world.settlement.kept()
	if len(calls) != 1 || len(asked) != 1 || len(settled) != 1 || len(world.provider.Refusals()) != 0 ||
		settled[0].Receipt == nil || !settled[0].Complete || len(settled[0].SettlementTag) == 0 ||
		asked[0].GetNonce() != calls[0].Nonce || settled[0].Nonce != calls[0].Nonce ||
		!bytes.Equal(settled[0].BodySha256, calls[0].BodySha256) || !bytes.Equal(asked[0].GetBodySha256(), calls[0].BodySha256) {
		t.Fatal("unproven or repeated direct call")
	}
}

// A tainted addition goes through the component and the device's kind
// 25 selection. The provider sees exactly the event left on the card.
func TestCalendarAddOnPageLeg(t *testing.T) {
	requirePageServiceCarrier(t)
	world := newTestCalendarDispatch(t)
	at := func(hour int) string {
		return testCalendarEvent(world.stand, "", "", hour).Start.Format("2006-01-02T15:04:05-07:00")
	}
	request := `{"events":[{"title":"Review","start":"` + at(12) + `"},{"title":"Plan","start":"` + at(17) + `"}]}`
	decisions := 0
	result := world.write(sidecar.CalendarToolAdd, request, []uint32{1}, func() {
		decisions++
		if testCalendarApplied(world.stand) != 0 {
			t.Fatal("event written before the approval spend")
		}
	})
	if decisions != 1 || len(result.Events) != 2 || result.Events[0].State != sidecar.CalendarStateDeclined ||
		result.Events[1].State != sidecar.CalendarStateAdded || world.applied()[result.Events[1].Uid] != 1 ||
		world.applied()[result.Events[0].Uid] != 0 || testCalendarApplied(world.stand) != 1 {
		t.Fatal("wrong calendar selection or duplicated event")
	}
}

// A redirect is requested over FakeWeb's existing pinned carrier, including
// its redirect policy, certificate verification and robots check.
func TestFetchOnPageLegWithCarrier(t *testing.T) {
	requirePageServiceCarrier(t)
	world := newTestFetchWorld(t, nil)
	page, err := world.get("https://site.example/redirect/chain/2")
	if err != nil || page.Status != http.StatusOK || page.FinalUrl != "https://site.example/corpus/docs.html" || len(world.requests("site.example")) < 2 {
		t.Fatal("page fetch did not reach the pinned site", err)
	}
}

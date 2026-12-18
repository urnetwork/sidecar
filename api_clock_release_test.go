// Release age uses the Date and local receipt of the same accepted api response.
package sidecar

import (
	"net/http"
	"testing"
	"time"
)

// An ordinary dated answer with zero offset counts. A rejected reply cannot replace it or renew its age.
func TestApiClockReleaseReading(t *testing.T) {
	world := newTestApiClockWorld(t, 0)
	api := world.api
	want := time.Time{}
	check := func() {
		t.Helper()
		before := world.transport.requestCount()
		date, receipt := api.lastApiTime()
		if !date.Equal(want) || !receipt.Equal(want) || before != world.transport.requestCount() {
			t.Fatalf("got api date %s at %s, want %s without a request", date, receipt, want)
		}
	}
	check()
	world.noDate = true
	if err := api.RemoveClient(t.Context(), NewId()); err != nil {
		t.Fatal(err)
	}
	check()
	world.noDate = false
	if err := api.RemoveClient(t.Context(), NewId()); err != nil {
		t.Fatal(err)
	}
	want = world.apiNow
	check()
	world.advance(time.Minute)
	world.override = func(request *http.Request, index int) *http.Response {
		return syntheticResponse(request, 200, "{}", http.Header{"Date": {"not a date"}})
	}
	if err := api.RemoveClient(t.Context(), NewId()); err != nil {
		t.Fatal(err)
	}
	check()
	world.override = nil
	if _, err := api.send(t.Context(), &sidecarApiRequest{
		route: "GET /clock", operation: "clock", method: http.MethodGet, url: "https://foreign.example/clock",
	}); err != nil {
		t.Fatal(err)
	}
	check()
	// Force the rejected and out-of-order receipt timestamps without relying on goroutine scheduling.
	now := world.deviceNow()
	response := &http.Response{Header: world.date(http.Header{}, now)}
	for _, receipt := range []time.Time{
		now.Add(-time.Nanosecond),
		now.Add(api.settings.ApiClockMaxRoundTrip + time.Nanosecond),
	} {
		api.keepApiClock(response, now, receipt)
		check()
	}
	late := want.Add(-time.Second)
	api.keepApiClock(response, late, late)
	check()
	if _, err := api.ExchangeToken(t.Context(), "https://service.example", nil); err != nil {
		t.Fatal(err)
	}
	want = world.apiNow
	check()
}

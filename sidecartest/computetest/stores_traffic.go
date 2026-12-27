// What each fake market of FakeStores takes and how it fails (INTEGRATION.md 10.8 item 17): FakeStoreTraffic stands
// before a market's routes, keeps every request it took with the status it answered, and acts the faults a test armed
// on a route, each counted where it acted.
//
//	FakeStoreFaultDown         503, and nothing done
//	FakeStoreFaultRateLimited  429, and nothing done
//	FakeStoreFaultAnswerLost   the request is served in full and its connection dropped with no answer, so a client
//	                           that asks again under the same key or token must find it done once
//
// A route is a method and a path as http.ServeMux writes one, "POST /v1/refunds" or "GET /v1/invoices/{id}", or "" for
// every request. stripe-go asks again by itself after a dropped connection and a 503, so a count of 1 is one it hides
// from its caller.
//
// A request a market does not serve is not here but in its NotBuiltRequests, answered by name (FakeStoreNotBuiltCode).
//
// Safe for concurrent use.

package computetest

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// A fault, a route or a count no market can act.
var ErrFakeStoreFault = errors.New("computetest: the fake market cannot fail that way")

// How a market fails a request. Identifiers.
type FakeStoreFault string

const (
	FakeStoreFaultDown        FakeStoreFault = "down"
	FakeStoreFaultRateLimited FakeStoreFault = "rate_limited"
	FakeStoreFaultAnswerLost  FakeStoreFault = "answer_lost"
)

// One request a market took.
type FakeStoreCall struct {
	Time   time.Time
	Method string
	Path   string
	// The query and the body as sent.
	Query string
	Body  string
	// Stripe's Idempotency-Key, empty for a request with none.
	IdempotencyKey string
	// The status answered, or made for an answer that was then dropped.
	Status int
	// The fault that acted on it, empty for none.
	Fault FakeStoreFault
}

// A fault armed on a route.
type fakeStoreArmed struct {
	fault FakeStoreFault
	route string
	// matches a request to the route; nil for every request
	mux *http.ServeMux
	// the acts left; standing where it acts until disarmed
	remaining int
	standing  bool
}

// The requests of one market and its faults. See the file header.
type FakeStoreTraffic struct {
	clock     sidecar.Clock
	byteCount int64

	stateLock  sync.Mutex
	calls      []*FakeStoreCall
	armed      []*fakeStoreArmed
	faultActed map[FakeStoreFault]int
}

func newFakeStoreTraffic(settings *FakeStoresSettings, clock sidecar.Clock) *FakeStoreTraffic {
	return &FakeStoreTraffic{clock: clock, byteCount: settings.RequestByteCount, faultActed: map[FakeStoreFault]int{}}
}

// Every request the market took, in the order it answered them, copies.
func (self *FakeStoreTraffic) Calls() []*FakeStoreCall {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	calls := make([]*FakeStoreCall, len(self.calls))
	for i, call := range self.calls {
		copied := *call
		calls[i] = &copied
	}
	return calls
}

// Arms fault on route's next count requests, or on each of them until Disarm where count is 0.
func (self *FakeStoreTraffic) Arm(fault FakeStoreFault, route string, count int) error {
	if !slices.Contains([]FakeStoreFault{FakeStoreFaultDown, FakeStoreFaultRateLimited, FakeStoreFaultAnswerLost}, fault) || count < 0 {
		return fmt.Errorf("%w: %q on %q for %d requests", ErrFakeStoreFault, fault, route, count)
	}
	armed := &fakeStoreArmed{fault: fault, route: route, remaining: count, standing: count == 0}
	if route != "" {
		method, path, ok := strings.Cut(route, " ")
		if !ok || method == "" || !strings.HasPrefix(path, "/") || strings.ContainsAny(path, " ") {
			return fmt.Errorf("%w: a route is a method and a path, not %q", ErrFakeStoreFault, route)
		}
		armed.mux = http.NewServeMux()
		armed.mux.HandleFunc(route, func(writer http.ResponseWriter, request *http.Request) {})
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.armed = append(self.armed, armed)
	return nil
}

// Disarms every fault armed on route, whatever acts they had left.
func (self *FakeStoreTraffic) Disarm(route string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.armed = slices.DeleteFunc(self.armed, func(armed *fakeStoreArmed) bool { return armed.route == route })
}

// How many requests fault acted on.
func (self *FakeStoreTraffic) Acted(fault FakeStoreFault) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.faultActed[fault]
}

// The fault that acts on request, counted and spent, "" for none: the first armed that matches.
func (self *FakeStoreTraffic) act(request *http.Request) FakeStoreFault {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for i, armed := range self.armed {
		if armed.mux != nil {
			if _, pattern := armed.mux.Handler(request); pattern != armed.route {
				continue
			}
		}
		if !armed.standing {
			armed.remaining -= 1
			if armed.remaining <= 0 {
				self.armed = slices.Delete(self.armed, i, i+1)
			}
		}
		self.faultActed[armed.fault] += 1
		return armed.fault
	}
	return ""
}

func (self *FakeStoreTraffic) record(call *FakeStoreCall) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.calls = append(self.calls, call)
}

// handler behind the faults and the log.
func (self *FakeStoreTraffic) wrap(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		// one byte past the bound, so the market's own check still refuses a body too long
		body, err := io.ReadAll(io.LimitReader(request.Body, self.byteCount+1))
		if err != nil {
			panic(http.ErrAbortHandler)
		}
		request.Body = io.NopCloser(bytes.NewReader(body))
		call := &FakeStoreCall{Time: self.clock.Now(), Method: request.Method, Path: request.URL.Path, Query: request.URL.RawQuery,
			Body: string(body), IdempotencyKey: request.Header.Get("Idempotency-Key"), Fault: self.act(request)}
		answer := httptest.NewRecorder()
		switch call.Fault {
		case FakeStoreFaultDown:
			answer.WriteHeader(http.StatusServiceUnavailable)
		case FakeStoreFaultRateLimited:
			answer.WriteHeader(http.StatusTooManyRequests)
		default:
			handler.ServeHTTP(answer, request)
		}
		call.Status = answer.Code
		self.record(call)
		if call.Fault == FakeStoreFaultAnswerLost {
			// the server drops the connection
			panic(http.ErrAbortHandler)
		}
		for name, values := range answer.Header() {
			writer.Header()[name] = values
		}
		writer.WriteHeader(answer.Code)
		writer.Write(answer.Body.Bytes())
	})
}

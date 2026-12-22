// What the coin rails share: every request their daemons took, those no script answers, and the faults a test arms on
// them, each counted where it acted.
//
//	FakeCryptoRailFaultDown        503, and nothing done
//	FakeCryptoRailFaultAnswerLost  the request is done and its connection dropped with no answer: an address then
//	                               issued is one the server never heard of
//
// A daemon's method the rail does not serve is answered as the daemon answers one it does not know, JSON-RPC's -32601,
// and kept: Unscripted reads ErrFakeCryptoRailUnscripted naming each, nil when there was none. A test asks it at its end.
//
// Safe for concurrent use.

package computetest

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// A daemon was asked for what the rail does not serve.
var ErrFakeCryptoRailUnscripted = errors.New("computetest: the crypto rail was asked for something it does not serve")

// How a daemon fails a request. Identifiers.
type FakeCryptoRailFault string

const (
	FakeCryptoRailFaultDown       FakeCryptoRailFault = "down"
	FakeCryptoRailFaultAnswerLost FakeCryptoRailFault = "answer_lost"
)

// One request a daemon took, its credentials checked.
type FakeCryptoRailCall struct {
	// The rail's clock's, zero with no clock.
	Time time.Time
	// wallet, daemon, node or coinbase, as the rail names them, and the JSON-RPC method.
	Daemon string
	Method string
	Params string
	// The JSON-RPC error's code answered, 0 for a result.
	ErrorCode int
	// The fault that acted on it, empty for none.
	Fault FakeCryptoRailFault
}

type fakeCryptoRailArmed struct {
	fault     FakeCryptoRailFault
	daemon    string
	method    string
	remaining int
	standing  bool
}

// A rail's requests and faults. See the file header.
type FakeCryptoRailRequests struct {
	clock sidecar.Clock

	requestLock sync.Mutex
	requests    []*FakeCryptoRailCall
	unscripted  []string
	armed       []*fakeCryptoRailArmed
	faultActed  map[FakeCryptoRailFault]int
}

func newFakeCryptoRailRequests(clock sidecar.Clock) *FakeCryptoRailRequests {
	return &FakeCryptoRailRequests{clock: clock, faultActed: map[FakeCryptoRailFault]int{}}
}

// Every request, in the order answered, copies.
func (self *FakeCryptoRailRequests) Requests() []*FakeCryptoRailCall {
	self.requestLock.Lock()
	defer self.requestLock.Unlock()
	requests := make([]*FakeCryptoRailCall, len(self.requests))
	for i, request := range self.requests {
		copied := *request
		requests[i] = &copied
	}
	return requests
}

// How many times daemon was asked method.
func (self *FakeCryptoRailRequests) Calls(daemon string, method string) int {
	self.requestLock.Lock()
	defer self.requestLock.Unlock()
	count := 0
	for _, request := range self.requests {
		if request.Daemon == daemon && request.Method == method {
			count += 1
		}
	}
	return count
}

// ErrFakeCryptoRailUnscripted naming every request the rail does not serve, nil for none.
func (self *FakeCryptoRailRequests) Unscripted() error {
	self.requestLock.Lock()
	defer self.requestLock.Unlock()
	if len(self.unscripted) == 0 {
		return nil
	}
	return fmt.Errorf("%w: %s", ErrFakeCryptoRailUnscripted, strings.Join(self.unscripted, ", "))
}

// Arms fault on daemon's next count calls of method, or on each until Disarm where count is 0. An empty daemon or
// method is any.
func (self *FakeCryptoRailRequests) Arm(fault FakeCryptoRailFault, daemon string, method string, count int) error {
	if fault != FakeCryptoRailFaultDown && fault != FakeCryptoRailFaultAnswerLost || count < 0 {
		return fmt.Errorf("%w: %q on %s/%s for %d requests", ErrFakeStoreFault, fault, daemon, method, count)
	}
	self.requestLock.Lock()
	defer self.requestLock.Unlock()
	self.armed = append(self.armed, &fakeCryptoRailArmed{fault: fault, daemon: daemon, method: method, remaining: count, standing: count == 0})
	return nil
}

// Disarms every fault, whatever acts they had left.
func (self *FakeCryptoRailRequests) Disarm() {
	self.requestLock.Lock()
	defer self.requestLock.Unlock()
	self.armed = nil
}

// How many requests fault acted on.
func (self *FakeCryptoRailRequests) Acted(fault FakeCryptoRailFault) int {
	self.requestLock.Lock()
	defer self.requestLock.Unlock()
	return self.faultActed[fault]
}

// The fault that acts on daemon's method, counted and spent, "" for none.
func (self *FakeCryptoRailRequests) act(daemon string, method string) FakeCryptoRailFault {
	self.requestLock.Lock()
	defer self.requestLock.Unlock()
	for i, armed := range self.armed {
		if armed.daemon != "" && armed.daemon != daemon || armed.method != "" && armed.method != method {
			continue
		}
		if !armed.standing {
			armed.remaining -= 1
			if armed.remaining == 0 {
				self.armed = slices.Delete(self.armed, i, i+1)
			}
		}
		self.faultActed[armed.fault] += 1
		return armed.fault
	}
	return ""
}

func (self *FakeCryptoRailRequests) record(daemon string, method string, params string, errorCode int, fault FakeCryptoRailFault) {
	now := time.Time{}
	if self.clock != nil {
		now = self.clock.Now()
	}
	self.requestLock.Lock()
	defer self.requestLock.Unlock()
	self.requests = append(self.requests, &FakeCryptoRailCall{Time: now, Daemon: daemon, Method: method, Params: params, ErrorCode: errorCode, Fault: fault})
	if errorCode == fakeCryptoRailErrorNoMethod {
		self.unscripted = append(self.unscripted, daemon+"/"+method)
	}
}

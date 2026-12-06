// CTEST-M12-08's request witness (DESIGN-COMPUTE §18, §30.8). The peer comes from the
// accepted connection. A header supplied by the caller cannot stand for an exit.

package computetest

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// A synthetic plan request as received by the fake. Peer includes the socket's source port.
type FakePlanRequest struct {
	At            time.Time
	ConnectionId  uint64
	Peer          netip.AddrPort
	Method        string
	Host          string
	Path          string
	RawQuery      string
	Header        http.Header
	Body          []byte
	BodyTruncated bool
}

// A concurrent, append-only observation of requests delivered to a plan fixture.
type ExitRecorder struct {
	stateLock sync.Mutex
	requests  []FakePlanRequest
}

// Requests returns independent copies in the order their bodies were read.
func (self *ExitRecorder) Requests() []FakePlanRequest {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	requests := slices.Clone(self.requests)
	for i := range requests {
		requests[i].Header = requests[i].Header.Clone()
		requests[i].Body = slices.Clone(requests[i].Body)
	}
	return requests
}

// Retains the received bytes and gives the fixture a separate reader over them.
func (self *ExitRecorder) read(w http.ResponseWriter, request *http.Request, at time.Time, maxByteCount int64) (*http.Request, []byte) {
	peer, _ := netip.ParseAddrPort(request.RemoteAddr)
	observed := FakePlanRequest{
		At: at, ConnectionId: fakeConnectionId(request.Context()), Peer: peer,
		Method: request.Method, Host: request.Host, Path: request.URL.Path, RawQuery: request.URL.RawQuery,
		Header: request.Header.Clone(),
	}
	var readErr error
	if request.Body != nil {
		observed.Body, readErr = io.ReadAll(http.MaxBytesReader(w, request.Body, maxByteCount))
	}
	observed.BodyTruncated = readErr != nil
	self.stateLock.Lock()
	self.requests = append(self.requests, observed)
	self.stateLock.Unlock()
	if readErr != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(readErr, &tooLarge) {
			fakePlanWriteError(w, http.StatusRequestEntityTooLarge, "request_too_large", "computetest: plan request exceeds the fixture bound")
		} else {
			fakePlanWriteError(w, http.StatusBadRequest, FakeOauthInvalidRequest, "computetest: plan request body did not read")
		}
		return nil, nil
	}

	replay := request.Clone(request.Context())
	replay.Body = io.NopCloser(bytes.NewReader(observed.Body))
	return replay, observed.Body
}

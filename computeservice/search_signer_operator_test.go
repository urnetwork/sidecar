// Exercise the actual broker client and its retry policy without a network.
package computeservice

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/model"
)

// A synthetic peer on the authenticated operator channel. Each call records
// the request's exact bytes, then supplies the next status and answer.
type testOperatorTransport struct {
	requests [][]byte
	replies  [][]byte
	status   int
	inFlight func()
}

// Check the same path that the isolated signer serves.
func (self *testOperatorTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	defer request.Body.Close()
	if request.Method != http.MethodPost || request.URL.Path != SearchSignerOperatorStopPath || len(self.replies) == 0 {
		return nil, ErrSearchSignerCall
	}
	body, err := io.ReadAll(request.Body)
	if err != nil {
		return nil, err
	}
	self.requests = append(self.requests, body)
	reply := self.replies[0]
	self.replies = self.replies[1:]
	if self.inFlight != nil {
		self.inFlight()
		self.inFlight = nil
	}
	return &http.Response{StatusCode: self.status, Body: io.NopCloser(bytes.NewReader(reply))}, nil
}

// Use the registered client constructor with a local test transport.
func (self *testOperatorTransport) client(t *testing.T) SearchSignerOperatorClient {
	t.Helper()
	client, err := NewSearchSignerHttpClient("https://signer.invalid", &http.Client{Transport: self}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return client.(SearchSignerOperatorClient)
}

// What a client asks a signer goes to that signer alone: a redirect is its answer.
func TestSearchSignerClientFollowsNoRedirect(t *testing.T) {
	hosts := []string{}
	client, err := NewSearchSignerHttpClient("https://signer.invalid", &http.Client{Transport: testSignerMoved(func(request *http.Request) {
		hosts = append(hosts, request.URL.Host)
	})}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.(SearchSignerOperatorClient).OperatorStop(t.Context(), 1); !errors.Is(err, ErrSearchSignerCall) || !slices.Equal(hosts, []string{"signer.invalid"}) {
		t.Fatalf("a redirected call reached %v and came to %v", hosts, err)
	}
}

// A signer that sends every request, body and all, on to another host.
type testSignerMoved func(request *http.Request)

func (self testSignerMoved) RoundTrip(request *http.Request) (*http.Response, error) {
	defer request.Body.Close()
	self(request)
	return &http.Response{StatusCode: http.StatusPermanentRedirect, Header: http.Header{"Location": {"https://other.invalid" + request.URL.Path}},
		Body: http.NoBody, Request: request}, nil
}

// A zero acknowledgment must be explicit. An absent, incompatible, delayed
// or ambiguous answer cannot establish that a later stop was delivered.
func TestSearchSignerOperatorWire(t *testing.T) {
	transport := &testOperatorTransport{status: http.StatusOK, replies: [][]byte{{8, 0}, nil}}
	client := transport.client(t)
	if _, err := client.OperatorStop(t.Context(), -1); err == nil || len(transport.requests) != 0 {
		t.Fatal("sent a negative decision")
	}
	if answer, err := client.OperatorStop(t.Context(), 0); err != nil || answer.Revision == nil || answer.GetRevision() != 0 ||
		!slices.Equal(transport.requests[0], []byte{8, 0}) {
		t.Fatal("lost an explicit initial decision")
	}
	if _, err := client.OperatorStop(t.Context(), 0); err == nil {
		t.Fatal("accepted an empty answer as revision zero")
	}
	host := &testChainControl{state: model.ComputeChainStopState{Revision: 3, SignerRevision: 1}}
	for _, reply := range [][]byte{nil, {8}, {8, 2}, {8, 4}, {8, 2, 8, 3}, {8, 3, 24, 1}, {8, 3, 16, 1, 16, 0}} {
		transport.replies = [][]byte{reply}
		if err := computeSyncSignerStop(t.Context(), host, client); err == nil || host.state.Revision != 3 || host.state.SignerRevision != 1 {
			t.Fatalf("accepted %x for a pending stop: %+v", reply, host.state)
		}
	}
	// A peer without this route cannot establish enforcement.
	transport.status = http.StatusNotFound
	transport.replies = [][]byte{{8, 3}, {8, 3}}
	if err := computeSyncSignerStop(t.Context(), host, client); err == nil || host.state.SignerRevision != 1 {
		t.Fatal("an unsupported signer acknowledged the stop")
	}
	transport.status = http.StatusOK
	if err := computeSyncSignerStop(t.Context(), host, client); err != nil || host.state.Revision != 3 || host.state.SignerRevision != 3 {
		t.Fatal("the exact retry did not acknowledge the stop")
	}
}

// An earlier signer's report remains evidence of an independent stop even
// though its answer cannot acknowledge a newer operator decision.
func TestSearchSignerStaleIncident(t *testing.T) {
	host := &testChainControl{state: model.ComputeChainStopState{Revision: 2, SignerRevision: 1}}
	link := &testOperatorTransport{status: http.StatusOK, replies: [][]byte{{8, 1, 16, 1}, {8, 3}}}
	client := link.client(t)
	if err := computeSyncSignerStop(t.Context(), host, client); err == nil || host.state.Revision != 3 || host.state.SignerRevision != 1 {
		t.Fatalf("a stale answer lost the incident or acknowledged a stop: %+v", host.state)
	}
	if err := computeSyncSignerStop(t.Context(), host, client); err != nil || host.state.Revision != 3 || host.state.SignerRevision != 3 {
		t.Fatal("a later false report cleared the incident or lost its acknowledgment")
	}
}

// The operator clears while a watcher's report is in flight. The broker must
// stop the new revision and deliver that decision before accepting a reply.
func TestSearchSignerIncidentDuringClear(t *testing.T) {
	host := &testChainControl{state: model.ComputeChainStopState{Revision: 1}}
	link := &testOperatorTransport{status: http.StatusOK, replies: [][]byte{{8, 1, 16, 1}, {8, 3, 16, 1}}, inFlight: func() {
		host.state.Revision = 2
	}}
	if err := computeSyncSignerStop(t.Context(), host, link.client(t)); err != nil || host.state.Revision != 3 || host.state.SignerRevision != 3 ||
		len(link.requests) != 2 || !slices.Equal(link.requests[1], []byte{8, 3}) {
		t.Fatalf("the clear erased a new incident: %+v, %v", host.state, err)
	}
}

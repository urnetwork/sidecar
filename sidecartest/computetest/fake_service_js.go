//go:build js && sidecar_page

// Worker fixtures keep the actual HTTP and TLS handlers but pass connections
// over a buffered memory stream. A browser page cannot reach the services
// or serve as the transport for a failed dial.
package computetest

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/urnetwork/sidecar/sidecartest"
)

// A connection number, local to one fixture. FakeWeb associates the
// address of each request with the address previously checked at dial.
type fakePipeAddress uint64

// A pipe never represents an IP route.
func (self fakePipeAddress) Network() string { return "pipe" }

// Distinguish the client's end of each synthetic connection.
func (self fakePipeAddress) String() string { return "fixture-" + strconv.FormatUint(uint64(self), 10) }

// A synchronous handoff. A canceled dial cannot strand a connection in a queue.
type fakePipeListener struct {
	next     chan net.Conn
	closed   chan struct{}
	stop     sync.Once
	sequence atomic.Uint64
}

// Share the test transport with the synthetic OAuth API. The listener
// and dial function belong only to this fixture.
func NewWorkerServiceListener() (net.Listener, func(context.Context) (net.Conn, error)) {
	listener := &fakePipeListener{next: make(chan net.Conn), closed: make(chan struct{})}
	return listener, listener.dial
}

// The standard test server still supplies all TLS policy and request accounting.
func newFakeServiceServer(handler http.Handler) (*httptest.Server, fakeServiceDial) {
	listener, dial := NewWorkerServiceListener()
	return &httptest.Server{Listener: listener, Config: &http.Server{Handler: handler}}, dial
}

// Hand one pair to the server or close both ends on failure.
func (self *fakePipeListener) dial(ctx context.Context) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Allow both TLS peers to write or cancel a handshake simultaneously.
	id := fakePipeAddress(self.sequence.Add(1))
	client, server := sidecartest.NewMxPipe(id, self.Addr())
	var err error
	select {
	case self.next <- server:
		return client, nil
	case <-ctx.Done():
		err = ctx.Err()
	case <-self.closed:
		err = net.ErrClosed
	}
	client.Close()
	server.Close()
	return nil, err
}

// A listener belongs to a single test server.
func (self *fakePipeListener) Addr() net.Addr { return fakePipeAddress(0) }

// End the server's accept loop as soon as the fixture is closed.
func (self *fakePipeListener) Accept() (net.Conn, error) {
	select {
	case conn := <-self.next:
		return conn, nil
	case <-self.closed:
		return nil, net.ErrClosed
	}
}

// Release pending accepts and dials.
func (self *fakePipeListener) Close() error {
	self.stop.Do(func() { close(self.closed) })
	return nil
}

// ExistingDesktopGrant creates a synthetic grant on this test issuer for
// a connection the desktop already made. The page never starts sign-in.
func (self *FakeOauthIssuer) ExistingDesktopGrant(user, clientId string, scopes []string) []byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	client := self.clients[clientId]
	if client == nil || self.users[user] == nil || len(scopes) == 0 ||
		client.args.Platform != FakeOauthPlatformDesktop && client.args.Platform != FakeOauthPlatformAny {
		return nil
	}
	grant := self.newGrantWithLock(user, client, scopes, true)
	return []byte(grant.current.token)
}

// What the issuer answered a sign-in that another device of the person made.
type FakeOauthExistingSignIn struct {
	RefreshToken string
	IdToken      string
	Scopes       []string
}

// ExistingSignIn grants user's sign-in with clientId for scopes as the code's exchange does, with the ID token for
// nonce. No authorization and no request is recorded: the page sent none.
func (self *FakeOauthIssuer) ExistingSignIn(user, clientId string, scopes []string, nonce string) (*FakeOauthExistingSignIn, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	client := self.clients[clientId]
	if client == nil || self.users[user] == nil || len(scopes) == 0 {
		return nil, fmt.Errorf("%w: a sign-in of user %q with client %q", ErrFakeOauthUnknown, user, clientId)
	}
	grant := self.newGrantWithLock(user, client, scopes, self.issuesRefreshTokenWithLock(client, scopes))
	answer, refusal := self.tokenAnswerWithLock(grant, grant.current, grant.scopes, nonce, nil)
	if refusal != nil {
		return nil, fmt.Errorf("%w: %s", ErrFakeOauthUnknown, refusal.description)
	}
	signIn := &FakeOauthExistingSignIn{Scopes: slices.Clone(scopes)}
	signIn.RefreshToken, _ = answer["refresh_token"].(string)
	signIn.IdToken, _ = answer["id_token"].(string)
	return signIn, nil
}

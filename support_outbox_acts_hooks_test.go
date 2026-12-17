//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

package sidecar

// Discard's one ordering with a post (support_outbox_acts.go): a post claims its message before anything of it leaves,
// and Discard waits for a claimed post to end, so it never removes a message under a post in flight. The barrier where
// Discard begins to wait holds the order: the post is held at the service's door, Discard reaches its wait, and only
// then does the post go.

import (
	"context"
	"net/http"
	"testing"
)

// A transport that holds the first message post until released.
type testSupportPostTransport struct {
	base    http.RoundTripper
	held    chan struct{}
	release chan struct{}
}

func (self *testSupportPostTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Method == http.MethodPost && request.URL.Path == "/v1/entries" {
		self.held <- struct{}{}
		<-self.release
	}
	return self.base.RoundTrip(request)
}

func TestSupportDiscardWaitsForAPostInFlight(t *testing.T) {
	world := newTestSupportWorld(t)
	transport := &testSupportPostTransport{base: world.service.client().Transport, held: make(chan struct{}, 1), release: make(chan struct{})}
	world.client.service = newSupportService(&http.Client{Transport: transport}, world.client.settings)
	sent, err := world.send(testSupportPersonArgs("The VPN drops after sleep."))
	if err != nil {
		t.Fatal(err)
	}
	passed := make(chan struct{})
	go func() {
		defer close(passed)
		world.pass()
	}()
	testAwait(t, transport.held, "the post, held at the service's door")

	waiting := make(chan struct{}, 1)
	SetTestHooks(&TestHooks{Barrier: func(name string, key string) {
		if name == "support_outbox.discard.wait" && key == sent.ClientRef {
			waiting <- struct{}{}
		}
	}})
	t.Cleanup(func() { SetTestHooks(nil) })
	discarded := make(chan error, 1)
	go func() { discarded <- world.client.Discard(context.Background(), sent.ClientRef) }()
	testAwait(t, waiting, "Discard, waiting for the post in flight")
	transport.release <- struct{}{}

	if err := testAwait(t, discarded, "Discard's answer"); SupportRefusalOf(err) != SupportRefusalNotFound {
		t.Fatalf("Discard of a message its post took answered %v", err)
	}
	testAwait(t, passed, "the pass")
	if posts := world.service.snapshot(); len(posts) != 1 || posts[0].idempotencyKey != sent.ClientRef {
		t.Fatalf("posts %+v", posts)
	}
	if item, err := world.client.outboxItem(sent.ClientRef); err != nil || item.State != supportOutboxPosted {
		t.Fatalf("the posted message's descriptor: %+v, %v", item, err)
	}
}

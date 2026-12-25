//go:build sidecar_testhooks && !sidecar_http && !js

package sidecar

import (
	"context"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
)

// The answer to one request is lost, whose handler ran, and the next request's is heard.
func TestLoseAnswerLosesOne(t *testing.T) {
	fixture := newTestSubprotocol(t, nil)
	sourceId, peer := connect.NewId(), testNetworkPeer("a")
	fixture.verify(sourceId, "a")
	served := make(chan uint64, 3)
	remove, err := fixture.subprotocol.Handle(testCallType, func(ctx context.Context, request *SubprotocolRequest) ([]byte, error) {
		served <- request.RequestId
		return nil, nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	restore, err := fixture.subprotocol.LoseAnswerForTest(testCallType)
	if err != nil {
		t.Fatal(err)
	}
	for _, lost := range []bool{true, false} {
		request := testRequest(testCallType, []byte("x"))
		fixture.receive(sourceId, request, peer)
		testAwait(t, served, "the handler")
		if answer := fixture.nextSent(t).envelope; answer.Type != uint32(testCallType)+1 || (answer.RequestId != request.RequestId) != lost {
			t.Fatalf("the answer to request %d names %d, lost %t", request.RequestId, answer.RequestId, lost)
		}
	}
	if !restore() {
		t.Fatal("no answer was lost")
	}
	if _, err := fixture.subprotocol.LoseAnswerForTest(protocol.MessageType(0x8F01)); err == nil {
		t.Fatal("took over a type nothing serves")
	}
}

// A type a test takes over, or gives back, is served at every moment between: a request that found nothing there would be
// refused, as by a peer that lacks the feature.
func TestHandlerTakenOverNeverLapses(t *testing.T) {
	subprotocol := newTestSubprotocol(t, nil).subprotocol
	handler := func(ctx context.Context, request *SubprotocolRequest) ([]byte, error) { return nil, nil }
	remove, err := subprotocol.Handle(testCallType, handler, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	standing := func() *subprotocolDispatch {
		subprotocol.stateLock.Lock()
		defer subprotocol.stateLock.Unlock()
		return subprotocol.messageTypeDispatches[uint32(testCallType)]
	}
	registered := standing()
	for name, takeOver := range map[string]func() (func(), error){
		"an answer to lose": func() (func(), error) {
			restore, err := subprotocol.LoseAnswerForTest(testCallType)
			return func() { restore() }, err
		},
		"another handler": func() (func(), error) {
			return subprotocol.ReplaceHandlerForTest(testCallType, handler, nil)
		},
	} {
		ended, lapses := make(chan struct{}), make(chan int, 1)
		go func() {
			count := 0
			for {
				if standing() == nil {
					count += 1
				}
				select {
				case <-ended:
					lapses <- count
					return
				default:
				}
			}
		}()
		for range 20000 {
			restore, err := takeOver()
			if err != nil {
				t.Fatal(err)
			}
			restore()
		}
		close(ended)
		if count := <-lapses; count != 0 {
			t.Errorf("%s: nothing served the type at %d looks", name, count)
		}
		if standing() != registered {
			t.Errorf("%s: the component's own handler did not come back", name)
		}
	}
}

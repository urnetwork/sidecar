package sidecar

// Answers of a store that are cut in their middle (sendRead): asked for again where the read may be, never taken as whole.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"testing/iotest"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A store that answers each read with the same frames, whose first answers end as cuts says.
type evsTestCutStore struct {
	reply []byte
	cuts  []evsTestCut
	count int
}

// An answer that stops after byteCount bytes with err, or a negative count for one lost before its first byte.
type evsTestCut struct {
	byteCount int
	err       error
}

// Gives the reply cut as the next cut says, then whole.
func (self *evsTestCutStore) RoundTrip(request *http.Request) (*http.Response, error) {
	self.count += 1
	var body io.Reader = bytes.NewReader(self.reply)
	if self.count <= len(self.cuts) {
		cut := self.cuts[self.count-1]
		if cut.byteCount < 0 {
			return nil, cut.err
		}
		body = io.MultiReader(bytes.NewReader(self.reply[:cut.byteCount]), iotest.ErrReader(cut.err))
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, ContentLength: -1, Body: io.NopCloser(body), Request: request}, nil
}

// A read whose answer is cut at its first, a middle or its last frame is asked for again and answers whole, its blobs in
// the read's budget once. One cut each time ends after the same few requests as one lost before its first byte, with what
// cut it; one that ran out of time, or that its store ended too soon, is asked for once.
func TestEvsReadAsksAgainWhereItsAnswerIsCut(t *testing.T) {
	refId, slotId := evsTestId("ref"), evsTestId("slot")
	halves := [][]byte{bytes.Repeat([]byte("a"), 300), bytes.Repeat([]byte("b"), 200)}
	object := func(offset int, body []byte) *protocol.EvsReadFrame {
		return &protocol.EvsReadFrame{Object: &protocol.EvsReadObject{Kind: protocol.EvsReadObjectKind_EVS_READ_OBJECT_SLOT, Id: slotId.Bytes(), Offset: uint32(offset), Body: body}}
	}
	reply, ends := []byte{}, []int{}
	for _, frame := range []*protocol.EvsReadFrame{
		{Head: &protocol.EvsHeadSummary{RefId: refId.Bytes(), Version: 3}}, object(0, halves[0]), object(len(halves[0]), halves[1]), {End: true},
	} {
		encoded, err := EncodeEvsReadFrame(frame)
		if err != nil {
			t.Fatal(err)
		}
		reply = append(reply, encoded...)
		ends = append(ends, len(reply))
	}
	dropped := io.ErrUnexpectedEOF
	tests := []struct {
		name  string
		cuts  []evsTestCut
		count int
		want  error
		not   error
	}{
		{name: "whole", count: 1},
		{name: "in the first frame", cuts: []evsTestCut{{byteCount: 2, err: dropped}}, count: 2},
		{name: "in the head", cuts: []evsTestCut{{byteCount: ends[0] - 1, err: dropped}}, count: 2},
		{name: "between two frames of one object", cuts: []evsTestCut{{byteCount: ends[1], err: dropped}}, count: 2},
		{name: "in a middle frame", cuts: []evsTestCut{{byteCount: ends[1] + 40, err: dropped}}, count: 2},
		{name: "before the last frame", cuts: []evsTestCut{{byteCount: ends[2], err: dropped}}, count: 2},
		{name: "in the last frame", cuts: []evsTestCut{{byteCount: ends[3] - 1, err: dropped}}, count: 2},
		{name: "before and after its first byte", cuts: []evsTestCut{{byteCount: -1, err: io.EOF}, {byteCount: ends[1], err: dropped}, {byteCount: -1, err: io.EOF}}, count: 4},
		{name: "each time", cuts: []evsTestCut{{byteCount: ends[1], err: dropped}, {byteCount: -1, err: io.EOF}, {byteCount: ends[2], err: dropped}, {byteCount: ends[0], err: dropped}, {byteCount: ends[0], err: dropped}}, count: 4,
			want: ErrEvsReplyCut, not: ErrEvsReplyInvalid},
		{name: "by its deadline", cuts: []evsTestCut{{byteCount: ends[1], err: context.Canceled}}, count: 1, want: context.Canceled, not: ErrEvsReplyInvalid},
		{name: "by its store", cuts: []evsTestCut{{byteCount: ends[2], err: io.EOF}}, count: 1, want: ErrEvsReplyInvalid, not: ErrEvsReplyCut},
	}
	for _, test := range tests {
		client := newEvsTestClient(t, nil, newEvsTestStore(t)).client
		store := &evsTestCutStore{reply: reply, cuts: test.cuts}
		client.http.transport = store
		budget := NewBlobBudget(1024 * 1024)
		read, objects, err := client.postReadWithin(t.Context(), evsTestId("repo"), &protocol.EvsReadRequest{RefId: refId.Bytes()}, budget)
		if store.count != test.count {
			t.Errorf("%s: %d requests, want %d", test.name, store.count, test.count)
		}
		if test.want != nil {
			if !errors.Is(err, test.want) || errors.Is(err, test.not) || read != nil || objects != nil {
				t.Errorf("%s: %v, %v, %v", test.name, read, objects, err)
			}
		} else if err != nil {
			t.Errorf("%s: %v", test.name, err)
		} else {
			if body, ok := objects.slot(slotId.Bytes()); !ok || !bytes.Equal(body, bytes.Join(halves, nil)) || read.head.GetVersion() != 3 {
				t.Errorf("%s: read %d bytes at version %d", test.name, len(body), read.head.GetVersion())
			}
			objects.close()
		}
		if left := budget.left.Load(); left != 1024*1024 {
			t.Errorf("%s: %d bytes of the read's budget left", test.name, left)
		}
	}
}

// STORE-5: another device keeps the store and restarts, and its link ends a read in the middle of the answer as it ends one
// of a device that fell silent. The read goes once more and answers whole; one cut again ends with what cut it, and one
// whose device is away by then says so. A person's git fetch failed there with "the repo cannot be read from evs now".
func TestEvsReadOfAHolderGoesOnceMoreWhereItsAnswerIsCut(t *testing.T) {
	reply := []byte{}
	for _, frame := range []*protocol.EvsReadFrame{{Head: &protocol.EvsHeadSummary{RefId: evsTestId("ref").Bytes(), Version: 3}}, {End: true}} {
		encoded, err := EncodeEvsReadFrame(frame)
		if err != nil {
			t.Fatal(err)
		}
		reply = append(reply, encoded...)
	}
	cut := evsTestCut{byteCount: len(reply) - 1, err: evsTestHolderSilentError()}
	offline := evsTestCut{byteCount: -1, err: &EvsHolderOfflineError{HolderId: evsTestId("the NAS"), Holder: "nas", Err: ErrStorageHolderOffline}}
	for _, test := range []struct {
		name string
		cuts []evsTestCut
		want error
	}{
		{name: "it restarted", cuts: []evsTestCut{cut}},
		{name: "it cuts each answer", cuts: []evsTestCut{cut, cut, cut}, want: ErrEvsReplyCut},
		{name: "it went away", cuts: []evsTestCut{cut, offline, offline}, want: ErrEvsHolderOffline},
	} {
		client := newEvsTestClient(t, nil, newEvsTestStore(t)).client
		holder := &evsTestCutStore{reply: reply, cuts: test.cuts}
		if err := client.SetStoreEndpoint(StorageEndpoint{Url: "https://evs.example", Transport: holder, PeerAuthenticated: true}); err != nil {
			t.Fatal(err)
		}
		read, objects, err := client.postRead(t.Context(), evsTestId("repo"), &protocol.EvsReadRequest{RefId: evsTestId("ref").Bytes()})
		if holder.count != 2 {
			t.Errorf("%s: %d requests, want 2", test.name, holder.count)
		}
		if test.want != nil {
			if !errors.Is(err, test.want) {
				t.Errorf("%s: %v", test.name, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", test.name, err)
			continue
		}
		objects.close()
		if version := read.head.GetVersion(); version != 3 {
			t.Errorf("%s: read version %d", test.name, version)
		}
	}
}

// How a holder's link ends a stream with a device that it takes for silent, or that restarted: a stream's read error, its
// cause in words, since the browser's builds have no link and none of its types.
func evsTestHolderSilentError() error {
	return &net.OpError{Op: "read", Net: "ur", Err: errors.New("socket stream reset: RST_PEER_TIMEOUT")}
}

// A read its caller ended while the answer came is the caller's end, not an answer of the store's.
func TestEvsReadCutByItsCaller(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	client := newEvsTestClient(t, nil, newEvsTestStore(t)).client
	count := 0
	client.http.transport = evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		count += 1
		cancel()
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(iotest.ErrReader(context.Canceled)), Request: request}, nil
	})
	if _, _, err := client.postRead(ctx, evsTestId("repo"), &protocol.EvsReadRequest{RefId: evsTestId("ref").Bytes()}); err != context.Canceled || count != 1 {
		t.Fatalf("%v after %d requests", err, count)
	}
}

// A read whose store says nothing until the request's time is over is told as late, since the cancel that net/http
// answers it with is the request's own and no caller's.
func TestEvsReadPastItsTimeIsLate(t *testing.T) {
	client := newEvsTestClient(t, nil, newEvsTestStore(t)).client
	clock := &evsTestEndingClock{Clock: client.http.clock, timeout: client.http.settings.RequestTimeout}
	client.http.clock = clock
	count := 0
	client.http.transport = evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		count += 1
		clock.end()
		<-request.Context().Done()
		return nil, request.Context().Err()
	})
	if _, _, err := client.postRead(t.Context(), evsTestId("repo"), &protocol.EvsReadRequest{RefId: evsTestId("ref").Bytes()}); !errors.Is(err, ErrEvsReplyLate) || count != 1 {
		t.Fatalf("%v after %d requests", err, count)
	}
}

// In a browser a store that falls silent in the middle of its answer holds a read until the request's time is over, which
// is told as an answer cut short, and is asked for once; a caller that ends the read is answered at once.
func TestEvsReadOfASilentAnswerInABrowserEnds(t *testing.T) {
	head, err := EncodeEvsReadFrame(&protocol.EvsReadFrame{Head: &protocol.EvsHeadSummary{RefId: evsTestId("ref").Bytes(), Version: 3}})
	if err != nil {
		t.Fatal(err)
	}
	for _, byCaller := range []bool{false, true} {
		client := newEvsTestClient(t, nil, newEvsTestStore(t)).client
		clock := &evsTestEndingClock{Clock: client.http.clock, timeout: client.http.settings.RequestTimeout}
		client.http.clock = clock
		client.http.fetches = true
		ctx, cancel := context.WithCancel(t.Context())
		count := 0
		body := newSilentBody(string(head), func() {
			if byCaller {
				cancel()
			} else {
				clock.end()
			}
		})
		client.http.transport = &absoluteUrlTransport{fetches: true, transport: evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
			count += 1
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, ContentLength: -1, Body: body, Request: request}, nil
		})}
		ended := make(chan error, 1)
		go func() {
			_, _, err := client.postRead(ctx, evsTestId("repo"), &protocol.EvsReadRequest{RefId: evsTestId("ref").Bytes()})
			ended <- err
		}()
		select {
		case err := <-ended:
			if byCaller && err != context.Canceled || !byCaller && !errors.Is(err, ErrEvsReplyCut) || count != 1 {
				t.Errorf("by its caller %t: %v after %d requests", byCaller, err, count)
			}
		case <-time.After(30 * time.Second):
			body.Close()
			t.Fatalf("by its caller %t: the read did not end", byCaller)
		}
		cancel()
	}
}

// A clock whose waits of timeout end as the test says.
type evsTestEndingClock struct {
	Clock
	timeout time.Duration
	end     func()
}

// Keeps the one length of wait for the test to end as well.
func (self *evsTestEndingClock) AfterFunc(timeout time.Duration, function func()) func() bool {
	if timeout == self.timeout {
		self.end = function
	}
	return self.Clock.AfterFunc(timeout, function)
}

// A browser's fetch says one thing of every loss, so a read lost there is asked for again whatever lost it, as few times
// as one whose connection ended elsewhere, and what comes of it at the end is no answer and no refusal.
func TestEvsReadAsksAgainWhereABrowserSaysOnlyThatItFailed(t *testing.T) {
	reply := []byte{}
	for _, frame := range []*protocol.EvsReadFrame{{Head: &protocol.EvsHeadSummary{RefId: evsTestId("ref").Bytes(), Version: 3}}, {End: true}} {
		encoded, err := EncodeEvsReadFrame(frame)
		if err != nil {
			t.Fatal(err)
		}
		reply = append(reply, encoded...)
	}
	lost := evsTestCut{byteCount: -1, err: errors.New("net/http: fetch() failed: TypeError: Failed to fetch")}
	for _, test := range []struct {
		name    string
		fetches bool
		offline bool
		cuts    []evsTestCut
		count   int
		fails   bool
	}{
		{name: "once in a browser", fetches: true, cuts: []evsTestCut{lost}, count: 2},
		{name: "in the middle in a browser", fetches: true, cuts: []evsTestCut{{byteCount: 3, err: errors.New("network error")}}, count: 2},
		{name: "each time in a browser", fetches: true, cuts: []evsTestCut{lost, lost, lost, lost, lost}, count: 4, fails: true},
		{name: "in a browser with no network", fetches: true, offline: true, cuts: []evsTestCut{lost}, count: 1, fails: true},
		{name: "a dial that failed elsewhere", cuts: []evsTestCut{lost}, count: 1, fails: true},
	} {
		client := newEvsTestClient(t, nil, newEvsTestStore(t)).client
		store := &evsTestCutStore{reply: reply, cuts: test.cuts}
		client.http.transport, client.http.fetches, client.http.offline = store, test.fetches, func() bool { return test.offline }
		read, _, err := client.postRead(t.Context(), evsTestId("repo"), &protocol.EvsReadRequest{RefId: evsTestId("ref").Bytes()})
		if store.count != test.count {
			t.Errorf("%s: %d requests, want %d", test.name, store.count, test.count)
		}
		if test.fails {
			if err == nil || !StoreUnanswered(err) {
				t.Errorf("%s: %v is not said to be unanswered", test.name, err)
			}
		} else if err != nil || read.head.GetVersion() != 3 {
			t.Errorf("%s: %v, %v", test.name, read, err)
		}
	}
	if StoreUnanswered(nil) || StoreUnanswered(ErrEvsPathAbsent) || StoreUnanswered(&EvsError{Status: http.StatusForbidden}) {
		t.Error("an answer counts as none")
	}
}

// What a cut answer means to who asked: a delivery, a listing and a lease go again, as after no answer at all, where a
// malformed one ends them.
func TestEvsReplyCutIsNoAnswer(t *testing.T) {
	cut, invalid := evsReplyCut("GET /evs/v1/repos/{repo_id}/log", io.ErrUnexpectedEOF), ErrEvsReplyInvalid
	if !evsDeliveryRetries(cut, false) || evsDeliveryRetries(invalid, false) {
		t.Error("a delivery takes a cut answer for a malformed one")
	}
	if final, _ := evsLeaseRefusalOf(cut); final {
		t.Error("a lease ends with a cut answer")
	}
	if final, _ := evsLeaseRefusalOf(invalid); !final {
		t.Error("a lease goes on after a malformed answer")
	}
	client := newEvsTestClient(t, nil, newEvsTestStore(t)).client
	subscriber := &evsSubscriber{client: client}
	if wait := subscriber.refDiscoveryRetryWait(evsTestId("repo"), cut); wait != client.settings.ReadRetryWait {
		t.Errorf("a listing cut on its way is asked for again after %s", wait)
	}
	if wait := subscriber.refDiscoveryRetryWait(evsTestId("repo"), invalid); wait != 0 {
		t.Errorf("a malformed listing is asked for again after %s", wait)
	}
}

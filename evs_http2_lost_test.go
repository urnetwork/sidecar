package sidecar

// Answers of hosted evs that are lost on HTTP/2, which the lb speaks to every device: net/http has errors of its own for
// them, by which a read must know that it may ask again (storeAnswerLost).

import (
	"bytes"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// An lb that answers each request with body, its first answers ended too soon as ends says.
type evsTestHttp2Front struct {
	body  []byte
	ends  []evsTestHttp2End
	count atomic.Int64
}

// The end of an answer after byteCount bytes of its body, or before its head for a negative count: code resets its
// stream. For http2.ErrCodeNo the lb says GOAWAY instead and ends the connection.
type evsTestHttp2End struct {
	byteCount int
	code      http2.ErrCode
}

// Starts the lb for the length of the test. The server's Client speaks HTTP/2 to it.
func (self *evsTestHttp2Front) start(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.EnableHTTP2 = true
	server.Config.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){
		http2.NextProtoTLS: func(_ *http.Server, conn *tls.Conn, _ http.Handler) { self.serve(conn) },
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

// Answers a connection's requests, none of which has a body, until a write or a read of it fails.
func (self *evsTestHttp2Front) serve(conn *tls.Conn) {
	if _, err := io.ReadFull(conn, make([]byte, len(http2.ClientPreface))); err != nil {
		return
	}
	framer := http2.NewFramer(conn, conn)
	err := framer.WriteSettings()
	for err == nil {
		var frame http2.Frame
		if frame, err = framer.ReadFrame(); err != nil {
			return
		}
		switch frame := frame.(type) {
		case *http2.SettingsFrame:
			if !frame.IsAck() {
				err = framer.WriteSettingsAck()
			}
		case *http2.HeadersFrame:
			index := int(self.count.Add(1)) - 1
			if len(self.ends) <= index {
				err = evsTestHttp2Answer(framer, frame.StreamID, self.body, true)
				continue
			}
			end := self.ends[index]
			if 0 <= end.byteCount {
				err = evsTestHttp2Answer(framer, frame.StreamID, self.body[:end.byteCount], false)
			}
			if err != nil {
				return
			}
			if end.code != http2.ErrCodeNo {
				err = framer.WriteRSTStream(frame.StreamID, end.code)
				continue
			}
			if framer.WriteGoAway(frame.StreamID, http2.ErrCodeNo, nil) == nil && conn.CloseWrite() == nil {
				// a connection closed over unread bytes is reset, which could overtake the GOAWAY
				io.Copy(io.Discard, conn)
			}
			return
		}
	}
}

// Sends a 200's head and body on a stream, which ends there where ended says so.
func evsTestHttp2Answer(framer *http2.Framer, streamId uint32, body []byte, ended bool) error {
	head := &bytes.Buffer{}
	if err := hpack.NewEncoder(head).WriteField(hpack.HeaderField{Name: ":status", Value: "200"}); err != nil {
		return err
	}
	if err := framer.WriteHeaders(http2.HeadersFrameParam{StreamID: streamId, BlockFragment: head.Bytes(), EndHeaders: true}); err != nil {
		return err
	}
	return framer.WriteData(streamId, ended, body)
}

// A read whose answer HTTP/2 loses is asked for again and answered, as few times as one whose connection ended on
// HTTP/1.1, whether its stream alone was reset or the lb went away with the connection, before the answer's head or in
// its middle. A push is not, nor a read whose request was refused as malformed.
func TestEvsReadAsksAgainWhereHttp2LosesItsAnswer(t *testing.T) {
	body, err := proto.Marshal(&protocol.EvsRefsReply{Format: 1, PushSequence: 42})
	if err != nil {
		t.Fatal(err)
	}
	died, went := http2.ErrCodeInternal, http2.ErrCodeNo
	for _, test := range []struct {
		name  string
		ends  []evsTestHttp2End
		push  bool
		count int64
		fails bool
	}{
		{name: "whole", count: 1},
		{name: "a stream reset before its head", ends: []evsTestHttp2End{{byteCount: -1, code: died}}, count: 2},
		{name: "a stream reset in its middle", ends: []evsTestHttp2End{{byteCount: 1, code: died}}, count: 2},
		{name: "an lb gone before the head", ends: []evsTestHttp2End{{byteCount: -1, code: went}}, count: 2},
		{name: "an lb gone in the middle", ends: []evsTestHttp2End{{byteCount: 1, code: went}}, count: 2},
		{name: "one after the other", ends: []evsTestHttp2End{{byteCount: 1, code: went}, {byteCount: -1, code: died}, {byteCount: 1, code: died}}, count: 4},
		{name: "each time", ends: []evsTestHttp2End{{byteCount: 1, code: died}, {byteCount: -1, code: went}, {byteCount: -1, code: died}, {byteCount: 1, code: went}}, count: 4, fails: true},
		{name: "a push", ends: []evsTestHttp2End{{byteCount: -1, code: died}}, push: true, count: 1, fails: true},
		{name: "a malformed request", ends: []evsTestHttp2End{{byteCount: -1, code: http2.ErrCodeProtocol}}, count: 1, fails: true},
	} {
		front := &evsTestHttp2Front{body: body, ends: test.ends}
		server := front.start(t)
		client := newEvsTestClient(t, nil, newEvsTestStore(t))
		// net/http's own errors, which no browser's fetch gives, also where the tests run in a Worker's shape
		client.client.http.baseUrl, client.client.http.transport, client.client.http.fetches = server.URL, server.Client().Transport, false
		reply := &protocol.EvsRefsReply{}
		err := client.client.http.callMessage(t.Context(), &evsCall{route: "GET /evs/v1/repos/{repo_id}/refs", method: http.MethodGet,
			path: "/evs/v1/repos/" + evsUrlId(evsTestId("repo")) + "/refs", repoId: evsTestId("repo"), role: evsScopeRead, retry: !test.push}, reply)
		if count := front.count.Load(); count != test.count {
			t.Errorf("%s: %d requests, want %d: %v", test.name, count, test.count, err)
		}
		if test.fails {
			if err == nil || !StoreUnanswered(err) {
				t.Errorf("%s: %v is not said to be unanswered", test.name, err)
			}
		} else if err != nil || reply.GetPushSequence() != 42 {
			t.Errorf("%s: %v, %v", test.name, reply, err)
		}
	}
}

// A listing of a repo's refs is asked for again as any read is, also where its answer is cut in its middle, and one that is
// lost each time is made again soon: a hint's listing given up for good is next made at the hourly resync.
func TestEvsRefsListingAsksAgainWhereHttp2LosesItsAnswer(t *testing.T) {
	body, err := proto.Marshal(&protocol.EvsRefsReply{Format: 1, PushSequence: 42})
	if err != nil {
		t.Fatal(err)
	}
	died, went := http2.ErrCodeInternal, http2.ErrCodeNo
	for _, end := range []evsTestHttp2End{{byteCount: 1, code: died}, {byteCount: -1, code: died}, {byteCount: 1, code: went}, {byteCount: -1, code: went}} {
		for _, lost := range []int{1, 8} {
			front := &evsTestHttp2Front{body: body, ends: slices.Repeat([]evsTestHttp2End{end}, lost)}
			server := front.start(t)
			client := newEvsTestClient(t, nil, newEvsTestStore(t)).client
			client.http.baseUrl, client.http.transport = server.URL, server.Client().Transport
			repoId := evsTestId("repo")
			reply, _, err := client.Repo(repoId).listRefHeads(t.Context(), nil)
			if lost == 1 {
				if err != nil || reply.GetPushSequence() != 42 || front.count.Load() != 2 {
					t.Errorf("%+v once: %v, %v, %d requests", end, reply, err, front.count.Load())
				}
				continue
			}
			if err == nil || int(front.count.Load()) != client.settings.ReadRetryCount+1 {
				t.Errorf("%+v each time: %v, %d requests", end, err, front.count.Load())
			}
			if wait := client.subscriber.refDiscoveryRetryWait(repoId, err); wait != client.settings.ReadRetryWait {
				t.Errorf("%+v each time: the next listing after %s: %v", end, wait, err)
			}
		}
	}
}

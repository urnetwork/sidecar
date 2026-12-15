// Exercise net/http's final HTTP/1 chunk after the inference handler has returned, using an in-memory pipe.
package computeservice

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// One in-memory connection, then EOF. Serve can finish accepting while its handler finishes the response.
type computeInferFinishListener struct {
	conn     net.Conn
	accepted bool
}

// Offer the server end of the pipe exactly once.
func (self *computeInferFinishListener) Accept() (net.Conn, error) {
	if self.accepted {
		return nil, io.EOF
	}
	self.accepted = true
	return self.conn, nil
}

// The server owns the accepted connection.
func (self *computeInferFinishListener) Close() error {
	return nil
}

// The listener and its connection share the in-memory address.
func (self *computeInferFinishListener) Addr() net.Addr {
	return self.conn.LocalAddr()
}

// No client reads the final chunk. Expire the armed deadline at the first post-handler write, as a stalled
// connection would, and observe the real pipe error. Only the server writes and the test reads after StateClosed.
type computeInferFinishConn struct {
	net.Conn
	deadline      time.Time
	returned      bool
	finalDeadline time.Time
	finalChunk    string
	finalErr      error
}

// Keep the last accepted socket bound, including the idle clears.
func (self *computeInferFinishConn) SetWriteDeadline(at time.Time) error {
	if err := self.Conn.SetWriteDeadline(at); err != nil {
		return err
	}
	self.deadline = at
	return nil
}

// Only an armed write can time out. Fail an unbounded attempt immediately to keep a regression from hanging.
func (self *computeInferFinishConn) Write(p []byte) (int, error) {
	if !self.returned {
		return self.Conn.Write(p)
	}
	self.finalDeadline = self.deadline
	self.finalChunk = string(p)
	if self.deadline.IsZero() {
		return 0, io.ErrClosedPipe
	}
	if err := self.Conn.SetWriteDeadline(time.Unix(1, 0)); err != nil {
		return 0, err
	}
	n, err := self.Conn.Write(p)
	self.finalErr = err
	return n, err
}

// The server's real chunk writer must inherit the deadline even when cancellation ends an idle stream.
func TestComputeInferRelayBoundsHttpFinalChunk(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	clientDeadline, _ := ctx.Deadline()
	if err := client.SetDeadline(clientDeadline); err != nil {
		t.Fatal(err)
	}
	conn := &computeInferFinishConn{Conn: peer}
	closed := make(chan struct{})
	var input string
	var handlerErr error
	server := &http.Server{
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateClosed {
				close(closed)
			}
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() { conn.returned = true }()
			requestCtx, cancelRequest := context.WithCancel(r.Context())
			defer cancelRequest()
			request := newComputeInferRelayTestRequest(requestCtx, w)
			request.Http = r
			body, downstream := readComputeInferRequest(request)
			if downstream == nil {
				handlerErr = errors.New("refused the test request")
				return
			}
			input = string(body)
			handlerErr = downstream.serve(func(*ComputeStream) error {
				cancelRequest()
				return requestCtx.Err()
			})
		}),
	}
	defer server.Close()
	served := make(chan error, 1)
	go func() {
		served <- server.Serve(&computeInferFinishListener{conn: conn})
	}()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://broker.example/v1/infer", strings.NewReader("opaque"))
	if err != nil {
		t.Fatal(err)
	}
	if err := request.Write(client); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(client), request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	awaitComputeInferRelayTestValue(t, ctx, closed)
	if err := awaitComputeInferRelayTestValue(t, ctx, served); !errors.Is(err, io.EOF) {
		t.Fatalf("unexpected server exit %v", err)
	}
	if response.StatusCode != http.StatusOK || input != "opaque" || !errors.Is(handlerErr, context.Canceled) {
		t.Fatalf("status %d, input %q, handler error %v", response.StatusCode, input, handlerErr)
	}
	if conn.finalDeadline.IsZero() || conn.finalChunk != "0\r\n\r\n" || !errors.Is(conn.finalErr, os.ErrDeadlineExceeded) {
		t.Fatalf("final chunk %q with deadline %v returned %v", conn.finalChunk, conn.finalDeadline, conn.finalErr)
	}
}

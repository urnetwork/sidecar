package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"
)

// Records what reaches it, as the page Worker's fetch would see it. Answers 204.
type recordingTransport struct {
	requests []*http.Request
}

func (self *recordingTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	self.requests = append(self.requests, request)
	return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody, Request: request}, nil
}

// Tells a refused request's body was closed, which http.RoundTripper asks of every error.
type closeRecordingBody struct {
	io.Reader
	closed bool
}

func (self *closeRecordingBody) Close() error {
	self.closed = true
	return nil
}

func newSyntheticRequest(t *testing.T, url string) *http.Request {
	t.Helper()
	request, err := http.NewRequest("POST", url, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer synthetic-token")
	return request
}

// The url a route builds when its service url is empty, and its neighbors: each would reach fetch as it
// stands, and each is refused before the transport below sees it.
func TestTransportRefusesARequestWithNoAbsoluteUrl(t *testing.T) {
	transport := &recordingTransport{}
	client := &http.Client{Transport: &absoluteUrlTransport{transport: transport}}

	for _, url := range []string{
		"",
		"/sidecar/bind",
		"sidecar/bind",
		"//page.example/sidecar/bind",
		"ftp://api.example/sidecar/bind",
		"file:///sidecar/bind",
		"https:///sidecar/bind",
		"https://user:pass@api.example/sidecar/bind",
	} {
		_, err := client.Do(newSyntheticRequest(t, url))
		if !errors.Is(err, errServiceUrl) {
			t.Errorf("%q: %v", url, err)
		}
	}
	if len(transport.requests) != 0 {
		t.Errorf("%d requests reached the transport", len(transport.requests))
	}
}

func TestTransportPassesAnAbsoluteUrl(t *testing.T) {
	transport := &recordingTransport{}
	client := &http.Client{Transport: &absoluteUrlTransport{transport: transport}}

	for _, url := range []string{"https://api.example/sidecar/bind?a=1", "http://127.0.0.1:50080/sidecar/bind"} {
		response, err := client.Do(newSyntheticRequest(t, url))
		if err != nil {
			t.Fatalf("%q: %v", url, err)
		}
		response.Body.Close()
	}
	if len(transport.requests) != 2 {
		t.Errorf("%d requests reached the transport", len(transport.requests))
	}
}

func TestTransportClosesARefusedBody(t *testing.T) {
	body := &closeRecordingBody{Reader: bytes.NewReader([]byte("synthetic"))}
	request := newSyntheticRequest(t, "/sidecar/bind")
	request.Body = body

	transport := &absoluteUrlTransport{transport: &recordingTransport{}}
	if _, err := transport.RoundTrip(request); !errors.Is(err, errServiceUrl) {
		t.Fatal(err)
	}
	if !body.closed {
		t.Error("a refused request's body stayed open")
	}
}

// An answer's body as net/http's js transport gives one: it says first, then nothing, whatever becomes of its request,
// until it is closed, which ends a read still waiting as the end of the answer does.
type silentBody struct {
	first  []byte
	silent func()

	once   sync.Once
	closed chan struct{}
}

// A body that gives first, and runs silent as it goes quiet.
func newSilentBody(first string, silent func()) *silentBody {
	return &silentBody{first: []byte(first), silent: silent, closed: make(chan struct{})}
}

// Gives first, then nothing until the body is closed.
func (self *silentBody) Read(p []byte) (int, error) {
	if 0 < len(self.first) {
		count := copy(p, self.first)
		self.first = self.first[count:]
		return count, nil
	}
	self.silent()
	<-self.closed
	return 0, io.EOF
}

// Lets a waiting read go.
func (self *silentBody) Close() error {
	self.once.Do(func() { close(self.closed) })
	return nil
}

// Where requests go out by fetch, a service that falls silent in the middle of its answer holds its reader no longer than
// the request lasts, and what came is not taken for the whole of it. An answer closed before its request ends is left be.
func TestTransportEndsASilentAnswerWithItsRequest(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	silent := newSilentBody("half of an answ", cancel)
	open := func(ctx context.Context, body io.ReadCloser) io.ReadCloser {
		transport := &absoluteUrlTransport{fetches: true, transport: evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, ContentLength: -1, Body: body, Request: request}, nil
		})}
		response, err := transport.RoundTrip(newSyntheticRequest(t, "https://api.example/sidecar/bind").WithContext(ctx))
		if err != nil {
			t.Fatal(err)
		}
		return response.Body
	}
	answer := open(ctx, silent)
	ended := make(chan error, 1)
	go func() {
		read, err := io.ReadAll(answer)
		if string(read) != "half of an answ" {
			t.Errorf("read %q", read)
		}
		ended <- err
	}()
	select {
	case err := <-ended:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("a silent answer ended with %v", err)
		}
	case <-time.After(30 * time.Second):
		silent.Close()
		t.Fatal("a silent answer held its reader past its request")
	}

	whole := &closeRecordingBody{Reader: bytes.NewReader([]byte("whole"))}
	answer = open(t.Context(), whole)
	if read, err := io.ReadAll(answer); err != nil || string(read) != "whole" || whole.closed {
		t.Fatalf("a whole answer read %q, %v, closed %t", read, err, whole.closed)
	}
	if err := answer.Close(); err != nil || !whole.closed {
		t.Fatalf("closed %t, %v", whole.closed, err)
	}
	if answer.(*fetchedBody).stop() {
		t.Fatal("a closed answer still waits for its request's end")
	}
}

func TestTransportRefusesARequestWithNoUrl(t *testing.T) {
	transport := &absoluteUrlTransport{transport: &recordingTransport{}}
	if _, err := transport.RoundTrip(&http.Request{}); !errors.Is(err, errServiceUrl) {
		t.Errorf("err %v", err)
	}
}

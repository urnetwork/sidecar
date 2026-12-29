//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Only a call without any answer counts as offline. Each case is wrapped as the store's client and the api's hand it on.
func TestStoreDidNotAnswer(t *testing.T) {
	transport := func(err error) error { return fmt.Errorf("evs read: %w", storeTransportFailure{error: err}) }
	holder := func(err error) error { return transport(&EvsHolderOfflineError{HolderId: NewId(), Err: err}) }
	refused := func(status int, code protocol.EvsRefusalCode) error { return &EvsError{Status: status, Code: code} }
	for _, c := range []struct {
		name string
		err  error
		want bool
	}{
		{name: "no route", err: transport(&net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", errors.New("no route"))}), want: true},
		{name: "no name", err: transport(&net.DNSError{Err: "no such host", IsNotFound: true}), want: true},
		{name: "the connection broke", err: transport(&net.OpError{Op: "read", Net: "tcp", Err: errors.New("reset")}), want: true},
		{name: "the answer was cut short", err: storeTransportFailure{error: ErrEvsReplyInvalid, cause: io.ErrUnexpectedEOF}, want: true},
		{name: "the request's own limit", err: transport(context.Canceled), want: true},
		{name: "no answer in time", err: transport(context.DeadlineExceeded), want: true},
		{name: "the holder is away", err: holder(fmt.Errorf("%w: %w", ErrStorageHolderOffline, ErrSocketNoListener)), want: true},
		{name: "no token, the api not reached", err: fmt.Errorf("evs read: %w: %w", errEvsNoServiceToken, &net.DNSError{Err: "no such host"}), want: true},

		{name: "no token, the api's connection ended", err: fmt.Errorf("evs read: %w: %w", errEvsNoServiceToken, fmt.Errorf("sidecar api: %w", sidecarApiUnanswered{error: io.EOF})), want: true},

		{name: "nothing wrong", err: nil, want: false},
		{name: "revoked", err: fmt.Errorf("%w: read", ErrEvsUnauthorized), want: false},
		{name: "forbidden", err: refused(http.StatusForbidden, 0), want: false},
		{name: "the version moved", err: refused(http.StatusConflict, 0), want: false},
		{name: "asked to wait", err: refused(http.StatusTooManyRequests, 0), want: false},
		{name: "unavailable", err: refused(http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE), want: false},
		{name: "a gateway's page", err: &EvsError{Status: http.StatusBadGateway, OutcomeUnknown: true}, want: false},
		{name: "a refusal beside a broken connection", err: errors.Join(refused(http.StatusForbidden, 0), &net.DNSError{}), want: false},
		{name: "no token, the api refused", err: fmt.Errorf("evs read: %w: %w", errEvsNoServiceToken, &SidecarApiError{Status: http.StatusUnauthorized}), want: false},
		{name: "no token, another error of the api's", err: fmt.Errorf("evs read: %w: %w", errEvsNoServiceToken, sidecarApiUnanswered{error: errors.New("another")}), want: false},
		{name: "no token, an end that isn't the api's connection", err: fmt.Errorf("evs read: %w: %w", errEvsNoServiceToken, io.EOF), want: false},
		{name: "no token, locked", err: fmt.Errorf("evs read: %w: %w", errEvsNoServiceToken, ErrSidecarServiceTokenLocked), want: false},
		{name: "a reply out of its form", err: ErrEvsReplyInvalid, want: false},
		{name: "the holder denies this device", err: holder(&net.OpError{Op: "dial", Net: "ur", Err: &SocketCodeError{Err: ErrSocketDenied}}), want: false},
		{name: "the holder is busy", err: holder(&net.OpError{Op: "dial", Net: "ur", Err: &SocketCodeError{Err: ErrSocketBusy}}), want: false},
		{name: "an unknown authority", err: transport(&tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}), want: false},
		{name: "TLS refused", err: transport(fmt.Errorf("%w: handshake", ErrServiceTlsUnavailable)), want: false},
		{name: "the peer's alert", err: transport(&net.OpError{Op: "remote error", Err: tls.AlertError(40)}), want: false},
		{name: "not TLS", err: transport(tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"}), want: false},
		{name: "an error not known here", err: transport(errors.New("another")), want: false},
	} {
		if got := storeDidNotAnswer(c.err); got != c.want {
			t.Errorf("%s: no answer is %v, want %v (%v)", c.name, got, c.want, c.err)
		}
	}
}

// The same with the errors that a real client gives: a server that nobody vouches for, and one that isn't there.
func TestStoreDidNotAnswerOnTheWire(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	ask := func() error {
		client := &http.Transport{DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext}
		defer client.CloseIdleConnections()
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.RoundTrip(request)
		if err == nil {
			response.Body.Close()
			t.Fatal("a server with an unknown certificate was taken")
		}
		return fmt.Errorf("evs read: %w", storeTransportFailure{error: err})
	}
	if err := ask(); storeDidNotAnswer(err) {
		t.Errorf("a certificate error counts as offline: %v", err)
	}
	server.Close()
	if err := ask(); !storeDidNotAnswer(err) {
		t.Errorf("a server that isn't there doesn't count as offline: %v", err)
	}
}

type testNoAnswerTransport func(request *http.Request) (*http.Response, error)

func (self testNoAnswerTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return self(request)
}

// A device that was just started asks the api for the store's token first. A connection to the api that ends with no answer is no answer
// of the store's either, and the api's refusal is one.
func TestStoreDidNotAnswerForWantOfAToken(t *testing.T) {
	refuses := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if refuses {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		panic(http.ErrAbortHandler)
	}))
	defer server.Close()
	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	api := newTestSidecarApi(t, testNoAnswerTransport(func(request *http.Request) (*http.Response, error) {
		request.URL.Scheme, request.URL.Host = "http", server.Listener.Addr().String()
		return transport.RoundTrip(request)
	}))
	installTestDpopSigner(t, api)
	ask := func() error {
		_, err := api.ExchangeToken(t.Context(), "https://evs.example", []string{"repo:synthetic:r"})
		if err == nil {
			t.Fatal("a token came")
		}
		return fmt.Errorf("evs read: %w: %w", errEvsNoServiceToken, err)
	}
	if err := ask(); !storeDidNotAnswer(err) || !errors.Is(err, io.EOF) {
		t.Errorf("an api whose connection ended doesn't count as offline: %v", err)
	}
	refuses = true
	if err := ask(); storeDidNotAnswer(err) || !storeAnswered(err) {
		t.Errorf("a refused token counts as offline: %v", err)
	}
}

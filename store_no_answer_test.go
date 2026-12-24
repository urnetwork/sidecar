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
		{"no route", transport(&net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", errors.New("no route"))}), true},
		{"no name", transport(&net.DNSError{Err: "no such host", IsNotFound: true}), true},
		{"the connection broke", transport(&net.OpError{Op: "read", Net: "tcp", Err: errors.New("reset")}), true},
		{"the answer was cut short", storeTransportFailure{error: ErrEvsReplyInvalid, cause: io.ErrUnexpectedEOF}, true},
		{"the request's own limit", transport(context.Canceled), true},
		{"no answer in time", transport(context.DeadlineExceeded), true},
		{"the holder is away", holder(fmt.Errorf("%w: %w", ErrStorageHolderOffline, ErrSocketNoListener)), true},
		{"no token, the api not reached", fmt.Errorf("evs read: %w: %w", errEvsNoServiceToken, &net.DNSError{Err: "no such host"}), true},

		{"nothing wrong", nil, false},
		{"revoked", fmt.Errorf("%w: read", ErrEvsUnauthorized), false},
		{"forbidden", refused(http.StatusForbidden, 0), false},
		{"the version moved", refused(http.StatusConflict, 0), false},
		{"asked to wait", refused(http.StatusTooManyRequests, 0), false},
		{"unavailable", refused(http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE), false},
		{"a gateway's page", &EvsError{Status: http.StatusBadGateway, OutcomeUnknown: true}, false},
		{"a refusal beside a broken connection", errors.Join(refused(http.StatusForbidden, 0), &net.DNSError{}), false},
		{"no token, the api refused", fmt.Errorf("evs read: %w: %w", errEvsNoServiceToken, &SidecarApiError{Status: http.StatusUnauthorized}), false},
		{"no token, locked", fmt.Errorf("evs read: %w: %w", errEvsNoServiceToken, ErrSidecarServiceTokenLocked), false},
		{"a reply out of its form", ErrEvsReplyInvalid, false},
		{"the holder denies this device", holder(&net.OpError{Op: "dial", Net: "ur", Err: &SocketCodeError{Err: ErrSocketDenied}}), false},
		{"the holder is busy", holder(&net.OpError{Op: "dial", Net: "ur", Err: &SocketCodeError{Err: ErrSocketBusy}}), false},
		{"an unknown authority", transport(&tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}), false},
		{"TLS refused", transport(fmt.Errorf("%w: handshake", ErrServiceTlsUnavailable)), false},
		{"the peer's alert", transport(&net.OpError{Op: "remote error", Err: tls.AlertError(40)}), false},
		{"not TLS", transport(tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"}), false},
		{"an error not known here", transport(errors.New("another")), false},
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

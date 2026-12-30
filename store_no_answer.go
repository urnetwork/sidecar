//go:build !js && !sidecar_http && !ios_extension

// Whether a call to the store went without an answer, which alone lets a device go on offline (DESIGN-COMPUTE 7.10).
//
// The list is of causes that count, never of causes that don't: an error that isn't known here is an answer. Whoever answers, a
// server, a holder or a network between, must not be able to keep a revoked device working. So a refusal, a busy or broken service, a
// reply that doesn't hold its form, a signature or a head that doesn't verify and a certificate error are all answers.
//
// A network that lets nothing through can't be told from no network.

package sidecar

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net"
)

// Whether this build can tell, and so may go on offline.
const storeTellsNoAnswer = true

// The store that the client's calls go to, "" where it can't be named: a holder by its genesis, else the service's address.
func (self *EvsClient) storeIdentity() string {
	endpoint := self.http.currentEndpoint()
	if store, ok := self.cacheReadStoreOf(endpoint); ok {
		return "holder:" + store.HolderId.String() + ":" + hex.EncodeToString(store.GenesisSha256[:])
	}
	if endpoint == nil || endpoint.peerAuthenticated {
		return ""
	}
	return endpoint.baseUrl
}

// See the file header. A caller's own time limit is the caller's to judge, with withStoreAnswers: its error holds only the
// cancellation, whatever was answered before.
func storeDidNotAnswer(err error) bool {
	if err == nil || storeAnswered(err) {
		return false
	}
	// the store's holder is away, or no path leads to it (storageHolderAway); every other failed dial of a holder is an
	// EvsHolderOfflineError too, a refused one among them, so that error alone says nothing
	if errors.Is(err, ErrStorageHolderOffline) {
		return true
	}
	// the dial of a holder begins with a Find, and without an answer to that one nobody was reached either
	var unavailable *SocketCodeError
	if errors.As(err, &unavailable) && errors.Is(unavailable.Err, ErrSocketUnavailable) && unavailable.Cause != nil {
		return storeDidNotAnswer(storeTransportFailure{error: unavailable.Cause})
	}
	var dns *net.DNSError
	var op *net.OpError
	var timed net.Error
	switch {
	case errors.As(err, &dns):
		return true
	case errors.As(err, &op):
		// "ur" is a socket of the network's own (socket_errors.go), whose errors are a peer's or a service's answers
		return op.Net != "ur" && (op.Op == "dial" || op.Op == "read" || op.Op == "write")
	case errors.As(err, &timed) && timed.Timeout():
		return true
	}
	// the same of the api, which the store's token comes from: a device that was just started has none yet
	var unanswered sidecarApiUnanswered
	if errors.As(err, &unanswered) && (errors.Is(unanswered, io.ErrUnexpectedEOF) || errors.Is(unanswered, io.EOF)) {
		return true
	}
	// the connection ended before the answer did, or the client's own request limit ended it
	var failure storeTransportFailure
	return errors.As(err, &failure) &&
		(errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) || errors.Is(err, context.Canceled))
}

// Whether err holds an answer of the store, the api or a peer, whatever else it holds.
func storeAnswered(err error) bool {
	var refusal *EvsError
	var apiRefusal *SidecarApiError
	return errors.As(err, &refusal) || errors.As(err, &apiRefusal) || errors.Is(err, ErrEvsUnauthorized) ||
		errors.Is(err, ErrSocketDenied) || storeConnectionUnsafe(err)
}

// Whether the other end isn't the store by its certificate: someone between, or a network that wants a sign-in first.
func storeConnectionUnsafe(err error) bool {
	var certificate *tls.CertificateVerificationError
	var alert tls.AlertError
	var record tls.RecordHeaderError
	var authority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	return errors.Is(err, ErrServiceTlsUnavailable) || errors.As(err, &certificate) || errors.As(err, &alert) || errors.As(err, &record) ||
		errors.As(err, &authority) || errors.As(err, &hostname) || errors.As(err, &invalid)
}

//go:build sidecar_testhooks && !sidecar_http && !ios_extension

// FS-150 uses a counted browser session and probes the retired key route on its own test listener.
package sidecar

import (
	"context"
	"net/http"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Starts at the counted browser session for FS-150. Only a test listener connected to its own
// in-process front can use this. The front checks the real grant and issues the service token
// in the normal way. Neither the listener nor the caller receives key material.
func (self *TlsFrontTestListener) VisitorToken(front *TlsFront, origin string, userId Id, networkId Id, end time.Time) (string, error) {
	if self == nil || front == nil || front.listener != self || front.tokens.service != nil {
		return "", ErrTlsVisitorToken
	}
	now := front.clock.Now()
	authority := front.visitorAuthority(origin, now)
	if authority == (tlsVisitorAuthority{}) {
		return "", ErrTlsVisitorToken
	}
	session := &tlsSession{
		kind: tlsSessionKindAccount, userId: userId, networkId: networkId,
		audience: protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, issueTime: now, expireTime: end,
	}
	copy(session.sessionId[:], NewId().Bytes())
	return front.tokens.token(origin, session, AclTlsRouteModeRequired, false, now, authority)
}

// Run an anonymous visit to the retired visitor key path through the HTTP front.
// The caller can observe the response on its test listener, never any key.
func (self *TlsFrontTestListener) VisitorKeyResponse(front *TlsFront, host string, w http.ResponseWriter) error {
	if self == nil || front == nil || front.listener != self || !front.target.serves(host) {
		return ErrTlsVisitorToken
	}
	conn := &TlsFrontConn{front: front, serverName: host}
	ctx := context.WithValue(front.ctx, tlsHttpConnKey{}, conn)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/.well-known/ur/jwks.json", nil)
	if err != nil {
		return err
	}
	front.http.ServeHTTP(w, request)
	return nil
}

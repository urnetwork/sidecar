//go:build !sidecar_http && !ios_extension

// The verifier for a local service receiving the TLS front's signed-in requests (QD-2170). Configure its
// endpoint independently of HTTP. On every required or optional route remove the Bearer prefix and verify
// the compact token before acting on any claim. Check route and charge against the operation's own policy.
// Public routes pass through the caller's headers, which carry no identity asserted by the front.

package sidecar

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The desktop service's fixed local configuration. Give a service access to just its endpoint directory.
// Processes with unrestricted access to the same OS account share one trust boundary. Use separate accounts
// or sandbox mutually untrusted services. Safe for concurrent use with immutable settings.
type TlsVisitorService struct {
	// The publisher's per-network TLS directory, <state>/tls/<network-id>.
	Directory string
	// The published socket name, for example tls/443/room.
	Name string
	// The published loopback address including port, for example 127.0.0.1:8080.
	LocalAddress string
	// The exact HTTPS origin, with a port only for a non-default port.
	Origin string
}

// Binds private files to the configured listener, service and public origin. The request selects no path.
func (self *TlsVisitorService) identity() ([sha256.Size]byte, bool) {
	if self == nil || !filepath.IsAbs(self.Directory) || filepath.Clean(self.Directory) != self.Directory ||
		!tlsEdgeLoginOriginValid(self.Origin) {
		return [sha256.Size]byte{}, false
	}
	name, namespace, err := ParseSocketName(self.Name)
	if err != nil || namespace != SocketNamespaceTls || name != self.Name {
		return [sha256.Size]byte{}, false
	}
	target := &TlsFrontTarget{Name: name}
	if tlsVisitorOrigin(self.Origin, target) == "" {
		return [sha256.Size]byte{}, false
	}
	address, err := netip.ParseAddrPort(self.LocalAddress)
	if err != nil || !address.Addr().IsLoopback() || address.Addr().Zone() != "" || address.Port() == 0 || address.String() != self.LocalAddress {
		return [sha256.Size]byte{}, false
	}
	return sha256.Sum256([]byte(self.Name + "\x00" + self.LocalAddress + "\x00" + self.Origin)), true
}

// The canonical host of an origin on the published port, or empty on refusal.
func tlsVisitorOrigin(origin string, target *TlsFrontTarget) string {
	if !tlsEdgeLoginOriginValid(origin) {
		return ""
	}
	name, _, _ := strings.Cut(strings.TrimPrefix(origin, tlsEdgeLoginOriginScheme), ":")
	if origin != tlsEdgeLoginOriginFor(name, target.port()) {
		return ""
	}
	return name
}

// Verifies with the current private delivery. Never reuse the file or a previous verification across requests.
func (self *TlsVisitorService) VerifyVisitorToken(token string, now time.Time) (*TlsVisitorToken, error) {
	key, err := self.read()
	if err != nil {
		return nil, ErrTlsVisitorToken
	}
	defer clear(key.secret[:])
	return key.verify(self.Origin, token, now)
}

// Verifies the bearer passed on this listener using its current authority. origin is the application's
// own configured HTTPS origin. No raw key or public key API is needed.
func (self *TlsListener) VerifyVisitorToken(origin string, token string, now time.Time) (*TlsVisitorToken, error) {
	if self == nil {
		return nil, ErrTlsVisitorToken
	}
	select {
	case <-self.closed:
		return nil, ErrTlsVisitorToken
	default:
		return self.front.VerifyVisitorToken(origin, token, now)
	}
}

// Verifies a token issued by this live front for its configured service, rechecking the active publish.
// Verification cannot create a key. A caller must supply its configured origin independently of the visitor.
func (self *TlsFront) VerifyVisitorToken(origin string, token string, now time.Time) (*TlsVisitorToken, error) {
	if self == nil || self.ctx.Err() != nil {
		return nil, ErrTlsVisitorToken
	}
	current := self.clock.Now()
	authority := self.visitorAuthority(origin, current)
	key, err := self.tokens.key(origin, authority, false)
	if err != nil {
		return nil, ErrTlsVisitorToken
	}
	defer clear(key.secret[:])
	claims, err := key.verify(origin, token, now)
	if err != nil || self.ctx.Err() != nil || claims.ExpireAt <= current.Unix() ||
		(!authority.expires.IsZero() && authority.expires.Unix() < claims.ExpireAt) {
		return nil, ErrTlsVisitorToken
	}
	return claims, nil
}

// Rechecks the live grant and origin after any sign-in or charge work and at in-process verification.
func (self *TlsFront) visitorAuthority(origin string, now time.Time) tlsVisitorAuthority {
	name := tlsVisitorOrigin(origin, self.target)
	if self.ctx.Err() != nil || name == "" {
		return tlsVisitorAuthority{}
	}
	if !self.target.serves(name) && self.customCertificate(name, now) == nil {
		return tlsVisitorAuthority{}
	}
	grant := self.audience.grant(protocol.AclAppMode_ACL_APP_MODE_HTTP, now)
	authority := tlsVisitorGrant(grant, now)
	self.tokens.reconcile(authority, nil, false)
	return authority
}

// Refuse duplicate, missing and unexpected fields, alternate encodings and case-insensitive name matches.
// This is the front's exact compact format, which both endpoints upgrade together.
func tlsVisitorTokenSegment(segment string, value any) bool {
	data, err := base64.RawURLEncoding.Strict().DecodeString(segment)
	if err != nil || json.Unmarshal(data, value) != nil {
		return false
	}
	canonical, err := json.Marshal(value)
	return err == nil && bytes.Equal(data, canonical) && base64.RawURLEncoding.EncodeToString(data) == segment
}

// Only canonical, nonzero IDs are issued.
func tlsVisitorTokenId(text string) bool {
	id, err := ParseId(text)
	return err == nil && id != (Id{}) && id.String() == text
}

// Checks the exact HS256 header and MAC before parsing any claims. Expiry is exclusive.
func (self *tlsVisitorTokenKey) verify(origin string, token string, now time.Time) (*TlsVisitorToken, error) {
	if len(token) > DefaultTlsFrontSettings().MaxHeaderByteCount || !tlsEdgeLoginOriginValid(origin) {
		return nil, ErrTlsVisitorToken
	}
	headerText, rest, ok := strings.Cut(token, ".")
	payload, tag, complete := strings.Cut(rest, ".")
	var header tlsVisitorTokenHeader
	if !ok || !complete || !tlsVisitorTokenSegment(headerText, &header) || header.Type != tlsVisitorTokenType ||
		header.Alg != tlsVisitorTokenAlg || header.KeyId != self.kid() {
		return nil, ErrTlsVisitorToken
	}
	mac := self.mac(headerText + "." + payload)
	if !hmac.Equal([]byte(tag), []byte(base64.RawURLEncoding.EncodeToString(mac))) {
		return nil, ErrTlsVisitorToken
	}
	var claims TlsVisitorToken
	if !tlsVisitorTokenSegment(payload, &claims) || claims.Issuer != origin || claims.Audience != origin ||
		!tlsVisitorTokenId(claims.Subject) || !tlsVisitorTokenId(claims.NetworkId) ||
		(claims.ClientId != "" && !tlsVisitorTokenId(claims.ClientId)) ||
		(claims.Route != AclTlsRouteModeRequired.String() && claims.Route != AclTlsRouteModeOptional.String()) ||
		(claims.Charge != tlsVisitorTokenChargeNone && claims.Charge != tlsVisitorTokenChargeVisitor) ||
		claims.IssuedAt <= 0 || now.Unix() < claims.IssuedAt || claims.ExpireAt <= now.Unix() ||
		int64(tlsVisitorTokenMaxLifetime/time.Second) < claims.ExpireAt-claims.IssuedAt {
		return nil, ErrTlsVisitorToken
	}
	jti, err := base64.RawURLEncoding.Strict().DecodeString(claims.JwtId)
	if err != nil || len(jti) != tlsVisitorTokenIdLength || base64.RawURLEncoding.EncodeToString(jti) != claims.JwtId {
		return nil, ErrTlsVisitorToken
	}
	return &claims, nil
}

// The registration's existing watch receives a wake on a config entry or custom name change. Retire
// disappeared names and recheck again at grant expiry even if no visitor returns.
func (self *TlsFront) refreshVisitorTokens(update *TlsFrontUpdate, now time.Time) time.Time {
	if self.tokens.service == nil || self.tokens.service.Directory == "" {
		return time.Time{}
	}
	grant := self.audience.grant(protocol.AclAppMode_ACL_APP_MODE_HTTP, now)
	authority := tlsVisitorGrant(grant, now)
	keep := map[string]bool{}
	for _, name := range self.target.ServerNames {
		keep[tlsEdgeLoginOriginFor(name, self.target.port())] = true
	}
	for _, name := range update.CertifiedNames {
		keep[tlsEdgeLoginOriginFor(name, self.target.port())] = true
	}
	self.tokens.reconcile(authority, keep, false)
	return authority.expires
}

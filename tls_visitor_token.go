//go:build !sidecar_http && !ios_extension

// §13.7's visitor tokens (owner decision 811; D-TLS-14; tls-signin plan section 3): what the front hands the local
// service for a signed-in visitor on a required or optional route, as Authorization: Bearer, so an app learns who
// signed in without calling URnetwork and no URnetwork token reaches it.
//
//	key     per origin: an Ed25519 key whose seed is HKDF-SHA256 of the front's session root (tls_session.go), salt
//	        the origin as the front writes it, info urnetwork-sidecar-v1/tls-visitor-token, 32 bytes, derived where
//	        the root is read and through testHookSecret; each listening device signs with its own key, as it seals its
//	        own sessions, and a device's removal, which ends its root, ends its keys (I-15)
//	kid     the RFC 7638 thumbprint of the key's OKP JWK, base64url without padding
//	jwks    GET /.well-known/ur/jwks.json, a front path on every route and audience: {"keys": [{"kty": "OKP", "crv":
//	        "Ed25519", "x", "kid", "alg": "EdDSA", "use": "sig"}]}, the key of the origin the request came on
//	token   a compact JWS: header {"alg": "EdDSA", "typ": "JWT", "kid"}; claims iss and aud the origin, sub the
//	        visitor's user, network_id and network_name the visitor's network's, client_id the client that signed in
//	        (left out for none, tls-signin-plan-client-claim), route required or optional, charge none or visitor,
//	        iat, exp VisitorTokenLifetime later and never past the session's end, and jti 16 random bytes
//	reuse   one token per session, VisitorTokenReuse window of the clock (a minute), route and charge state: a request
//	        inside the window takes the token the window's first request minted, so a token handed on is at most
//	        VisitorTokenReuse old; the front holds at most VisitorTokenCacheMaxCount, the past windows' dropped first
//
// A members session's sub is its user, the ID token's ur_user_id, which the issuer names since tls-signin-issuer; a
// session that holds none, a v1 cookie's or one an older issuer signed in, names its member instead until it ends, and
// network_name is left out where the session holds none. The token's charge is visitor on a connection the session's
// charge grant bound at tlsedge (tls_charge_bind.go; owner decision 812), and none on any other: an unbound connection,
// an endpoint whose visitors do not pay, or a session with no grant.
//
// Nothing here logs a token, a claim or a key (I-7, I-13). Safe for concurrent use.

package sidecar

import (
	"crypto/ed25519"
	"crypto/hkdf"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sync"
	"time"
)

// The format's identifiers (the plan's section 3): the HKDF info, the JWS algorithm, type and the JWK's.
const (
	tlsVisitorTokenKeyInfo   = "urnetwork-sidecar-v1/tls-visitor-token"
	tlsVisitorTokenAlg       = "EdDSA"
	tlsVisitorTokenType      = "JWT"
	tlsVisitorTokenKeyType   = "OKP"
	tlsVisitorTokenCurve     = "Ed25519"
	tlsVisitorTokenKeyUse    = "sig"
	tlsVisitorTokenJwksPath  = "/.well-known/ur/jwks.json"
	tlsVisitorTokenJtiLength = 16
	// The charge claim's two values (owner decision 812).
	tlsVisitorTokenChargeNone    = "none"
	tlsVisitorTokenChargeVisitor = "visitor"
)

var (
	// The front ended, or its root is gone: no token is minted.
	errTlsVisitorTokenClosed = errors.New("tls front visitor tokens are closed")
	// A route that takes no token, or a session that names no one.
	errTlsVisitorTokenRefused = errors.New("tls front visitor token refused")
)

// One origin's key: its private key, kid and the JWKS that publishes it.
type tlsVisitorTokenKey struct {
	privateKey ed25519.PrivateKey
	kid        string
	jwks       []byte
}

// Which token a request reuses: one per session, window, route and charge state.
type tlsVisitorTokenWindow struct {
	sessionId [tlsSessionIdByteCount]byte
	// the clock's time divided by VisitorTokenReuse
	window int64
	route  AclTlsRouteMode
	charge bool
}

// One front's visitor tokens: the root its keys derive from, each origin's key, and this window's tokens.
type tlsVisitorTokens struct {
	settings *TlsFrontSettings

	stateLock sync.Mutex
	// a copy of the front's session root, cleared at close
	root       []byte
	originKeys map[string]*tlsVisitorTokenKey
	// the tokens minted, by what reuses them
	windowTokens map[tlsVisitorTokenWindow]string
}

// The tokens of a front over the root secrets holds, made there on first use as the sealer's is.
func newTlsVisitorTokens(secrets SidecarSecrets, settings *TlsFrontSettings) (*tlsVisitorTokens, error) {
	root, err := loadOrCreateTlsFrontSessionRoot(secrets)
	if err != nil {
		return nil, err
	}
	return &tlsVisitorTokens{
		settings:     settings,
		root:         root,
		originKeys:   map[string]*tlsVisitorTokenKey{},
		windowTokens: map[tlsVisitorTokenWindow]string{},
	}, nil
}

// Clears the root and every key, so nothing more is minted.
func (self *tlsVisitorTokens) close() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	clear(self.root)
	self.root = nil
	for _, key := range self.originKeys {
		clear(key.privateKey)
	}
	clear(self.originKeys)
	clear(self.windowTokens)
}

// origin's key, derived on its first use.
func (self *tlsVisitorTokens) key(origin string) (*tlsVisitorTokenKey, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.root == nil {
		return nil, errTlsVisitorTokenClosed
	}
	if key := self.originKeys[origin]; key != nil {
		return key, nil
	}
	seed, err := hkdf.Key(sha256.New, self.root, []byte(origin), tlsVisitorTokenKeyInfo, ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	testHookSecret("tls_front_visitor_token_key", seed)
	privateKey := ed25519.NewKeyFromSeed(seed)
	x := base64.RawURLEncoding.EncodeToString(privateKey.Public().(ed25519.PublicKey))
	kid := tlsVisitorTokenKid(x)
	jwks, err := json.Marshal(&tlsVisitorTokenJwks{Keys: []tlsVisitorTokenJwk{{
		KeyType: tlsVisitorTokenKeyType,
		Curve:   tlsVisitorTokenCurve,
		X:       x,
		KeyId:   kid,
		Alg:     tlsVisitorTokenAlg,
		Use:     tlsVisitorTokenKeyUse,
	}}})
	if err != nil {
		clear(privateKey)
		return nil, err
	}
	key := &tlsVisitorTokenKey{privateKey: privateKey, kid: kid, jwks: jwks}
	self.originKeys[origin] = key
	return key, nil
}

// RFC 7638's thumbprint of an Ed25519 OKP JWK whose x is x: SHA-256 over its required members, crv, kty and x, in
// that order and with no whitespace, base64url without padding.
func tlsVisitorTokenKid(x string) string {
	members, _ := json.Marshal(&struct {
		Curve   string `json:"crv"`
		KeyType string `json:"kty"`
		X       string `json:"x"`
	}{Curve: tlsVisitorTokenCurve, KeyType: tlsVisitorTokenKeyType, X: x})
	digest := sha256.Sum256(members)
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

// The JWKS a front serves.
type tlsVisitorTokenJwks struct {
	Keys []tlsVisitorTokenJwk `json:"keys"`
}

// One key of it.
type tlsVisitorTokenJwk struct {
	KeyType string `json:"kty"`
	Curve   string `json:"crv"`
	X       string `json:"x"`
	KeyId   string `json:"kid"`
	Alg     string `json:"alg"`
	Use     string `json:"use"`
}

// The JWKS for origin's key.
func (self *tlsVisitorTokens) jwks(origin string) ([]byte, error) {
	key, err := self.key(origin)
	if err != nil {
		return nil, err
	}
	return key.jwks, nil
}

// A token's header.
type tlsVisitorTokenHeader struct {
	Alg   string `json:"alg"`
	Type  string `json:"typ"`
	KeyId string `json:"kid"`
}

// A token's claims (the file header).
type tlsVisitorTokenClaims struct {
	Issuer      string `json:"iss"`
	Audience    string `json:"aud"`
	Subject     string `json:"sub"`
	NetworkId   string `json:"network_id"`
	NetworkName string `json:"network_name,omitempty"`
	ClientId    string `json:"client_id,omitempty"`
	Route       string `json:"route"`
	Charge      string `json:"charge"`
	IssuedAt    int64  `json:"iat"`
	ExpireAt    int64  `json:"exp"`
	JwtId       string `json:"jti"`
}

// The token for session at origin on route, charged to the visitor or not, at now: the one its window holds, or one
// minted now. Refused for a public route, which takes no token, and for a session that names no one.
func (self *tlsVisitorTokens) token(origin string, session *tlsSession, route AclTlsRouteMode, charge bool, now time.Time) (string, error) {
	if session == nil || (route != AclTlsRouteModeRequired && route != AclTlsRouteModeOptional) {
		return "", errTlsVisitorTokenRefused
	}
	window := tlsVisitorTokenWindow{
		sessionId: session.sessionId,
		window:    now.UnixNano() / int64(self.settings.VisitorTokenReuse),
		route:     route,
		charge:    charge,
	}
	if token, ok := self.cached(window); ok {
		return token, nil
	}
	key, err := self.key(origin)
	if err != nil {
		return "", err
	}
	token, err := self.mint(key, origin, session, route, charge, now)
	if err != nil {
		return "", err
	}
	// two requests of a window may both mint, and the first stored is the one every request of it takes
	return self.store(window, token), nil
}

// The token window holds, false for none.
func (self *tlsVisitorTokens) cached(window tlsVisitorTokenWindow) (string, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	token, ok := self.windowTokens[window]
	return token, ok
}

// Keeps token for window unless one is kept already, and answers the one kept: the windows past are dropped first,
// then any, within VisitorTokenCacheMaxCount. A non-positive bound keeps none.
func (self *tlsVisitorTokens) store(window tlsVisitorTokenWindow, token string) string {
	maxCount := self.settings.VisitorTokenCacheMaxCount
	if maxCount <= 0 {
		return token
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if kept, ok := self.windowTokens[window]; ok {
		return kept
	}
	if maxCount <= len(self.windowTokens) {
		for kept := range self.windowTokens {
			if kept.window < window.window {
				delete(self.windowTokens, kept)
			}
		}
	}
	// each pass drops one, so the map falls below a positive bound
	for maxCount <= len(self.windowTokens) {
		for kept := range self.windowTokens {
			delete(self.windowTokens, kept)
			break
		}
	}
	self.windowTokens[window] = token
	return token
}

// A new token (the file header).
func (self *tlsVisitorTokens) mint(key *tlsVisitorTokenKey, origin string, session *tlsSession, route AclTlsRouteMode, charge bool, now time.Time) (string, error) {
	subject := session.userId
	if subject == (Id{}) {
		// a members session that holds no user: its member, until it ends (the file header)
		subject = session.memberId
	}
	if subject == (Id{}) || session.networkId == (Id{}) {
		return "", errTlsVisitorTokenRefused
	}
	issuedAt := now.Unix()
	expireAt := now.Add(self.settings.VisitorTokenLifetime).Unix()
	if sessionEnd := session.expireTime.Unix(); sessionEnd < expireAt {
		expireAt = sessionEnd
	}
	jti := make([]byte, tlsVisitorTokenJtiLength)
	if _, err := cryptorand.Read(jti); err != nil {
		return "", err
	}
	claims := &tlsVisitorTokenClaims{
		Issuer:      origin,
		Audience:    origin,
		Subject:     subject.String(),
		NetworkId:   session.networkId.String(),
		NetworkName: session.networkName,
		Route:       route.String(),
		Charge:      tlsVisitorTokenChargeNone,
		IssuedAt:    issuedAt,
		ExpireAt:    expireAt,
		JwtId:       base64.RawURLEncoding.EncodeToString(jti),
	}
	if session.clientId != (Id{}) {
		claims.ClientId = session.clientId.String()
	}
	if charge {
		claims.Charge = tlsVisitorTokenChargeVisitor
	}
	header, err := json.Marshal(&tlsVisitorTokenHeader{Alg: tlsVisitorTokenAlg, Type: tlsVisitorTokenType, KeyId: key.kid})
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	signature := ed25519.Sign(key.privateKey, []byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

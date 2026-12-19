//go:build !sidecar_http && !ios_extension

// A counted session on a required or optional route reaches the adjacent service as Authorization: Bearer
// (DESIGN §13.7, QD-1781, QD-2170). Each live front gives each origin its own random HS256 key. A listener
// verifies in process. A desktop service reads only its current locked generation (tls_visitor_service.go).
// No key derives from a session, crosses HTTP, appears in a visitor JWKS or survives the front's authority.
//
// A member cookie predating ur_user_id requires fresh sign-in (QD-2171). The client and network name are
// omitted when absent. Charge visitor means the connection was bound to that session's charge grant.
// Never log keys, claims or tokens (I-7, I-13).

package sidecar

import (
	"bytes"
	"crypto/hmac"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Wire identifiers, key and nonce sizes, and the protocol ceilings on lifetime and reuse.
const (
	tlsVisitorTokenAlg           = "HS256"
	tlsVisitorTokenType          = "JWT"
	tlsVisitorTokenJwksPath      = "/.well-known/ur/jwks.json"
	tlsVisitorTokenKeyLength     = 32
	tlsVisitorTokenIdLength      = 16
	tlsVisitorTokenMaxLifetime   = 5 * time.Minute
	tlsVisitorTokenMaxReuse      = time.Minute
	tlsVisitorTokenChargeNone    = "none"
	tlsVisitorTokenChargeVisitor = "visitor"
)

var (
	// The front has ended.
	errTlsVisitorTokenClosed = errors.New("tls front visitor tokens are closed")
	// A single refusal for invalid credentials and unavailable private handoffs, without input or key material.
	ErrTlsVisitorToken = errors.New("tls front visitor token refused")
)

// A copy belongs to its borrower and is cleared after use. The id is public randomness independent of the secret.
type tlsVisitorTokenKey struct {
	id     [tlsVisitorTokenIdLength]byte
	secret [tlsVisitorTokenKeyLength]byte
}

// A fresh generation, unrelated to the cookie sealer or any earlier service.
func newTlsVisitorTokenKey() (*tlsVisitorTokenKey, error) {
	key := &tlsVisitorTokenKey{}
	if _, err := cryptorand.Read(key.id[:]); err != nil {
		return nil, ErrTlsVisitorToken
	}
	if _, err := cryptorand.Read(key.secret[:]); err != nil {
		clear(key.secret[:])
		return nil, ErrTlsVisitorToken
	}
	testHookSecret("tls_front_visitor_token_key", key.secret[:])
	return key, nil
}

// The compact token's key identifier.
func (self *tlsVisitorTokenKey) kid() string {
	return base64.RawURLEncoding.EncodeToString(self.id[:])
}

// The JWT's MAC over exactly the two encoded segments and their separator.
func (self *tlsVisitorTokenKey) mac(input string) []byte {
	mac := hmac.New(sha256.New, self.secret[:])
	mac.Write([]byte(input))
	return mac.Sum(nil)
}

// A front's single active delivery for an origin. closeFile is nil on a listener.
type tlsVisitorGeneration struct {
	key       *tlsVisitorTokenKey
	closeFile func()
	// The custom name's source closes this channel even on a rapid removal and restoration.
	changed <-chan struct{}
}

// A watcher may coalesce changes. A closed channel still invalidates every affected generation.
func (self *tlsVisitorGeneration) replacedWithLock() bool {
	select {
	case <-self.changed:
		return true
	default:
		return false
	}
}

// A window belongs to a single generation. Distinct session ends cannot reuse a longer lifetime.
type tlsVisitorTokenWindow struct {
	id        [tlsVisitorTokenIdLength]byte
	sessionId [tlsSessionIdByteCount]byte
	end       int64
	window    int64
	route     AclTlsRouteMode
	charge    bool
}

// The cached token and the precise whole-second interval in which it can be reused.
type tlsVisitorTokenCached struct {
	token    string
	issuedAt int64
	expireAt int64
}

// The front's verified grant revision. A reinstated grant never revives its pre-revocation key.
type tlsVisitorAuthority struct {
	grant   [sha256.Size]byte
	expires time.Time
}

// Every rule backing this publish and all its sign-in terms, or no authority.
func tlsVisitorGrant(grant *TlsPublishGrant, now time.Time) tlsVisitorAuthority {
	if grant == nil || grant.AppMode != protocol.AclAppMode_ACL_APP_MODE_HTTP || !tlsPublishAudienceSignsIn(grant.Audience) ||
		len(grant.GrantIds) == 0 || (!grant.Expires.IsZero() && !now.Before(grant.Expires)) {
		return tlsVisitorAuthority{}
	}
	for _, id := range grant.GrantIds {
		if len(id) == 0 {
			return tlsVisitorAuthority{}
		}
	}
	body, err := json.Marshal(grant)
	if err != nil {
		return tlsVisitorAuthority{}
	}
	return tlsVisitorAuthority{grant: sha256.Sum256(body), expires: grant.Expires}
}

// One front. Its state lock protects keys and windows. A publication in progress closes ready when the
// private file is installed or refused. No filesystem work, random reads or hooks run under the state lock.
type tlsVisitorTokens struct {
	settings *TlsFrontSettings
	// nil for an in-process service. Other services must have a private loopback delivery.
	service *TlsVisitorService
	// Nil for a listener with no custom names.
	customWatch func(origin string) <-chan struct{}

	stateLock         sync.Mutex
	closed            bool
	ready             chan struct{}
	authority         tlsVisitorAuthority
	originGenerations map[string]*tlsVisitorGeneration
	windowTokens      map[tlsVisitorTokenWindow]tlsVisitorTokenCached
}

// A fresh front, without authority until it checks a publish grant.
func newTlsVisitorTokens(settings *TlsFrontSettings, service *TlsVisitorService) *tlsVisitorTokens {
	copied := *settings
	return &tlsVisitorTokens{
		settings:          &copied,
		service:           service,
		originGenerations: map[string]*tlsVisitorGeneration{},
		windowTokens:      map[tlsVisitorTokenWindow]tlsVisitorTokenCached{},
	}
}

// Retires superseded grants, names no longer served and files whose private delivery has failed.
// Retirement waits for any first publication so a closed front cannot leave a file behind.
func (self *tlsVisitorTokens) reconcile(authority tlsVisitorAuthority, keep map[string]bool, closeFront bool) {
	for {
		self.stateLock.Lock()
		if closeFront {
			self.closed = true
		}
		if ready := self.ready; ready != nil {
			self.stateLock.Unlock()
			<-ready
			continue
		}
		rotate := self.closed || self.authority != authority
		self.authority = authority
		var releases []func()
		for origin, generation := range self.originGenerations {
			if rotate || generation.replacedWithLock() || (keep != nil && !keep[origin]) {
				if generation.closeFile != nil {
					releases = append(releases, generation.closeFile)
				}
				clear(generation.key.secret[:])
				delete(self.originGenerations, origin)
				clear(self.windowTokens)
			}
		}
		self.stateLock.Unlock()
		for _, release := range releases {
			release()
		}
		return
	}
}

// Stops signing and verifying before the rest of the front shuts down.
func (self *tlsVisitorTokens) close() {
	self.reconcile(tlsVisitorAuthority{}, nil, true)
}

// Delivers a new generation to the already configured service.
func (self *tlsVisitorTokens) issue(origin string) (*tlsVisitorGeneration, error) {
	key, err := newTlsVisitorTokenKey()
	if err != nil {
		return nil, err
	}
	generation := &tlsVisitorGeneration{key: key}
	if self.customWatch != nil {
		generation.changed = self.customWatch(origin)
	}
	if self.service != nil {
		service := *self.service
		service.Origin = origin
		generation.closeFile, err = service.publish(key)
		if err != nil {
			clear(key.secret[:])
			return nil, ErrTlsVisitorToken
		}
	}
	return generation, nil
}

// A private copy for an admitted request, or the current generation alone when verifying.
func (self *tlsVisitorTokens) key(origin string, authority tlsVisitorAuthority, create bool) (*tlsVisitorTokenKey, error) {
	for {
		self.stateLock.Lock()
		if self.closed {
			self.stateLock.Unlock()
			return nil, errTlsVisitorTokenClosed
		}
		if authority == (tlsVisitorAuthority{}) || self.authority != authority {
			self.stateLock.Unlock()
			return nil, ErrTlsVisitorToken
		}
		if generation := self.originGenerations[origin]; generation != nil {
			if generation.replacedWithLock() {
				self.stateLock.Unlock()
				return nil, ErrTlsVisitorToken
			}
			key := *generation.key
			self.stateLock.Unlock()
			if self.service != nil {
				service := *self.service
				service.Origin = origin
				delivered, err := service.read()
				if err == nil {
					defer clear(delivered.secret[:])
				}
				if err != nil || delivered.id != key.id || !hmac.Equal(delivered.secret[:], key.secret[:]) {
					clear(key.secret[:])
					self.reconcile(tlsVisitorAuthority{}, nil, false)
					return nil, ErrTlsVisitorToken
				}
			}
			return &key, nil
		}
		if !create {
			self.stateLock.Unlock()
			return nil, ErrTlsVisitorToken
		}
		if ready := self.ready; ready != nil {
			self.stateLock.Unlock()
			<-ready
			continue
		}
		self.ready = make(chan struct{})
		self.stateLock.Unlock()

		generation, err := self.issue(origin)
		self.stateLock.Lock()
		if err == nil {
			self.originGenerations[origin] = generation
		}
		close(self.ready)
		self.ready = nil
		self.stateLock.Unlock()
		if err != nil {
			return nil, err
		}
	}
}

// A token's header.
type tlsVisitorTokenHeader struct {
	Alg   string `json:"alg"`
	Type  string `json:"typ"`
	KeyId string `json:"kid"`
}

// Claims verified by a local service. IssuedAt and ExpireAt are Unix seconds.
type TlsVisitorToken struct {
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

// An admitted request receives its exact window's token after checking the live generation, even on reuse.
func (self *tlsVisitorTokens) token(origin string, session *tlsSession, route AclTlsRouteMode, charge bool, now time.Time, authority tlsVisitorAuthority) (string, error) {
	if !tlsEdgeLoginOriginValid(origin) || session == nil || session.userId == (Id{}) ||
		session.networkId == (Id{}) || (route != AclTlsRouteModeRequired && route != AclTlsRouteModeOptional) {
		return "", ErrTlsVisitorToken
	}
	end := session.expireTime
	if !authority.expires.IsZero() && authority.expires.Before(end) {
		end = authority.expires
	}
	expireAt := min(now.Add(self.settings.VisitorTokenLifetime).Unix(), end.Unix())
	if expireAt <= now.Unix() {
		return "", ErrTlsVisitorToken
	}
	key, err := self.key(origin, authority, true)
	if err != nil {
		return "", err
	}
	defer clear(key.secret[:])
	window := tlsVisitorTokenWindow{
		id:        key.id,
		sessionId: session.sessionId,
		end:       end.Unix(),
		window:    now.UnixNano() / int64(self.settings.VisitorTokenReuse),
		route:     route,
		charge:    charge,
	}
	if token, err := self.reuse(origin, window, now.Unix(), tlsVisitorTokenCached{}); token != "" || err != nil {
		return token, err
	}
	token, err := self.mint(key, origin, session, route, charge, now.Unix(), expireAt)
	if err != nil {
		return "", err
	}
	return self.reuse(origin, window, now.Unix(), tlsVisitorTokenCached{token: token, issuedAt: now.Unix(), expireAt: expireAt})
}

// The first concurrent mint in a window wins. Prefer dropping past windows over evicting the current one.
func (self *tlsVisitorTokens) reuse(origin string, window tlsVisitorTokenWindow, now int64, candidate tlsVisitorTokenCached) (string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if current := self.originGenerations[origin]; self.closed || current == nil || current.replacedWithLock() || current.key.id != window.id {
		return "", ErrTlsVisitorToken
	}
	if kept, ok := self.windowTokens[window]; ok && kept.issuedAt <= now && now < kept.expireAt {
		return kept.token, nil
	}
	maxCount := self.settings.VisitorTokenCacheMaxCount
	if maxCount <= 0 || candidate.token == "" {
		return candidate.token, nil
	}
	if maxCount <= len(self.windowTokens) {
		for kept := range self.windowTokens {
			if kept.window < window.window {
				delete(self.windowTokens, kept)
			}
		}
	}
	for maxCount <= len(self.windowTokens) {
		for kept := range self.windowTokens {
			delete(self.windowTokens, kept)
			break
		}
	}
	self.windowTokens[window] = candidate
	return candidate.token, nil
}

// A compact HS256 JWT over only the existing visitor claims.
func (self *tlsVisitorTokens) mint(key *tlsVisitorTokenKey, origin string, session *tlsSession, route AclTlsRouteMode, charge bool, issuedAt int64, expireAt int64) (string, error) {
	jti := make([]byte, tlsVisitorTokenIdLength)
	if _, err := cryptorand.Read(jti); err != nil {
		return "", err
	}
	claims := &TlsVisitorToken{
		Issuer:      origin,
		Audience:    origin,
		Subject:     session.userId.String(),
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
	header, err := json.Marshal(&tlsVisitorTokenHeader{Alg: tlsVisitorTokenAlg, Type: tlsVisitorTokenType, KeyId: key.kid()})
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	signature := key.mac(input)
	return input + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

// Copies of the currently held keys for a single Sidecar.SecretMatcher build. The caller clears them.
func (self *tlsVisitorTokens) credentials() [][]byte {
	credentials := func() [][]byte {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return nil
		}
		values := make([][]byte, 0, len(self.originGenerations))
		for _, generation := range self.originGenerations {
			values = append(values, bytes.Clone(generation.key.secret[:]))
		}
		return values
	}()
	for _, secret := range credentials {
		testHookSecret("tls_front_visitor_token_key", secret)
	}
	return credentials
}

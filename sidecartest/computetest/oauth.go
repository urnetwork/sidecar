// computetest.FakeOauthIssuer (CTEST-M13-04; DESIGN-COMPUTE §18's connected-services and mail-and-calendar rows, with
// §25.3 to §25.7 and R2-13): OAuth 2.1 and OpenID Connect issuers for CONN's and MAILCAL's tests, served over TLS from
// a test authority on loopback (fake_https.go). Three modes (FakeOauthIssuerMode), each answering as its provider
// documents, never more leniently, since CONN's refresh, rotation and suspension rules read an issuer's answers as the
// provider gives them:
//
//	google     oauth_google.go: per-platform clients (desktop, ios, android), each refresh token bound to the client
//	           that minted it and never rotated; sub stable across the clients and azp the client; RFC 9207's iss on
//	           every authorization response; revocation (RFC 7009) answering 400 for a token it does not know; the 100
//	           refresh tokens an account and client may hold and the six months an unused one lasts; and
//	           AuthorizationClient's access tokens for the android client (AuthorizeAndroid), no redirect and no
//	           refresh token
//	microsoft  oauth_microsoft.go: one public client for every platform; discovery's issuer the tenant template and
//	           each ID token's iss that template filled with its tid; no iss on the authorization response; rotating
//	           refresh tokens, each valid 90 days from its own issue whatever was issued after it; no revocation
//	           endpoint; Entra's refusals (FakeMicrosoftRefusal), AADSTS codes in error_description and error_codes
//	strict     a person's own issuer, Keycloak- or Okta-like (§25.4's person's own definition): each refresh consumes
//	           the token presented; a consumed token presented again while its grace lasts (StrictGrace: none by
//	           default, as Keycloak's; Okta's is 30 s) answers the same successor again, and presented at or past the
//	           grace's end ends the grant, its successor and access tokens with it (RFC 9700 §4.14.2), so the strict
//	           cases rest on that boundary exactly; OauthOnly makes it an OAuth 2.0 server that is no OpenID provider,
//	           RFC 8414's metadata in place of discovery, the fallback §25.4's ur connect --issuer reads
//
// What every mode serves (a hostile issuer the same, below):
//
//	discovery   <issuer>/.well-known/openid-configuration (Microsoft's per tenant), and the JWKS of the issuer's
//	            ES256 key
//	authorize   the authorization endpoint, which the test drives as the person: SignIn opens an authorization URL in
//	            the person's browser, the fake's cookie naming what the person does there (FakeOauthConsent: who signs
//	            in, whatever the login_hint; the scopes left off at the consent screen; a decline or an organization's
//	            refusal; the claims the code's ID token carries in place of the fake's own; the iss the redirect
//	            carries), and answers where the issuer sent the browser (FakeOauthRedirect) or the page it showed
//	            instead. PKCE S256 is required (OAuth 2.1): a request without a challenge, or with plain, is answered
//	            invalid_request. Deliver follows a loopback redirect as the browser would; a captured App Link's or a
//	            private-use scheme's redirect is the test's to hand to the client's host seam
//	token       authorization_code (single use: a code is spent at its first presentation whatever comes of it, and a
//	            second ends the grant it made, RFC 6749 §4.1.2; its redirect_uri exactly the request's; its
//	            code_verifier hashing by S256 to the challenge) and refresh_token by the mode's rotation; ID tokens
//	            signed with ES256 by hand; invalid_client, deleted_client and unauthorized_client for a client the
//	            test refused (RefuseClient)
//	revocation  RFC 7009 (google and strict), a refresh token's revocation ending its grant
//	userinfo    the access token's subject and the identity claims its scopes allow
//
// Every token the fake receives, a code, a refresh token or an access token, at any endpoint or through
// CheckAccessToken, is logged as presented (Presentations), so a test asserts none was presented twice
// (PresentationCount, RepeatedPresentations). Every request is logged as received (Requests) and every authorization
// with its parameters and outcome (Authorizations). A stop (StopAfterApplying) holds the answer to a token request the
// fake has applied, a code spent or a refresh token consumed and its successor minted, until the test releases it or
// drops it, which closes the connection with no answer: R2-13's lost answer, and a late one. A failure (FailNext)
// answers the next matching requests with an error, touching nothing, or, AfterApplying, after the fake applied them:
// an answer lost to a 5xx.
//
// A client reaches the fake through its DialContext and RootCAs, or through CONN's own egress code with Egress
// (oauth_egress.go), a sidecar.ServiceEgressDialer.
//
// A hostile issuer (FakeOauthIssuerArgs.Hostile) takes any client and any redirect and sends the browser where the
// consent says, carrying its own code and the iss the consent names, for the mix-up cases (RFC 9700 §4.4); one made
// Beside another serves on that one's listener under its authority, so one dialer and one pool reach both.
//
// Every value is synthetic: .example hosts; client ids, subjects, tenant ids, codes and tokens drawn from the seed and
// a counter, so one script on one seed and one clock makes the same bytes. Nothing here is Google's or Microsoft's
// real endpoint or id. Every time is the injected clock's; nothing sleeps: a stop is a barrier the test releases.
//
// Safe for concurrent use.

package computetest

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Whose issuer the fake stands in for (identifiers).
type FakeOauthIssuerMode string

const (
	FakeOauthIssuerGoogle    FakeOauthIssuerMode = "google"
	FakeOauthIssuerMicrosoft FakeOauthIssuerMode = "microsoft"
	FakeOauthIssuerStrict    FakeOauthIssuerMode = "strict"
)

// How refresh tokens rotate, §25.4's rotation (identifiers).
type FakeOauthRotation string

const (
	// A refresh answers no new refresh token, and the one presented stays valid (Google's).
	FakeOauthRotationNone FakeOauthRotation = "none"
	// A refresh answers a new refresh token, and the one presented stays valid until its own life ends (Microsoft's).
	FakeOauthRotationRotating FakeOauthRotation = "rotating"
	// A refresh consumes the token presented and answers its successor; a consumed token presented again past its
	// grace ends the grant (Keycloak's Revoke Refresh Token, Okta's rotation).
	FakeOauthRotationStrict FakeOauthRotation = "strict"
)

// The platform a client serves, §25.4's clients (identifiers).
type FakeOauthPlatform string

const (
	FakeOauthPlatformDesktop FakeOauthPlatform = "desktop"
	FakeOauthPlatformIos     FakeOauthPlatform = "ios"
	FakeOauthPlatformAndroid FakeOauthPlatform = "android"
	// One client for every platform: Microsoft's, a person's own.
	FakeOauthPlatformAny FakeOauthPlatform = "any"
)

// Where a request or a presentation reached the fake (identifiers).
type FakeOauthEndpoint string

const (
	FakeOauthEndpointDiscovery     FakeOauthEndpoint = "discovery"
	FakeOauthEndpointJwks          FakeOauthEndpoint = "jwks"
	FakeOauthEndpointAuthorization FakeOauthEndpoint = "authorization"
	FakeOauthEndpointToken         FakeOauthEndpoint = "token"
	FakeOauthEndpointRevocation    FakeOauthEndpoint = "revocation"
	FakeOauthEndpointUserinfo      FakeOauthEndpoint = "userinfo"
	// An API host's check of an access token, CheckAccessToken's.
	FakeOauthEndpointResource FakeOauthEndpoint = "resource"
	// A host or path the fake does not serve.
	FakeOauthEndpointUnserved FakeOauthEndpoint = "unserved"
)

// What a presentation presented (identifiers).
type FakeOauthTokenKind string

const (
	FakeOauthCode         FakeOauthTokenKind = "code"
	FakeOauthRefreshToken FakeOauthTokenKind = "refresh_token"
	FakeOauthAccessToken  FakeOauthTokenKind = "access_token"
)

// OAuth's grant types (RFC 6749; identifiers).
const (
	FakeOauthGrantAuthorizationCode = "authorization_code"
	FakeOauthGrantRefreshToken      = "refresh_token"
)

// OAuth's error codes (RFC 6749 §4.1.2.1 and §5.2, RFC 6750, RFC 7009) and the providers' own the fake answers
// (identifiers).
const (
	FakeOauthInvalidRequest          = "invalid_request"
	FakeOauthInvalidClient           = "invalid_client"
	FakeOauthInvalidGrant            = "invalid_grant"
	FakeOauthUnauthorizedClient      = "unauthorized_client"
	FakeOauthUnsupportedGrantType    = "unsupported_grant_type"
	FakeOauthUnsupportedResponseType = "unsupported_response_type"
	FakeOauthInvalidScope            = "invalid_scope"
	FakeOauthAccessDenied            = "access_denied"
	FakeOauthInvalidToken            = "invalid_token"
	FakeOauthServerError             = "server_error"
	FakeOauthTemporarilyUnavailable  = "temporarily_unavailable"
	FakeOauthConsentRequired         = "consent_required"
	FakeOauthInteractionRequired     = "interaction_required"
	// Google's: a deleted client; a redirect the client does not register; a Workspace administrator's policy.
	FakeOauthDeletedClient       = "deleted_client"
	FakeOauthRedirectUriMismatch = "redirect_uri_mismatch"
	FakeOauthAdminPolicyEnforced = "admin_policy_enforced"
	// The fake's own page when no person answered a sign-in (SignIn's cookie missing or spent).
	FakeOauthNoPerson = "computetest_no_person"
)

// Why a grant ended (identifiers).
const (
	// Revoked by RFC 7009, or by Android's revokeAccess().
	FakeOauthGrantRevoked = "revoked"
	// A consumed strict token presented at or past its grace's end.
	FakeOauthGrantReused = "reused"
	// Its code presented a second time (RFC 6749 §4.1.2).
	FakeOauthGrantCodeReplayed = "code_replayed"
	// The provider ended it itself (EndGrant): a password change, an administrator.
	FakeOauthGrantEndedByProvider = "provider"
	// Google's: a newer refresh token past an account and client's limit ended the oldest; an unused one lapsed.
	FakeOauthGrantTokenLimit = "token_limit"
	FakeOauthGrantIdle       = "idle"
)

// The cookie SignIn's browser carries, naming the person's answer (identifier).
const fakeOauthPersonCookie = "computetest_oauth_person"

// OIDC Discovery's path below an issuer, and RFC 8414's well-known suffix (identifiers).
const (
	fakeOauthDiscoveryPath = "/.well-known/openid-configuration"
	fakeOauthMetadataPath  = "/.well-known/oauth-authorization-server"
)

var (
	// Args the fake cannot serve: a mode it does not have, a name outside its pattern, a host that is not .example,
	// a redirect an honest issuer cannot send, a host another issuer on the listener serves.
	ErrFakeOauthArgs = errors.New("computetest: args the fake issuer cannot serve")
	// A user, client or token the call names does not exist, or exists already.
	ErrFakeOauthUnknown = errors.New("computetest: the fake issuer has no such user, client or token")
	ErrFakeOauthExists  = errors.New("computetest: the fake issuer has that user or client already")
	// A call the fake's mode does not serve: AuthorizeAndroid on an issuer that is not google, say.
	ErrFakeOauthMode = errors.New("computetest: the fake issuer's mode does not serve this")
	// A client the test refused (RefuseClient), where the call has no error answer of its own to give.
	ErrFakeOauthRefused = errors.New("computetest: the fake issuer refuses that client")
	// A request the fake does not serve: a host, path or method none of its endpoints answers. Its body names it.
	ErrFakeOauthUnserved = errors.New("computetest: the fake issuer does not serve this request")
)

// The fake's settings (QD-702).
type FakeOauthIssuerSettings struct {
	// How long a code may wait for its exchange: 10 minutes, RFC 6749 §4.1.2's most. Non-positive expires every code
	// at once.
	CodeLife time.Duration
	// An access token's life, and expires_in: an hour, Google's and Microsoft's. Non-positive expires every access
	// token at once.
	AccessTokenLife time.Duration
	// An ID token's exp past its iat: an hour.
	IdTokenLife time.Duration
	// A code_verifier's bounds in characters: 43 and 128, RFC 7636 §4.1.
	PkceVerifierMinLength int
	PkceVerifierMaxLength int
	// strict: how long a consumed refresh token is still answered with its successor, from its first consumption:
	// none by default, as Keycloak's Revoke Refresh Token; Okta's is 30 s and may be 0 through 60 s. Non-positive is
	// none, so a consumed token presented again ends the grant at once.
	StrictGrace time.Duration
	// microsoft: a refresh token's life from its own issue, past which it answers invalid_grant with AADSTS700082:
	// 90 days, Microsoft's documented default. Non-positive leaves it unbounded.
	MicrosoftRefreshTokenLife time.Duration
	// google: how long a refresh token may go unused before it lapses (six months, counted as 180 days), and how many
	// an account may hold for one client before a new one ends the oldest without warning (100), as Google documents
	// them. Non-positive leaves the lapse or the limit off.
	GoogleRefreshTokenIdleLife time.Duration
	GoogleRefreshTokenMaxCount int
	// google: the desktop client carries a secret its token requests must send, should G-CONN-google find Google's
	// token endpoint requires the one it issues Desktop clients (§25.4); off, as the design reads Google today.
	GoogleDesktopSecretRequired bool
	// google: ID tokens carry iss without its scheme (accounts.google.example), which Google also issues (§25.4).
	GoogleBareIss bool
	// The most bytes the fake reads of a request's body, and of a page Deliver fetches: 64 KiB.
	BodyMaxByteCount int64
	// The random bytes of each code, token, secret and cookie drawn: 32.
	TokenByteCount int
}

// The fake's defaults, the only place one is set.
func DefaultFakeOauthIssuerSettings() *FakeOauthIssuerSettings {
	return &FakeOauthIssuerSettings{
		CodeLife:                   10 * time.Minute,
		AccessTokenLife:            time.Hour,
		IdTokenLife:                time.Hour,
		PkceVerifierMinLength:      43,
		PkceVerifierMaxLength:      128,
		StrictGrace:                0,
		MicrosoftRefreshTokenLife:  90 * 24 * time.Hour,
		GoogleRefreshTokenIdleLife: 180 * 24 * time.Hour,
		GoogleRefreshTokenMaxCount: 100,
		BodyMaxByteCount:           64 * 1024,
		TokenByteCount:             32,
	}
}

// What NewFakeOauthIssuer builds on.
type FakeOauthIssuerArgs struct {
	// google, microsoft or strict.
	Mode FakeOauthIssuerMode
	// Nil takes DefaultFakeOauthIssuerSettings.
	Settings *FakeOauthIssuerSettings
	// Every time the fake keeps or answers; nil takes a FakeClock at sidecartest.DefaultClockStart.
	Clock sidecar.Clock
	// What its keys, ids and tokens are drawn from; empty takes "computetest".
	Seed string
	// strict: the issuer's host, a .example name (idp.oauth.example when empty, mixup.oauth.example for a hostile
	// one), and its realm, the issuer being https://<host>/realms/<realm> ("computetest" when empty). google and
	// microsoft serve their fixed hosts.
	Host  string
	Realm string
	// The rotation in place of the mode's (google none, microsoft rotating, strict strict): a person's own issuer
	// that answers no new refresh token is a strict-mode issuer with FakeOauthRotationNone.
	Rotation FakeOauthRotation
	// Takes any client and any redirect, and sends the browser where a consent's RedirectTo says (mix-up).
	Hostile bool
	// Serve on that issuer's listener, under its authority, so its dialer and pool reach both; its Close ends both.
	Beside *FakeOauthIssuer
	// Members that replace the fake's own in every discovery document it serves; a nil value removes the member. An
	// issuer offering no S256 (code_challenge_methods_supported) or naming an endpoint on another host, say.
	Discovery map[string]any
	// The scopes the issuer knows, past which an authorization answers invalid_scope; nil knows every scope.
	Scopes []string
	// strict: an OAuth 2.0 server that is no OpenID provider, for a person's own definition read by §25.4's fallback:
	// RFC 8414's metadata at https://<host>/.well-known/oauth-authorization-server/realms/<realm> (MetadataUrl) in place
	// of OIDC discovery, which answers 404, as userinfo does; no ID token, openid being a scope like any other.
	OauthOnly bool
}

// One user (AddUser).
type FakeOauthUserArgs struct {
	// [a-z0-9][a-z0-9._-]{0,63}: the test's name for the account, which a consent names and CheckAccessToken answers,
	// so FakeCalendarServer's google or microsoft account of the same name takes the user's access tokens.
	Name string
	// sub; empty draws one from the seed in the mode's shape (Google's 21 digits, Microsoft's pairwise 43 characters,
	// a UUID otherwise).
	Subject string
	// The address (email; Microsoft's preferred_username too); empty takes <name>@oauth.example.
	Email       string
	DisplayName string
	// microsoft: the tenant (tid), a GUID; empty takes the fake's work tenant, or its personal accounts' tenant where
	// Personal is set.
	TenantId string
	Personal bool
}

// One client (AddClient), or a mode's own (Client).
type FakeOauthClientArgs struct {
	// The client id: required for AddClient.
	Id       string
	Platform FakeOauthPlatform
	// The redirects it registers, each matched exactly, but a loopback one (http://127.0.0.1/<path> or
	// http://[::1]/<path>), which matches any port, as RFC 8252 §7.3, Google and Microsoft have it; localhost never
	// matches an address. Google's android client registers none.
	RedirectUris []string
	// A secret its token requests must send (client_secret_post or client_secret_basic); empty for a public client.
	Secret string
	// The public keys of a client that signs its token requests in place of a secret, by their key ids
	// (oauth_client_keys.go); empty for every other client.
	Keys map[string]*rsa.PublicKey
}

// What the person does at the issuer's sign-in and consent pages (SignIn).
type FakeOauthConsent struct {
	// Who signs in (AddUser's name), whatever the request's login_hint asks: a person may pick another account.
	// Unused with Refusal.
	User string
	// Scopes the person leaves off at the consent screen (granular consent): the code grants the rest of what was
	// asked.
	Withheld []string
	// The flow ends instead: the person declined, or the organization refused (FakeMicrosoftRefusal).
	Refusal *FakeOauthRefusal
	// Claims the ID token of this code's exchange carries in place of the fake's own: a nil value removes the claim.
	IdTokenClaims map[string]any
	// The iss the redirect carries in place of the mode's (google and strict the issuer, microsoft none); OmitIss
	// sends none.
	Iss     string
	OmitIss bool
	// A hostile issuer only: where the browser is sent in place of the request's redirect_uri, with the code, state
	// and iss.
	RedirectTo string
}

// How a flow ends at the provider instead of with a code (FakeOauthConsent.Refusal), or how a failure answers
// (FakeOauthFailure.Refusal).
type FakeOauthRefusal struct {
	// The OAuth error: access_denied, admin_policy_enforced, consent_required.
	Error string
	// error_description, which the provider's page wrote and a client never shows; empty takes the fake's own.
	Description string
	// microsoft: error_subcode (cancel, where a person declined).
	Subcode string
	// microsoft: the AADSTS code, written into error_description and, at the token endpoint, error_codes.
	EntraCode int
}

// Where the issuer sent the browser, as SignIn read it, or the page it showed instead.
type FakeOauthRedirect struct {
	// The redirect with its query (or fragment), as the issuer wrote it; empty for a page.
	Url              string
	Code             string
	State            string
	Iss              string
	IssPresent       bool
	Error            string
	ErrorDescription string
	// The page the issuer showed in place of a redirect (a client it does not know or refused, a redirect the client
	// does not register, no person's answer): its status and error; 0 and empty for a redirect.
	PageStatus int
	PageError  string
}

// What a loopback listener answered the browser that followed a redirect (Deliver).
type FakeOauthDelivery struct {
	Status int
	Header http.Header
	Body   []byte
}

// One authorization the fake received, with its parameters and what came of it.
type FakeOauthAuthorization struct {
	// Its place in the log, from 0.
	Index        int
	At           time.Time
	ClientId     string
	RedirectUri  string
	ResponseType string
	ResponseMode string
	Scopes       []string
	State        string
	Nonce        string
	// As sent: empty where the request carried none.
	CodeChallenge       string
	CodeChallengeMethod string
	LoginHint           string
	Prompt              string
	// Every parameter as sent.
	Query url.Values
	// What came of it: the user who signed in, the scopes granted and the code; or the error redirected or shown.
	User    string
	Granted []string
	Code    string
	Error   string
	// Where the browser was sent; empty for a page.
	RedirectUrl string
	// AuthorizeAndroid's: Google Play services' authorization for the android client, with no redirect.
	Android bool
}

// One token the fake received, at an endpoint or through CheckAccessToken.
type FakeOauthPresentation struct {
	// Its place in the log, from 0.
	Index    int
	At       time.Time
	Endpoint FakeOauthEndpoint
	Kind     FakeOauthTokenKind
	Token    string
	ClientId string
	// The grant it belongs to and, for a refresh token, its generation from 1; empty and 0 for a token the fake never
	// issued, and for a code its exchange did not make a grant of.
	GrantId    string
	Generation int
	// Accepted: the fake took it (a code spent into a grant, a refresh token consumed or rotated, an access token
	// honored). Error: the error the fake answered, set beside Accepted where a failure answered AfterApplying.
	Accepted     bool
	Error        string
	ConnectionId uint64
}

// One request the fake received, as received.
type FakeOauthRequest struct {
	At           time.Time
	ConnectionId uint64
	Endpoint     FakeOauthEndpoint
	Method       string
	Host         string
	Path         string
	RawQuery     string
	// A token or revocation request's form as received: the credentials here are the test's own.
	Form url.Values
	// Every header as sent, Authorization and Cookie included.
	Header http.Header
	// 0 for an answer a stop or failure dropped.
	Status int
}

// Which token request a stop holds: each field left empty matches any.
type FakeOauthStopMatch struct {
	// authorization_code or refresh_token.
	GrantType string
	ClientId  string
	// The code or refresh token presented.
	Token string
}

// A barrier after the fake applied a token request and before its answer leaves: it holds the first matching request,
// once, whatever its answer. Release lets the answer go; Drop, or the request's own end, closes the connection with no
// answer, what the fake applied standing. Safe for concurrent use.
type FakeOauthStop struct {
	match FakeOauthStopMatch

	reached     chan struct{}
	released    chan struct{}
	dropped     chan struct{}
	reachedOnce sync.Once
	releaseOnce sync.Once
	dropOnce    sync.Once

	stateLock    sync.Mutex
	presentation *FakeOauthPresentation
}

// Closed once a request holds at the stop.
func (self *FakeOauthStop) Reached() <-chan struct{} {
	return self.reached
}

// The presentation of the request it holds, or nil before Reached.
func (self *FakeOauthStop) Presentation() *FakeOauthPresentation {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.presentation == nil {
		return nil
	}
	presentation := *self.presentation
	return &presentation
}

// The answer leaves, now or as a request reaches the stop.
func (self *FakeOauthStop) Release() {
	self.releaseOnce.Do(func() {
		close(self.released)
	})
}

// The connection closes with no answer, now or as a request reaches the stop; what the fake applied stands.
func (self *FakeOauthStop) Drop() {
	self.dropOnce.Do(func() {
		close(self.dropped)
	})
}

// Whether a token request is the one the stop holds.
func (self *FakeOauthStop) matches(grantType string, clientId string, token string) bool {
	match := &self.match
	return (match.GrantType == "" || match.GrantType == grantType) &&
		(match.ClientId == "" || match.ClientId == clientId) &&
		(match.Token == "" || match.Token == token)
}

// Holds until Release (true), or Drop or ctx's end (false).
func (self *FakeOauthStop) hold(ctx context.Context, presentation *FakeOauthPresentation) bool {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.presentation = presentation
	}()
	self.reachedOnce.Do(func() {
		close(self.reached)
	})
	select {
	case <-self.dropped:
		return false
	default:
	}
	select {
	case <-self.released:
		return true
	case <-self.dropped:
		return false
	case <-ctx.Done():
		return false
	}
}

// An error for the next matching requests (FailNext): each field left empty matches any.
type FakeOauthFailure struct {
	// token, revocation or userinfo; empty takes token.
	Endpoint FakeOauthEndpoint
	// token: authorization_code or refresh_token.
	GrantType string
	ClientId  string
	// The status: 400 with Refusal's error where 0; 500, 502 or 503 for a provider failing.
	Status int
	// The error answered, in the mode's error form; nil answers server_error for a 5xx and invalid_request otherwise.
	Refusal *FakeOauthRefusal
	// The fake applies the request first (spends the code, consumes or rotates the refresh token, mints the answer),
	// then answers the error in its place: an answer lost to a 5xx.
	AfterApplying bool
	// How many requests it answers; under one counts as one.
	Count int
}

// One grant as the fake holds it now (Grant, Grants).
type FakeOauthGrant struct {
	Id       string
	User     string
	ClientId string
	Platform FakeOauthPlatform
	Scopes   []string
	Created  time.Time
	// The refresh token a client should present next: the newest (none and rotating), or the one not yet consumed
	// (strict); empty for a grant with none (Microsoft's without offline_access, Google's android one).
	RefreshToken string
	// How many refresh tokens it minted, from 1 at its code's exchange.
	Generation int
	Ended      bool
	EndedAt    time.Time
	// FakeOauthGrantRevoked, FakeOauthGrantReused, FakeOauthGrantCodeReplayed, FakeOauthGrantEndedByProvider,
	// FakeOauthGrantTokenLimit or FakeOauthGrantIdle.
	EndReason string
}

type fakeOauthUser struct {
	args FakeOauthUserArgs
	// microsoft: the object id (oid)
	objectId string
}

type fakeOauthClient struct {
	args FakeOauthClientArgs
	// deleted_client, invalid_client or unauthorized_client (RefuseClient); empty while it serves
	refusal string
}

type fakeOauthCode struct {
	code        string
	clientId    string
	redirectUri string
	challenge   string
	user        string
	scopes      []string
	nonce       string
	claims      map[string]any
	issued      time.Time
	spent       bool
	// the grant its exchange made
	grant *fakeOauthGrant
}

type fakeOauthGrant struct {
	id       string
	index    int
	user     string
	clientId string
	platform FakeOauthPlatform
	scopes   []string
	created  time.Time
	// the refresh token a client should present next
	current    *fakeOauthRefreshToken
	generation int
	ended      bool
	endedAt    time.Time
	endReason  string
}

type fakeOauthRefreshToken struct {
	token      string
	grant      *fakeOauthGrant
	generation int
	issued     time.Time
	lastUsed   time.Time
	// strict: when it was first consumed, and the successor that consumption minted
	consumed   bool
	consumedAt time.Time
	successor  *fakeOauthRefreshToken
	// microsoft: past its life
	expired bool
}

type fakeOauthAccessToken struct {
	token   string
	grant   *fakeOauthGrant
	scopes  []string
	expires time.Time
	revoked bool
}

// An error answer: its status, OAuth error and description, and for microsoft its AADSTS code.
type fakeOauthError struct {
	status      int
	code        string
	description string
	subcode     string
	entraCode   int
}

// See the file header.
type FakeOauthIssuer struct {
	mode            FakeOauthIssuerMode
	settings        *FakeOauthIssuerSettings
	clock           sidecar.Clock
	seed            string
	rotation        FakeOauthRotation
	hostile         bool
	host            string
	realm           string
	discovery       map[string]any
	supportedScopes []string
	oauthOnly       bool
	https           *fakeHttpsServer
	ownsHttps       bool
	signingKey      *ecdsa.PrivateKey
	keyId           string
	egress          *FakeOauthEgress
	// microsoft: the tenant a user's args name none of, and the personal accounts' tenant
	workTenantId     string
	personalTenantId string

	stateLock sync.Mutex
	// issuers made Beside this one, whose stops Close drops before the shared listener closes
	besides        []*FakeOauthIssuer
	users          map[string]*fakeOauthUser
	clients        map[string]*fakeOauthClient
	clientIds      []string
	persons        map[string]*FakeOauthConsent
	codes          map[string]*fakeOauthCode
	grants         map[string]*fakeOauthGrant
	grantOrder     []*fakeOauthGrant
	refreshTokens  map[string]*fakeOauthRefreshToken
	accessTokens   map[string]*fakeOauthAccessToken
	androidGrants  map[string]*fakeOauthGrant
	authorizations []*FakeOauthAuthorization
	presentations  []*FakeOauthPresentation
	requests       []*FakeOauthRequest
	stops          []*FakeOauthStop
	madeStops      []*FakeOauthStop
	failures       []*FakeOauthFailure
	drawnCount     uint64
	// the jti of each assertion taken (oauth_client_keys.go)
	assertionIds map[string]bool
}

var fakeOauthNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// An issuer listening on loopback at once, its mode's own clients registered; Close ends it.
func NewFakeOauthIssuer(args *FakeOauthIssuerArgs) (*FakeOauthIssuer, error) {
	if args == nil {
		return nil, fmt.Errorf("%w: no args", ErrFakeOauthArgs)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultFakeOauthIssuerSettings()
	}
	if settings.TokenByteCount <= 0 || settings.BodyMaxByteCount <= 0 || settings.PkceVerifierMinLength <= 0 ||
		settings.PkceVerifierMaxLength < settings.PkceVerifierMinLength || settings.IdTokenLife <= 0 {
		return nil, fmt.Errorf("%w: settings without a token size, a body bound, PKCE's bounds or an ID token's life", ErrFakeOauthArgs)
	}
	clock := args.Clock
	if clock == nil {
		clock = sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	}
	seed := args.Seed
	if seed == "" {
		seed = "computetest"
	}
	self := &FakeOauthIssuer{
		mode:            args.Mode,
		settings:        settings,
		clock:           clock,
		seed:            seed,
		hostile:         args.Hostile,
		discovery:       maps.Clone(args.Discovery),
		supportedScopes: slices.Clone(args.Scopes),
		oauthOnly:       args.OauthOnly,
		users:           map[string]*fakeOauthUser{},
		clients:         map[string]*fakeOauthClient{},
		persons:         map[string]*FakeOauthConsent{},
		codes:           map[string]*fakeOauthCode{},
		grants:          map[string]*fakeOauthGrant{},
		refreshTokens:   map[string]*fakeOauthRefreshToken{},
		accessTokens:    map[string]*fakeOauthAccessToken{},
		androidGrants:   map[string]*fakeOauthGrant{},
		assertionIds:    map[string]bool{},
	}
	switch args.Mode {
	case FakeOauthIssuerGoogle:
		self.rotation = FakeOauthRotationNone
	case FakeOauthIssuerMicrosoft:
		self.rotation = FakeOauthRotationRotating
		self.workTenantId = fakeOauthGuid(fakeBytes(seed, "oauth microsoft work tenant", 16))
		self.personalTenantId = fakeOauthGuid(fakeBytes(seed, "oauth microsoft personal tenant", 16))
	case FakeOauthIssuerStrict:
		self.rotation = FakeOauthRotationStrict
		host := strings.ToLower(args.Host)
		if host == "" {
			host = "idp.oauth.example"
			if args.Hostile {
				host = "mixup.oauth.example"
			}
		}
		if !strings.HasSuffix(host, ".example") || strings.ContainsAny(host, "/:@ ") {
			return nil, fmt.Errorf("%w: host %q is not a .example name", ErrFakeOauthArgs, host)
		}
		self.host = host
		self.realm = args.Realm
		if self.realm == "" {
			self.realm = "computetest"
		}
		if !fakeOauthNamePattern.MatchString(self.realm) {
			return nil, fmt.Errorf("%w: realm %q", ErrFakeOauthArgs, self.realm)
		}
	default:
		return nil, fmt.Errorf("%w: mode %q", ErrFakeOauthArgs, args.Mode)
	}
	if (args.Host != "" || args.OauthOnly) && args.Mode != FakeOauthIssuerStrict {
		return nil, fmt.Errorf("%w: only a strict-mode issuer takes a host or is no OpenID provider", ErrFakeOauthArgs)
	}
	switch args.Rotation {
	case "":
	case FakeOauthRotationNone, FakeOauthRotationRotating, FakeOauthRotationStrict:
		self.rotation = args.Rotation
	default:
		return nil, fmt.Errorf("%w: rotation %q", ErrFakeOauthArgs, args.Rotation)
	}
	signingKey, err := fakeP256Key(seed, "oauth signing "+self.Issuer())
	if err != nil {
		return nil, err
	}
	self.signingKey = signingKey
	self.keyId = hex.EncodeToString(fakeBytes(seed, "oauth kid "+self.Issuer(), 8))
	self.egress = newFakeOauthEgress(self)

	if args.Beside != nil {
		self.https = args.Beside.https
		for _, host := range self.hosts() {
			if self.https.handler(host) != nil {
				return nil, fmt.Errorf("%w: host %q is served beside already", ErrFakeOauthArgs, host)
			}
		}
		func() {
			args.Beside.stateLock.Lock()
			defer args.Beside.stateLock.Unlock()
			args.Beside.besides = append(args.Beside.besides, self)
		}()
	} else {
		https, err := newFakeHttpsServer(seed + " oauth " + self.Issuer())
		if err != nil {
			return nil, err
		}
		self.https = https
		self.ownsHttps = true
	}
	for _, host := range self.hosts() {
		self.https.handle(host, http.HandlerFunc(self.serveHttp))
	}
	for _, client := range self.defaultClients() {
		if err := self.AddClient(client); err != nil {
			self.Close()
			return nil, err
		}
	}
	return self, nil
}

// Drops every stop still holding, this issuer's and those Beside it, so their requests end with no answer, then
// stops the listener if this issuer made it.
func (self *FakeOauthIssuer) Close() {
	issuers := func() []*FakeOauthIssuer {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return append([]*FakeOauthIssuer{self}, self.besides...)
	}()
	for _, issuer := range issuers {
		stops := func() []*FakeOauthStop {
			issuer.stateLock.Lock()
			defer issuer.stateLock.Unlock()
			return slices.Clone(issuer.madeStops)
		}()
		for _, stop := range stops {
			stop.Drop()
		}
	}
	if self.ownsHttps {
		self.https.close()
	}
}

// A client that reaches the listener's hosts alone and trusts its test authority, follows no redirect and keeps no
// cookie: what it receives is what the fake answered.
func (self *FakeOauthIssuer) HttpClient() *http.Client {
	return self.https.httpClient()
}

// Dials the listener for a host it serves, on any port, and fails ErrFakeHostUnserved otherwise: the dialer a
// client's egress seam takes in a test.
func (self *FakeOauthIssuer) DialContext(ctx context.Context, network string, address string) (net.Conn, error) {
	return self.https.dialContext(ctx, network, address)
}

// The pool that trusts the listener's certificates, and nothing else.
func (self *FakeOauthIssuer) RootCAs() *x509.CertPool {
	return self.https.authority.rootPool
}

// The hosts this issuer serves, sorted (not those of issuers Beside it).
func (self *FakeOauthIssuer) Hosts() []string {
	hosts := self.hosts()
	slices.Sort(hosts)
	return hosts
}

// google, microsoft or strict.
func (self *FakeOauthIssuer) Mode() FakeOauthIssuerMode {
	return self.mode
}

// The issuer a definition names, whose discovery the client reads: google's https://accounts.google.example,
// microsoft's https://login.microsoftonline.example/common/v2.0 (whose discovery's issuer is the tenant template,
// IssuerTemplate), strict's https://<host>/realms/<realm>.
func (self *FakeOauthIssuer) Issuer() string {
	switch self.mode {
	case FakeOauthIssuerGoogle:
		return "https://" + FakeGoogleAccountsHost
	case FakeOauthIssuerMicrosoft:
		return fakeMicrosoftTenantBase(fakeMicrosoftTenantCommon) + "/v2.0"
	default:
		return "https://" + self.host + "/realms/" + self.realm
	}
}

// microsoft: the template discovery's issuer names, {tenantid} standing for a token's tid; empty for the other modes.
func (self *FakeOauthIssuer) IssuerTemplate() string {
	if self.mode == FakeOauthIssuerMicrosoft {
		return FakeMicrosoftIssuerTemplate
	}
	return ""
}

// The iss a user's ID tokens carry: microsoft's the template filled with the user's tid, google's the issuer, or its
// bare host under GoogleBareIss.
func (self *FakeOauthIssuer) IdTokenIssuer(user string) (string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	userState, ok := self.users[user]
	if !ok {
		return "", fmt.Errorf("%w: user %q", ErrFakeOauthUnknown, user)
	}
	return self.idTokenIssuerWithLock(userState), nil
}

func (self *FakeOauthIssuer) idTokenIssuerWithLock(user *fakeOauthUser) string {
	switch self.mode {
	case FakeOauthIssuerGoogle:
		if self.settings.GoogleBareIss {
			return FakeGoogleAccountsHost
		}
		return self.Issuer()
	case FakeOauthIssuerMicrosoft:
		return strings.Replace(FakeMicrosoftIssuerTemplate, "{tenantid}", user.args.TenantId, 1)
	default:
		return self.Issuer()
	}
}

// The discovery document's URL: the issuer's, microsoft's under the common tenant.
func (self *FakeOauthIssuer) DiscoveryUrl() string {
	return self.Issuer() + fakeOauthDiscoveryPath
}

// strict: RFC 8414's metadata URL, its well-known suffix between the host and the issuer's path (RFC 8414 §3), which an
// OauthOnly issuer serves in place of discovery; empty for the other modes.
func (self *FakeOauthIssuer) MetadataUrl() string {
	if self.mode != FakeOauthIssuerStrict {
		return ""
	}
	return "https://" + self.host + fakeOauthMetadataPath + "/realms/" + self.realm
}

// The endpoints, as discovery names them (microsoft's under the common tenant); RevocationEndpoint is empty for
// microsoft, which has none.
func (self *FakeOauthIssuer) AuthorizationEndpoint() string {
	return self.endpointUrl(FakeOauthEndpointAuthorization, fakeMicrosoftTenantCommon)
}

// The token endpoint, microsoft's under the common tenant.
func (self *FakeOauthIssuer) TokenEndpoint() string {
	return self.endpointUrl(FakeOauthEndpointToken, fakeMicrosoftTenantCommon)
}

// RFC 7009's endpoint; empty for microsoft.
func (self *FakeOauthIssuer) RevocationEndpoint() string {
	return self.endpointUrl(FakeOauthEndpointRevocation, fakeMicrosoftTenantCommon)
}

// Userinfo's endpoint.
func (self *FakeOauthIssuer) UserinfoEndpoint() string {
	return self.endpointUrl(FakeOauthEndpointUserinfo, fakeMicrosoftTenantCommon)
}

// The JWKS's URL, microsoft's under the common tenant.
func (self *FakeOauthIssuer) JwksUri() string {
	return self.endpointUrl(FakeOauthEndpointJwks, fakeMicrosoftTenantCommon)
}

// The public half of the key ID tokens are signed with, and its kid.
func (self *FakeOauthIssuer) SigningKey() (*ecdsa.PublicKey, string) {
	return &self.signingKey.PublicKey, self.keyId
}

// The hosts the mode serves.
func (self *FakeOauthIssuer) hosts() []string {
	switch self.mode {
	case FakeOauthIssuerGoogle:
		return fakeGoogleHosts()
	case FakeOauthIssuerMicrosoft:
		return fakeMicrosoftHosts()
	default:
		return []string{self.host}
	}
}

// The endpoint a host and path reach, and microsoft's tenant segment.
func (self *FakeOauthIssuer) route(host string, path string) (FakeOauthEndpoint, string) {
	switch self.mode {
	case FakeOauthIssuerGoogle:
		return fakeGoogleRoute(host, path), ""
	case FakeOauthIssuerMicrosoft:
		return fakeMicrosoftRoute(host, path)
	}
	if host != self.host {
		return FakeOauthEndpointUnserved, ""
	}
	if path == fakeOauthMetadataPath+"/realms/"+self.realm {
		if self.oauthOnly {
			return FakeOauthEndpointDiscovery, ""
		}
		return FakeOauthEndpointUnserved, ""
	}
	rest, ok := strings.CutPrefix(path, "/realms/"+self.realm)
	if !ok {
		return FakeOauthEndpointUnserved, ""
	}
	switch rest {
	case fakeOauthDiscoveryPath:
		if self.oauthOnly {
			return FakeOauthEndpointUnserved, ""
		}
		return FakeOauthEndpointDiscovery, ""
	case "/protocol/openid-connect/auth":
		return FakeOauthEndpointAuthorization, ""
	case "/protocol/openid-connect/token":
		return FakeOauthEndpointToken, ""
	case "/protocol/openid-connect/revoke":
		return FakeOauthEndpointRevocation, ""
	case "/protocol/openid-connect/userinfo":
		if self.oauthOnly {
			return FakeOauthEndpointUnserved, ""
		}
		return FakeOauthEndpointUserinfo, ""
	case "/protocol/openid-connect/certs":
		return FakeOauthEndpointJwks, ""
	}
	return FakeOauthEndpointUnserved, ""
}

// An endpoint's URL, microsoft's under tenant; empty for one the mode does not serve.
func (self *FakeOauthIssuer) endpointUrl(endpoint FakeOauthEndpoint, tenant string) string {
	switch self.mode {
	case FakeOauthIssuerGoogle:
		return fakeGoogleEndpointUrl(endpoint)
	case FakeOauthIssuerMicrosoft:
		return fakeMicrosoftEndpointUrl(endpoint, tenant)
	}
	base := self.Issuer() + "/protocol/openid-connect/"
	switch endpoint {
	case FakeOauthEndpointAuthorization:
		return base + "auth"
	case FakeOauthEndpointToken:
		return base + "token"
	case FakeOauthEndpointRevocation:
		return base + "revoke"
	case FakeOauthEndpointUserinfo:
		return base + "userinfo"
	case FakeOauthEndpointJwks:
		return base + "certs"
	}
	return ""
}

// The mode's own clients, registered at construction.
func (self *FakeOauthIssuer) defaultClients() []*FakeOauthClientArgs {
	switch self.mode {
	case FakeOauthIssuerGoogle:
		return self.googleClients()
	case FakeOauthIssuerMicrosoft:
		return self.microsoftClients()
	}
	return []*FakeOauthClientArgs{{
		Id:           "own-" + hex.EncodeToString(fakeBytes(self.seed, "oauth strict client "+self.Issuer(), 6)),
		Platform:     FakeOauthPlatformAny,
		RedirectUris: []string{"http://127.0.0.1/cb/own"},
	}}
}

// Adds a user.
func (self *FakeOauthIssuer) AddUser(args *FakeOauthUserArgs) error {
	if args == nil || !fakeOauthNamePattern.MatchString(args.Name) {
		return fmt.Errorf("%w: a user's name", ErrFakeOauthArgs)
	}
	user := &fakeOauthUser{args: *args}
	label := "oauth user " + self.Issuer() + " " + args.Name
	if user.args.Subject == "" {
		subjectBytes := fakeBytes(self.seed, label+" subject", 32)
		switch self.mode {
		case FakeOauthIssuerGoogle:
			// 21 digits, as Google's subjects read
			number := new(big.Int).SetBytes(subjectBytes)
			number.Mod(number, new(big.Int).Exp(big.NewInt(10), big.NewInt(20), nil))
			user.args.Subject = fmt.Sprintf("1%020d", number)
		case FakeOauthIssuerMicrosoft:
			user.args.Subject = base64.RawURLEncoding.EncodeToString(subjectBytes)
		default:
			user.args.Subject = fakeOauthGuid(subjectBytes[:16])
		}
	}
	if user.args.Email == "" {
		user.args.Email = args.Name + "@oauth.example"
	}
	if user.args.DisplayName == "" {
		user.args.DisplayName = args.Name
	}
	if self.mode == FakeOauthIssuerMicrosoft {
		if user.args.TenantId == "" {
			user.args.TenantId = self.workTenantId
			if args.Personal {
				user.args.TenantId = self.personalTenantId
			}
		}
		user.objectId = fakeOauthGuid(fakeBytes(self.seed, label+" oid", 16))
	} else if args.TenantId != "" || args.Personal {
		return fmt.Errorf("%w: only a microsoft-mode user has a tenant", ErrFakeOauthArgs)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if _, ok := self.users[args.Name]; ok {
		return fmt.Errorf("%w: user %q", ErrFakeOauthExists, args.Name)
	}
	self.users[args.Name] = user
	return nil
}

// A user's args as the fake filled them (its subject, address and tenant drawn where the test gave none).
func (self *FakeOauthIssuer) User(name string) (*FakeOauthUserArgs, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	user, ok := self.users[name]
	if !ok {
		return nil, false
	}
	args := user.args
	return &args, true
}

// Adds a client: a person's own, another platform's, or one the test refuses later.
func (self *FakeOauthIssuer) AddClient(args *FakeOauthClientArgs) error {
	if args == nil || args.Id == "" || strings.ContainsAny(args.Id, " \t\r\n") {
		return fmt.Errorf("%w: a client's id", ErrFakeOauthArgs)
	}
	switch args.Platform {
	case FakeOauthPlatformDesktop, FakeOauthPlatformIos, FakeOauthPlatformAndroid, FakeOauthPlatformAny:
	default:
		return fmt.Errorf("%w: platform %q", ErrFakeOauthArgs, args.Platform)
	}
	for _, redirectUri := range args.RedirectUris {
		if _, err := url.Parse(redirectUri); err != nil {
			return fmt.Errorf("%w: redirect %q", ErrFakeOauthArgs, redirectUri)
		}
	}
	if args.Secret != "" && 0 < len(args.Keys) {
		return fmt.Errorf("%w: a client with a secret and keys", ErrFakeOauthArgs)
	}
	client := &fakeOauthClient{args: *args}
	client.args.RedirectUris = slices.Clone(args.RedirectUris)
	client.args.Keys = maps.Clone(args.Keys)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if _, ok := self.clients[args.Id]; ok {
		return fmt.Errorf("%w: client %q", ErrFakeOauthExists, args.Id)
	}
	self.clients[args.Id] = client
	self.clientIds = append(self.clientIds, args.Id)
	return nil
}

// The company gives the client another secret, and the one before opens nothing any more.
func (self *FakeOauthIssuer) ChangeSecret(clientId string, secret string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	client, ok := self.clients[clientId]
	if !ok || client.args.Secret == "" || secret == "" {
		return fmt.Errorf("%w: a client with a secret, and another one", ErrFakeOauthArgs)
	}
	changed := *client
	changed.args.Secret = secret
	self.clients[clientId] = &changed
	return nil
}

// The first client registered for platform: the mode's own (google's desktop, ios and android, microsoft's and
// strict's any).
func (self *FakeOauthIssuer) Client(platform FakeOauthPlatform) (*FakeOauthClientArgs, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, clientId := range self.clientIds {
		client := self.clients[clientId]
		if client.args.Platform == platform {
			args := client.args
			args.RedirectUris = slices.Clone(client.args.RedirectUris)
			return &args, true
		}
	}
	return nil, false
}

// From now on the client's token requests answer refusal (401 deleted_client or invalid_client, 400
// unauthorized_client) and its authorizations show that error's page; empty serves it again. §25.7's suspension.
func (self *FakeOauthIssuer) RefuseClient(clientId string, refusal string) error {
	switch refusal {
	case "", FakeOauthDeletedClient, FakeOauthInvalidClient, FakeOauthUnauthorizedClient:
	default:
		return fmt.Errorf("%w: refusal %q", ErrFakeOauthArgs, refusal)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	client, ok := self.clients[clientId]
	if !ok {
		return fmt.Errorf("%w: client %q", ErrFakeOauthUnknown, clientId)
	}
	client.refusal = refusal
	return nil
}

// Holds the answer to the first token request that matches, once, after the fake applied it (FakeOauthStop).
func (self *FakeOauthIssuer) StopAfterApplying(match *FakeOauthStopMatch) *FakeOauthStop {
	stop := &FakeOauthStop{
		reached:  make(chan struct{}),
		released: make(chan struct{}),
		dropped:  make(chan struct{}),
	}
	if match != nil {
		stop.match = *match
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.stops = append(self.stops, stop)
	self.madeStops = append(self.madeStops, stop)
	return stop
}

// Answers the next matching requests with failure's error (FakeOauthFailure).
func (self *FakeOauthIssuer) FailNext(failure *FakeOauthFailure) {
	if failure == nil {
		return
	}
	copied := *failure
	if copied.Endpoint == "" {
		copied.Endpoint = FakeOauthEndpointToken
	}
	if copied.Count < 1 {
		copied.Count = 1
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.failures = append(self.failures, &copied)
}

// Ends the grant a token or code belongs to as its provider would, a password change or an administrator: its refresh
// and access tokens answer invalid_grant and invalid_token from now on.
func (self *FakeOauthIssuer) EndGrant(token string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	grant := self.grantOfWithLock(token)
	if grant == nil {
		return fmt.Errorf("%w: no grant holds that token", ErrFakeOauthUnknown)
	}
	self.endGrantWithLock(grant, FakeOauthGrantEndedByProvider)
	return nil
}

// The grant a refresh token, access token or exchanged code belongs to, as it stands.
func (self *FakeOauthIssuer) Grant(token string) (*FakeOauthGrant, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	grant := self.grantOfWithLock(token)
	if grant == nil {
		return nil, false
	}
	return self.grantViewWithLock(grant), true
}

// Every grant, in the order they were made.
func (self *FakeOauthIssuer) Grants() []*FakeOauthGrant {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	grants := make([]*FakeOauthGrant, 0, len(self.grantOrder))
	for _, grant := range self.grantOrder {
		grants = append(grants, self.grantViewWithLock(grant))
	}
	return grants
}

// Every authorization, as received, with what came of it.
func (self *FakeOauthIssuer) Authorizations() []*FakeOauthAuthorization {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	authorizations := make([]*FakeOauthAuthorization, 0, len(self.authorizations))
	for _, authorization := range self.authorizations {
		copied := *authorization
		copied.Scopes = slices.Clone(authorization.Scopes)
		copied.Granted = slices.Clone(authorization.Granted)
		copied.Query = cloneFakeOauthValues(authorization.Query)
		authorizations = append(authorizations, &copied)
	}
	return authorizations
}

// Every token presented, in order.
func (self *FakeOauthIssuer) Presentations() []*FakeOauthPresentation {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	presentations := make([]*FakeOauthPresentation, 0, len(self.presentations))
	for _, presentation := range self.presentations {
		copied := *presentation
		presentations = append(presentations, &copied)
	}
	return presentations
}

// How many times token was presented, at every endpoint and through CheckAccessToken.
func (self *FakeOauthIssuer) PresentationCount(token string) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	count := 0
	for _, presentation := range self.presentations {
		if presentation.Token == token {
			count += 1
		}
	}
	return count
}

// The codes and refresh tokens presented at the token endpoint more than once, in the order of their first
// presentation: what a test that no token was presented twice asserts empty.
func (self *FakeOauthIssuer) RepeatedPresentations() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	tokenCounts := map[string]int{}
	tokens := []string{}
	for _, presentation := range self.presentations {
		if presentation.Endpoint != FakeOauthEndpointToken || presentation.Kind == FakeOauthAccessToken {
			continue
		}
		if tokenCounts[presentation.Token] == 0 {
			tokens = append(tokens, presentation.Token)
		}
		tokenCounts[presentation.Token] += 1
	}
	repeated := []string{}
	for _, token := range tokens {
		if tokenCounts[token] > 1 {
			repeated = append(repeated, token)
		}
	}
	return repeated
}

// Every request, as received.
func (self *FakeOauthIssuer) Requests() []*FakeOauthRequest {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	requests := make([]*FakeOauthRequest, 0, len(self.requests))
	for _, request := range self.requests {
		copied := *request
		copied.Form = cloneFakeOauthValues(request.Form)
		copied.Header = request.Header.Clone()
		requests = append(requests, &copied)
	}
	return requests
}

// FakeCalendarTokenCheck's shape: an API host's check of an access token, answering its user's name and its scopes
// while it is live (unexpired by the fake's clock, its grant not ended), each check logged as a presentation.
func (self *FakeOauthIssuer) CheckAccessToken(token string) (string, []string, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	accessToken := self.liveAccessTokenWithLock(token)
	presentation := self.presentWithLock(FakeOauthEndpointResource, FakeOauthAccessToken, token, "", 0)
	if accessToken == nil {
		presentation.Error = FakeOauthInvalidToken
		return "", nil, false
	}
	presentation.ClientId = accessToken.grant.clientId
	presentation.GrantId = accessToken.grant.id
	presentation.Accepted = true
	return accessToken.grant.user, slices.Clone(accessToken.scopes), true
}

// Opens authorizationUrl in the person's browser and does there what consent says, answering where the issuer sent
// the browser, or the page it showed instead. The request goes over the fake's own HTTPS, carrying a cookie that names
// consent, as a signed-in browser's session would, so the authorization endpoint answers it as it answers any.
func (self *FakeOauthIssuer) SignIn(ctx context.Context, authorizationUrl string, consent *FakeOauthConsent) (*FakeOauthRedirect, error) {
	if consent == nil {
		return nil, fmt.Errorf("%w: no consent", ErrFakeOauthArgs)
	}
	parsed, err := url.Parse(authorizationUrl)
	if err != nil || parsed.Scheme != "https" || !slices.Contains(self.hosts(), strings.ToLower(parsed.Hostname())) {
		return nil, fmt.Errorf("%w: %q is not this issuer's", ErrFakeOauthArgs, authorizationUrl)
	}
	if consent.RedirectTo != "" && !self.hostile {
		return nil, fmt.Errorf("%w: an honest issuer sends the browser only to a registered redirect", ErrFakeOauthArgs)
	}
	cookie, err := func() (string, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if consent.Refusal == nil {
			if _, ok := self.users[consent.User]; !ok {
				return "", fmt.Errorf("%w: user %q", ErrFakeOauthUnknown, consent.User)
			}
		}
		cookie := self.drawWithLock("person")
		copied := *consent
		copied.Withheld = slices.Clone(consent.Withheld)
		copied.IdTokenClaims = maps.Clone(consent.IdTokenClaims)
		self.persons[cookie] = &copied
		return cookie, nil
	}()
	if err != nil {
		return nil, err
	}
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.persons, cookie)
	}()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, authorizationUrl, nil)
	if err != nil {
		return nil, err
	}
	request.AddCookie(&http.Cookie{Name: fakeOauthPersonCookie, Value: cookie})
	client := self.https.httpClient()
	client.Transport.(*http.Transport).DisableKeepAlives = true
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, self.settings.BodyMaxByteCount))
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusFound {
		page := struct {
			Error string `json:"error"`
		}{}
		json.Unmarshal(body, &page)
		return &FakeOauthRedirect{PageStatus: response.StatusCode, PageError: page.Error}, nil
	}
	location := response.Header.Get("Location")
	redirect := &FakeOauthRedirect{Url: location}
	var params url.Values
	if _, fragment, ok := strings.Cut(location, "#"); ok {
		params, err = url.ParseQuery(fragment)
	} else if parsedLocation, parseErr := url.Parse(location); parseErr == nil {
		params, err = url.ParseQuery(parsedLocation.RawQuery)
	} else {
		err = parseErr
	}
	if err != nil {
		return nil, fmt.Errorf("computetest: the issuer's redirect does not read: %w", err)
	}
	redirect.Code = params.Get("code")
	redirect.State = params.Get("state")
	redirect.Iss = params.Get("iss")
	redirect.IssPresent = params.Has("iss")
	redirect.Error = params.Get("error")
	redirect.ErrorDescription = params.Get("error_description")
	return redirect, nil
}

// Follows a loopback redirect as the browser would, a GET to http://127.0.0.1:<port>/... or http://[::1]:<port>/...
// with no proxy, answering what the listener answered. A captured App Link's or a private-use scheme's redirect is
// refused: the platform hands those to the app, and nothing fetches them.
func (self *FakeOauthIssuer) Deliver(ctx context.Context, redirect *FakeOauthRedirect) (*FakeOauthDelivery, error) {
	if redirect == nil || redirect.Url == "" {
		return nil, fmt.Errorf("%w: no redirect to follow", ErrFakeOauthArgs)
	}
	parsed, err := url.Parse(redirect.Url)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFakeOauthArgs, err)
	}
	host := parsed.Hostname()
	if parsed.Scheme != "http" || (host != "127.0.0.1" && host != "::1") || parsed.Port() == "" {
		return nil, fmt.Errorf("%w: %q is not a loopback redirect", ErrFakeOauthArgs, redirect.Url)
	}
	parsed.Fragment = ""
	parsed.RawFragment = ""
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, self.settings.BodyMaxByteCount))
	if err != nil {
		return nil, err
	}
	return &FakeOauthDelivery{Status: response.StatusCode, Header: response.Header.Clone(), Body: body}, nil
}

// The fake's clock, in UTC.
func (self *FakeOauthIssuer) now() time.Time {
	return self.clock.Now().UTC()
}

// A fresh token, code or secret: TokenByteCount bytes of the seed's stream at the next count, base64url.
func (self *FakeOauthIssuer) drawWithLock(kind string) string {
	self.drawnCount += 1
	label := fmt.Sprintf("oauth %s %s %d", self.Issuer(), kind, self.drawnCount)
	return base64.RawURLEncoding.EncodeToString(fakeBytes(self.seed, label, self.settings.TokenByteCount))
}

// A GUID's text from 16 bytes.
func fakeOauthGuid(b []byte) string {
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// A deep copy of values; nil stays nil.
func cloneFakeOauthValues(values url.Values) url.Values {
	if values == nil {
		return nil
	}
	cloned := url.Values{}
	for name, value := range values {
		cloned[name] = slices.Clone(value)
	}
	return cloned
}

// Space-separated scopes, each once, in order.
func fakeOauthScopes(value string) []string {
	scopes := []string{}
	for _, scope := range strings.Fields(value) {
		if !slices.Contains(scopes, scope) {
			scopes = append(scopes, scope)
		}
	}
	return scopes
}

// Logs a token presented at endpoint, refused until its caller says otherwise.
func (self *FakeOauthIssuer) presentWithLock(endpoint FakeOauthEndpoint, kind FakeOauthTokenKind, token string, clientId string, connectionId uint64) *FakeOauthPresentation {
	presentation := &FakeOauthPresentation{
		Index:        len(self.presentations),
		At:           self.now(),
		Endpoint:     endpoint,
		Kind:         kind,
		Token:        token,
		ClientId:     clientId,
		ConnectionId: connectionId,
	}
	self.presentations = append(self.presentations, presentation)
	return presentation
}

// The access token, while it is unexpired, unrevoked and its grant live; nil otherwise.
func (self *FakeOauthIssuer) liveAccessTokenWithLock(token string) *fakeOauthAccessToken {
	accessToken, ok := self.accessTokens[token]
	if !ok || accessToken.revoked || accessToken.grant.ended || !self.now().Before(accessToken.expires) {
		return nil
	}
	return accessToken
}

// The grant a refresh token, access token or exchanged code belongs to; nil for none.
func (self *FakeOauthIssuer) grantOfWithLock(token string) *fakeOauthGrant {
	if refreshToken, ok := self.refreshTokens[token]; ok {
		return refreshToken.grant
	}
	if accessToken, ok := self.accessTokens[token]; ok {
		return accessToken.grant
	}
	if code, ok := self.codes[token]; ok {
		return code.grant
	}
	return nil
}

// A copy of grant as a test reads it.
func (self *FakeOauthIssuer) grantViewWithLock(grant *fakeOauthGrant) *FakeOauthGrant {
	view := &FakeOauthGrant{
		Id:         grant.id,
		User:       grant.user,
		ClientId:   grant.clientId,
		Platform:   grant.platform,
		Scopes:     slices.Clone(grant.scopes),
		Created:    grant.created,
		Generation: grant.generation,
		Ended:      grant.ended,
		EndedAt:    grant.endedAt,
		EndReason:  grant.endReason,
	}
	if grant.current != nil && !grant.ended {
		view.RefreshToken = grant.current.token
	}
	return view
}

// Ends grant for reason, its refresh and access tokens with it; a grant ended already keeps its first reason.
func (self *FakeOauthIssuer) endGrantWithLock(grant *fakeOauthGrant, reason string) {
	if grant.ended {
		return
	}
	grant.ended = true
	grant.endedAt = self.now()
	grant.endReason = reason
}

// A grant for user at client, with its first refresh token where the mode issues one for these scopes.
func (self *FakeOauthIssuer) newGrantWithLock(user string, client *fakeOauthClient, scopes []string, withRefresh bool) *fakeOauthGrant {
	grant := &fakeOauthGrant{
		id:       self.drawWithLock("grant"),
		index:    len(self.grantOrder),
		user:     user,
		clientId: client.args.Id,
		platform: client.args.Platform,
		scopes:   slices.Clone(scopes),
		created:  self.now(),
	}
	self.grants[grant.id] = grant
	self.grantOrder = append(self.grantOrder, grant)
	if withRefresh {
		grant.current = self.mintRefreshWithLock(grant)
		if self.mode == FakeOauthIssuerGoogle {
			self.googleLimitWithLock(grant)
		}
	}
	return grant
}

// grant's next refresh token, its generation counted.
func (self *FakeOauthIssuer) mintRefreshWithLock(grant *fakeOauthGrant) *fakeOauthRefreshToken {
	grant.generation += 1
	refreshToken := &fakeOauthRefreshToken{
		token:      self.drawWithLock("refresh token"),
		grant:      grant,
		generation: grant.generation,
		issued:     self.now(),
		lastUsed:   self.now(),
	}
	self.refreshTokens[refreshToken.token] = refreshToken
	return refreshToken
}

// An access token of grant for scopes, AccessTokenLife long.
func (self *FakeOauthIssuer) mintAccessWithLock(grant *fakeOauthGrant, scopes []string) *fakeOauthAccessToken {
	accessToken := &fakeOauthAccessToken{
		token:   self.drawWithLock("access token"),
		grant:   grant,
		scopes:  slices.Clone(scopes),
		expires: self.now().Add(self.settings.AccessTokenLife),
	}
	self.accessTokens[accessToken.token] = accessToken
	return accessToken
}

// The ID token for grant's user at its client, signed with ES256 by hand: the identity claims its scopes allow, nonce
// where the request carried one, and claims in place of the fake's own (a nil value removes one).
func (self *FakeOauthIssuer) idTokenWithLock(grant *fakeOauthGrant, accessToken string, nonce string, claims map[string]any) (string, error) {
	user := self.users[grant.user]
	now := self.now()
	payload := map[string]any{
		"iss": self.idTokenIssuerWithLock(user),
		"sub": user.args.Subject,
		"aud": grant.clientId,
		"iat": now.Unix(),
		"exp": now.Add(self.settings.IdTokenLife).Unix(),
	}
	if nonce != "" {
		payload["nonce"] = nonce
	}
	email := slices.Contains(grant.scopes, "email")
	profile := slices.Contains(grant.scopes, "profile")
	switch self.mode {
	case FakeOauthIssuerMicrosoft:
		payload["tid"] = user.args.TenantId
		payload["oid"] = user.objectId
		payload["ver"] = "2.0"
		payload["nbf"] = now.Unix()
		if profile {
			payload["name"] = user.args.DisplayName
			payload["preferred_username"] = user.args.Email
		}
		if email {
			payload["email"] = user.args.Email
		}
	default:
		payload["azp"] = grant.clientId
		atHash := sha256.Sum256([]byte(accessToken))
		payload["at_hash"] = base64.RawURLEncoding.EncodeToString(atHash[:len(atHash)/2])
		if email {
			payload["email"] = user.args.Email
			payload["email_verified"] = true
		}
		if profile {
			payload["name"] = user.args.DisplayName
			if self.mode == FakeOauthIssuerStrict {
				payload["preferred_username"] = user.args.Name
			}
		}
		if self.mode == FakeOauthIssuerStrict {
			payload["typ"] = "ID"
		}
	}
	for name, value := range claims {
		if value == nil {
			delete(payload, name)
		} else {
			payload[name] = value
		}
	}
	return fakeJwsSign(self.signingKey, map[string]any{"typ": "JWT", "kid": self.keyId}, payload)
}

// The identity claims userinfo answers for an access token's scopes.
func (self *FakeOauthIssuer) userinfoWithLock(accessToken *fakeOauthAccessToken) map[string]any {
	user := self.users[accessToken.grant.user]
	claims := map[string]any{"sub": user.args.Subject}
	if slices.Contains(accessToken.scopes, "email") {
		claims["email"] = user.args.Email
		if self.mode != FakeOauthIssuerMicrosoft {
			claims["email_verified"] = true
		}
	}
	if slices.Contains(accessToken.scopes, "profile") {
		claims["name"] = user.args.DisplayName
		if self.mode == FakeOauthIssuerStrict {
			claims["preferred_username"] = user.args.Name
		}
	}
	return claims
}

// The writer a request answers through, its status kept for the log.
type fakeOauthWriter struct {
	http.ResponseWriter
	status  int
	dropped bool
}

// Keeps the first status written.
func (self *fakeOauthWriter) WriteHeader(status int) {
	if self.status == 0 {
		self.status = status
	}
	self.ResponseWriter.WriteHeader(status)
}

// A body written with no status first is a 200's.
func (self *fakeOauthWriter) Write(body []byte) (int, error) {
	if self.status == 0 {
		self.status = http.StatusOK
	}
	return self.ResponseWriter.Write(body)
}

// Closes the connection with no answer.
func (self *fakeOauthWriter) drop() {
	self.dropped = true
	panic(http.ErrAbortHandler)
}

// A JSON answer, never cached (RFC 6749 §5.1).
func fakeOauthWriteJson(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(body)
}

// An error in the mode's form: microsoft's with error_codes, a timestamp and trace and correlation ids; the others'
// error and error_description alone.
func (self *FakeOauthIssuer) errorBody(oauthError *fakeOauthError) map[string]any {
	if self.mode == FakeOauthIssuerMicrosoft {
		return self.microsoftErrorBody(oauthError)
	}
	body := map[string]any{"error": oauthError.code}
	if oauthError.description != "" {
		body["error_description"] = oauthError.description
	}
	return body
}

// An error answer, a 401's with WWW-Authenticate (RFC 6749 §5.2).
func (self *FakeOauthIssuer) writeError(w http.ResponseWriter, oauthError *fakeOauthError) {
	if oauthError.status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Basic realm="computetest"`)
	}
	fakeOauthWriteJson(w, oauthError.status, self.errorBody(oauthError))
}

// A refusal or failure as an error answer at status.
func fakeOauthErrorOf(refusal *FakeOauthRefusal, status int) *fakeOauthError {
	if status == 0 {
		status = http.StatusBadRequest
	}
	oauthError := &fakeOauthError{status: status, code: FakeOauthInvalidRequest}
	if status >= http.StatusInternalServerError {
		oauthError.code = FakeOauthServerError
	}
	if refusal != nil {
		if refusal.Error != "" {
			oauthError.code = refusal.Error
		}
		oauthError.description = refusal.Description
		oauthError.subcode = refusal.Subcode
		oauthError.entraCode = refusal.EntraCode
	}
	if oauthError.description == "" {
		oauthError.description = "computetest: a scripted " + oauthError.code
	}
	return oauthError
}

// Every request: logged with its status, its body bounded, then routed.
func (self *FakeOauthIssuer) serveHttp(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if splitHost, _, err := net.SplitHostPort(host); err == nil {
		host = splitHost
	}
	host = strings.ToLower(host)
	endpoint, tenant := self.route(host, r.URL.Path)
	request := &FakeOauthRequest{
		At:           self.now(),
		ConnectionId: fakeConnectionId(r.Context()),
		Endpoint:     endpoint,
		Method:       r.Method,
		Host:         host,
		Path:         r.URL.Path,
		RawQuery:     r.URL.RawQuery,
		Header:       r.Header.Clone(),
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.requests = append(self.requests, request)
	}()
	writer := &fakeOauthWriter{ResponseWriter: w}
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if writer.dropped {
			request.Status = 0
		} else if writer.status == 0 {
			request.Status = http.StatusOK
		} else {
			request.Status = writer.status
		}
	}()
	if r.ContentLength > self.settings.BodyMaxByteCount {
		fakeOauthWriteJson(writer, http.StatusRequestEntityTooLarge, map[string]any{"error": FakeOauthInvalidRequest, "error_description": "computetest: a body past the fake's cap"})
		return
	}
	r.Body = http.MaxBytesReader(writer, r.Body, self.settings.BodyMaxByteCount)
	switch endpoint {
	case FakeOauthEndpointDiscovery:
		if r.Method != http.MethodGet {
			break
		}
		fakeOauthWriteJson(writer, http.StatusOK, self.discoveryDocument(tenant))
		return
	case FakeOauthEndpointJwks:
		if r.Method != http.MethodGet {
			break
		}
		self.serveJwks(writer)
		return
	case FakeOauthEndpointAuthorization:
		if r.Method != http.MethodGet {
			break
		}
		self.serveAuthorization(writer, r)
		return
	case FakeOauthEndpointToken:
		if r.Method != http.MethodPost {
			break
		}
		self.serveToken(writer, r, request)
		return
	case FakeOauthEndpointRevocation:
		if r.Method != http.MethodPost {
			break
		}
		self.serveRevocation(writer, r, request)
		return
	case FakeOauthEndpointUserinfo:
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			break
		}
		self.serveUserinfo(writer, r)
		return
	}
	fakeOauthWriteJson(writer, http.StatusNotFound, map[string]any{"error": "not_found", "error_description": fmt.Sprintf("%v: %s %s%s", ErrFakeOauthUnserved, r.Method, host, r.URL.Path)})
}

// The discovery document for tenant (microsoft's segment; empty for the others), args' members in place of the fake's.
func (self *FakeOauthIssuer) discoveryDocument(tenant string) map[string]any {
	var document map[string]any
	switch self.mode {
	case FakeOauthIssuerGoogle:
		document = self.googleDiscovery()
	case FakeOauthIssuerMicrosoft:
		document = self.microsoftDiscovery(tenant)
	default:
		document = map[string]any{
			"issuer":                                           self.Issuer(),
			"authorization_endpoint":                           self.endpointUrl(FakeOauthEndpointAuthorization, ""),
			"token_endpoint":                                   self.endpointUrl(FakeOauthEndpointToken, ""),
			"revocation_endpoint":                              self.endpointUrl(FakeOauthEndpointRevocation, ""),
			"userinfo_endpoint":                                self.endpointUrl(FakeOauthEndpointUserinfo, ""),
			"jwks_uri":                                         self.endpointUrl(FakeOauthEndpointJwks, ""),
			"grant_types_supported":                            []string{FakeOauthGrantAuthorizationCode, FakeOauthGrantRefreshToken},
			"response_types_supported":                         []string{"code"},
			"response_modes_supported":                         []string{"query", "fragment"},
			"subject_types_supported":                          []string{"public"},
			"id_token_signing_alg_values_supported":            []string{"ES256"},
			"scopes_supported":                                 []string{"openid", "profile", "email", "offline_access"},
			"code_challenge_methods_supported":                 []string{"S256"},
			"token_endpoint_auth_methods_supported":            []string{"client_secret_basic", "client_secret_post", "private_key_jwt", "none"},
			"token_endpoint_auth_signing_alg_values_supported": []string{"RS256"},
			"authorization_response_iss_parameter_supported":   true,
		}
		if self.oauthOnly {
			// RFC 8414's members alone: no OpenID provider's
			for _, name := range []string{"userinfo_endpoint", "subject_types_supported", "id_token_signing_alg_values_supported"} {
				delete(document, name)
			}
			document["scopes_supported"] = []string{"profile", "email", "offline_access"}
		}
	}
	for name, value := range self.discovery {
		if value == nil {
			delete(document, name)
		} else {
			document[name] = value
		}
	}
	return document
}

// The JWKS: the signing key as an RFC 7518 EC JWK, its coordinates read from the point's uncompressed encoding.
func (self *FakeOauthIssuer) serveJwks(w http.ResponseWriter) {
	point, err := self.signingKey.PublicKey.Bytes()
	if err != nil || len(point) != 65 {
		fakeOauthWriteJson(w, http.StatusInternalServerError, map[string]any{"error": FakeOauthServerError})
		return
	}
	fakeOauthWriteJson(w, http.StatusOK, map[string]any{"keys": []map[string]any{{
		"kty": "EC",
		"crv": "P-256",
		"x":   base64.RawURLEncoding.EncodeToString(point[1:33]),
		"y":   base64.RawURLEncoding.EncodeToString(point[33:65]),
		"kid": self.keyId,
		"use": "sig",
		"alg": "ES256",
	}}})
}

// Whether a request's redirect is one the client registers: exactly, or a loopback one at any port.
func fakeOauthRedirectRegistered(registered []string, redirectUri string) bool {
	if slices.Contains(registered, redirectUri) {
		return true
	}
	requested, err := url.Parse(redirectUri)
	if err != nil || requested.Scheme != "http" || requested.Port() == "" {
		return false
	}
	for _, registeredUri := range registered {
		candidate, err := url.Parse(registeredUri)
		if err != nil || candidate.Scheme != "http" || candidate.Port() != "" {
			continue
		}
		host := candidate.Hostname()
		if (host == "127.0.0.1" || host == "::1") && requested.Hostname() == host &&
			requested.EscapedPath() == candidate.EscapedPath() && requested.RawQuery == candidate.RawQuery &&
			requested.Fragment == "" && candidate.Fragment == "" {
			return true
		}
	}
	return false
}

var (
	fakeOauthChallengePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	fakeOauthVerifierPattern  = regexp.MustCompile(`^[A-Za-z0-9._~-]+$`)
)

// What the authorization endpoint answers: a page, or the browser sent to a redirect.
type fakeOauthAuthorizeAnswer struct {
	pageStatus  int
	pageError   string
	redirectUrl string
}

// The authorization endpoint: the request logged with its parameters and outcome, then a redirect or a page.
func (self *FakeOauthIssuer) serveAuthorization(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	authorization := &FakeOauthAuthorization{
		At:                  self.now(),
		ClientId:            query.Get("client_id"),
		RedirectUri:         query.Get("redirect_uri"),
		ResponseType:        query.Get("response_type"),
		ResponseMode:        query.Get("response_mode"),
		Scopes:              fakeOauthScopes(query.Get("scope")),
		State:               query.Get("state"),
		Nonce:               query.Get("nonce"),
		CodeChallenge:       query.Get("code_challenge"),
		CodeChallengeMethod: query.Get("code_challenge_method"),
		LoginHint:           query.Get("login_hint"),
		Prompt:              query.Get("prompt"),
		Query:               cloneFakeOauthValues(query),
	}
	cookie := ""
	if personCookie, err := r.Cookie(fakeOauthPersonCookie); err == nil {
		cookie = personCookie.Value
	}
	answer := func() *fakeOauthAuthorizeAnswer {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		answer := self.authorizeWithLock(authorization, cookie)
		authorization.Index = len(self.authorizations)
		authorization.RedirectUrl = answer.redirectUrl
		if answer.pageError != "" {
			authorization.Error = answer.pageError
		}
		self.authorizations = append(self.authorizations, authorization)
		return answer
	}()
	if answer.redirectUrl == "" {
		fakeOauthWriteJson(w, answer.pageStatus, map[string]any{"error": answer.pageError, "error_description": "computetest: the issuer showed a page in place of a redirect"})
		return
	}
	w.Header().Set("Location", answer.redirectUrl)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusFound)
}

// Judges an authorization as the provider would and, once the person's answer is read, makes its code. The
// errors RFC 6749 §4.1.2.1 says never to redirect (a client or redirect the issuer cannot trust) are pages; every
// other is redirected, with state and the mode's iss.
func (self *FakeOauthIssuer) authorizeWithLock(authorization *FakeOauthAuthorization, cookie string) *fakeOauthAuthorizeAnswer {
	page := func(status int, pageError string) *fakeOauthAuthorizeAnswer {
		return &fakeOauthAuthorizeAnswer{pageStatus: status, pageError: pageError}
	}
	client, ok := self.clients[authorization.ClientId]
	if !ok && self.hostile && authorization.ClientId != "" {
		client = &fakeOauthClient{args: FakeOauthClientArgs{Id: authorization.ClientId, Platform: FakeOauthPlatformAny}}
		self.clients[client.args.Id] = client
		self.clientIds = append(self.clientIds, client.args.Id)
		ok = true
	}
	if !ok {
		return page(http.StatusUnauthorized, FakeOauthInvalidClient)
	}
	if client.refusal == FakeOauthDeletedClient || client.refusal == FakeOauthInvalidClient {
		return page(http.StatusUnauthorized, client.refusal)
	}
	if authorization.RedirectUri == "" {
		return page(http.StatusBadRequest, FakeOauthInvalidRequest)
	}
	if !self.hostile && !fakeOauthRedirectRegistered(client.args.RedirectUris, authorization.RedirectUri) {
		return page(http.StatusBadRequest, FakeOauthRedirectUriMismatch)
	}
	consent := self.persons[cookie]
	delete(self.persons, cookie)

	redirectBase := authorization.RedirectUri
	if consent != nil && consent.RedirectTo != "" {
		redirectBase = consent.RedirectTo
	}
	redirect := func(params url.Values) *fakeOauthAuthorizeAnswer {
		if authorization.State != "" {
			params.Set("state", authorization.State)
		}
		iss := ""
		if self.sendsIss() {
			iss = self.Issuer()
		}
		if consent != nil && consent.Iss != "" {
			iss = consent.Iss
		}
		if consent != nil && consent.OmitIss {
			iss = ""
		}
		if iss != "" {
			params.Set("iss", iss)
		}
		if authorization.ResponseMode == "fragment" {
			base, _, _ := strings.Cut(redirectBase, "#")
			return &fakeOauthAuthorizeAnswer{redirectUrl: base + "#" + params.Encode()}
		}
		parsed, err := url.Parse(redirectBase)
		if err != nil {
			return page(http.StatusBadRequest, FakeOauthInvalidRequest)
		}
		query := parsed.Query()
		for name, values := range params {
			query[name] = values
		}
		parsed.RawQuery = query.Encode()
		return &fakeOauthAuthorizeAnswer{redirectUrl: parsed.String()}
	}
	refuse := func(oauthError *fakeOauthError) *fakeOauthAuthorizeAnswer {
		authorization.Error = oauthError.code
		params := url.Values{"error": {oauthError.code}}
		description := oauthError.description
		if self.mode == FakeOauthIssuerMicrosoft {
			description = fakeMicrosoftDescription(oauthError)
		}
		if description != "" {
			params.Set("error_description", description)
		}
		if oauthError.subcode != "" {
			params.Set("error_subcode", oauthError.subcode)
		}
		return redirect(params)
	}
	if client.refusal == FakeOauthUnauthorizedClient {
		return refuse(&fakeOauthError{code: FakeOauthUnauthorizedClient, description: "computetest: the client is disabled", entraCode: 7000112})
	}
	if authorization.ResponseType != "code" {
		return refuse(&fakeOauthError{code: FakeOauthUnsupportedResponseType, description: "computetest: response_type must be code", entraCode: 700054})
	}
	if mode := authorization.ResponseMode; mode != "" && mode != "query" && mode != "fragment" {
		return refuse(&fakeOauthError{code: FakeOauthInvalidRequest, description: "computetest: response_mode must be query or fragment", entraCode: 900144})
	}
	if authorization.CodeChallenge == "" {
		return refuse(&fakeOauthError{code: FakeOauthInvalidRequest, description: "computetest: code_challenge is required", entraCode: 9002325})
	}
	if authorization.CodeChallengeMethod != "S256" || !fakeOauthChallengePattern.MatchString(authorization.CodeChallenge) {
		return refuse(&fakeOauthError{code: FakeOauthInvalidRequest, description: "computetest: code_challenge_method must be S256, with a challenge of 43 base64url characters", entraCode: 501491})
	}
	if len(authorization.Scopes) == 0 {
		return refuse(&fakeOauthError{code: FakeOauthInvalidRequest, description: "computetest: scope is required", entraCode: 900144})
	}
	if self.supportedScopes != nil {
		for _, scope := range authorization.Scopes {
			if !slices.Contains(self.supportedScopes, scope) {
				return refuse(&fakeOauthError{code: FakeOauthInvalidScope, description: "computetest: an unknown scope", entraCode: 70011})
			}
		}
	}
	if consent == nil {
		return page(http.StatusConflict, FakeOauthNoPerson)
	}
	if consent.Refusal != nil {
		oauthError := fakeOauthErrorOf(consent.Refusal, http.StatusBadRequest)
		if consent.Refusal.Description == "" && self.mode != FakeOauthIssuerMicrosoft {
			oauthError.description = ""
		}
		return refuse(oauthError)
	}
	granted := []string{}
	for _, scope := range authorization.Scopes {
		if !slices.Contains(consent.Withheld, scope) {
			granted = append(granted, scope)
		}
	}
	code := &fakeOauthCode{
		code:        self.drawWithLock("code"),
		clientId:    client.args.Id,
		redirectUri: authorization.RedirectUri,
		challenge:   authorization.CodeChallenge,
		user:        consent.User,
		scopes:      granted,
		nonce:       authorization.Nonce,
		claims:      maps.Clone(consent.IdTokenClaims),
		issued:      self.now(),
	}
	self.codes[code.code] = code
	authorization.User = consent.User
	authorization.Granted = slices.Clone(granted)
	authorization.Code = code.code
	return redirect(url.Values{"code": {code.code}})
}

// Whether the mode's authorization responses carry RFC 9207's iss: google's and strict's do, microsoft's do not.
func (self *FakeOauthIssuer) sendsIss() bool {
	return self.mode != FakeOauthIssuerMicrosoft
}

// The client a token request authenticates as, by client_secret_basic or the form's client_id and client_secret, or
// the error it answers. A hostile issuer takes any client.
func (self *FakeOauthIssuer) authenticateClientWithLock(r *http.Request, form url.Values) (*fakeOauthClient, *fakeOauthError) {
	clientId := form.Get("client_id")
	secret := form.Get("client_secret")
	if basicId, basicSecret, ok := r.BasicAuth(); ok {
		if clientId != "" && clientId != basicId {
			return nil, &fakeOauthError{status: http.StatusBadRequest, code: FakeOauthInvalidRequest, description: "computetest: two client ids", entraCode: 900144}
		}
		clientId, secret = basicId, basicSecret
	}
	client, ok := self.clients[clientId]
	if !ok && self.hostile && clientId != "" {
		client = &fakeOauthClient{args: FakeOauthClientArgs{Id: clientId, Platform: FakeOauthPlatformAny}}
		self.clients[clientId] = client
		self.clientIds = append(self.clientIds, clientId)
		ok = true
	}
	if !ok {
		return nil, &fakeOauthError{status: http.StatusUnauthorized, code: FakeOauthInvalidClient, description: "computetest: the client was not found", entraCode: 700016}
	}
	switch client.refusal {
	case FakeOauthDeletedClient:
		return nil, &fakeOauthError{status: http.StatusUnauthorized, code: FakeOauthDeletedClient, description: "computetest: the client was deleted"}
	case FakeOauthInvalidClient:
		return nil, &fakeOauthError{status: http.StatusUnauthorized, code: FakeOauthInvalidClient, description: "computetest: the client was not found", entraCode: 700016}
	case FakeOauthUnauthorizedClient:
		return nil, &fakeOauthError{status: http.StatusBadRequest, code: FakeOauthUnauthorizedClient, description: "computetest: the client is disabled", entraCode: 7000112}
	}
	if client.args.Secret != "" && subtle.ConstantTimeCompare([]byte(secret), []byte(client.args.Secret)) != 1 {
		return nil, &fakeOauthError{status: http.StatusUnauthorized, code: FakeOauthInvalidClient, description: "computetest: the client's secret is missing or wrong", entraCode: 7000215}
	}
	if 0 < len(client.args.Keys) {
		if err := self.takeAssertionWithLock(client, form); err != nil {
			return nil, &fakeOauthError{status: http.StatusUnauthorized, code: FakeOauthInvalidClient, description: "computetest: " + err.Error(), entraCode: 700027}
		}
	}
	return client, nil
}

// The failure the next matching request takes, its count lowered.
func (self *FakeOauthIssuer) takeFailureWithLock(endpoint FakeOauthEndpoint, grantType string, clientId string) *FakeOauthFailure {
	for i, failure := range self.failures {
		if failure.Endpoint != endpoint ||
			(failure.GrantType != "" && failure.GrantType != grantType) ||
			(failure.ClientId != "" && failure.ClientId != clientId) {
			continue
		}
		failure.Count -= 1
		if failure.Count <= 0 {
			self.failures = slices.Delete(self.failures, i, i+1)
		}
		copied := *failure
		return &copied
	}
	return nil
}

// The stop the next matching token request takes, once.
func (self *FakeOauthIssuer) takeStopWithLock(grantType string, clientId string, token string) *FakeOauthStop {
	for i, stop := range self.stops {
		if stop.matches(grantType, clientId, token) {
			self.stops = slices.Delete(self.stops, i, i+1)
			return stop
		}
	}
	return nil
}

// A token request: its code or refresh token logged as presented whatever comes of it; a scripted failure answered
// in place of applying it, or, AfterApplying, after; a stop holding the answer once the request is applied.
func (self *FakeOauthIssuer) serveToken(w *fakeOauthWriter, r *http.Request, request *FakeOauthRequest) {
	if err := r.ParseForm(); err != nil {
		self.writeError(w, &fakeOauthError{status: http.StatusBadRequest, code: FakeOauthInvalidRequest, description: "computetest: the form does not read", entraCode: 900144})
		return
	}
	form := r.PostForm
	grantType := form.Get("grant_type")
	kind := FakeOauthCode
	presented := form.Get("code")
	if grantType == FakeOauthGrantRefreshToken {
		kind = FakeOauthRefreshToken
		presented = form.Get("refresh_token")
	}
	clientId := form.Get("client_id")
	if basicId, _, ok := r.BasicAuth(); ok {
		clientId = basicId
	}
	connectionId := fakeConnectionId(r.Context())
	body, oauthError, stop, presentation := func() (map[string]any, *fakeOauthError, *FakeOauthStop, *FakeOauthPresentation) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		request.Form = cloneFakeOauthValues(form)
		var presentation *FakeOauthPresentation
		if grantType == FakeOauthGrantAuthorizationCode || grantType == FakeOauthGrantRefreshToken {
			presentation = self.presentWithLock(FakeOauthEndpointToken, kind, presented, clientId, connectionId)
		}
		failure := self.takeFailureWithLock(FakeOauthEndpointToken, grantType, clientId)
		if failure != nil && !failure.AfterApplying {
			oauthError := fakeOauthErrorOf(failure.Refusal, failure.Status)
			if presentation != nil {
				presentation.Error = oauthError.code
			}
			return nil, oauthError, nil, presentation
		}
		body, oauthError := func() (map[string]any, *fakeOauthError) {
			client, oauthError := self.authenticateClientWithLock(r, form)
			if oauthError != nil {
				return nil, oauthError
			}
			switch grantType {
			case FakeOauthGrantAuthorizationCode:
				return self.exchangeCodeWithLock(client, form, presentation)
			case FakeOauthGrantRefreshToken:
				return self.refreshWithLock(client, form, presentation)
			}
			return nil, &fakeOauthError{status: http.StatusBadRequest, code: FakeOauthUnsupportedGrantType, description: "computetest: grant_type must be authorization_code or refresh_token", entraCode: 70003}
		}()
		if presentation != nil {
			if oauthError == nil {
				presentation.Accepted = true
			} else {
				presentation.Error = oauthError.code
			}
		}
		if failure != nil {
			body = nil
			oauthError = fakeOauthErrorOf(failure.Refusal, failure.Status)
			if presentation != nil {
				presentation.Error = oauthError.code
			}
		}
		return body, oauthError, self.takeStopWithLock(grantType, clientId, presented), presentation
	}()
	if stop != nil && !stop.hold(r.Context(), presentation) {
		w.drop()
	}
	if oauthError != nil {
		self.writeError(w, oauthError)
		return
	}
	fakeOauthWriteJson(w, http.StatusOK, body)
}

// A code's exchange: the code spent at its first presentation whatever comes of it, a second presentation ending the
// grant the first made; its client, redirect and PKCE verifier checked; the grant made with its tokens.
func (self *FakeOauthIssuer) exchangeCodeWithLock(client *fakeOauthClient, form url.Values, presentation *FakeOauthPresentation) (map[string]any, *fakeOauthError) {
	invalidGrant := func(description string, entraCode int) *fakeOauthError {
		return &fakeOauthError{status: http.StatusBadRequest, code: FakeOauthInvalidGrant, description: description, entraCode: entraCode}
	}
	code, ok := self.codes[presentation.Token]
	if !ok {
		return nil, invalidGrant("computetest: the code is unknown", 9002313)
	}
	if code.spent {
		if code.grant != nil {
			presentation.GrantId = code.grant.id
			self.endGrantWithLock(code.grant, FakeOauthGrantCodeReplayed)
		}
		return nil, invalidGrant("computetest: the code was redeemed already", 54005)
	}
	code.spent = true
	if !self.now().Before(code.issued.Add(self.settings.CodeLife)) {
		return nil, invalidGrant("computetest: the code has expired", 70008)
	}
	if code.clientId != client.args.Id {
		return nil, invalidGrant("computetest: the code was issued to another client", 70000)
	}
	if form.Get("redirect_uri") != code.redirectUri {
		return nil, invalidGrant("computetest: redirect_uri differs from the authorization's", 50011)
	}
	verifier := form.Get("code_verifier")
	if length := len(verifier); length < self.settings.PkceVerifierMinLength || self.settings.PkceVerifierMaxLength < length || !fakeOauthVerifierPattern.MatchString(verifier) {
		return nil, invalidGrant("computetest: code_verifier is missing or malformed", 501481)
	}
	digest := sha256.Sum256([]byte(verifier))
	if subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(digest[:])), []byte(code.challenge)) != 1 {
		return nil, invalidGrant("computetest: code_verifier does not match the code_challenge", 501481)
	}
	grant := self.newGrantWithLock(code.user, client, code.scopes, self.issuesRefreshTokenWithLock(client, code.scopes))
	code.grant = grant
	presentation.GrantId = grant.id
	return self.tokenAnswerWithLock(grant, grant.current, grant.scopes, code.nonce, code.claims)
}

// Whether a code's exchange answers a refresh token: microsoft only with offline_access, google's installed clients
// always and its android one never, strict always.
func (self *FakeOauthIssuer) issuesRefreshTokenWithLock(client *fakeOauthClient, scopes []string) bool {
	switch self.mode {
	case FakeOauthIssuerMicrosoft:
		return slices.Contains(scopes, "offline_access")
	case FakeOauthIssuerGoogle:
		return client.args.Platform != FakeOauthPlatformAndroid
	}
	return true
}

// The tokens a grant answers: an access token for scopes, the refresh token where one is given, an ID token where
// openid was granted.
func (self *FakeOauthIssuer) tokenAnswerWithLock(grant *fakeOauthGrant, refreshToken *fakeOauthRefreshToken, scopes []string, nonce string, claims map[string]any) (map[string]any, *fakeOauthError) {
	accessToken := self.mintAccessWithLock(grant, scopes)
	expiresIn := int64(self.settings.AccessTokenLife / time.Second)
	body := map[string]any{
		"access_token": accessToken.token,
		"token_type":   "Bearer",
		"expires_in":   expiresIn,
		"scope":        strings.Join(scopes, " "),
	}
	if self.mode == FakeOauthIssuerMicrosoft {
		body["ext_expires_in"] = expiresIn
	}
	if refreshToken != nil {
		body["refresh_token"] = refreshToken.token
	}
	if slices.Contains(grant.scopes, "openid") && !self.oauthOnly {
		idToken, err := self.idTokenWithLock(grant, accessToken.token, nonce, claims)
		if err != nil {
			return nil, &fakeOauthError{status: http.StatusInternalServerError, code: FakeOauthServerError, description: "computetest: " + err.Error()}
		}
		body["id_token"] = idToken
	}
	return body, nil
}

// A refresh by the grant's rotation, after the checks every mode makes and the mode's own lifetimes.
func (self *FakeOauthIssuer) refreshWithLock(client *fakeOauthClient, form url.Values, presentation *FakeOauthPresentation) (map[string]any, *fakeOauthError) {
	invalidGrant := func(description string, entraCode int) *fakeOauthError {
		return &fakeOauthError{status: http.StatusBadRequest, code: FakeOauthInvalidGrant, description: description, entraCode: entraCode}
	}
	refreshToken, ok := self.refreshTokens[presentation.Token]
	if !ok {
		return nil, invalidGrant("computetest: the refresh token is unknown", 9002313)
	}
	grant := refreshToken.grant
	presentation.GrantId = grant.id
	presentation.Generation = refreshToken.generation
	if grant.ended {
		entraCode := 70000
		if grant.endReason == FakeOauthGrantEndedByProvider || grant.endReason == FakeOauthGrantRevoked {
			entraCode = 50173
		}
		return nil, invalidGrant("computetest: the grant has ended ("+grant.endReason+")", entraCode)
	}
	if grant.clientId != client.args.Id {
		return nil, invalidGrant("computetest: the refresh token was issued to another client", 70000)
	}
	scopes := grant.scopes
	if asked := form.Get("scope"); asked != "" {
		scopes = fakeOauthScopes(asked)
		for _, scope := range scopes {
			if !slices.Contains(grant.scopes, scope) {
				return nil, &fakeOauthError{status: http.StatusBadRequest, code: FakeOauthInvalidScope, description: "computetest: a scope the grant does not hold", entraCode: 70011}
			}
		}
	}
	now := self.now()
	switch self.mode {
	case FakeOauthIssuerGoogle:
		if idle := self.settings.GoogleRefreshTokenIdleLife; 0 < idle && !now.Before(refreshToken.lastUsed.Add(idle)) {
			self.endGrantWithLock(grant, FakeOauthGrantIdle)
			return nil, invalidGrant("computetest: Token has been expired or revoked.", 0)
		}
	case FakeOauthIssuerMicrosoft:
		if life := self.settings.MicrosoftRefreshTokenLife; refreshToken.expired || (0 < life && !now.Before(refreshToken.issued.Add(life))) {
			refreshToken.expired = true
			return nil, invalidGrant("computetest: the refresh token has expired due to inactivity", 700082)
		}
	}
	switch self.rotation {
	case FakeOauthRotationNone:
		refreshToken.lastUsed = now
		return self.tokenAnswerWithLock(grant, nil, scopes, "", nil)
	case FakeOauthRotationRotating:
		refreshToken.lastUsed = now
		successor := self.mintRefreshWithLock(grant)
		grant.current = successor
		return self.tokenAnswerWithLock(grant, successor, scopes, "", nil)
	}
	// strict: a token not yet consumed is consumed now and its successor minted; a consumed one is answered its
	// successor again only while its grace lasts, from its first consumption, and while that successor is unconsumed;
	// otherwise it is reuse, which ends the grant
	if !refreshToken.consumed {
		refreshToken.consumed = true
		refreshToken.consumedAt = now
		refreshToken.lastUsed = now
		successor := self.mintRefreshWithLock(grant)
		refreshToken.successor = successor
		grant.current = successor
		return self.tokenAnswerWithLock(grant, successor, scopes, "", nil)
	}
	grace := self.settings.StrictGrace
	if 0 < grace && now.Before(refreshToken.consumedAt.Add(grace)) && refreshToken.successor != nil && !refreshToken.successor.consumed {
		refreshToken.lastUsed = now
		return self.tokenAnswerWithLock(grant, refreshToken.successor, scopes, "", nil)
	}
	self.endGrantWithLock(grant, FakeOauthGrantReused)
	return nil, invalidGrant("computetest: the refresh token was used already, and the grant is revoked", 0)
}

// RFC 7009's revocation: a refresh token's ends its grant, as an access token's does at google (strict's ends that
// token alone); a token it does not know answers 200 at strict, as RFC 7009 has it, and 400 invalid_token at google, as
// Google documents.
func (self *FakeOauthIssuer) serveRevocation(w *fakeOauthWriter, r *http.Request, request *FakeOauthRequest) {
	if err := r.ParseForm(); err != nil {
		self.writeError(w, &fakeOauthError{status: http.StatusBadRequest, code: FakeOauthInvalidRequest, description: "computetest: the form does not read"})
		return
	}
	form := r.Form
	token := form.Get("token")
	connectionId := fakeConnectionId(r.Context())
	status, body := func() (int, map[string]any) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		request.Form = cloneFakeOauthValues(form)
		if token == "" {
			return http.StatusBadRequest, self.errorBody(&fakeOauthError{code: FakeOauthInvalidRequest, description: "computetest: token is required"})
		}
		kind := FakeOauthRefreshToken
		if _, ok := self.accessTokens[token]; ok {
			kind = FakeOauthAccessToken
		}
		presentation := self.presentWithLock(FakeOauthEndpointRevocation, kind, token, form.Get("client_id"), connectionId)
		if failure := self.takeFailureWithLock(FakeOauthEndpointRevocation, "", form.Get("client_id")); failure != nil {
			oauthError := fakeOauthErrorOf(failure.Refusal, failure.Status)
			presentation.Error = oauthError.code
			return oauthError.status, self.errorBody(oauthError)
		}
		unknown := func() (int, map[string]any) {
			if self.mode == FakeOauthIssuerGoogle {
				presentation.Error = FakeOauthInvalidToken
				return http.StatusBadRequest, map[string]any{"error": FakeOauthInvalidToken, "error_description": "Token expired or revoked"}
			}
			presentation.Accepted = true
			return http.StatusOK, map[string]any{}
		}
		if refreshToken, ok := self.refreshTokens[token]; ok {
			presentation.GrantId = refreshToken.grant.id
			presentation.Generation = refreshToken.generation
			if refreshToken.grant.ended || refreshToken.expired {
				return unknown()
			}
			self.endGrantWithLock(refreshToken.grant, FakeOauthGrantRevoked)
			presentation.Accepted = true
			return http.StatusOK, map[string]any{}
		}
		if accessToken := self.liveAccessTokenWithLock(token); accessToken != nil {
			presentation.GrantId = accessToken.grant.id
			if self.mode == FakeOauthIssuerGoogle {
				self.endGrantWithLock(accessToken.grant, FakeOauthGrantRevoked)
			} else {
				accessToken.revoked = true
			}
			presentation.Accepted = true
			return http.StatusOK, map[string]any{}
		}
		return unknown()
	}()
	fakeOauthWriteJson(w, status, body)
}

// Userinfo (OIDC Core §5.3): the bearer token's subject and the identity claims its scopes allow, or 401 with
// RFC 6750's invalid_token.
func (self *FakeOauthIssuer) serveUserinfo(w *fakeOauthWriter, r *http.Request) {
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	connectionId := fakeConnectionId(r.Context())
	status, body := func() (int, map[string]any) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !strings.EqualFold(scheme, "Bearer") || token == "" {
			return http.StatusUnauthorized, nil
		}
		presentation := self.presentWithLock(FakeOauthEndpointUserinfo, FakeOauthAccessToken, token, "", connectionId)
		if failure := self.takeFailureWithLock(FakeOauthEndpointUserinfo, "", ""); failure != nil {
			oauthError := fakeOauthErrorOf(failure.Refusal, failure.Status)
			presentation.Error = oauthError.code
			return oauthError.status, self.errorBody(oauthError)
		}
		accessToken := self.liveAccessTokenWithLock(token)
		if accessToken == nil {
			presentation.Error = FakeOauthInvalidToken
			return http.StatusUnauthorized, nil
		}
		presentation.ClientId = accessToken.grant.clientId
		presentation.GrantId = accessToken.grant.id
		presentation.Accepted = true
		return http.StatusOK, self.userinfoWithLock(accessToken)
	}()
	if status == http.StatusUnauthorized && body == nil {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		w.WriteHeader(status)
		return
	}
	fakeOauthWriteJson(w, status, body)
}

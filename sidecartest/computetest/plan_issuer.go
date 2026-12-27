// CTEST-M12-08's plan issuers (DESIGN-COMPUTE §18 and §30.4–§30.6).
// The browser plan answers as OpenAI documents Sign in with ChatGPT for other apps: a first sign-in names one client that
// every app shares, with the app's name, and the redirect names the client issued for the person; every sign-in names the
// install, the API the tokens are for and a loopback; an exchange and a renewal name the API again. The device plan is
// RFC 8628's. Both share the existing fake's OAuth grants and strict rotation, on synthetic hosts, clients and error codes.

package computetest

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

// Which design flow an issuer models.
type FakePlanKind string

const (
	FakePlanChatGpt FakePlanKind = "chatgpt"
	FakePlanGrok    FakePlanKind = "grok"
)

const (
	fakePlanDevicePath   = "/fixture/device/code"
	fakePlanVerifyPath   = "/fixture/device"
	fakePlanDeviceClient = "computetest-device-client"
	fakePlanDeviceGrant  = "urn:ietf:params:oauth:grant-type:device_code"
)

// FakePlanDynamicClient is the client a first browser sign-in names, before one is issued for the person.
const FakePlanDynamicClient = "dynamic_agent_client"

// The names a browser sign-in adds to OpenID Connect's.
const (
	fakePlanHostIdName   = "ext_agent_host_id"
	fakePlanNameHintName = "agent_name_hint"
	fakePlanResourceName = "resource"
)

// A version 4 UUID's URN.
var fakePlanHostIdPattern = regexp.MustCompile(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

const (
	FakePlanRefreshTokenReused = "refresh_token_reused"
	FakePlanNotAllowed         = "plan_not_allowed"
	FakePlanLimit              = "plan_limit"
	// RFC 8707's
	FakePlanInvalidTarget = "invalid_target"
)

var (
	ErrFakePlanArgs       = errors.New("computetest: invalid fake plan arguments")
	ErrFakePlanUnscripted = errors.New("computetest: fake plan request was not scripted")
)

// The plan fixtures' timing and size bounds.
type FakePlanIssuerSettings struct {
	BodyMaxByteCount    int64
	BrowserAccessLife   time.Duration
	BrowserRefreshLife  time.Duration
	DeviceAccessLife    time.Duration
	DeviceCodeLife      time.Duration
	DevicePollInterval  time.Duration
	DeviceSlowDown      time.Duration
	DeviceUserCodeBytes int
	// Maximum candidates examined for a free short code at issuance.
	DeviceUserCodeMaxAttempts int
}

// DefaultFakePlanIssuerSettings applies the draft design and device-code bounds.
func DefaultFakePlanIssuerSettings() *FakePlanIssuerSettings {
	return &FakePlanIssuerSettings{
		BodyMaxByteCount:          64 * 1024,
		BrowserAccessLife:         time.Hour,
		BrowserRefreshLife:        30 * 24 * time.Hour,
		DeviceAccessLife:          6 * time.Hour,
		DeviceCodeLife:            15 * time.Minute,
		DevicePollInterval:        5 * time.Second,
		DeviceSlowDown:            5 * time.Second,
		DeviceUserCodeBytes:       4,
		DeviceUserCodeMaxAttempts: 256,
	}
}

// FakePlanIssuerArgs selects a plan. Beside shares the other issuer's listener and roots.
type FakePlanIssuerArgs struct {
	Kind     FakePlanKind
	Settings *FakePlanIssuerSettings
	Seed     string
	Clock    sidecar.Clock
	Beside   *FakePlanIssuer
	// Nil creates a recorder for this issuer alone.
	Recorder *ExitRecorder
}

// One person's issued browser client, the app names it was asked under, and the installs that have used it.
type FakePlanRegistration struct {
	ClientId string
	Names    []string
	HostIds  []string
}

// A fake plan issuer. Its users, registrations, device codes and grants share the
// OAuth fake's state lock, so issuing, rotating and reusing tokens are ordered.
type FakePlanIssuer struct {
	kind              FakePlanKind
	host              string
	oauth             *FakeOauthIssuer
	settings          FakePlanIssuerSettings
	authorizationPath string
	tokenPath         string
	revokePath        string
	recorder          *ExitRecorder

	registrations map[string]FakePlanRegistration
	deviceCodes   map[string]*fakePlanDeviceCode
	userCodes     map[string]*fakePlanDeviceCode
	tierDenied    map[string]bool
	// the browser plan takes no sign-in from the app
	appRefused bool
}

// NewFakePlanIssuer serves only synthetic hosts through the shared loopback TLS fake.
func NewFakePlanIssuer(args *FakePlanIssuerArgs) (*FakePlanIssuer, error) {
	if args == nil || (args.Kind != FakePlanChatGpt && args.Kind != FakePlanGrok) {
		return nil, fmt.Errorf("%w: choose a browser or device-code plan", ErrFakePlanArgs)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultFakePlanIssuerSettings()
	}
	oauthSettings := DefaultFakeOauthIssuerSettings()
	for _, duration := range []time.Duration{settings.BrowserAccessLife, settings.DeviceAccessLife,
		settings.DeviceCodeLife, settings.DevicePollInterval, settings.DeviceSlowDown} {
		if duration <= 0 || duration%time.Second != 0 {
			return nil, fmt.Errorf("%w: a wire lifetime or polling interval must be whole positive seconds", ErrFakePlanArgs)
		}
	}
	if settings.DevicePollInterval >= settings.DeviceCodeLife {
		return nil, fmt.Errorf("%w: the device poll interval must precede code expiry", ErrFakePlanArgs)
	}
	if settings.BodyMaxByteCount <= 0 || settings.BrowserRefreshLife <= 0 || settings.DeviceUserCodeBytes <= 0 ||
		oauthSettings.TokenByteCount < settings.DeviceUserCodeBytes || settings.DeviceUserCodeMaxAttempts <= 0 {
		return nil, fmt.Errorf("%w: a refresh lifetime or size bound is invalid", ErrFakePlanArgs)
	}
	host := "auth." + string(args.Kind) + ".plan.example"
	base := "https://" + host
	oauthSettings.BodyMaxByteCount = settings.BodyMaxByteCount
	oauthSettings.AccessTokenLife = settings.BrowserAccessLife
	scopes := []string{"openid", "profile", "email", "offline_access", "fixture_plan"}
	discovery := map[string]any{
		"scopes_supported":                      scopes,
		"token_endpoint_auth_methods_supported": []string{"none"},
	}
	if args.Kind == FakePlanGrok {
		oauthSettings.AccessTokenLife = settings.DeviceAccessLife
		discovery["device_authorization_endpoint"] = base + fakePlanDevicePath
		discovery["grant_types_supported"] = []string{fakePlanDeviceGrant, FakeOauthGrantRefreshToken}
		for _, member := range []string{
			"authorization_endpoint", "authorization_response_iss_parameter_supported",
			"response_types_supported", "response_modes_supported", "code_challenge_methods_supported",
			"revocation_endpoint",
		} {
			discovery[member] = nil
		}
	}
	var beside *FakeOauthIssuer
	clock := args.Clock
	if args.Beside != nil {
		beside = args.Beside.oauth
		if clock == nil {
			clock = beside.clock
		}
	}
	oauth, err := NewFakeOauthIssuer(&FakeOauthIssuerArgs{
		Mode: FakeOauthIssuerStrict, Settings: oauthSettings, Clock: clock, Seed: args.Seed,
		Host: host, Realm: "plans", Beside: beside, Discovery: discovery,
		Scopes: scopes,
	})
	if err != nil {
		return nil, err
	}
	recorder := args.Recorder
	if recorder == nil {
		recorder = &ExitRecorder{}
	}
	self := &FakePlanIssuer{
		kind: args.Kind, host: host, oauth: oauth, settings: *settings, recorder: recorder,
		authorizationPath: strings.TrimPrefix(oauth.AuthorizationEndpoint(), base),
		tokenPath:         strings.TrimPrefix(oauth.TokenEndpoint(), base), revokePath: strings.TrimPrefix(oauth.RevocationEndpoint(), base),
		registrations: map[string]FakePlanRegistration{}, deviceCodes: map[string]*fakePlanDeviceCode{},
		userCodes: map[string]*fakePlanDeviceCode{}, tierDenied: map[string]bool{},
	}
	// This issuer serves only the clients it issued and the one its plan names: the shared first one, which gets no
	// token, or the fixture's device client.
	first := FakePlanDynamicClient
	if args.Kind == FakePlanGrok {
		first = fakePlanDeviceClient
	}
	oauth.stateLock.Lock()
	clear(oauth.clients)
	oauth.clients[first] = &fakeOauthClient{args: FakeOauthClientArgs{Id: first, Platform: FakeOauthPlatformAny}}
	oauth.clientIds = []string{first}
	oauth.stateLock.Unlock()
	oauth.https.handle(host, http.HandlerFunc(self.serveHttp))
	return self, nil
}

// Close ends this issuer's loopback server. An issuer placed Beside shares its owner's lifetime.
func (self *FakePlanIssuer) Close() {
	self.oauth.Close()
}

// HttpClient reaches the fixture's registered .example hosts and follows no redirects.
func (self *FakePlanIssuer) HttpClient() *http.Client {
	return self.oauth.HttpClient()
}

// DialContext resolves only the test server's registered hosts to its loopback listener.
func (self *FakePlanIssuer) DialContext(ctx context.Context, network string, address string) (net.Conn, error) {
	return self.oauth.DialContext(ctx, network, address)
}

// RootCAs returns the fixture's TLS roots for a client using DialContext.
func (self *FakePlanIssuer) RootCAs() *x509.CertPool {
	return self.oauth.RootCAs()
}

// DiscoveryUrl identifies the fixture's OIDC discovery document.
func (self *FakePlanIssuer) DiscoveryUrl() string {
	return self.oauth.DiscoveryUrl()
}

// Resource is the API the browser fixture's tokens are for, on its API's host; empty for the device fixture.
func (self *FakePlanIssuer) Resource() string {
	if self.kind != FakePlanChatGpt {
		return ""
	}
	return "https://" + fakePlanApiHost(self.kind) + fakePlanApiBase
}

// AuthorizationEndpoint is the browser fixture's authorization page.
func (self *FakePlanIssuer) AuthorizationEndpoint() string {
	if self.kind != FakePlanChatGpt {
		return ""
	}
	return self.oauth.AuthorizationEndpoint()
}

// TokenEndpoint exchanges browser or device codes and rotates refresh tokens.
func (self *FakePlanIssuer) TokenEndpoint() string {
	return self.oauth.TokenEndpoint()
}

// RevocationEndpoint ends a browser login.
func (self *FakePlanIssuer) RevocationEndpoint() string {
	if self.kind != FakePlanChatGpt {
		return ""
	}
	return self.oauth.RevocationEndpoint()
}

// DeviceCodeEndpoint starts the device fixture's code flow.
func (self *FakePlanIssuer) DeviceCodeEndpoint() string {
	if self.kind != FakePlanGrok {
		return ""
	}
	return "https://" + self.host + fakePlanDevicePath
}

// DeviceClientId is the synthetic public client authorized to request device codes.
func (self *FakePlanIssuer) DeviceClientId() string {
	if self.kind != FakePlanGrok {
		return ""
	}
	return fakePlanDeviceClient
}

// AddPerson adds a synthetic account whose address and subject are drawn by the OAuth fake.
func (self *FakePlanIssuer) AddPerson(name string) error {
	return self.oauth.AddUser(&FakeOauthUserArgs{Name: name})
}

// The issuer's token half: its grants, every token presented to it, and the stops a lost answer needs.
func (self *FakePlanIssuer) Oauth() *FakeOauthIssuer {
	return self.oauth
}

// Registration returns an independent copy of a person's issued client, its names and its installs.
func (self *FakePlanIssuer) Registration(person string) (FakePlanRegistration, bool) {
	self.oauth.stateLock.Lock()
	defer self.oauth.stateLock.Unlock()
	registration, ok := self.registrations[person]
	registration.Names, registration.HostIds = slices.Clone(registration.Names), slices.Clone(registration.HostIds)
	return registration, ok
}

// SignIn drives the normal authorization endpoint as the synthetic browser's person.
func (self *FakePlanIssuer) SignIn(ctx context.Context, authorizationUrl string, consent *FakeOauthConsent) (*FakeOauthRedirect, error) {
	if self.kind != FakePlanChatGpt || consent == nil {
		return nil, fmt.Errorf("%w: this plan has no browser sign-in or no consent was supplied", ErrFakePlanArgs)
	}
	parsed, err := url.Parse(authorizationUrl)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.Fragment != "" ||
		!strings.EqualFold(parsed.Hostname(), self.host) || (parsed.Port() != "" && parsed.Port() != "443") {
		return nil, fmt.Errorf("%w: authorization URL does not name this fixture", ErrFakePlanArgs)
	}
	return self.oauth.SignIn(ctx, authorizationUrl, consent)
}

// RefuseApp makes the browser plan take no sign-in from the app, or take them again.
func (self *FakePlanIssuer) RefuseApp(refuse bool) {
	self.oauth.stateLock.Lock()
	defer self.oauth.stateLock.Unlock()
	self.appRefused = refuse
}

// SetTierAllowed controls the device plan's tier refusals.
func (self *FakePlanIssuer) SetTierAllowed(person string, allowed bool) error {
	self.oauth.stateLock.Lock()
	defer self.oauth.stateLock.Unlock()
	if _, exists := self.oauth.users[person]; !exists || self.kind != FakePlanGrok {
		return fmt.Errorf("%w: there is no device plan for this person", ErrFakePlanArgs)
	}
	self.tierDenied[person] = !allowed
	return nil
}

// Requests returns observations from the issuer's recorder, which may be shared.
func (self *FakePlanIssuer) Requests() []FakePlanRequest {
	return self.recorder.Requests()
}

// CheckAccessToken reports whether this issuer still honors the token.
func (self *FakePlanIssuer) CheckAccessToken(token string) bool {
	_, _, ok := self.oauth.CheckAccessToken(token)
	return ok
}

func (self *FakePlanIssuer) serveHttp(w http.ResponseWriter, incoming *http.Request) {
	request, _ := self.recorder.read(w, incoming, self.oauth.now(), self.settings.BodyMaxByteCount)
	if request == nil {
		return
	}
	switch request.URL.Path {
	case fakeOauthDiscoveryPath:
		// OIDC discovery at the issuer host's root too, where a plan's sign-in looks for it: the plans line names its
		// issuer by origin alone (§30.4's hosts). The document is the realm's, its issuer the realm's URL on this host.
		if request.Method == http.MethodGet {
			request.URL.Path = strings.TrimPrefix(self.oauth.DiscoveryUrl(), "https://"+self.host)
			self.oauth.serveHttp(w, request)
			return
		}
	case fakePlanDevicePath, fakePlanVerifyPath:
		if self.kind == FakePlanGrok {
			if request.Method == http.MethodPost {
				self.serveDevice(w, request)
				return
			}
			if request.URL.Path == fakePlanVerifyPath && request.Method == http.MethodGet {
				w.WriteHeader(http.StatusOK)
				return
			}
		}
	case self.authorizationPath:
		if self.kind == FakePlanChatGpt {
			self.serveBrowser(w, request)
			return
		}
	case self.tokenPath:
		if request.Method == http.MethodPost {
			self.servePlanToken(w, request)
			return
		}
	case self.revokePath:
		if self.kind == FakePlanChatGpt && request.Method == http.MethodPost {
			self.servePlanRevocation(w, request)
			return
		}
	default:
		self.oauth.serveHttp(w, request)
		return
	}
	fakePlanWriteError(w, http.StatusNotFound, "unscripted", ErrFakePlanUnscripted.Error())
}

// The browser plan's authorization: what the company asks of a request beside OAuth's own, held first, then the shared
// fake's page under the client issued for the person.
func (self *FakePlanIssuer) serveBrowser(w http.ResponseWriter, request *http.Request) {
	query := request.URL.Query()
	if fault := self.browserFault(query); fault != "" {
		fakePlanWriteError(w, http.StatusBadRequest, FakeOauthInvalidRequest, "computetest: "+fault)
		return
	}
	cookie := ""
	if person, err := request.Cookie(fakeOauthPersonCookie); err == nil {
		cookie = person.Value
	}
	issued := self.issueClient(query, cookie)
	query.Set("client_id", issued)
	request.URL.RawQuery = query.Encode()
	self.oauth.serveHttp(&fakePlanBrowserWriter{ResponseWriter: w, clientId: issued}, request)
}

// What is wrong with a browser sign-in's query; empty for nothing.
func (self *FakePlanIssuer) browserFault(query url.Values) string {
	for name, values := range query {
		if len(values) != 1 {
			return "the request repeats " + name
		}
	}
	redirect, err := url.Parse(query.Get("redirect_uri"))
	switch {
	case !fakePlanHostIdPattern.MatchString(query.Get(fakePlanHostIdName)):
		return "the install is a version 4 UUID's URN"
	case query.Get(fakePlanResourceName) != self.Resource():
		return "the tokens are for the plan's API"
	case err != nil || redirect.Scheme != "http" || redirect.Hostname() != "127.0.0.1" || redirect.Port() == "" || redirect.Path == "" ||
		redirect.User != nil || redirect.RawQuery != "" || redirect.Fragment != "":
		return "the redirect is a path on 127.0.0.1 with its port"
	case (query.Get("client_id") == FakePlanDynamicClient) != (query.Get(fakePlanNameHintName) != ""):
		return "a first sign-in names the app, and a later one its issued client alone"
	}
	return ""
}

// The client the request goes on under: the one issued for the person whose browser it is, made at their first sign-in,
// or the request's own where it names one or no person is signing in.
func (self *FakePlanIssuer) issueClient(query url.Values, cookie string) string {
	self.oauth.stateLock.Lock()
	defer self.oauth.stateLock.Unlock()
	clientId, person := query.Get("client_id"), ""
	if consent := self.oauth.persons[cookie]; consent != nil && consent.Refusal == nil {
		person = consent.User
	}
	registration := self.registrations[person]
	if clientId == FakePlanDynamicClient && person != "" {
		if registration.ClientId == "" {
			registration.ClientId = self.oauth.drawWithLock("plan browser client")
			self.oauth.clients[registration.ClientId] = &fakeOauthClient{args: FakeOauthClientArgs{
				Id: registration.ClientId, Platform: FakeOauthPlatformAny,
			}}
			self.oauth.clientIds = append(self.oauth.clientIds, registration.ClientId)
		}
		clientId = registration.ClientId
		if name := query.Get(fakePlanNameHintName); !slices.Contains(registration.Names, name) {
			registration.Names = append(registration.Names, name)
		}
	}
	if person != "" && registration.ClientId == clientId {
		if hostId := query.Get(fakePlanHostIdName); !slices.Contains(registration.HostIds, hostId) {
			registration.HostIds = append(registration.HostIds, hostId)
		}
		self.registrations[person] = registration
	}
	if client := self.oauth.clients[clientId]; client != nil {
		client.refusal = ""
		if self.appRefused {
			client.refusal = FakeOauthUnauthorizedClient
		}
		if redirect := query.Get("redirect_uri"); !slices.Contains(client.args.RedirectUris, redirect) {
			client.args.RedirectUris = append(client.args.RedirectUris, redirect)
		}
	}
	return clientId
}

// Names the issued client in a redirect that carries a code.
type fakePlanBrowserWriter struct {
	http.ResponseWriter
	clientId string
}

// See http.ResponseWriter.
func (self *fakePlanBrowserWriter) WriteHeader(status int) {
	if location, err := url.Parse(self.Header().Get("Location")); status == http.StatusFound && err == nil && location.Query().Has("code") {
		query := location.Query()
		query.Set("client_id", self.clientId)
		location.RawQuery = query.Encode()
		self.Header().Set("Location", location.String())
	}
	self.ResponseWriter.WriteHeader(status)
}

func fakePlanParseForm(w http.ResponseWriter, request *http.Request) (url.Values, bool) {
	if err := request.ParseForm(); err != nil || len(request.PostForm) == 0 {
		fakePlanWriteError(w, http.StatusBadRequest, FakeOauthInvalidRequest, "computetest: expected a form body")
		return nil, false
	}
	for _, values := range request.PostForm {
		if len(values) != 1 {
			fakePlanWriteError(w, http.StatusBadRequest, FakeOauthInvalidRequest, "computetest: form repeats a field")
			return nil, false
		}
	}
	return request.PostForm, true
}

func fakePlanWriteError(w http.ResponseWriter, status int, code string, description string) {
	fakeOauthWriteJson(w, status, map[string]string{"error": code, "error_description": description})
}

func (self *FakePlanIssuer) servePlanToken(w http.ResponseWriter, request *http.Request) {
	form, ok := fakePlanParseForm(w, request)
	if !ok {
		return
	}
	grantType := form.Get("grant_type")
	if form.Get(fakePlanResourceName) != self.Resource() {
		fakePlanWriteError(w, http.StatusBadRequest, FakePlanInvalidTarget, "computetest: the tokens are for the plan's API")
		return
	}
	if self.kind == FakePlanChatGpt && grantType == FakeOauthGrantAuthorizationCode {
		self.oauth.serveHttp(w, request)
		return
	}
	var stop *FakeOauthStop
	var presentation *FakeOauthPresentation
	body, refusal := func() (map[string]any, *fakeOauthError) {
		self.oauth.stateLock.Lock()
		defer self.oauth.stateLock.Unlock()
		client, refusal := self.oauth.authenticateClientWithLock(request, form)
		if refusal != nil {
			return nil, refusal
		}
		switch grantType {
		case FakeOauthGrantRefreshToken:
			token := form.Get("refresh_token")
			presentation = self.oauth.presentWithLock(FakeOauthEndpointToken, FakeOauthRefreshToken, token, client.args.Id, fakeConnectionId(request.Context()))
			body, refusal := self.refreshWithLock(client, form, presentation)
			// a test's stop holds a renewal here as at the plain issuer, once it is applied
			stop = self.oauth.takeStopWithLock(grantType, client.args.Id, token)
			return body, refusal
		case fakePlanDeviceGrant:
			if self.kind == FakePlanGrok {
				return self.pollWithLock(client, form.Get("device_code"))
			}
		}
		return nil, &fakeOauthError{status: http.StatusBadRequest, code: FakeOauthUnsupportedGrantType}
	}()
	if stop != nil && !stop.hold(request.Context(), presentation) {
		panic(http.ErrAbortHandler)
	}
	if refusal != nil {
		self.oauth.writeError(w, refusal)
		return
	}
	fakeOauthWriteJson(w, http.StatusOK, body)
}

func (self *FakePlanIssuer) refreshWithLock(client *fakeOauthClient, form url.Values, presentation *FakeOauthPresentation) (map[string]any, *fakeOauthError) {
	refresh := self.oauth.refreshTokens[presentation.Token]
	if refresh != nil && refresh.grant.clientId == client.args.Id && !refresh.grant.ended {
		grant := refresh.grant
		presentation.GrantId, presentation.Generation = grant.id, refresh.generation
		// Reuse by the owning client ends the grant before considering this request's scope or tier.
		if refresh.consumed {
			self.oauth.endGrantWithLock(grant, FakeOauthGrantReused)
			code := FakeOauthInvalidGrant
			if self.kind == FakePlanChatGpt {
				code = FakePlanRefreshTokenReused
			}
			presentation.Error = code
			return nil, &fakeOauthError{status: http.StatusBadRequest, code: code,
				description: "computetest: the refresh token was used already, and the grant is revoked"}
		}
		if self.tierDenied[grant.user] {
			presentation.Error = FakePlanNotAllowed
			return nil, &fakeOauthError{status: http.StatusForbidden, code: FakePlanNotAllowed}
		}
		if self.kind == FakePlanChatGpt && !self.oauth.now().Before(refresh.issued.Add(self.settings.BrowserRefreshLife)) {
			self.oauth.endGrantWithLock(grant, FakeOauthGrantIdle)
			presentation.Error = FakeOauthInvalidGrant
			return nil, &fakeOauthError{status: http.StatusBadRequest, code: FakeOauthInvalidGrant}
		}
	}
	body, refusal := self.oauth.refreshWithLock(client, form, presentation)
	if refusal != nil {
		presentation.Error = refusal.code
	} else {
		presentation.Accepted = true
	}
	return body, refusal
}

func (self *FakePlanIssuer) servePlanRevocation(w http.ResponseWriter, request *http.Request) {
	form, ok := fakePlanParseForm(w, request)
	if !ok {
		return
	}
	if form.Get("token") == "" {
		fakePlanWriteError(w, http.StatusBadRequest, FakeOauthInvalidRequest, "computetest: revocation needs a token")
		return
	}
	self.oauth.stateLock.Lock()
	defer self.oauth.stateLock.Unlock()
	client, refusal := self.oauth.authenticateClientWithLock(request, form)
	if refusal != nil {
		self.oauth.writeError(w, refusal)
		return
	}
	token := form.Get("token")
	kind := FakeOauthRefreshToken
	var grant *fakeOauthGrant
	generation := 0
	if refresh := self.oauth.refreshTokens[token]; refresh != nil {
		grant, generation = refresh.grant, refresh.generation
	} else if access := self.oauth.accessTokens[token]; access != nil {
		kind, grant = FakeOauthAccessToken, access.grant
	}
	// logged as at the plain issuer, so a test counts the revocations a login was ended by
	presentation := self.oauth.presentWithLock(FakeOauthEndpointRevocation, kind, token, client.args.Id, fakeConnectionId(request.Context()))
	presentation.Accepted = true
	if grant != nil && grant.clientId == client.args.Id {
		presentation.GrantId, presentation.Generation = grant.id, generation
		self.oauth.endGrantWithLock(grant, FakeOauthGrantRevoked)
	}
	w.WriteHeader(http.StatusOK)
}

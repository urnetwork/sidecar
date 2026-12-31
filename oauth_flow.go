//go:build !ios_extension && !sidecar_http

// Connecting a service (DESIGN-COMPUTE §25.5 and CF-19; R-CONN-2, R-CONN-3, R-CONN-6, D-CONN-2, I-8; Q-CONN-10 as QD-1266
// answers it, Q-MAILCAL-2 as QD-1340 does; CONN-M13-05): the person's sign-in at the provider, on their own device,
// from which a connection is saved.
//
//	who        only a person, on their own device: the act's origin is the person's confirmation (an app's UI, or ur
//	           connect on /dev/tty), never an MCP session, a hook or an unconfirmed control call, so never an agent or
//	           an RPC client; and the device is approval-capable (AclState.ApprovalCapable: consented, untagged, neither
//	           ephemeral nor read_only, no enclave bit), so never a tagged sidecar or an enclave. Every refusal comes
//	           before anything else is read or sent
//	before     the newest definition (the verified policy's by id, or a person's own on a desktop, CO-41); the network's
//	           connect key naming the service, or letting its members add their own; connect:<service> acknowledged at
//	           its current version, never under a grace, the connect sheet or ur connect showing its text and taking
//	           the acknowledgment first where it is not (ConnectDisclosureCheck, CTRUST's check beneath); a new
//	           connection's label free and the member under ConnectionMaxCount; a key of this device's at gkm, waited for
//	           where it is on its way (DeviceSealer.awaitOwnKey), since the token is sealed to it; then, and only then,
//	           the network: the issuer's discovery through the egress session the exchange will use
//	request    in memory: a PKCE verifier of PkceVerifierByteCount random bytes and its S256 challenge (RFC 7636), a
//	           state and a nonce of FlowStateByteCount and FlowNonceByteCount, single use, kept at most FlowLifetime;
//	           the scopes the person's features need and the identity's, nothing else (ServiceDefinition.Scopes);
//	           login_hint with the account when adding a feature, using a connection here or connecting again;
//	           prompt=select_account for a second account at a policy's service (a reading: §25.5 names Microsoft's,
//	           whose sign-in would otherwise reuse the browser's account; OIDC Core 3.1.2.1 defines it for every
//	           provider, and a person's own issuer is left as it is)
//	redirect   desktops: the loopback (oauth_loopback.go), the caller opening the system browser outside the egress
//	           (Q-CONN-10); iOS: the definition's callback, which ASWebAuthenticationSession hands only to the app;
//	           Android: the App Link inside the Auth Tab, or the private-use scheme where the host has no verified Auth
//	           Tab (Q-CONN-6), and for Google AuthorizationClient, no redirect at all (ConnectAndroid). The host hands a
//	           callback to Complete (CONN-M13-10's SidecarConnectHost); ur.io: the key origin's own page, and the person's
//	           yes in the key origin's sheet before anything is saved (oauth_page_sign_in.go)
//	checks     the redirect's scheme, host and path the flow's own, the path naming the service, so a code from one
//	           issuer is never redeemed at another (RFC 9700's mix-up defense); state the flow's, compared in constant
//	           time, then spent, the flow ending at its first redirect whatever it holds; RFC 9207's iss the issuer
//	           where present, and required where the issuer's metadata says it sends it (Google's); an error ends the
//	           flow showing its code, never the provider's description (ConnectRefusalText)
//	exchange   the code, the verifier and the redirect at the token endpoint, through the egress from the exit the
//	           connection will keep, chosen now (oauth_exchange.go); no client secret but the definition's client's or
//	           a person's own client's
//	ID token   taken from the token endpoint over TLS in place of its signature (oauth_idtoken.go); an issuer that
//	           answers none names no account, and is refused (conn-m13-05-oauth-only-identity)
//	scopes     the answer's, which may be fewer than asked: a feature missing any stays off, and the result says which
//	saved      a new connection: the record and its refresh token in a new secret repo (ConnectionStore.Save) before
//	           any token is used; then the connection event (oauth_event.go). Adding a feature, using a connection
//	           here, connecting again and replacing: the new ID token's iss and sub the record's, else account_mismatch
//	           with nothing written; the new refresh token its platform's entry's next generation (WriteToken, a sign-in's),
//	           which ends any strict refresh attempt on it, the old one dropped and not revoked
//
// No code, verifier, token or client secret reaches a record entry, a log line, an error or an event. A flow is one
// sign-in: Complete takes one redirect, and Close ends it, its loopback, its session and its secrets. A Connector is
// safe for concurrent use; a flow's methods are too, each taking its stateLock for the flow's own state and never
// across I/O.

package sidecar

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// The authorization request's names (RFC 6749, RFC 7636, OIDC Core 3.1.2.1): identifiers.
const (
	connectResponseTypeCode       = "code"
	connectChallengeMethodS256    = "S256"
	connectPromptSelectAccount    = "select_account"
	connectIssParameterSupported  = "authorization_response_iss_parameter_supported"
	connectHttpsScheme            = "https"
	connectComponentName          = "connect"
	connectAuthorizerUnsetMessage = "this device has no AuthorizationClient host"
)

// Why a sign-in is made: identifiers.
type ConnectPurpose string

const (
	// A new connection.
	ConnectPurposeNew ConnectPurpose = "new"
	// A feature added to a connection, by a sign-in for the union of its scopes and the feature's (§25.5).
	ConnectPurposeAddFeature ConnectPurpose = "add_feature"
	// A connection made usable on this device's platform (§25.7's Use on this device).
	ConnectPurposeUseHere ConnectPurpose = "use_here"
	// A rejected connection connected again, as the same account (§25.7).
	ConnectPurposeReconnect ConnectPurpose = "reconnect"
	// A connection a lost device could read, connected again as the same account once its token was ended
	// (ConnectionReplace, §25.7's A lost device).
	ConnectPurposeReplace ConnectPurpose = "replace"
)

var (
	// A sign-in asked by anyone but the person on their own approval-capable device (§25.5's Who).
	ErrConnectRefused = errors.New("connect: only a person connects a service, by their own act on their own approval-capable device")
	// The flow has taken its one redirect, or was closed.
	ErrConnectFlowSpent = errors.New("connect: the sign-in has ended")
	// The flow outlived FlowLifetime.
	ErrConnectFlowExpired = errors.New("connect: the sign-in took longer than its request lives")
	// A redirect that is not the flow's: another scheme, host or path, another state, another issuer, no code.
	ErrConnectRedirect = errors.New("connect: the redirect is not the sign-in's")
	// Google's AuthorizationClient on Android needs the person, who is not there to see its consent.
	ErrConnectConsentRequired = errors.New("connect: the provider asks the person's consent on this device")
	// The phone holds no such Google account: the app offers to add it in Android's settings.
	ErrConnectAccountMissing = errors.New("connect: this device holds no such account")
	// The person backed out of the provider's consent.
	ErrConnectDeclined = errors.New("connect: the person declined")
	// The person began another sign-in on this device before this one's page came back.
	ErrConnectReplaced = errors.New("connect: another sign-in was begun on this device")
	// This platform's client has no page to open: the caller signs in through AuthorizationClient instead, ConnectAndroid
	// for a new connection and UseHere for one that stands.
	ErrConnectAuthorizationClient = fmt.Errorf("%w: this platform's client signs in through AuthorizationClient", ErrConnectRefused)
)

// A sign-in's request, made in memory and kept only while its flow lives (§25.5's request row): the PKCE verifier and
// its S256 challenge, the state and the nonce.
type ConnectRequest struct {
	verifier  []byte
	challenge string
	state     string
	nonce     string
	expiresAt time.Time
}

// A request of fresh random values, living until now plus the settings' FlowLifetime.
func newConnectRequest(settings *OauthSettings, now time.Time) (*ConnectRequest, error) {
	draw := func(byteCount int) ([]byte, error) {
		if byteCount <= 0 {
			return nil, errors.New("connect: a request's values need a positive size")
		}
		value := make([]byte, byteCount)
		if _, err := rand.Read(value); err != nil {
			return nil, err
		}
		return value, nil
	}
	verifierBytes, err := draw(settings.PkceVerifierByteCount)
	if err != nil {
		return nil, err
	}
	stateBytes, err := draw(settings.FlowStateByteCount)
	if err != nil {
		return nil, err
	}
	nonceBytes, err := draw(settings.FlowNonceByteCount)
	if err != nil {
		return nil, err
	}
	// RFC 7636 section 4.1: the verifier is the bytes in base64url, 43 characters from 32 bytes
	verifier := []byte(base64.RawURLEncoding.EncodeToString(verifierBytes))
	clear(verifierBytes)
	testHookSecret(connectVerifierSecretKind, verifier)
	digest := sha256.Sum256(verifier)
	return &ConnectRequest{
		verifier:  verifier,
		challenge: base64.RawURLEncoding.EncodeToString(digest[:]),
		state:     base64.RawURLEncoding.EncodeToString(stateBytes),
		nonce:     base64.RawURLEncoding.EncodeToString(nonceBytes),
		expiresAt: now.Add(settings.FlowLifetime),
	}, nil
}

// The S256 challenge the authorization request carries.
func (self *ConnectRequest) Challenge() string {
	return self.challenge
}

// The state the redirect must carry back.
func (self *ConnectRequest) State() string {
	return self.state
}

// The nonce the ID token must carry.
func (self *ConnectRequest) Nonce() string {
	return self.nonce
}

// When the request ends, unanswered.
func (self *ConnectRequest) ExpiresAt() time.Time {
	return self.expiresAt
}

// Zeroes the verifier.
func (self *ConnectRequest) clear() {
	clear(self.verifier)
}

// What CTRUST's check answers for a disclosure id (§2.8): ComputeDisclosureCheck, or a test's fake.
type ConnectDisclosureSource interface {
	Check(ctx context.Context, id string) (*ComputeDisclosureVerdict, error)
	Require(ctx context.Context, id string, locale string) error
}

// connect:<service>'s acknowledgment (§25.12): before a connection, at its current version, a previous version's grace
// not counting, since the person is present then and is shown the text first; before each call, under the grace as
// any use is (§2.8), which the tools and the calendar's links call (CONN-M13-08, MAILCAL-M13-12). With no check on the
// device, every one refuses. Safe for concurrent use.
type ConnectDisclosureCheck struct {
	source func() (ConnectDisclosureSource, error)
}

// A check over source, read at each use; nil refuses every one.
func NewConnectDisclosureCheck(source func() (ConnectDisclosureSource, error)) *ConnectDisclosureCheck {
	return &ConnectDisclosureCheck{source: source}
}

// The check, or the refusal that stands for it.
func (self *ConnectDisclosureCheck) check(id string) (ConnectDisclosureSource, error) {
	if self == nil || self.source == nil {
		return nil, &DisclosureRequiredError{Id: id, cause: errors.New("no disclosure check on this device")}
	}
	source, err := self.source()
	if err != nil {
		return nil, &DisclosureRequiredError{Id: id, cause: err}
	}
	if source == nil {
		return nil, &DisclosureRequiredError{Id: id, cause: errors.New("no disclosure check on this device")}
	}
	return source, nil
}

// nil where definition's disclosure is acknowledged at its current version, else disclosure_required (a
// *DisclosureRequiredError) for the caller to show the text and take the acknowledgment first.
func (self *ConnectDisclosureCheck) BeforeConnect(ctx context.Context, definition *ServiceDefinition) error {
	if definition == nil {
		return &DisclosureRequiredError{cause: errors.New("no definition")}
	}
	source, err := self.check(definition.Disclosure)
	if err != nil {
		return err
	}
	verdict, err := source.Check(ctx, definition.Disclosure)
	if err != nil {
		return err
	}
	if !verdict.Asks || verdict.Version <= verdict.Acknowledged {
		return nil
	}
	return verdict.Required("")
}

// nil where a call under definition may go on now, the previous version's grace counting; else disclosure_required
// with its summary in locale.
func (self *ConnectDisclosureCheck) BeforeCall(ctx context.Context, definition *ServiceDefinition, locale string) error {
	if definition == nil {
		return &DisclosureRequiredError{cause: errors.New("no definition")}
	}
	source, err := self.check(definition.Disclosure)
	if err != nil {
		return err
	}
	return source.Require(ctx, definition.Disclosure, locale)
}

// What Google's AuthorizationClient is asked on an Android phone (§25.5's Android row, §25.7's Use on this device): the
// host's (CONN-M13-10's SidecarConnectHost), since only the app reaches Play services.
type ConnectAuthorizeRequest struct {
	Service  string
	ClientId string
	// The account the token is for, the record's; empty lets the person pick one.
	Account string
	Scopes  []string
	// A person is there to see Google's consent; with none, a consent Google would show answers
	// ErrConnectConsentRequired.
	Interactive bool
}

// What AuthorizationClient answered: an access token for one call, no refresh token and no account named.
type ConnectAuthorization struct {
	AccessToken []byte
	// Its lifetime; 0 where the host named none.
	ExpiresIn time.Duration
	// The scopes it holds.
	Scopes []string
}

// Google's AuthorizationClient behind the host (see ConnectAuthorizeRequest). Its errors: ErrConnectConsentRequired,
// ErrConnectAccountMissing, ErrConnectDeclined. Implementations are safe for concurrent use.
type ConnectAuthorizer interface {
	Authorize(ctx context.Context, request *ConnectAuthorizeRequest) (*ConnectAuthorization, error)
}

// What a Connector reads, each at use: a Sidecar's components, or a test's.
type connectorArgs struct {
	Store           func() (*ConnectionStore, error)
	Egress          func() (*ServiceEgress, error)
	Policy          func() (*ComputePolicyView, error)
	Disclosures     func() (ConnectDisclosureSource, error)
	ApprovalCapable func() (bool, error)
	// Android's AuthorizationClient; nil, or a nil answer, for none.
	Authorizer func() ConnectAuthorizer
	// Asks the person in the key origin's sheet before a sign-in on ur.io is saved; nil saves none there.
	ConfirmSave func(ctx context.Context, saving *harnessSaving) error
	// Nil reads the defaults.
	Settings *OauthSettings
	Clock    Clock
	Log      Logger
}

// The person's sign-ins on one device: see the file header.
type Connector struct {
	store           func() (*ConnectionStore, error)
	egress          func() (*ServiceEgress, error)
	policy          func() (*ComputePolicyView, error)
	disclosures     *ConnectDisclosureCheck
	approvalCapable func() (bool, error)
	authorizer      func() ConnectAuthorizer
	confirmSave     func(ctx context.Context, saving *harnessSaving) error
	settings        *OauthSettings
	clock           Clock
	log             Logger
	events          *connectionEvents
}

// A connector over args.
func newConnector(args *connectorArgs) (*Connector, error) {
	if args == nil || args.Store == nil || args.Egress == nil || args.Policy == nil || args.ApprovalCapable == nil {
		return nil, errors.New("connect: a store, an egress, a policy and the device's approval capability")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultOauthSettings()
	}
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	authorizer := args.Authorizer
	if authorizer == nil {
		authorizer = func() ConnectAuthorizer { return nil }
	}
	return &Connector{
		store:           args.Store,
		egress:          args.Egress,
		policy:          args.Policy,
		disclosures:     NewConnectDisclosureCheck(args.Disclosures),
		approvalCapable: args.ApprovalCapable,
		authorizer:      authorizer,
		confirmSave:     args.ConfirmSave,
		settings:        settings,
		clock:           clockOrReal(args.Clock),
		log:             log,
		events:          newConnectionEvents(),
	}, nil
}

// The connect:<service> check, which the tools call before each call (CONN-M13-08).
func (self *Connector) Disclosures() *ConnectDisclosureCheck {
	return self.disclosures
}

// Adds a listener of this device's connection events; the answer removes it. A listener must not block.
func (self *Connector) AddConnectionListener(listener ConnectionEventListener) func() {
	return self.events.add(listener)
}

// Emits event to the listeners.
func (self *Connector) emit(event *ConnectionEvent) {
	self.events.emit(event)
}

// What a sign-in is asked to do.
type ConnectArgs struct {
	// The person's confirmation of the act: SidecarActConfirmed alone.
	Origin  SidecarActOrigin
	Purpose ConnectPurpose
	// The member the caller's app is signed in as, where it is not this device's own process: refused with
	// ErrSidecarOtherMember when this device is another's. Nil names none.
	MemberId *Id
	// A new connection: a policy's service by id, or a person's own definition (ServiceDefinitionDiscover) on a
	// desktop, one of them.
	ServiceId     string
	OwnDefinition *ServiceDefinition
	// A person's own client's secret, where their provider issued one: read here and never kept by the caller's copy,
	// which it clears after.
	OwnClientSecret []byte
	// A new connection: the features the person chose. Adding a feature: those to add.
	Features []string
	// A new connection's label; empty takes the service's id.
	Label string
	// Adding a feature, using a connection here, connecting again, replacing it: the connection's repo.
	RepoId Id
	// A new connection: auto or direct; empty takes the definition's (§25.4's egress).
	Egress AclComputeEgress
	// A new connection keeps service_call off (§25.9's Policy row).
	GenericOff bool
	// Android: the definition's private-use scheme in place of its App Link, where the host has no verified Auth Tab
	// (§25.5's Android row, Q-CONN-6).
	AndroidScheme bool
}

// What a completed sign-in made.
type ConnectResult struct {
	// The connection as it stands after the sign-in's write.
	Entry *ConnectionEntry
	// The event emitted for it.
	Event *ConnectionEvent
	// The features the person chose that stay off for want of a scope the provider did not grant.
	FeaturesOff []string
}

// Holds the caller to §25.5's Who: the person's confirmed act, on an approval-capable device of the member that keeps
// connections; this device as the store sees it, and its member.
func (self *Connector) who(origin SidecarActOrigin, store *ConnectionStore) (*deviceSealSelf, Id, error) {
	if origin != SidecarActConfirmed {
		return nil, Id{}, ErrConnectRefused
	}
	capable, err := self.approvalCapable()
	if err != nil {
		return nil, Id{}, fmt.Errorf("%w: %w", ErrConnectRefused, err)
	}
	if !capable {
		return nil, Id{}, ErrConnectRefused
	}
	me, memberId, err := store.member(true)
	if err != nil {
		return nil, Id{}, fmt.Errorf("%w: %w", ErrConnectRefused, err)
	}
	return me, memberId, nil
}

// Holds a person's act to the member their app is signed in as, before anything else is read: ErrSidecarOtherMember where
// this device is another's. A nil memberId names none, as a terminal of this device's own person does.
func (self *Connector) forMember(origin SidecarActOrigin, store *ConnectionStore, memberId *Id) error {
	if origin != SidecarActConfirmed {
		return ErrConnectRefused
	}
	if memberId == nil {
		return nil
	}
	me, err := store.sealer.host.self()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrConnectRefused, err)
	}
	if me.MemberId == nil {
		return ErrConnectRefused
	}
	if *me.MemberId != *memberId {
		return ErrSidecarOtherMember
	}
	return nil
}

// The network's connect key, read before anything else of the network: nil, and the refusal, where the policy is not
// read yet.
func (self *Connector) connectPolicy() (*ComputeConnectPolicy, error) {
	view, err := self.policy()
	if err != nil {
		return nil, serviceRefusal(ServiceCodeRefused, err, "the network's compute policy is not read on this device yet")
	}
	if view == nil {
		return nil, serviceRefusal(ServiceCodeRefused, ErrComputePolicyUnread, "the network's compute policy is not read on this device yet")
	}
	return view.Connect(), nil
}

// One sign-in: see the file header.
type ConnectFlow struct {
	connector  *Connector
	store      *ConnectionStore
	purpose    ConnectPurpose
	me         *deviceSealSelf
	memberId   Id
	definition *ServiceDefinition
	client     *ServiceDefinitionClient
	// A new connection's own definition, its label, features and choices.
	ownDefinition *ServiceDefinition
	label         string
	egress        AclComputeEgress
	genericOff    bool
	// The features the connection has after the sign-in, and the scopes asked.
	features []string
	scopes   []string
	// The connection signed in again; nil for a new one.
	existing    *ConnectionEntry
	endpoints   *ServiceEndpoints
	issRequired bool
	// The ways of answering that the issuer's metadata names, nil for none.
	responseModes []string
	session       *ServiceEgressSession
	request       *ConnectRequest
	redirect      *url.URL
	loopback      *ConnectLoopback
	// prompt=select_account for a second account, empty otherwise.
	prompt    string
	authorize string
	// A person's own client's secret, cleared by Close.
	ownClientSecret []byte
	// Closed by Close, which ends a Wait.
	ended chan struct{}
	// Called once a sign-in again has written its token, before its event; nil for none.
	written func()

	stateLock sync.Mutex
	done      bool
	closed    bool
}

// Begins a sign-in, refusing before any network what §25.5's Who and Before refuse (see the file header). The caller
// opens AuthorizationUrl in the system browser (desktops) or hands it to the host's browser seam, then calls Wait
// (the loopback's) or Complete (the host's callback), and Close in every case.
func (self *Connector) Begin(ctx context.Context, args *ConnectArgs) (*ConnectFlow, error) {
	if args == nil {
		return nil, ErrConnectRefused
	}
	store, err := self.store()
	if err != nil {
		return nil, err
	}
	if err := self.forMember(args.Origin, store, args.MemberId); err != nil {
		return nil, err
	}
	me, memberId, err := self.who(args.Origin, store)
	if err != nil {
		return nil, err
	}
	if sidecarEnrolledPageLeg && me.Platform != DeviceSealPlatformPage {
		return nil, ErrConnectRefused
	}
	connect, err := self.connectPolicy()
	if err != nil {
		return nil, err
	}
	purpose := args.Purpose
	if purpose == "" {
		purpose = ConnectPurposeNew
	}
	flow := &ConnectFlow{connector: self, store: store, purpose: purpose, me: me, memberId: memberId, ended: make(chan struct{})}
	var route *ServiceRoute
	var keepExit func(ctx context.Context, previous *ServiceExit, next *ServiceExit) (*ServiceExit, error)
	switch purpose {
	case ConnectPurposeNew:
		secondAccount, err := flow.beginNew(ctx, args, memberId, connect)
		if err != nil {
			return nil, err
		}
		route = &ServiceRoute{Egress: flow.egress}
		if secondAccount && !flow.definition.Own() {
			flow.prompt = connectPromptSelectAccount
		}
	case ConnectPurposeAddFeature, ConnectPurposeUseHere, ConnectPurposeReconnect, ConnectPurposeReplace:
		if err := flow.beginExisting(ctx, args, memberId); err != nil {
			return nil, err
		}
		route = &ServiceRoute{Egress: flow.existing.Connection.Egress, Exit: flow.existing.Connection.Exit}
		keepExit = store.KeepExit(flow.existing.RepoId)
	default:
		return nil, fmt.Errorf("%w: a purpose this build does not know", ErrConnectRefused)
	}
	flow.client = connectionClientFor(flow.definition, me.Platform)
	if flow.client == nil || me.Platform == DeviceSealPlatformPage && !connectionStartsOn(flow.definition, me.Platform) {
		return nil, fmt.Errorf("%w: the definition has no client for this device's platform", ErrConnectionService)
	}
	if flow.client.Redirect.Kind != ServiceRedirectAndroidAuthorization {
		// before the person signs in: a token this device cannot seal would be granted and thrown away
		if _, err := store.sealer.awaitOwnKey(ctx); err != nil {
			return nil, err
		}
	}
	// the disclosure, the last check before anything leaves the device
	if err := self.disclosures.BeforeConnect(ctx, flow.definition); err != nil {
		return nil, err
	}
	if flow.client.Redirect.Kind == ServiceRedirectAndroidAuthorization {
		return nil, ErrConnectAuthorizationClient
	}
	ok := false
	defer func() {
		if !ok {
			flow.Close()
		}
	}()
	if 0 < len(args.OwnClientSecret) {
		if purpose != ConnectPurposeNew || !flow.definition.Own() {
			return nil, fmt.Errorf("%w: a client secret for a policy's client", ErrConnectionInvalid)
		}
		flow.ownClientSecret = slices.Clone(args.OwnClientSecret)
		testHookSecret(connectionCredentialSecretKind, flow.ownClientSecret)
	}
	egress, err := self.egress()
	if err != nil {
		return nil, err
	}
	flow.session, err = egress.Session(&ServiceEgressSessionArgs{
		Policy:   &connect.ComputeRoutePolicy,
		Route:    route,
		Hosts:    flow.definition.EgressHosts(flow.definition.Hosts),
		KeepExit: keepExit,
	})
	if err != nil {
		return nil, err
	}
	if err := flow.readEndpoints(ctx); err != nil {
		return nil, err
	}
	flow.request, err = newConnectRequest(self.settings, self.clock.Now())
	if err != nil {
		return nil, err
	}
	if err := flow.makeRedirect(args); err != nil {
		return nil, err
	}
	ok = true
	return flow, nil
}

// A new connection's definition, label and features, held to the network's key and the member's count: whether the
// member already holds a connection to the service, a second account.
func (self *ConnectFlow) beginNew(ctx context.Context, args *ConnectArgs, memberId Id, connect *ComputeConnectPolicy) (bool, error) {
	settings := self.connector.settings
	switch {
	case args.OwnDefinition != nil && args.ServiceId == "":
		if !args.OwnDefinition.Own() {
			return false, fmt.Errorf("%w: an own definition with a policy's id", ErrConnectionInvalid)
		}
		if self.me.Platform != DeviceSealPlatformDesktop {
			// a person's own definitions are made on desktops (CO-41's answer to Q-CONN-2)
			return false, fmt.Errorf("%w: a person's own definition off a desktop", ErrConnectionService)
		}
		if !connect.Custom {
			return false, serviceRefusal(ServiceCodeRefused, nil, "the network does not let its members add their own services")
		}
		raw, err := args.OwnDefinition.Json()
		if err != nil {
			return false, err
		}
		definition, err := ParseServiceOwnDefinition(raw, settings)
		if err != nil {
			return false, err
		}
		self.definition, self.ownDefinition = definition, definition
	case args.OwnDefinition == nil && args.ServiceId != "" && args.ServiceId != ServiceCustomId:
		if connect.Services != nil && !slices.Contains(connect.Services, args.ServiceId) {
			return false, serviceRefusal(ServiceCodeRefused, nil, "the network's policy does not let its members connect this service")
		}
		definition, _, err := self.store.policyDefinition(args.ServiceId)
		if err != nil {
			return false, err
		}
		self.definition = definition
	default:
		return false, fmt.Errorf("%w: a service by id or a person's own definition, one of them", ErrConnectionInvalid)
	}
	if len(args.Features) == 0 {
		return false, serviceRefusal(ServiceCodeFeatureMissing, nil, "a connection asks for at least one feature")
	}
	scopes, err := self.definition.Scopes(args.Features)
	if err != nil {
		return false, err
	}
	self.scopes = scopes
	self.features = connectUnique(args.Features)
	self.label = args.Label
	if self.label == "" {
		self.label = self.definition.Id
	}
	if !ConnectionLabelValid(self.label, settings) {
		return false, fmt.Errorf("%w: a label outside [a-z0-9][a-z0-9-]{0,%d}", ErrConnectionInvalid, max(0, settings.LabelMaxByteCount-1))
	}
	self.egress = args.Egress
	if self.egress == "" {
		self.egress = self.definition.Egress
	}
	if self.egress != AclComputeEgressAuto && self.egress != AclComputeEgressDirect {
		return false, fmt.Errorf("%w: an egress other than auto or direct", ErrConnectionInvalid)
	}
	self.genericOff = args.GenericOff
	entries, err := self.store.listSettled(ctx, memberId)
	if err != nil {
		return false, err
	}
	if slices.ContainsFunc(entries, func(entry *ConnectionEntry) bool { return entry.Connection.Label == self.label }) {
		return false, ErrConnectionLabelTaken
	}
	if max(0, settings.ConnectionMaxCount) <= len(entries) {
		return false, ErrConnectionMaxCount
	}
	return slices.ContainsFunc(entries, func(entry *ConnectionEntry) bool {
		return entry.Connection.Service != nil && entry.Connection.Service.Id == self.definition.Id
	}), nil
}

// A connection signed in again: its record, its definition as it reads now, and the features and scopes the sign-in
// asks for.
func (self *ConnectFlow) beginExisting(ctx context.Context, args *ConnectArgs, memberId Id) error {
	if err := self.store.ownRepo(args.RepoId, memberId); err != nil {
		return err
	}
	entry, err := self.store.Read(ctx, args.RepoId)
	if err != nil {
		return err
	}
	connection := entry.Connection
	if connection.State == ConnectionStateRemoved {
		return ErrConnectionNotFound
	}
	definition, err := self.store.Definition(connection)
	if err != nil {
		return err
	}
	self.existing, self.definition = entry, definition
	features := definition.Narrow(connection.ApiHosts, connection.FeatureNames()).Features
	switch self.purpose {
	case ConnectPurposeAddFeature:
		if len(args.Features) == 0 {
			return serviceRefusal(ServiceCodeFeatureMissing, nil, "no feature to add")
		}
		for _, feature := range args.Features {
			if definition.Feature(feature) == nil {
				return serviceRefusal(ServiceCodeFeatureMissing, nil, "a feature the definition does not name")
			}
		}
		features = connectUnique(append(features, args.Features...))
	case ConnectPurposeUseHere:
		if connection.State == ConnectionStateRejected {
			// the token this device's platform holds is ended, so the person's act here connects it again (§25.7)
			self.purpose = ConnectPurposeReconnect
			break
		}
		if connection.TokenFor(self.me.Platform) != nil {
			return serviceRefusal(ServiceCodeRefused, nil, "the connection is usable on this device already")
		}
	}
	if len(features) == 0 {
		return serviceRefusal(ServiceCodeFeatureMissing, nil, "the connection holds no feature its definition still names")
	}
	scopes, err := definition.Scopes(features)
	if err != nil {
		return err
	}
	self.features, self.scopes = features, scopes
	return nil
}

// names, each once, in their order.
func connectUnique(names []string) []string {
	unique := []string{}
	for _, name := range names {
		if !slices.Contains(unique, name) {
			unique = append(unique, name)
		}
	}
	return unique
}

// The endpoints the sign-in uses, from the issuer's metadata through the session where the definition is not explicit,
// and whether the issuer sends RFC 9207's iss.
func (self *ConnectFlow) readEndpoints(ctx context.Context) error {
	settings := self.connector.settings
	discoveryUrl := self.definition.DiscoveryUrl()
	var document []byte
	if discoveryUrl != "" {
		var err error
		document, err = ServiceDiscoveryFetch(self.session, Version, settings)(ctx, discoveryUrl)
		if err != nil {
			return err
		}
		metadata := map[string]json.RawMessage{}
		if err := json.Unmarshal(document, &metadata); err == nil {
			supported := false
			if raw, ok := metadata[connectIssParameterSupported]; ok && json.Unmarshal(raw, &supported) == nil {
				self.issRequired = supported
			}
			modes := []string{}
			if raw, ok := metadata[connectResponseModesSupported]; ok && json.Unmarshal(raw, &modes) == nil {
				self.responseModes = modes
			}
		}
	}
	endpoints, err := self.definition.ReadDiscovery(document, settings)
	if err != nil {
		return err
	}
	self.endpoints = endpoints
	return nil
}

// The redirect the platform's client takes, and the authorization URL that names it. That URL is what a browser is sent
// to, so its host is held to the definition's once more, wherever the endpoint was read.
func (self *ConnectFlow) makeRedirect(args *ConnectArgs) error {
	if err := self.definition.checkEndpointUrl(self.endpoints.Authorization, true); err != nil {
		return serviceDefinitionRefusal("the sign-in's page: %v", err)
	}
	redirect := self.client.Redirect
	switch redirect.Kind {
	case ServiceRedirectLoopback:
		loopback, err := NewConnectLoopback(self.definition.Id, self.connector.settings)
		if err != nil {
			return err
		}
		self.loopback = loopback
		self.redirect, _ = url.Parse(loopback.RedirectUri())
	case ServiceRedirectIosCallback:
		if redirect.Scheme != "" {
			// scheme:/cb/<service>, a private-use URI with no authority (RFC 8252 section 7.1)
			self.redirect = &url.URL{Scheme: redirect.Scheme, Path: redirect.Path, OmitHost: true}
		} else {
			self.redirect = &url.URL{Scheme: connectHttpsScheme, Host: redirect.Host, Path: redirect.Path}
		}
	case ServiceRedirectAndroidAppLink:
		if args.AndroidScheme && redirect.Scheme != "" {
			self.redirect = &url.URL{Scheme: redirect.Scheme, Path: redirect.Path, OmitHost: true}
		} else {
			self.redirect = &url.URL{Scheme: connectHttpsScheme, Host: redirect.Host, Path: redirect.Path}
		}
	default:
		return fmt.Errorf("%w: a redirect this build does not take", ErrConnectionService)
	case ServiceRedirectPageReturn:
		self.redirect = &url.URL{Scheme: connectHttpsScheme, Host: redirect.Host, Path: redirect.Path}
	}
	authorization, err := url.Parse(self.endpoints.Authorization)
	if err != nil {
		return fmt.Errorf("%w: an authorization endpoint that is no URL", ErrServiceDefinition)
	}
	query := authorization.Query()
	query.Set("response_type", connectResponseTypeCode)
	query.Set("client_id", self.client.ClientId)
	query.Set("redirect_uri", self.redirect.String())
	query.Set("scope", strings.Join(self.scopes, " "))
	query.Set("state", self.request.state)
	query.Set("code_challenge", self.request.challenge)
	query.Set("code_challenge_method", connectChallengeMethodS256)
	if slices.Contains(self.scopes, serviceOpenIdScope) {
		query.Set("nonce", self.request.nonce)
	}
	if self.existing != nil && self.existing.Connection.Account != nil {
		query.Set("login_hint", self.existing.Connection.Account.Name)
	}
	if self.prompt != "" {
		query.Set("prompt", self.prompt)
	}
	if self.answersInFragment() {
		query.Set("response_mode", connectResponseModeFragment)
	}
	authorization.RawQuery = query.Encode()
	self.authorize = authorization.String()
	return nil
}

// The URL the person's browser opens: the provider's sign-in and consent.
func (self *ConnectFlow) AuthorizationUrl() string {
	return self.authorize
}

// The redirect the provider sends the browser to: the loopback's, or the callback the host captures.
func (self *ConnectFlow) RedirectUri() string {
	return self.redirect.String()
}

// The request's challenge, state and nonce, for the host and for tests; its verifier never leaves the flow.
func (self *ConnectFlow) Request() *ConnectRequest {
	return &ConnectRequest{challenge: self.request.challenge, state: self.request.state, nonce: self.request.nonce, expiresAt: self.request.expiresAt}
}

// The loopback, nil where the host captures the redirect.
func (self *ConnectFlow) Loopback() *ConnectLoopback {
	return self.loopback
}

// Ends the flow: its loopback, its session, its request's verifier and any client secret. Safe to call again.
func (self *ConnectFlow) Close() {
	closed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return true
		}
		self.closed = true
		self.done = true
		return false
	}()
	if closed {
		return
	}
	close(self.ended)
	if self.loopback != nil {
		self.loopback.Close()
	}
	if self.session != nil {
		self.session.Close()
	}
	if self.request != nil {
		self.request.clear()
	}
	clear(self.ownClientSecret)
}

// Waits for the loopback's one request and completes the sign-in with it; refused once the request's FlowLifetime has
// passed, or once the flow was closed. A flow the host completes has no loopback to wait on.
func (self *ConnectFlow) Wait(ctx context.Context) (*ConnectResult, error) {
	if self.loopback == nil {
		return nil, fmt.Errorf("%w: this sign-in's redirect is the host's to hand to Complete", ErrConnectRedirect)
	}
	remaining := self.request.expiresAt.Sub(self.connector.clock.Now())
	if remaining <= 0 {
		self.Close()
		return nil, ErrConnectFlowExpired
	}
	redirect, err := self.awaitRedirect(ctx, self.connector.clock, nil)
	if err != nil {
		if err != ErrConnectFlowSpent {
			self.Close()
		}
		return nil, err
	}
	return self.Complete(ctx, redirect.String())
}

// Whoever waited for the sign-in left before it came back.
var errConnectFlowLeft = errors.New("the caller left the sign-in")

// The loopback's one redirect, as long as the flow's state and verifier hold (K-73): ErrConnectFlowExpired once they have
// lapsed, ErrConnectFlowSpent once the flow ended, errConnectFlowLeft once left closes (nil never does), else
// ctx's error.
func (self *ConnectFlow) awaitRedirect(ctx context.Context, clock Clock, left <-chan struct{}) (*url.URL, error) {
	wait := &HarnessWait{Row: "K-73", Cause: HarnessWaitPerson, Holds: HarnessWaitHoldsCall,
		On: "your sign-in in the browser", Deadline: self.request.expiresAt}
	redirect, err := waitForWork(ctx, clock, wait, func(ctx context.Context) (*url.URL, error) {
		select {
		case redirect := <-self.loopback.Taken():
			return redirect, nil
		case <-self.ended:
			return nil, ErrConnectFlowSpent
		case <-left:
			return nil, errConnectFlowLeft
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	if err != nil && errors.Is(err, ErrHarnessWaitDeadline) {
		return nil, ErrConnectFlowExpired
	}
	return redirect, err
}

// Completes the sign-in with the redirect the provider sent the browser to (see the file header's checks onward): the
// flow's one redirect, whatever it holds, after which the flow has ended.
func (self *ConnectFlow) Complete(ctx context.Context, redirectUrl string) (*ConnectResult, error) {
	spent := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.done {
			return true
		}
		self.done = true
		return false
	}()
	if spent {
		return nil, ErrConnectFlowSpent
	}
	defer self.Close()
	if !self.connector.clock.Now().Before(self.request.expiresAt) {
		return nil, ErrConnectFlowExpired
	}
	code, err := self.checkRedirect(redirectUrl)
	if err != nil {
		return nil, err
	}
	testHookSecret(connectCodeSecretKind, []byte(code))
	answer, err := self.exchange(ctx, code)
	if err != nil {
		return nil, err
	}
	defer answer.clear()
	identity, err := self.identity(answer)
	if err != nil {
		return nil, err
	}
	return self.save(ctx, answer, identity)
}

// The code the redirect carries, once it holds to the flow: its scheme, host and path the flow's redirect's, its
// state the flow's, its iss the issuer's, and no error.
func (self *ConnectFlow) checkRedirect(redirectUrl string) (string, error) {
	received, err := url.Parse(redirectUrl)
	if err != nil {
		return "", fmt.Errorf("%w: a redirect that is no URL", ErrConnectRedirect)
	}
	if !strings.EqualFold(received.Scheme, self.redirect.Scheme) || !strings.EqualFold(received.Host, self.redirect.Host) ||
		received.Path != self.redirect.Path || received.Opaque != "" || received.User != nil {
		// a redirect another flow's issuer sent here, the mix-up's (RFC 9700 section 4.4)
		return "", fmt.Errorf("%w: a redirect that does not name this sign-in's service", ErrConnectRedirect)
	}
	answer := received.RawQuery
	if self.answersInFragment() && answer == "" {
		answer = received.EscapedFragment()
	}
	query, err := url.ParseQuery(answer)
	if err != nil {
		return "", fmt.Errorf("%w: a redirect whose query does not read", ErrConnectRedirect)
	}
	if len(query["state"]) != 1 || subtle.ConstantTimeCompare([]byte(query.Get("state")), []byte(self.request.state)) != 1 {
		return "", fmt.Errorf("%w: a state that is not the sign-in's", ErrConnectRedirect)
	}
	switch issValues := query["iss"]; {
	case 1 < len(issValues):
		return "", fmt.Errorf("%w: more than one iss", ErrConnectRedirect)
	case len(issValues) == 1 && issValues[0] != self.definition.Issuer.Url:
		return "", fmt.Errorf("%w: an iss that is not the issuer's (RFC 9207)", ErrConnectRedirect)
	case len(issValues) == 0 && self.issRequired:
		return "", fmt.Errorf("%w: no iss from an issuer that sends one (RFC 9207)", ErrConnectRedirect)
	}
	if errorCode := query.Get("error"); errorCode != "" || query.Has("error") {
		// its code, never its description, which the provider's page wrote
		return "", ConnectRefusalText(errorCode, connectEntraCode(query.Get("error_description"), nil), self.definition, self.client.ClientId, false)
	}
	code := query.Get("code")
	if code == "" || len(query["code"]) != 1 {
		return "", fmt.Errorf("%w: a redirect that carries no code", ErrConnectRedirect)
	}
	return code, nil
}

// The code exchanged at the definition's token endpoint, through the session: the tokens, or the refusal's text.
func (self *ConnectFlow) exchange(ctx context.Context, code string) (*connectTokenAnswer, error) {
	form := url.Values{}
	form.Set("grant_type", connectGrantAuthorizationCode)
	form.Set("code", code)
	form.Set("redirect_uri", self.redirect.String())
	form.Set("client_id", self.client.ClientId)
	form.Set("code_verifier", string(self.request.verifier))
	if 0 < len(self.ownClientSecret) {
		form.Set("client_secret", string(self.ownClientSecret))
	} else if self.client.ClientSecret != "" {
		form.Set("client_secret", self.client.ClientSecret)
	}
	answer, err := connectTokenPost(ctx, self.session, self.endpoints.Token, form, self.scopes, self.connector.settings, self.connector.clock)
	var refusal *connectTokenRefusal
	switch {
	case errors.As(err, &refusal):
		throughExit := self.session.Mode() == AclComputeEgressAuto || self.session.Mode() == AclComputeEgressExits
		return nil, ConnectRefusalText(refusal.code, refusal.entraCode, self.definition, self.client.ClientId, throughExit)
	case errors.Is(err, errConnectTokenLost):
		return nil, serviceRefusal(ServiceCodeUnreachable, err, "the provider's answer to the sign-in did not arrive")
	case err != nil:
		return nil, err
	}
	return answer, nil
}

// Who signed in, as the ID token names them.
type connectIdentity struct {
	iss     string
	subject string
	account *ConnectionAccount
}

// The account the answer's ID token names, its checks held (oauth_idtoken.go); an answer with none is refused.
func (self *ConnectFlow) identity(answer *connectTokenAnswer) (*connectIdentity, error) {
	settings := self.connector.settings
	if answer.idToken == "" {
		// no ID token, no account to hold Use on this device or connecting again to
		return nil, fmt.Errorf("%w: the issuer answered no ID token, so the sign-in names no account (conn-m13-05-oauth-only-identity)", ErrConnectIdToken)
	}
	token, err := ParseConnectIdToken(answer.idToken, settings.TokenResponseMaxByteCount)
	if err != nil {
		return nil, err
	}
	err = token.Check(&ConnectIdTokenExpect{
		Issuer:             self.definition.Issuer.Url,
		IssAlso:            self.definition.Issuer.IssAlso,
		IssTemplate:        self.definition.Issuer.IssTemplate,
		ClientId:           self.client.ClientId,
		Nonce:              self.request.nonce,
		Now:                self.connector.clock.Now(),
		IssuedSkew:         settings.IdTokenIssuedSkew,
		StringMaxByteCount: settings.DefinitionStringMaxByteCount,
	})
	if err != nil {
		return nil, err
	}
	name := token.Claim(self.definition.Identity.Claim)
	if name == "" || !connectionTextValid(name, settings.DefinitionStringMaxByteCount) {
		// a claim the person withheld, or one the issuer does not send: the account shows as its subject
		name = token.Sub
	}
	account := &ConnectionAccount{Name: name}
	if self.definition.Issuer.IssTemplate != "" {
		account.Tenant = token.Tid
	}
	return &connectIdentity{iss: token.Iss, subject: token.Sub, account: account}, nil
}

// Whether two iss values name the same issuer under the definition: equal, or each a spelling the definition lists of
// its one issuer (Google's bare host beside its URL).
func (self *ConnectFlow) sameIssuer(a string, b string) bool {
	if a == b {
		return true
	}
	spellings := append([]string{self.definition.Issuer.Url}, self.definition.Issuer.IssAlso...)
	return slices.Contains(spellings, a) && slices.Contains(spellings, b)
}

// Saves what the sign-in made: a new connection, or the existing one's next token generation once the new ID token
// names the same account; then emits its event.
func (self *ConnectFlow) save(ctx context.Context, answer *connectTokenAnswer, identity *connectIdentity) (*ConnectResult, error) {
	featuresOff := []string{}
	for _, feature := range self.features {
		if !self.definition.FeatureOn(feature, answer.scopes) {
			featuresOff = append(featuresOff, feature)
		}
	}
	var entry *ConnectionEntry
	kind := ConnectionEventMade
	if err := self.confirmOnPage(ctx, answer, identity); err != nil {
		return nil, err
	}
	if self.existing == nil {
		saved, err := self.store.Save(ctx, &ConnectionSaveArgs{
			Confirmed:     true,
			MemberId:      &self.memberId,
			Label:         self.label,
			ServiceId:     connectServiceId(self.definition),
			OwnDefinition: self.ownDefinition,
			Iss:           identity.iss,
			Endpoints:     self.endpoints,
			Account:       identity.account,
			Subject:       identity.subject,
			Features:      self.features,
			Scopes:        answer.scopes,
			RefreshToken:  answer.refreshToken,
			ClientSecret:  self.ownClientSecret,
			Egress:        self.egress,
			Exit:          self.session.Exit(),
			GenericOff:    self.genericOff,
			pageConfirmed: self.me.Platform == DeviceSealPlatformPage,
		})
		if err != nil {
			return nil, err
		}
		entry = saved
	} else {
		record := self.existing.Connection
		if !self.sameIssuer(identity.iss, record.Issuer.Iss) || identity.subject != record.Subject {
			// another account's grant: dropped unused, never written (§25.5, §25.7)
			return nil, serviceRefusal(ServiceCodeAccountMismatch, nil, "the sign-in named another account than the connection's")
		}
		if len(answer.refreshToken) == 0 {
			return nil, fmt.Errorf("%w: a sign-in that answered no refresh token", ErrConnectionInvalid)
		}
		var features []string
		switch self.purpose {
		case ConnectPurposeAddFeature:
			kind, features = ConnectionEventFeatureAdded, self.features
		case ConnectPurposeUseHere:
			kind = ConnectionEventUsedHere
		case ConnectPurposeReconnect:
			kind = ConnectionEventReconnected
		case ConnectPurposeReplace:
			kind = ConnectionEventReplaced
		}
		if err := ctx.Err(); err != nil {
			// the person left, and nothing was written
			return nil, err
		}
		writeCtx, end := self.store.saveContext(ctx)
		defer end()
		written, err := self.writeSignedIn(writeCtx, answer, features)
		if err != nil {
			return nil, err
		}
		entry = written
		if self.written != nil {
			self.written()
		}
	}
	event := NewConnectionEvent(kind, entry.Connection)
	self.connector.emit(event)
	if self.connector.log.V(1).Enabled() {
		self.connector.log.Infof("[connect]%s %s", kind, entry.RepoId)
	}
	return &ConnectResult{Entry: entry, Event: event, FeaturesOff: featuresOff}, nil
}

// The sign-in's refresh token as its platform's entry's next generation (ConnectionStore.WriteToken, a sign-in's),
// over whatever generation stands: a write another device's refresh beat is decided again on what it wrote, up to
// ConnectionWriteRetryCount times, since the person's sign-in is the newer grant.
func (self *ConnectFlow) writeSignedIn(ctx context.Context, answer *connectTokenAnswer, features []string) (*ConnectionEntry, error) {
	repoId := self.existing.RepoId
	generation := uint64(0)
	if standing := self.existing.Connection.Token(self.client.ClientId); standing != nil {
		generation = standing.Generation
	}
	for range max(0, self.connector.settings.ConnectionWriteRetryCount) + 1 {
		result, err := self.store.WriteToken(ctx, &ConnectionWriteTokenArgs{
			RepoId:       repoId,
			ClientId:     self.client.ClientId,
			Generation:   generation,
			Source:       ConnectionTokenSignedIn,
			RefreshToken: answer.refreshToken,
			Scopes:       answer.scopes,
			Features:     features,

			pageConfirmed: self.me.Platform == DeviceSealPlatformPage,
		})
		if err != nil {
			return nil, err
		}
		if result.Outcome == ConnectionTokenWritten {
			return result.Entry, nil
		}
		standing := result.Entry.Connection.Token(self.client.ClientId)
		if standing == nil {
			return nil, fmt.Errorf("%w: the entry the sign-in writes over is gone", ErrConnectionNotFound)
		}
		generation = standing.Generation
	}
	return nil, fmt.Errorf("%w: other devices kept writing the entry", errDeviceSealConflict)
}

// The id a policy's definition is saved under; empty for a person's own, which is saved whole.
func connectServiceId(definition *ServiceDefinition) string {
	if definition.Own() {
		return ""
	}
	return definition.Id
}

// What a Google connection on Android is made from (§25.5's Android row): the person's chosen features and label.
type ConnectAndroidArgs struct {
	Origin   SidecarActOrigin
	Service  string
	Features []string
	// Empty takes the service's id.
	Label string
	// Auto or direct; empty takes the definition's.
	Egress AclComputeEgress
}

// A Google connection made on an Android phone (§25.5's Android row, CO-35): AuthorizationClient, through the host,
// gives the phone an access token for the account the person picks and no refresh token; the account's sub and email
// are read from the userinfo endpoint through the egress, whose exit the connection then keeps; the record is saved
// with no token, so EVS holds every credential that exists (§25.6's Google on Android).
func (self *Connector) ConnectAndroid(ctx context.Context, args *ConnectAndroidArgs) (*ConnectResult, error) {
	if args == nil {
		return nil, ErrConnectRefused
	}
	store, err := self.store()
	if err != nil {
		return nil, err
	}
	me, memberId, err := self.who(args.Origin, store)
	if err != nil {
		return nil, err
	}
	if me.Platform != DeviceSealPlatformAndroid {
		return nil, fmt.Errorf("%w: AuthorizationClient is an Android phone's", ErrConnectRefused)
	}
	connect, err := self.connectPolicy()
	if err != nil {
		return nil, err
	}
	flow := &ConnectFlow{connector: self, store: store, purpose: ConnectPurposeNew, me: me, memberId: memberId, ended: make(chan struct{})}
	if _, err := flow.beginNew(ctx, &ConnectArgs{ServiceId: args.Service, Features: args.Features, Label: args.Label, Egress: args.Egress}, memberId, connect); err != nil {
		return nil, err
	}
	defer flow.Close()
	flow.client = connectionClientFor(flow.definition, me.Platform)
	if flow.client == nil || flow.client.Redirect.Kind != ServiceRedirectAndroidAuthorization {
		return nil, fmt.Errorf("%w: the definition's Android client does not sign in through AuthorizationClient", ErrConnectionService)
	}
	if err := self.disclosures.BeforeConnect(ctx, flow.definition); err != nil {
		return nil, err
	}
	authorizer := self.authorizer()
	if authorizer == nil {
		return nil, fmt.Errorf("%w: %s", ErrConnectRefused, connectAuthorizerUnsetMessage)
	}
	egress, err := self.egress()
	if err != nil {
		return nil, err
	}
	flow.session, err = egress.Session(&ServiceEgressSessionArgs{
		Policy: &connect.ComputeRoutePolicy,
		Route:  &ServiceRoute{Egress: flow.egress},
		Hosts:  flow.definition.EgressHosts(flow.definition.Hosts),
	})
	if err != nil {
		return nil, err
	}
	if err := flow.readEndpoints(ctx); err != nil {
		return nil, err
	}
	authorization, err := authorizer.Authorize(ctx, &ConnectAuthorizeRequest{
		Service:     flow.definition.Id,
		ClientId:    flow.client.ClientId,
		Scopes:      flow.scopes,
		Interactive: true,
	})
	if err != nil {
		return nil, err
	}
	defer clear(authorization.AccessToken)
	testHookSecret(connectAccessTokenSecretKind, authorization.AccessToken)
	userinfo, err := connectUserinfoGet(ctx, flow.session, flow.endpoints.Userinfo, authorization.AccessToken, self.settings, self.clock)
	if err != nil {
		return nil, err
	}
	name := userinfo.Email
	if name == "" {
		name = userinfo.Sub
	}
	scopes := slices.Clone(authorization.Scopes)
	if scopes == nil {
		scopes = slices.Clone(flow.scopes)
	}
	entry, err := store.Save(ctx, &ConnectionSaveArgs{
		Confirmed: true,
		MemberId:  &flow.memberId,
		Label:     flow.label,
		ServiceId: flow.definition.Id,
		Iss:       flow.definition.Issuer.Url,
		Endpoints: flow.endpoints,
		Account:   &ConnectionAccount{Name: name},
		Subject:   userinfo.Sub,
		Features:  flow.features,
		Scopes:    scopes,
		Egress:    flow.egress,
		Exit:      flow.session.Exit(),
	})
	if err != nil {
		return nil, err
	}
	featuresOff := []string{}
	for _, feature := range flow.features {
		if !flow.definition.FeatureOn(feature, scopes) {
			featuresOff = append(featuresOff, feature)
		}
	}
	event := NewConnectionEvent(ConnectionEventMade, entry.Connection)
	self.emit(event)
	return &ConnectResult{Entry: entry, Event: event, FeaturesOff: featuresOff}, nil
}

// Registers the component that holds this device's Connector and ConnectionClient, which every Sidecar on a compute leg
// then constructs.
func init() {
	registerComputeComponent(connectComponentName, newSidecarConnect, (*connectComponent).close)
}

// A Sidecar's sign-ins and token client, over its other components read at each use, since they may construct after
// this one (registration follows file order).
type connectComponent struct {
	connector  *Connector
	client     *ConnectionClient
	authorizer *connectAuthorizerHolder
	// removes the client's registration with the Sidecar's matcher
	unregisterCustody func()
}

// The component over sidecar.
func newSidecarConnect(sidecar *Sidecar) (*connectComponent, error) {
	var settings *OauthSettings
	var supportLog SupportLogWriter
	if sidecar.settings != nil {
		settings = sidecar.settings.Oauth
		supportLog = sidecar.settings.SupportLog
	}
	authorizer := &connectAuthorizerHolder{}
	connector, err := newConnector(&connectorArgs{
		Store:  sidecar.ConnectionStore,
		Egress: sidecar.ServiceEgress,
		Policy: sidecar.ComputePolicy,
		Disclosures: func() (ConnectDisclosureSource, error) {
			check, err := sidecar.ComputeDisclosureCheck()
			if err != nil {
				return nil, err
			}
			return newConnectEnclaveDisclosures(sidecar, check), nil
		},
		ApprovalCapable: sidecar.connectApprovalCapable,
		Authorizer:      authorizer.installed,
		ConfirmSave:     sidecar.connectConfirmSave,
		Settings:        settings,
		Clock:           sidecar.clock,
		Log:             sidecar.log,
	})
	if err != nil {
		return nil, err
	}
	// for the connector's lifetime, the Sidecar's
	connector.AddConnectionListener(func(event *ConnectionEvent) {
		sidecar.emitEvent(SidecarEvent{Kind: SidecarEventConnection})
	})
	client, err := newConnectionClient(&connectionClientArgs{
		Connector: connector,
		Notes: func() (SidecarStore, error) {
			return sidecar.LocalStore().Directory(connectionNotesDirectory, connectionNotesClass)
		},
		SupportLog: supportLog,
		Watch: func(repoId Id, notify func()) func() {
			client := sidecar.EvsClient()
			if client == nil {
				return func() {}
			}
			return client.AddRepoChangeListener(&repoId, func(change *EvsRepoChange) { notify() })
		},
	})
	if err != nil {
		return nil, err
	}
	// with no place in the matcher an access token could reach a tool result, so the component does not construct
	unregister, err := sidecar.RegisterComputeCustody(ComputeCustodyKindConnectionCredential, client)
	if err != nil {
		return nil, err
	}
	connector.AddConnectionListener(sidecar.answerConnectionRequests)
	return &connectComponent{connector: connector, client: client, authorizer: authorizer, unregisterCustody: unregister}, nil
}

// Ends the client's registration with the Sidecar's matcher.
func (self *connectComponent) close() {
	if self.unregisterCustody != nil {
		self.unregisterCustody()
	}
}

// This Sidecar's sign-ins (§25.5), or an error wrapping ErrComputeComponentUnavailable that says why there are none.
func (self *Sidecar) Connector() (*Connector, error) {
	component, err := sidecarComputeComponent[connectComponent](self, connectComponentName)
	if err != nil {
		return nil, err
	}
	return component.connector, nil
}

// This Sidecar's token client (§25.7), or an error wrapping ErrComputeComponentUnavailable that says why there is none.
func (self *Sidecar) ConnectionClient() (*ConnectionClient, error) {
	component, err := sidecarComputeComponent[connectComponent](self, connectComponentName)
	if err != nil {
		return nil, err
	}
	return component.client, nil
}

// Installs authorizer as this Sidecar's AuthorizationClient (an Android app's host, CONN-M13-10's adapter), replacing
// any before; the answer removes it, if it is still the installed one.
func (self *Sidecar) InstallConnectAuthorizer(authorizer ConnectAuthorizer) (func(), error) {
	component, err := sidecarComputeComponent[connectComponent](self, connectComponentName)
	if err != nil {
		return nil, err
	}
	return component.authorizer.install(authorizer), nil
}

// Whether this sidecar is approval-capable in its newest verified state (AclState.ApprovalCapable), the device a
// person connects on; an error before it holds an identity and a verified state. One whose signed removal stands beside
// its log, which ends where it was refused (ConfigClient.TakeRemoval), is none, though that state still counts it in.
func (self *Sidecar) connectApprovalCapable() (bool, error) {
	identity := self.currentIdentity()
	if identity == nil {
		return false, ErrSidecarNoIdentity
	}
	var client *ConfigClient
	if follower := self.ConfigFollower(); follower != nil {
		client = follower.Client()
	}
	if client == nil || client.State() == nil {
		return false, errors.New("connect: no verified authorization state")
	}
	if client.Removed(identity.SidecarId) {
		return false, nil
	}
	acl, err := client.State().Acl()
	if err != nil {
		return false, err
	}
	return acl.ApprovalCapable(identity.SidecarId), nil
}

// The AuthorizationClient the host installed, read at each use. Safe for concurrent use.
type connectAuthorizerHolder struct {
	stateLock  sync.Mutex
	authorizer ConnectAuthorizer
}

// Installs authorizer, replacing any before; the answer removes it, if it is still the installed one.
func (self *connectAuthorizerHolder) install(authorizer ConnectAuthorizer) func() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.authorizer = authorizer
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.authorizer == authorizer {
				self.authorizer = nil
			}
		})
	}
}

// The installed authorizer, nil for none.
func (self *connectAuthorizerHolder) installed() ConnectAuthorizer {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.authorizer
}

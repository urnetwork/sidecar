//go:build !ios_extension && !sidecar_http

// Signing in to a plan (DESIGN-COMPUTE §30.5, §30.6's What it holds and A new device rows; R-PLAN-1, D-PLAN-1; PLAN-M12-05
// and -06; QD-1771, QD-1772, QD-1777): the person's act, on one of their own devices, through the company's own page, from
// which the plan's login is kept (plan_store.go). What the two sign-ins share is here; ChatGPT's browser sign-in is
// plan_signin_chatgpt.go and Grok's device code plan_signin_grok.go.
//
//	dark       PlanSettings.SignInOn is false until the owner's check of both companies' sign-in pages and terms is
//	           recorded (QD-1772): every sign-in, and every Replace, is refused before anything else is read or sent.
//	           The values the check confirms (addresses, client ids, scopes, the referrer) are the signed policy's plans
//	           line, never this code's, so turning it on changes no code
//	who        only a person, by their own confirmed act (an app's UI, or `ur plan connect` on /dev/tty), never an MCP
//	           session, a hook or an unconfirmed control call, so never an agent; on their own approval-capable device
//	           that is not read_only, never a tagged sidecar, another member's device or an agents' enclave (the plan
//	           store's member)
//	before     the plan on in the newest verified policy (ErrPlanOff otherwise), signing in its own way, on a network
//	           that can keep its login, waited for while the device hears whether it can (ErrPlanSigninUnkept
//	           otherwise, ErrPlanSigninUnheard where no answer came); for Grok, the notice first
//	           (plan_signin_grok.go);
//	           then plan:<id> acknowledged at its current version (PlanDisclosureCheck); only then the network, by the
//	           exit the person chose for the plan (§30.8), device unless they chose another
//	discovery  the issuer's OIDC metadata at its origin, the plans line's issuer: its issuer on that origin, and every
//	           endpoint it names that the sign-in uses on one of the plan's two signed hosts, or the sign-in is refused
//	host id    16 random bytes this device makes once and keeps in its own state (§30.5's step 2), the same for every
//	           sign-in it makes, each device its own; sent at ChatGPT's registration, and kept in the login's hosts
//	kept       the login is saved before its first use (§30.5's step 4): a new login, or, where the person's login of the
//	           same account stands, its next generation of both tokens, any renewal in flight dropped late
//	accounts   a person holds one account per plan: a sign-in as another account than the standing login's holds its
//	           tokens and answers PlanSecondAccountError, naming both, and only the person's confirmation then
//	           (ConfirmReplace) ends the standing login at the company and keeps the new one. Two devices that sign in at
//	           once end with one login: the first connected stands (PlanStore.Save), and the other's sign-in is written
//	           as its next generation, the first's tokens then unused at the company until they lapse
//	replace    a Replace's sign-in (plan_end.go) holds to the login it replaces: the same iss and sub, written as that
//	           login's next generation, else ErrPlanAccountMismatch with nothing written
//
// No token, code, verifier or host id reaches an error, a log line or a result here; testHookSecret sees each value
// received. Tests run on computetest's fakes: no code here names a company's address, client id or scope.

package sidecar

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// The name of this device's host id in its own state, and the note's format: identifiers.
const (
	planHostIdNoteName          = "plan-host-id"
	planHostIdNoteFormat uint32 = 1
	// OIDC Discovery's path below an issuer.
	planDiscoveryPath = "/.well-known/openid-configuration"
)

var (
	// PlanSettings.SignInOn is off: no plan signs in on this build until the owner's check (QD-1772).
	ErrPlanSigninDark = errors.New("ChatGPT, Grok and Google plans can't be connected yet")
	// A sign-in asked by anyone but the person on their own approval-capable device.
	ErrPlanSigninRefused = errors.New("plans: only a person signs in to a plan, by their own act on their own approval-capable device")
	// The plan signs in another way, or not on this device: ChatGPT's redirect on ur.io (QD-1777), a phone with no app scheme.
	ErrPlanSigninPlatform = errors.New("plans: this device does not sign in to the plan this way")
	// The sign-in has taken its one answer, or was closed.
	ErrPlanSigninSpent = errors.New("plans: the sign-in has ended")
	// The sign-in outlived its request's life.
	ErrPlanSigninExpired = errors.New("plans: the sign-in took longer than its request lives")
	// A redirect that is not the sign-in's: another scheme, host or path, another state or issuer, no code.
	ErrPlanSigninRedirect = errors.New("plans: the redirect is not the sign-in's")
	// The person declined at the company's page.
	ErrPlanSigninDenied = errors.New("plans: the person declined at the company")
	// The device code lapsed before the person answered: nothing was kept.
	ErrPlanSigninLapsed = errors.New("plans: the code lapsed before the person answered")
	// A Replace's sign-in named another account than the login it replaces: nothing was written.
	ErrPlanAccountMismatch = errors.New("plans: the sign-in names another account than the login it replaces")
	// The company's metadata names an issuer or an endpoint off the plan's signed hosts, or none the sign-in needs.
	ErrPlanDiscovery = errors.New("plans: the company's sign-in metadata does not hold to the plan's signed hosts")
	// The company refused the sign-in: its code alone, never its description.
	ErrPlanSigninFailed = errors.New("plans: the company refused the sign-in")
	// The company knows the account and does not let its plan in, which a new sign-in does not change (§30.3).
	ErrPlanTierRefused = errors.New("plans: the company does not let your plan in, and signing in again does not change that")
	// The company could not be reached, or its answer never came. Nothing was kept.
	ErrPlanSigninUnanswered = errors.New("plans: the company did not answer the sign-in: try again")
	// The network is not in the rollout a login's record needs (EvsFormat2GateName). It is asked before the company is,
	// since a login that cannot be kept would be granted and thrown away.
	ErrPlanSigninUnkept = errors.New("plans: your network cannot keep a plan's login yet, so the company was not asked for one")
	// This device has not heard whether the network is in it, as one that is offline or just started: ErrPlanSigninUnkept
	// would say no for a network that may well keep the login.
	ErrPlanSigninUnheard = errors.New("plans: this device has not heard yet whether your network can keep a plan's login: check its connection and try again")
	// The login's record kept moving under the act, or another device holds its renewal: nothing about who asked.
	ErrPlanLoginChanged = errors.New("plans: the login is being renewed or was just changed by another of your devices: try again")
	// The vault, or the key service it is read with, refused the act or gave no answer: nothing about who asked.
	ErrPlanVaultUnanswered = errors.New("plans: your vault did not take or give the login just now: check this device's connection and try again")
)

// A sign-in as another account than the person's standing login of the plan (§30.5): the person confirms replacing it,
// shown both, by the flow's ConfirmReplace. Its text names neither account.
type PlanSecondAccountError struct {
	PlanId string
	// The account of the login that stands, and the one this sign-in named.
	Standing string
	New      string
}

// Names no account.
func (self *PlanSecondAccountError) Error() string {
	return "plans: a login of another account of the plan stands: confirm replacing it"
}

// How a sign-in was kept: identifiers.
type PlanSigninHow string

const (
	// A new login.
	PlanSigninNew PlanSigninHow = "new"
	// The standing login of the same account took this sign-in's tokens as its next generation.
	PlanSigninAgain PlanSigninHow = "again"
	// The person confirmed replacing another account's login, which was ended at the company first.
	PlanSigninReplaced PlanSigninHow = "replaced"
)

// What a completed sign-in kept.
type PlanSigninResult struct {
	Entry *ConnectionEntry
	How   PlanSigninHow
	// For a replaced login of another account: how it was ended, which names a page where the company ends none from an
	// app; nil otherwise.
	Ended *PlanEnded
}

// What a sign-in is asked to do.
type PlanSigninArgs struct {
	// The person's confirmation of the act: SidecarActConfirmed alone.
	Origin SidecarActOrigin
	PlanId string
	// The person's locale, for the disclosure's summary where it is not acknowledged yet.
	Locale string
	// Grok: the person saw the notice that xAI's page names Grok Build and that xAI may suspend their account, and went
	// on (plan_signin_grok.go). Nothing leaves before it.
	NoticeAccepted bool
	// The exit the plan's calls and its sign-in leave by (§30.8); empty is device.
	Egress ModelEgress
	// A phone's ChatGPT sign-in: the app's private-use scheme (RFC 8252 section 7.1), whose redirect lands in the app
	// alone and never on any host; a computer's takes the loopback and leaves it empty.
	AppScheme string
}

// A plan's connect disclosure as a sign-in waits on it: PlanDisclosureCheck, or a test's.
type PlanConnectDisclosure interface {
	// nil once the person's own acknowledgment covers connecting planId now; else disclosure_required.
	RequireConnect(ctx context.Context, planId string, locale string) error
}

// What builds a PlanSignin, each read at use.
type planSigninArgs struct {
	Store       *PlanStore
	Disclosures func() (PlanConnectDisclosure, error)
	// Whether this device is approval-capable in its newest verified state.
	ApprovalCapable func() (bool, error)
	// The client a sign-in's requests leave by, over the plan's exit.
	Http PlanHttpSource
	// This device's own state, where it keeps its host id.
	Notes func() (SidecarStore, error)
	// Nil reads the store's.
	Settings *PlanSettings
	Clock    Clock
}

// The person's plan sign-ins on one device: see the file header. Safe for concurrent use.
type PlanSignin struct {
	// The owner refreshes a personal catalog after the login has been saved.
	signedIn        func(context.Context, *ConnectionEntry)
	store           *PlanStore
	disclosures     func() (PlanConnectDisclosure, error)
	approvalCapable func() (bool, error)
	http            PlanHttpSource
	notes           func() (SidecarStore, error)
	settings        *PlanSettings
	clock           Clock

	// one host id made at a time on this device, held across the note's I/O
	hostIdLock sync.Mutex
}

// Sign-ins over args.
func newPlanSignin(args *planSigninArgs) (*PlanSignin, error) {
	if args == nil || args.Store == nil || args.Disclosures == nil || args.ApprovalCapable == nil || args.Http == nil || args.Notes == nil {
		return nil, errors.New("plans: a sign-in needs its store, disclosures, approval capability, exit and notes")
	}
	settings := args.Settings
	if settings == nil {
		settings = args.Store.settings
	}
	return &PlanSignin{store: args.Store, disclosures: args.Disclosures, approvalCapable: args.ApprovalCapable, http: args.Http,
		notes: args.Notes, settings: settings, clock: clockOrReal(args.Clock)}, nil
}

// The connection store's settings: the request bounds, the flow's life and the ID token's checks.
func (self *PlanSignin) oauth() *OauthSettings {
	return self.store.connections.settings
}

// The login a Replace's sign-in holds to (plan_end.go): its repo and its account.
type planReplaceTarget struct {
	repoId  Id
	iss     string
	subject string
}

// A sign-in's checks done and its company reached: this device, the plan's definition, the client over its exit and
// the company's metadata.
type planSigninStart struct {
	me            *deviceSealSelf
	definition    *PlanDefinition
	policyVersion uint64
	egress        ModelEgress
	exit          func() *ServiceExit
	doer          connectHttpDoer
	discovery     *planDiscovery
	// a Replace's; nil for a sign-in of the person's own
	replace *planReplaceTarget
}

// Holds a sign-in of kind to the file header's dark, who and before rows, then reads the company's metadata through
// the plan's exit: what the flow goes on with. A Replace names its target.
func (self *PlanSignin) start(ctx context.Context, args *PlanSigninArgs, kind string, replace *planReplaceTarget) (*planSigninStart, error) {
	if !self.settings.SignInOn {
		return nil, ErrPlanSigninDark
	}
	if args == nil || args.Origin != SidecarActConfirmed {
		return nil, ErrPlanSigninRefused
	}
	capable, err := self.approvalCapable()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPlanSigninRefused, err)
	}
	if !capable {
		return nil, ErrPlanSigninRefused
	}
	me, _, err := self.store.member(true)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPlanSigninRefused, err)
	}
	self.store.wantDefinitions()
	definition, policyVersion, err := self.store.Definition(args.PlanId)
	if err != nil {
		return nil, err
	}
	if definition.SignIn.Kind != kind {
		return nil, fmt.Errorf("%w: the plan signs in another way", ErrPlanSigninPlatform)
	}
	if err := self.store.awaitKept(ctx); err != nil {
		return nil, err
	}
	if kind == PlanSignInDeviceCode && !args.NoticeAccepted {
		// before the disclosure and before anything leaves (§30.5's step 3)
		return nil, &PlanNoticeRequiredError{PlanId: definition.Id, Text: PlanGrokNotice}
	}
	disclosures, err := self.disclosures()
	if err != nil {
		return nil, err
	}
	if err := disclosures.RequireConnect(ctx, definition.Id, args.Locale); err != nil {
		return nil, err
	}
	egress := args.Egress
	if egress == "" {
		egress = ModelEgressDevice
	}
	if !egress.valid() {
		return nil, fmt.Errorf("%w: a plan's exit this build does not read", ErrConnectionInvalid)
	}
	client, err := self.http(ctx, definition.Id, egress)
	if err != nil {
		return nil, planRefusal(PlanCodeUnreachable, definition.Id, err, "the plan's exit is not available")
	}
	var doer connectHttpDoer = planHttpDoer(client)
	if definition.SignIn.Referrer != "" {
		doer = &planReferrerDoer{doer: doer, referrer: definition.SignIn.Referrer}
	}
	discovery, err := planDiscover(ctx, doer, definition, self.settings, self.oauth(), self.clock)
	if err != nil {
		return nil, err
	}
	// Save the exit used for the exchanges, including the last request of
	// a device flow. Device and named routes have no automatic provider.
	exit := func() *ServiceExit {
		if held, ok := client.Transport.(interface{ PlanExit() *ServiceExit }); ok {
			return held.PlanExit()
		}
		return nil
	}
	return &planSigninStart{me: me, definition: definition, policyVersion: policyVersion, egress: egress, doer: doer, exit: exit,
		discovery: discovery, replace: replace}, nil
}

// This device's host id: made once, 16 random bytes in lowercase hex, kept in its own state and the same for every
// sign-in it makes after (§30.5's step 2).
func (self *PlanSignin) hostId() (string, error) {
	self.hostIdLock.Lock()
	defer self.hostIdLock.Unlock()
	notes, err := self.notes()
	if err != nil {
		return "", err
	}
	byteCount := self.settings.HostIdByteCount
	if reader, err := notes.Open(planHostIdNoteName); err == nil {
		content, readErr := io.ReadAll(io.LimitReader(reader, int64(self.settings.SignInResponseMaxByteCount)))
		reader.Close()
		if readErr != nil {
			return "", readErr
		}
		note := &planHostIdNote{}
		if err := json.Unmarshal(content, note); err != nil || note.Format != planHostIdNoteFormat ||
			len(note.HostId) != 2*byteCount || !planHexValid(note.HostId, 2*byteCount) {
			return "", errors.New("plans: this device's host id note does not read")
		}
		return note.HostId, nil
	} else if !errors.Is(err, ErrSidecarStoreAbsent) {
		return "", err
	}
	value := make([]byte, byteCount)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	note := &planHostIdNote{Format: planHostIdNoteFormat, HostId: hex.EncodeToString(value)}
	content, err := json.Marshal(note)
	if err != nil {
		return "", err
	}
	writer, err := notes.Create(planHostIdNoteName)
	if err != nil {
		return "", err
	}
	defer writer.Close()
	if _, err := writer.Write(content); err != nil {
		return "", err
	}
	if err := writer.Commit(); err != nil {
		return "", err
	}
	return note.HostId, nil
}

// This device's host id as its own state keeps it.
type planHostIdNote struct {
	Format uint32 `json:"format"`
	HostId string `json:"host_id"`
}

// A plan's client that names the plans line's referrer on every request (§30.5's step 3: each request tells xAI it comes
// from URnetwork).
type planReferrerDoer struct {
	doer     connectHttpDoer
	referrer string
}

// The referrer's header name (RFC 9110 section 10.1.3): an identifier.
const planReferrerHeader = "Referer"

// See connectHttpDoer.
func (self *planReferrerDoer) Do(request *http.Request) (*http.Response, error) {
	request.Header.Set(planReferrerHeader, self.referrer)
	return self.doer.Do(request)
}

// The members of a company's OIDC metadata a plan's sign-in reads (OIDC Discovery 1.0 section 3, RFC 8414, RFC 8628
// section 4, RFC 9207).
type planDiscovery struct {
	Issuer                      string `json:"issuer"`
	AuthorizationEndpoint       string `json:"authorization_endpoint"`
	TokenEndpoint               string `json:"token_endpoint"`
	RevocationEndpoint          string `json:"revocation_endpoint"`
	RegistrationEndpoint        string `json:"registration_endpoint"`
	DeviceAuthorizationEndpoint string `json:"device_authorization_endpoint"`
	IssParameterSupported       bool   `json:"authorization_response_iss_parameter_supported"`
}

// The endpoints a login keeps (plan_store.go), held to the plan's hosts.
func (self *planDiscovery) endpoints() *ServiceEndpoints {
	return &ServiceEndpoints{Authorization: self.AuthorizationEndpoint, Token: self.TokenEndpoint, Revocation: self.RevocationEndpoint}
}

// The origin of an https URL without its default port; empty where it is none.
func planOrigin(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Opaque != "" {
		return ""
	}
	return "https://" + strings.TrimSuffix(strings.ToLower(parsed.Host), ":443")
}

// Reads the company's OIDC metadata at the plans line's issuer origin through doer (see the file header's discovery row).
func planDiscover(ctx context.Context, doer connectHttpDoer, definition *PlanDefinition, settings *PlanSettings, oauth *OauthSettings, clock Clock) (*planDiscovery, error) {
	issuerOrigin := planOrigin(definition.Hosts.Issuer)
	if issuerOrigin == "" {
		return nil, ErrPlanDiscovery
	}
	body, status, err := planGet(ctx, doer, issuerOrigin+planDiscoveryPath, settings, oauth, clock)
	if err != nil {
		return nil, planRefusal(PlanCodeUnreachable, definition.Id, err, "the company's sign-in metadata did not arrive")
	}
	if status != http.StatusOK {
		return nil, planRefusal(PlanCodeUnreachable, definition.Id, nil, "the company's sign-in metadata answered %d", status)
	}
	discovery := &planDiscovery{}
	if err := json.Unmarshal(body, discovery); err != nil {
		return nil, fmt.Errorf("%w: it does not read", ErrPlanDiscovery)
	}
	if planOrigin(discovery.Issuer) != issuerOrigin || discovery.TokenEndpoint == "" {
		return nil, fmt.Errorf("%w: an issuer off the plan's issuer host, or no token endpoint", ErrPlanDiscovery)
	}
	for _, endpoint := range []string{discovery.AuthorizationEndpoint, discovery.TokenEndpoint, discovery.RevocationEndpoint,
		discovery.RegistrationEndpoint, discovery.DeviceAuthorizationEndpoint} {
		if endpoint != "" && !definition.AllowsUrl(endpoint) {
			// a token goes to no host the plans line does not list (§30.4)
			return nil, fmt.Errorf("%w: an endpoint off the plan's signed hosts", ErrPlanDiscovery)
		}
	}
	return discovery, nil
}

// GETs address through doer, asking for JSON, bounded by TokenRequestTimeout on clock and SignInResponseMaxByteCount:
// the body and the status.
func planGet(ctx context.Context, doer connectHttpDoer, address string, settings *PlanSettings, oauth *OauthSettings, clock Clock) ([]byte, int, error) {
	requestCtx, _, end := connectRequestContext(ctx, oauth, clock)
	defer end()
	request, err := http.NewRequestWithContext(requestCtx, http.MethodGet, address, nil)
	if err != nil {
		return nil, 0, err
	}
	request.Header.Set("Accept", connectJsonContentType)
	request.Header.Set("User-Agent", connectUserAgent())
	return planDo(doer, request, settings)
}

// POSTs form to address through doer, as planGet does.
func planPostForm(ctx context.Context, doer connectHttpDoer, address string, form url.Values, settings *PlanSettings, oauth *OauthSettings, clock Clock) ([]byte, int, error) {
	requestCtx, _, end := connectRequestContext(ctx, oauth, clock)
	defer end()
	request, err := http.NewRequestWithContext(requestCtx, http.MethodPost, address, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, 0, err
	}
	request.Header.Set("Content-Type", connectFormContentType)
	request.Header.Set("Accept", connectJsonContentType)
	request.Header.Set("User-Agent", connectUserAgent())
	return planDo(doer, request, settings)
}

// Sends request and reads its answer, at most SignInResponseMaxByteCount.
func planDo(doer connectHttpDoer, request *http.Request, settings *PlanSettings) ([]byte, int, error) {
	response, err := doer.Do(request)
	if err != nil {
		return nil, 0, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, int64(settings.SignInResponseMaxByteCount)+1))
	if err != nil {
		return nil, 0, err
	}
	if settings.SignInResponseMaxByteCount < len(body) {
		return nil, 0, fmt.Errorf("plans: an answer past %d bytes", settings.SignInResponseMaxByteCount)
	}
	return body, response.StatusCode, nil
}

// What a sign-in brought back, held until it is kept, or until the person confirms replacing another account's login.
// Its tokens are copies the flow clears.
type planSigninAnswer struct {
	answer   *connectTokenAnswer
	identity *connectIdentity
	clientId string
	hostId   string
}

// What both sign-ins do once the company answered. A second account's pending
// tokens have one owner at a time. Confirmation claims them before any I/O.
type planSigninCore struct {
	signin      *PlanSignin
	start       *planSigninStart
	pendingLock sync.Mutex
	closed      bool
	// a second account's sign-in, waiting for the person's confirmation; nil for none
	pending *planSigninAnswer
	// The login the person was shown. A later confirmation cannot end a different one.
	standingRepoId Id
}

// The ID token's account, its checks held (oauth_idtoken.go): iss the discovered issuer, aud the client, the nonce the
// flow's or, for a device code, none.
func (self *planSigninCore) identity(answer *connectTokenAnswer, clientId string, nonce string) (*connectIdentity, error) {
	settings := self.signin.oauth()
	if answer.idToken == "" {
		return nil, fmt.Errorf("%w: the company answered no ID token, so the sign-in names no account", ErrConnectIdToken)
	}
	token, err := ParseConnectIdToken(answer.idToken, settings.TokenResponseMaxByteCount)
	if err != nil {
		return nil, err
	}
	if err := token.Check(&ConnectIdTokenExpect{
		Issuer:             self.start.discovery.Issuer,
		ClientId:           clientId,
		Nonce:              nonce,
		NonceAbsent:        nonce == "",
		Now:                self.signin.clock.Now(),
		IssuedSkew:         settings.IdTokenIssuedSkew,
		StringMaxByteCount: settings.DefinitionStringMaxByteCount,
	}); err != nil {
		return nil, err
	}
	// the account as a person knows it: the address, else the name, else the subject
	name := ""
	for _, claim := range []string{"email", "name"} {
		if value := token.Claim(claim); value != "" && connectionTextValid(value, settings.DefinitionStringMaxByteCount) {
			name = value
			break
		}
	}
	if name == "" {
		name = token.Sub
	}
	return &connectIdentity{iss: token.Iss, subject: token.Sub, account: &ConnectionAccount{Name: name}}, nil
}

// When the answer's access token lapses: the shorter of the answer's life and the plans line's, where each names one.
func (self *planSigninCore) expiresAt(answer *connectTokenAnswer) (time.Time, error) {
	life := answer.expiresIn
	if seconds := self.start.definition.Renewal.AccessTokenSeconds; 0 < seconds {
		if defined := time.Duration(seconds) * time.Second; life <= 0 || defined < life {
			life = defined
		}
	}
	if life <= 0 {
		return time.Time{}, fmt.Errorf("%w: an access token whose life neither the answer nor the plans line names", ErrConnectionInvalid)
	}
	return self.signin.clock.Now().Add(life), nil
}

// Rechecks the acting device, policy and disclosure after waiting for a person or a company.
// Changing policy invalidates the flow, including the addresses the old policy allowed.
func (self *planSigninCore) check(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	signin := self.signin
	if !signin.settings.SignInOn {
		return ErrPlanSigninDark
	}
	if capable, err := signin.approvalCapable(); err != nil || !capable {
		return ErrPlanSigninRefused
	}
	me, _, err := signin.store.member(true)
	if err != nil || me.SidecarId != self.start.me.SidecarId {
		return ErrPlanSigninRefused
	}
	planId := self.start.definition.Id
	if _, version, err := signin.store.Definition(planId); err != nil || version != self.start.policyVersion {
		return ErrPlanOff
	}
	disclosures, err := signin.disclosures()
	if err != nil {
		return err
	}
	return disclosures.RequireConnect(ctx, planId, "")
}

// Keeps what the company answered (see the file header): the result, or a *PlanSecondAccountError with the answer held.
// The caller clears the answer unless it was held.
func (self *planSigninCore) keep(ctx context.Context, got *planSigninAnswer) (*PlanSigninResult, bool, error) {
	if self.ended() {
		return nil, false, ErrPlanSigninSpent
	}
	if err := self.check(ctx); err != nil {
		return nil, false, err
	}
	if len(got.answer.refreshToken) == 0 {
		// both companies rotate the renewal token: a login with none could not be renewed even once
		return nil, false, fmt.Errorf("%w: the company answered no renewal token", ErrConnectionInvalid)
	}
	store := self.signin.store
	definition := self.start.definition
	if target := self.start.replace; target != nil {
		if got.identity.iss != target.iss || got.identity.subject != target.subject {
			return nil, false, ErrPlanAccountMismatch
		}
		entry, err := self.write(ctx, target.repoId, got)
		if err != nil {
			return nil, false, err
		}
		return &PlanSigninResult{Entry: entry, How: PlanSigninAgain}, false, nil
	}
	for range self.signin.settings.SignInSaveAttempts {
		standing, err := store.getSettled(ctx, definition.Id)
		switch {
		case errors.Is(err, ErrPlanNotConnected):
			entry, err := self.save(ctx, got)
			if errors.Is(err, ErrPlanLoginStands) {
				// another device's sign-in landed first: read it again
				continue
			}
			if err != nil {
				return nil, false, err
			}
			return &PlanSigninResult{Entry: entry, How: PlanSigninNew}, false, nil
		case err != nil:
			return nil, false, err
		}
		connection := standing.Connection
		if connection.Issuer != nil && connection.Issuer.Iss == got.identity.iss && connection.Subject == got.identity.subject {
			// signing in again as the same account, or a second device's sign-in at once: one login stays, with this
			// sign-in's tokens as its next generation
			entry, err := self.write(ctx, standing.RepoId, got)
			if err != nil {
				return nil, false, err
			}
			return &PlanSigninResult{Entry: entry, How: PlanSigninAgain}, false, nil
		}
		account := ""
		if connection.Account != nil {
			account = connection.Account.Name
		}
		if !self.hold(got, standing.RepoId) {
			return nil, false, ErrPlanSigninSpent
		}
		return nil, true, &PlanSecondAccountError{PlanId: definition.Id, Standing: account, New: got.identity.account.Name}
	}
	return nil, false, ErrPlanLoginStands
}

// Saves got as a new login.
func (self *planSigninCore) save(ctx context.Context, got *planSigninAnswer) (*ConnectionEntry, error) {
	expiresAt, err := self.expiresAt(got.answer)
	if err != nil {
		return nil, err
	}
	entry, err := self.signin.store.Save(ctx, &PlanSaveArgs{
		Confirmed:       true,
		PlanId:          self.start.definition.Id,
		Iss:             got.identity.iss,
		Endpoints:       self.start.discovery.endpoints(),
		Account:         got.identity.account,
		Subject:         got.identity.subject,
		Scopes:          got.answer.scopes,
		ClientId:        got.clientId,
		RefreshToken:    got.answer.refreshToken,
		AccessToken:     got.answer.accessToken,
		AccessExpiresAt: expiresAt,
		HostId:          got.hostId,
		Egress:          self.start.egress,
		Exit:            self.start.exit(),
	})
	self.report(err)
	if err == nil && self.signin.signedIn != nil {
		self.signin.signedIn(ctx, entry)
	}
	return entry, err
}

// Writes got as the next generation of repoId's login of the same account.
func (self *planSigninCore) write(ctx context.Context, repoId Id, got *planSigninAnswer) (*ConnectionEntry, error) {
	expiresAt, err := self.expiresAt(got.answer)
	if err != nil {
		return nil, err
	}
	entry, err := self.signin.store.writeSignIn(ctx, &planSignInWrite{
		RepoId:          repoId,
		PolicyVersion:   self.start.policyVersion,
		Iss:             got.identity.iss,
		Subject:         got.identity.subject,
		Account:         got.identity.account,
		Endpoints:       self.start.discovery.endpoints(),
		Scopes:          got.answer.scopes,
		ClientId:        got.clientId,
		RefreshToken:    got.answer.refreshToken,
		AccessToken:     got.answer.accessToken,
		AccessExpiresAt: expiresAt,
		HostId:          got.hostId,
	})
	self.report(err)
	if err == nil && self.signin.signedIn != nil {
		self.signin.signedIn(ctx, entry)
	}
	return entry, err
}

// Reports only the result of saving a sign-in, never a credential or an account.
func (self *planSigninCore) report(err error) {
	plan := planSupportLogPlan(self.start.definition.Id)
	if err != nil {
		self.signin.store.supportLog.Event(SupportLogCodePlansSignInRefused, SupportLogFieldPlan(plan))
		return
	}
	self.signin.store.supportLog.Event(SupportLogCodePlansSignedIn, SupportLogFieldPlan(plan))
}

// Transfer an answer to the flow only if still open. A failed transfer
// leaves the caller responsible for clearing the tokens.
func (self *planSigninCore) hold(got *planSigninAnswer, repoId Id) bool {
	self.pendingLock.Lock()
	defer self.pendingLock.Unlock()
	if self.closed || self.pending != nil {
		return false
	}
	self.pending, self.standingRepoId = got, repoId
	return true
}

// Take sole ownership of a second account's answer. Closing is final.
func (self *planSigninCore) take(closeFlow bool) (*planSigninAnswer, Id) {
	self.pendingLock.Lock()
	defer self.pendingLock.Unlock()
	if closeFlow {
		self.closed = true
	}
	got := self.pending
	self.pending = nil
	return got, self.standingRepoId
}

// Whether Close ran during an exchange or a pending replacement.
func (self *planSigninCore) ended() bool {
	self.pendingLock.Lock()
	defer self.pendingLock.Unlock()
	return self.closed
}

// Replace only the login the person was shown. On an early refusal the
// person can try again while the flow remains open. No lock spans revocation.
func (self *planSigninCore) confirmReplace(ctx context.Context, origin SidecarActOrigin) (*PlanSigninResult, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrPlanSigninRefused
	}
	got, repoId := self.take(false)
	if got == nil {
		return nil, ErrPlanSigninSpent
	}
	retry := true
	defer func() {
		if !retry || !self.hold(got, repoId) {
			got.answer.clear()
		}
	}()
	if err := self.check(ctx); err != nil {
		return nil, err
	}
	store := self.signin.store
	entries, err := store.List(ctx)
	if err != nil {
		return nil, err
	}
	standing := planLoginOf(entries, self.start.definition.Id)
	if standing == nil {
		// A previous refusal to revoke left a removed record to retry.
		for _, entry := range entries {
			if entry.RepoId == repoId {
				standing = entry
				break
			}
		}
	}
	if standing == nil || standing.RepoId != repoId {
		return nil, ErrPlanAccountMismatch
	}
	// The standing login cannot be given back once it is ended, so from here the new one is saved though the person
	// leaves: else they would have neither.
	ctx, done := store.connections.saveContext(ctx)
	defer done()
	ender := &planEnder{store: store, http: self.signin.http, clock: self.signin.clock}
	ended, err := ender.end(ctx, standing, self.start.me, false)
	if err != nil {
		return nil, err
	}
	retry = false
	if self.ended() {
		return nil, ErrPlanSigninSpent
	}
	if err := self.check(ctx); err != nil {
		return nil, err
	}
	entry, err := self.save(ctx, got)
	if err != nil {
		return nil, err
	}
	return &PlanSigninResult{Entry: entry, How: PlanSigninReplaced, Ended: ended}, nil
}

// Close and clear any unclaimed answer. A confirmation in progress clears
// its own claim once the company's request returns.
func (self *planSigninCore) drop() {
	if got, _ := self.take(true); got != nil {
		got.answer.clear()
	}
}

// What a write of a sign-in onto a standing login of the same account takes (planSigninCore.write).
type planSignInWrite struct {
	RepoId        Id
	PolicyVersion uint64
	// The account as the ID token named it: iss and sub held to the record's.
	Iss       string
	Subject   string
	Account   *ConnectionAccount
	Endpoints *ServiceEndpoints
	Scopes    []string
	ClientId  string
	// Read here and never kept: the caller clears them after.
	RefreshToken    []byte
	AccessToken     []byte
	AccessExpiresAt time.Time
	HostId          string
}

// Writes a sign-in of the login's own account as its next generation (§30.5, §30.6): both tokens sealed anew for every
// device of the person, any renewal in flight ended (its answer then late, dropped unused), the login active, this
// device's host id kept. ErrPlanAccountMismatch, with nothing written, where the record names another account.
func (self *PlanStore) writeSignIn(ctx context.Context, args *planSignInWrite) (*ConnectionEntry, error) {
	if args == nil || len(args.RefreshToken) == 0 || len(args.AccessToken) == 0 || args.AccessExpiresAt.IsZero() ||
		args.ClientId == "" || !serviceClientPattern.MatchString(args.ClientId) || args.Endpoints == nil {
		return nil, fmt.Errorf("%w: a sign-in's write without its tokens, client or endpoints", ErrConnectionInvalid)
	}
	me, _, err := self.member(true)
	if err != nil {
		return nil, err
	}
	store := self.connections
	refreshToken, accessToken := slices.Clone(args.RefreshToken), slices.Clone(args.AccessToken)
	defer clear(refreshToken)
	defer clear(accessToken)
	testHookSecret(connectionCredentialSecretKind, refreshToken)
	testHookSecret(connectionCredentialSecretKind, accessToken)
	entry, written, err := store.change(ctx, args.RepoId, me, func(entry *ConnectionEntry, connection *Connection) (*Connection, error) {
		if connection.Kind != ConnectionKindPlan || connection.State == ConnectionStateRemoved {
			return nil, ErrConnectionNotFound
		}
		if connection.Issuer == nil || connection.Issuer.Iss != args.Iss || connection.Subject != args.Subject {
			return nil, ErrPlanAccountMismatch
		}
		definition, _, err := self.Definition(connection.Plan.Id)
		if err != nil {
			return nil, err
		}
		for _, endpoint := range []string{args.Endpoints.Authorization, args.Endpoints.Token, args.Endpoints.Revocation} {
			if endpoint != "" && !definition.AllowsUrl(endpoint) {
				return nil, fmt.Errorf("%w: an endpoint off the plan's signed hosts", ErrConnectionInvalid)
			}
		}
		generation := connection.Tokens[0].Generation + 1
		token := &ConnectionTokenEntry{
			Platform:     DeviceSealPlatformAny,
			ClientId:     args.ClientId,
			RefreshToken: &DeviceSealedSecret{Purpose: ConnectionRefreshTokenPurpose(args.ClientId), Platform: DeviceSealPlatformAny},
			Generation:   generation,
			IssuedMs:     store.clock.Now().UnixMilli(),
			Scopes:       slices.Clone(args.Scopes),
		}
		if token.Scopes == nil {
			token.Scopes = []string{}
		}
		if err := token.RefreshToken.Seal(ctx, store.sealer, entry.RepoId, refreshToken); err != nil {
			return nil, err
		}
		access := &DeviceSealedSecret{Purpose: PlanAccessTokenPurpose(args.ClientId), Platform: DeviceSealPlatformAny}
		if err := access.Seal(ctx, store.sealer, entry.RepoId, accessToken); err != nil {
			return nil, err
		}
		connection.Tokens = []*ConnectionTokenEntry{token}
		connection.Scopes = slices.Clone(token.Scopes)
		connection.Service.PolicyVersion = args.PolicyVersion
		endpoints := *args.Endpoints
		connection.Issuer.Endpoints = &endpoints
		if args.Account != nil {
			account := *args.Account
			connection.Account = &account
		}
		connection.Plan.AccessToken = access
		connection.Plan.AccessGeneration = generation
		connection.Plan.AccessExpiresMs = args.AccessExpiresAt.UnixMilli()
		connection.Plan.LimitedUntilMs = 0
		connection.Refresh = nil
		connection.State, connection.Reason = ConnectionStateActive, ""
		if connection.Plan.HostId(me.SidecarId) == "" {
			connection.Plan.Hosts = append(connection.Plan.Hosts, &PlanHost{SidecarId: me.SidecarId, HostId: args.HostId})
		}
		return connection, nil
	})
	if err != nil {
		return nil, err
	}
	if written {
		store.poke()
	}
	return entry, nil
}

// A Grok sign-in asked before the person saw its notice (§30.5's step 3): the screen shows Text, and the person goes on
// with NoticeAccepted. Nothing left the device.
type PlanNoticeRequiredError struct {
	PlanId string
	Text   string
}

// The notice's own words.
func (self *PlanNoticeRequiredError) Error() string {
	return "plans: show the notice first: " + self.Text
}

// The notice before a Grok sign-in, in the design's words (§30.5's step 3, Q-PLAN-4, QD-1771).
const PlanGrokNotice = "xAI's page will say Grok Build, not URnetwork. xAI hasn't approved URnetwork, and may block this or suspend your Grok account."

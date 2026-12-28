// §7.8's token exchange on the fake api (RFC 8693): a sidecar trades its client token for a 15-minute service token
// for evs, gkm, dns, certs, mail, sockets (QD-1029) or compute (DESIGN-COMPUTE §14.2, CSRV-M12-03).
//
//	POST <AuthOrigin>/oauth/token  grant_type=urn:ietf:params:oauth:grant-type:token-exchange
//	     subject_token=<client token>  subject_token_type=urn:ur:params:oauth:token-type:client-jwt
//	     resource=https://<audience>.<ServiceDomain>  scope=<within the service's>  DPoP: <proof by the ClientKey>
//
// It copies server/oauth/exchange.go (TEAM-M1-06) step for step, in its order, so a schedule sees the same refusals at
// the same points: the form's shape, exactly one service resource and never the api's audience, at most 64 repo:
// scopes, re-seed mode's restore_required, the subject token's exp, the ClientKey's proof (fake_api_dpop.go, which
// spends its jti), the client's removal, then the scope source and the mint. The token is minted by the authenticator
// the api was given, the Net host's, so T2's engines authenticate it as server's verify its JWT.
//
// Scopes come from the installed FakeApiScopeSource, whose refusals answer as server's ExchangeScopeSource's do: a
// request none of whose scopes it grants is refused invalid_scope, a client it does not admit invalid_grant
// (exchange_scopes.go's refused-whole rows), and a network whose state it cannot judge by yet temporarily_unavailable,
// 503, which the client asks again past. A world running the real gate installs one over it (sidecartest/enginenet).
// A network whose log is in a local store (SetLocalStore) takes §7.8's Community rule in place of the source, as
// server's exchangeCommunityGrant does (D-ACL-26, D-TEAM-38): no admission checked and no projection read; sockets,
// dns, certs, mail and compute tokens to an active client bound to a sidecar, never a forwarding one, with no scope, no
// member and proj_v 0; support's, the feedback audience, with the scopes and the member that the client's enrollment
// gives it (exchangeLocalStoreFeedback); and no evs or gkm audience, which only a downgrade's grace issues, and this api holds none.
// Until a test installs a source the api grants no scope at all: a request for any scope is refused invalid_scope, and
// a request for none gets a token that grants nothing but names its client. That is the fake's own stand-in for a
// world with no gate; server's exchange with no source installed asks a projection source over no gate, which answers
// temporarily_unavailable. A client acts as itself here, so a token never carries ur_subject_client_id, and the act
// claim has no place in sidecar.Principal. Other grants are not served: ur-cli's run on T3 (TEAM-M1-08). Tokens are
// never kept.

package sidecartest

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
)

const (
	// RFC 8693 §2.1's grant type.
	FakeApiExchangeGrantType = "urn:ietf:params:oauth:grant-type:token-exchange"
	// §7.8's subject token type: a client's token.
	FakeApiExchangeSubjectTokenType = "urn:ur:params:oauth:token-type:client-jwt"
	// RFC 8693 §3's type of what the exchange issues.
	fakeApiExchangeIssuedTokenType = "urn:ietf:params:oauth:token-type:access_token"
	// An evs or gkm capability scope, repo:<id>:<role>.
	fakeApiExchangeRepoScopePrefix = "repo:"
	// route_authz's refusal of a strict_exp bearer off its allowlist, which POST /oauth/token is.
	fakeApiStrictExpRefusedText = "A sidecar token cannot call this route."
)

// The audiences a service token may name, server's serviceAudiences (§7.8; sockets', QD-1029; compute's, CSRV-M12-03;
// feedback's, support's service). The api's is never one.
var fakeApiServiceAudiences = map[string]bool{
	"evs":      true,
	"gkm":      true,
	"dns":      true,
	"certs":    true,
	"mail":     true,
	"sockets":  true,
	"compute":  true,
	"feedback": true,
}

// A scope the exchange will not grant (RFC 6749 §5.2): 400 invalid_scope. A FakeApiScopeSource refuses with an error
// wrapping it a request none of whose scopes the state grants, as server's ErrInvalidScope.
var ErrFakeApiInvalidScope = errors.New("invalid_scope")

// A grant the exchange will not honor (RFC 6749 §5.2): 400 invalid_grant, a subject token that does not verify or a
// client that is not active, and, from a FakeApiScopeSource, a client whose sidecar the state does not admit, not yet
// or no longer, whatever it asks (server's ErrInvalidGrant, which a revocation answers).
var ErrFakeApiInvalidGrant = errors.New("invalid_grant")

// The exchange cannot judge the request now (server/oauth's ErrExchangeUnavailable): 503 temporarily_unavailable,
// which the client asks again past. A FakeApiScopeSource answers it while it holds no verified state of the network.
var ErrFakeApiExchangeUnavailable = errors.New("temporarily_unavailable")

// The exchange's other refusals, each its RFC code.
var (
	errFakeApiInvalidRequest   = errors.New("invalid_request")
	errFakeApiInvalidTarget    = errors.New("invalid_target")
	errFakeApiInvalidDpopProof = errors.New("invalid_dpop_proof")
	errFakeApiRestoreRequired  = errors.New("restore_required")
)

// What the exchange asks its scope source, as server's ExchangeScopeRequest carries it: who asks, for which service,
// and which scopes.
type FakeApiScopeRequest struct {
	NetworkId sidecar.Id
	ClientId  sidecar.Id
	// The §8 subject the client acts as: the client itself here.
	SubjectClientId sidecar.Id
	// The sidecar the client is bound to, nil for none.
	SidecarId *sidecar.Id
	Audience  string
	// As asked, each once, in the order first asked.
	Scopes []string
}

// What a scope source grants.
type FakeApiScopeGrant struct {
	// A subset of the request's: a scope it did not ask for fails the exchange as server's error.
	Scopes []string
	// The log position the scopes came from, the claim proj_v; 0 for none.
	ProjVersion uint64
	// The member the sidecar belongs to, nil for none.
	MemberId *sidecar.Id
}

// Where the exchange's scopes come from: §8's rows in the newest projection, as server's ProjectionExchangeScopeSource
// reads them (TEAM-M2-15). A refusal of the scopes wraps ErrFakeApiInvalidScope, a refusal of the client
// ErrFakeApiInvalidGrant, and a state it cannot judge by yet ErrFakeApiExchangeUnavailable; any other error is the
// exchange's server error.
type FakeApiScopeSource func(ctx context.Context, request *FakeApiScopeRequest) (*FakeApiScopeGrant, error)

// The source until one is installed: it grants no scope at all (the file header).
func fakeApiNoProjectionScopeSource(ctx context.Context, request *FakeApiScopeRequest) (*FakeApiScopeGrant, error) {
	if 0 < len(request.Scopes) {
		return nil, fmt.Errorf("%w: no projection grants scopes yet", ErrFakeApiInvalidScope)
	}
	return &FakeApiScopeGrant{}, nil
}

// One spent jti, in its client's space.
type fakeApiJtiKey struct {
	clientId sidecar.Id
	jti      string
}

// The exchange's state on FakeApi, under its stateLock.
type fakeApiExchangeState struct {
	// each client's newest bound ClientKey, which its proofs must be signed by (§7.4)
	clientKeys map[sidecar.Id]ed25519.PublicKey
	// each spent jti, until it may be forgotten
	spentJtiExpireTimes map[fakeApiJtiKey]time.Time
	// exchanges refused for their proof
	refusedProofCount int
	// sidecar.yml's reseed (§19.10)
	reseed      bool
	scopeSource FakeApiScopeSource
}

func newFakeApiExchangeState() fakeApiExchangeState {
	return fakeApiExchangeState{
		clientKeys:          map[sidecar.Id]ed25519.PublicKey{},
		spentJtiExpireTimes: map[fakeApiJtiKey]time.Time{},
		scopeSource:         fakeApiNoProjectionScopeSource,
	}
}

// Binds clientKey as the client's newest key, as POST /sidecar/bind's identity binding does (§5.15): every proof of
// the client, the exchange's included, must be signed by it, and a client with none bound has no proof that passes.
// A rebind replaces the key. CORE-M1-13's bind route sets the same.
func (self *FakeApi) BindClientKey(clientId sidecar.Id, clientKey ed25519.PublicKey) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.exchange.clientKeys[clientId] = slices.Clone(clientKey)
}

// The client's bound key, nil for none.
func (self *FakeApi) clientKey(clientId sidecar.Id) ed25519.PublicKey {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.exchange.clientKeys[clientId]
}

// Installs source as the exchange's scope source; nil restores the one that grants no scope.
func (self *FakeApi) SetExchangeScopeSource(source FakeApiScopeSource) {
	if source == nil {
		source = fakeApiNoProjectionScopeSource
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.exchange.scopeSource = source
}

// Turns sidecar.yml's reseed on or off (§19.10). While it is on the exchange answers restore_required to every
// request that gets that far, as server's does until re-seed mode's admin tokens are built.
func (self *FakeApi) SetReseed(reseed bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.exchange.reseed = reseed
}

// The issuer's token endpoint, which an exchange's proof names as htu.
func (self *FakeApi) TokenEndpoint() string {
	return self.settings.AuthOrigin + "/oauth/token"
}

// The service origin of audience, which the exchange takes as its resource.
func (self *FakeApi) ServiceOrigin(audience string) string {
	return "https://" + audience + "." + self.settings.ServiceDomain
}

// One exchange request, as its form and DPoP header carry it.
type fakeApiExchangeArgs struct {
	subjectToken     string
	subjectTokenType string
	// every resource the form names; the exchange takes exactly one
	resources []string
	scope     string
	// every DPoP header the request carries; the exchange takes exactly one
	proofs []string
}

// RFC 8693 §2.2.1's answer.
type fakeApiExchangeResult struct {
	AccessToken     string `json:"access_token"`
	IssuedTokenType string `json:"issued_token_type"`
	TokenType       string `json:"token_type"`
	ExpiresIn       int64  `json:"expires_in"`
	Scope           string `json:"scope,omitempty"`
}

// How many exchanges were refused for the ClientKey's proof itself, its time among it.
func (self *FakeApi) ExchangeRefusedProofCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.exchange.refusedProofCount
}

// The route, on the api's mux.
func (self *FakeApi) addExchangeRoutes() {
	self.mux.HandleFunc("POST /oauth/token", self.counted("POST /oauth/token", self.handleToken))
}

// The service audience a resource names (RFC 8707): exactly https://<audience>.<ServiceDomain> for a service
// audience, its path empty or /. The api's origin is refused by name: the exchange never issues the api audience.
func (self *FakeApi) serviceAudienceForResource(resource string) (string, error) {
	parsed, err := url.Parse(resource)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		strings.Contains(resource, "#") || (parsed.Path != "" && parsed.Path != "/") {
		return "", fmt.Errorf("%w: not a service origin", errFakeApiInvalidTarget)
	}
	host := strings.ToLower(parsed.Host)
	apiOrigin, err := url.Parse(self.settings.Origin)
	if err != nil {
		return "", err
	}
	if host == "api."+self.settings.ServiceDomain || host == strings.ToLower(apiOrigin.Host) {
		return "", fmt.Errorf("%w: the api audience is never issued", errFakeApiInvalidTarget)
	}
	audience, ok := strings.CutSuffix(host, "."+self.settings.ServiceDomain)
	if !ok || !fakeApiServiceAudiences[audience] {
		return "", fmt.Errorf("%w: no such service", errFakeApiInvalidTarget)
	}
	return audience, nil
}

// Whether scope is an RFC 6749 §3.3 scope-token: printable ASCII but space, " and \.
func isFakeApiScopeToken(scope string) bool {
	if scope == "" {
		return false
	}
	for i := 0; i < len(scope); i += 1 {
		c := scope[i]
		if c < 0x21 || 0x7e < c || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// How many of scopes are repo: scopes.
func fakeApiRepoScopeCount(scopes []string) int {
	count := 0
	for _, scope := range scopes {
		if strings.HasPrefix(scope, fakeApiExchangeRepoScopePrefix) {
			count += 1
		}
	}
	return count
}

// The scopes a form asks for, each once in the order first asked, and at most maxRepoScopeCount repo: scopes, §7.8's
// 64: a 65th is refused, not dropped.
func fakeApiExchangeScopes(scope string, maxRepoScopeCount int) ([]string, error) {
	scopes := []string{}
	seen := map[string]bool{}
	for _, s := range strings.Fields(scope) {
		if !isFakeApiScopeToken(s) {
			return nil, fmt.Errorf("%w: not a scope", ErrFakeApiInvalidScope)
		}
		if !seen[s] {
			seen[s] = true
			scopes = append(scopes, s)
		}
	}
	if maxRepoScopeCount < fakeApiRepoScopeCount(scopes) {
		return nil, fmt.Errorf("%w: more than %d repo: scopes", ErrFakeApiInvalidScope, maxRepoScopeCount)
	}
	return scopes, nil
}

// Exchanges a client token for a service token, or refuses with an error wrapping one of the exchange's codes; any
// other error is the server's.
func (self *FakeApi) exchangeToken(ctx context.Context, args *fakeApiExchangeArgs) (*fakeApiExchangeResult, error) {
	if args.subjectTokenType != FakeApiExchangeSubjectTokenType || args.subjectToken == "" {
		return nil, fmt.Errorf("%w: a client token is the only subject", errFakeApiInvalidRequest)
	}
	if len(args.resources) != 1 {
		return nil, fmt.Errorf("%w: exactly one resource", errFakeApiInvalidTarget)
	}
	audience, err := self.serviceAudienceForResource(args.resources[0])
	if err != nil {
		return nil, err
	}
	scopes, err := fakeApiExchangeScopes(args.scope, self.settings.ServiceTokenMaxRepoScopeCount)
	if err != nil {
		return nil, err
	}
	reseed, scopeSource := func() (bool, FakeApiScopeSource) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.exchange.reseed, self.exchange.scopeSource
	}()
	if reseed {
		return nil, fmt.Errorf("%w: a restore holds the exchange", errFakeApiRestoreRequired)
	}

	// the subject token as session's verifier reads it, refused past its exp whatever reject_expired says
	now := self.clock.Now()
	client := func() *fakeApiClient {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.bearerClients[args.subjectToken]
	}()
	if client == nil {
		return nil, fmt.Errorf("%w: the subject token does not verify", ErrFakeApiInvalidGrant)
	}
	if !now.Before(client.expireTime) {
		return nil, fmt.Errorf("%w: the subject token is expired", ErrFakeApiInvalidGrant)
	}

	// the ClientKey's proof of this request, before any state is read: its jti is spent whatever follows
	if len(args.proofs) != 1 {
		return nil, fmt.Errorf("%w: not exactly one proof", errFakeApiInvalidDpopProof)
	}
	clientKey := self.clientKey(client.clientId)
	if clientKey == nil {
		return nil, fmt.Errorf("%w: the client has no bound key", errFakeApiInvalidDpopProof)
	}
	err = self.verifyDpop(&fakeApiDpopRequest{
		proof:    args.proofs[0],
		method:   http.MethodPost,
		uri:      self.TokenEndpoint(),
		token:    args.subjectToken,
		key:      clientKey,
		replayId: client.clientId,
	})
	if err != nil {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.exchange.refusedProofCount += 1
		}()
		return nil, fmt.Errorf("%w: %w", errFakeApiInvalidDpopProof, err)
	}

	if self.clientOfToken(args.subjectToken) == nil {
		return nil, fmt.Errorf("%w: the client is not active", ErrFakeApiInvalidGrant)
	}
	var sidecarId *sidecar.Id
	if client.sidecarId != (sidecar.Id{}) {
		boundSidecarId := client.sidecarId
		sidecarId = &boundSidecarId
	}
	if self.LocalStore(client.networkId) {
		// §7.8's Community rule (D-ACL-26, D-TEAM-38): no admission check and no projection, proj_v 0; no evs or gkm
		// audience outside a downgrade's grace, which this api does not hold, the local store authorizing its callers by
		// socket identity; and no scope, since no rows grant one
		return self.exchangeLocalStore(client, audience, scopes, sidecarId, now)
	}
	grant, err := scopeSource(ctx, &FakeApiScopeRequest{
		NetworkId:       client.networkId,
		ClientId:        client.clientId,
		SubjectClientId: client.clientId,
		SidecarId:       sidecarId,
		Audience:        audience,
		Scopes:          slices.Clone(scopes),
	})
	if err != nil {
		return nil, err
	}
	if grant == nil {
		return nil, errors.New("the scope source granted nothing and refused nothing")
	}
	asked := map[string]bool{}
	for _, scope := range scopes {
		asked[scope] = true
	}
	for _, granted := range grant.Scopes {
		if !asked[granted] {
			return nil, errors.New("the scope source granted a scope the request did not ask for")
		}
	}
	if self.settings.ServiceTokenMaxRepoScopeCount < fakeApiRepoScopeCount(grant.Scopes) {
		return nil, fmt.Errorf("the scope source granted more than %d repo: scopes", self.settings.ServiceTokenMaxRepoScopeCount)
	}

	principal := &sidecar.Principal{
		NetworkId:   connect.Id(client.networkId),
		ClientId:    connect.Id(client.clientId),
		Audience:    audience,
		Scopes:      slices.Clone(grant.Scopes),
		ProjVersion: grant.ProjVersion,
		IssuedAt:    now,
		ExpiresAt:   now.Add(self.settings.ServiceTokenTimeout),
	}
	if sidecarId != nil {
		claimId := connect.Id(*sidecarId)
		principal.SidecarId = &claimId
	}
	if grant.MemberId != nil {
		claimId := connect.Id(*grant.MemberId)
		principal.MemberId = &claimId
	}
	if err := principal.Validate(); err != nil {
		return nil, fmt.Errorf("service token: %w", err)
	}
	return &fakeApiExchangeResult{
		AccessToken:     self.authenticator.Issue(principal),
		IssuedTokenType: fakeApiExchangeIssuedTokenType,
		TokenType:       "Bearer",
		ExpiresIn:       int64(self.settings.ServiceTokenTimeout / time.Second),
		Scope:           strings.Join(grant.Scopes, " "),
	}, nil
}

// The audiences §7.8's Community row issues with no admission, and compute's, issued as sockets' is (D-CACL-9):
// server's exchangeCommunityAudiences.
var fakeApiCommunityAudiences = map[string]bool{
	"sockets": true,
	"dns":     true,
	"certs":   true,
	"mail":    true,
	"compute": true,
}

// The exchange for a client of a network whose log is in a local store (SetLocalStore), its proof already checked, in
// server's exchangeCommunityGrant's order: an audience outside the Community row, evs's or gkm's, is refused
// invalid_target; any scope invalid_scope, since no rows grant one; a forwarding client invalid_scope, its exchange
// being the config's r at evs and gkm alone; and a client bound to no sidecar invalid_grant, being no sidecar client.
// Any other gets a token naming its sidecar, with no scope, no member and proj_v 0; support's has both (the file header).
func (self *FakeApi) exchangeLocalStore(client *fakeApiClient, audience string, scopes []string, sidecarId *sidecar.Id, now time.Time) (*fakeApiExchangeResult, error) {
	grant := &sidecar.AclFeedbackGrant{}
	if audience == "feedback" {
		var err error
		if grant, err = self.exchangeLocalStoreFeedback(client, scopes, sidecarId); err != nil {
			return nil, err
		}
		scopes = nil
	} else if !fakeApiCommunityAudiences[audience] {
		return nil, fmt.Errorf("%w: a local store's network takes no %s audience", errFakeApiInvalidTarget, audience)
	}
	if 0 < len(scopes) {
		return nil, fmt.Errorf("%w: a local store's network's tokens carry no scope", ErrFakeApiInvalidScope)
	}
	if client.forwardOnly {
		return nil, fmt.Errorf("%w: a forwarding client exchanges for the config's r at evs and gkm alone", ErrFakeApiInvalidScope)
	}
	if sidecarId == nil {
		return nil, fmt.Errorf("%w: a client bound to no sidecar is no sidecar client", ErrFakeApiInvalidGrant)
	}
	claimId := connect.Id(*sidecarId)
	principal := &sidecar.Principal{
		NetworkId: connect.Id(client.networkId),
		ClientId:  connect.Id(client.clientId),
		SidecarId: &claimId,
		Audience:  audience,
		Scopes:    slices.Clone(grant.Scopes),
		IssuedAt:  now,
		ExpiresAt: now.Add(self.settings.ServiceTokenTimeout),
	}
	if grant.MemberId != (sidecar.Id{}) {
		memberId := connect.Id(grant.MemberId)
		principal.MemberId = &memberId
	}
	if err := principal.Validate(); err != nil {
		return nil, fmt.Errorf("service token: %w", err)
	}
	return &fakeApiExchangeResult{
		AccessToken:     self.authenticator.Issue(principal),
		IssuedTokenType: fakeApiExchangeIssuedTokenType,
		TokenType:       "Bearer",
		ExpiresIn:       int64(self.settings.ServiceTokenTimeout / time.Second),
		Scope:           strings.Join(grant.Scopes, " "),
	}, nil
}

// Support's grant on a network that keeps its own storage, as server's exchangeCommunityFeedback makes it from its
// record of the client: every scope for a member's device in its member's thread, send and its own items for a tagged
// client in its sponsor's, and nothing for a forwarding client, an ephemeral device or a client bound to no sidecar. The
// member of either is the network's owner, unless the client names another.
func (self *FakeApi) exchangeLocalStoreFeedback(client *fakeApiClient, scopes []string, sidecarId *sidecar.Id) (*sidecar.AclFeedbackGrant, error) {
	if client.forwardOnly || sidecarId == nil || (client.ephemeral && !client.tagged) {
		return nil, fmt.Errorf("%w: no client that writes to support", ErrFakeApiInvalidGrant)
	}
	memberId := client.memberId
	if memberId == (sidecar.Id{}) {
		memberId = client.userId
	}
	if memberId == (sidecar.Id{}) {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			memberId = self.core.ownerUserIds[client.networkId]
		}()
	}
	if memberId == (sidecar.Id{}) {
		return nil, fmt.Errorf("%w: no member", ErrFakeApiInvalidGrant)
	}
	sender := sidecar.AclFeedbackSenderDevice
	if client.tagged {
		sender = sidecar.AclFeedbackSenderTagged
	}
	grant := sidecar.AclFeedbackSenderGrant(sender, memberId, scopes)
	if len(grant.Scopes) == 0 {
		return nil, fmt.Errorf("%w: none of support's scopes", ErrFakeApiInvalidScope)
	}
	return grant, nil
}

// Writes RFC 6749 §5.2's error envelope, never cached, as server's oauth handlers do.
func fakeApiOauthError(writer http.ResponseWriter, status int, code string, description string) {
	writer.Header().Set("Cache-Control", "no-store")
	fakeApiWriteJson(writer, status, map[string]any{"error": code, "error_description": description})
}

// Maps an exchange error to its code, with server's fixed descriptions: the detail never reaches the answer.
func fakeApiExchangeFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errFakeApiInvalidRequest):
		fakeApiOauthError(writer, http.StatusBadRequest, "invalid_request", "The request is malformed.")
	case errors.Is(err, errFakeApiInvalidTarget):
		fakeApiOauthError(writer, http.StatusBadRequest, "invalid_target", "The resource is not a service this server issues tokens for.")
	case errors.Is(err, ErrFakeApiInvalidScope):
		fakeApiOauthError(writer, http.StatusBadRequest, "invalid_scope", "The scope is not granted.")
	case errors.Is(err, errFakeApiInvalidDpopProof):
		fakeApiOauthError(writer, http.StatusBadRequest, "invalid_dpop_proof", "The DPoP proof is invalid.")
	case errors.Is(err, ErrFakeApiInvalidGrant):
		fakeApiOauthError(writer, http.StatusBadRequest, "invalid_grant", "The grant is invalid or expired.")
	case errors.Is(err, errFakeApiRestoreRequired):
		fakeApiOauthError(writer, http.StatusBadRequest, "restore_required", "The network is being restored. Try again later.")
	case errors.Is(err, ErrFakeApiExchangeUnavailable):
		fakeApiOauthError(writer, http.StatusServiceUnavailable, "temporarily_unavailable", "Please try again.")
	default:
		fakeApiOauthError(writer, http.StatusInternalServerError, "server_error", "Please try again.")
	}
}

// POST /oauth/token: the exchange alone. The route is Public, and a sidecar's bearer is refused there on every grant,
// as route_authz's strict_exp gate refuses it off its allowlist: the client token rides in the form as the subject
// token, never as a bearer.
func (self *FakeApi) handleToken(writer http.ResponseWriter, request *http.Request) {
	if bearer, found := strings.CutPrefix(request.Header.Get("Authorization"), "Bearer "); found && self.clientOfToken(bearer) != nil {
		fakeApiWriteJson(writer, http.StatusForbidden, map[string]any{"error": fakeApiStrictExpRefusedText})
		return
	}
	request.Body = http.MaxBytesReader(writer, request.Body, self.settings.MaxRequestByteCount)
	if err := request.ParseForm(); err != nil {
		fakeApiOauthError(writer, http.StatusBadRequest, "invalid_request", "The form could not be parsed.")
		return
	}
	if request.PostFormValue("grant_type") != FakeApiExchangeGrantType {
		fakeApiOauthError(writer, http.StatusBadRequest, "unsupported_grant_type", "Supported: "+FakeApiExchangeGrantType+".")
		return
	}
	result, err := self.exchangeToken(request.Context(), &fakeApiExchangeArgs{
		subjectToken:     request.PostFormValue("subject_token"),
		subjectTokenType: request.PostFormValue("subject_token_type"),
		resources:        request.PostForm["resource"],
		scope:            request.PostFormValue("scope"),
		proofs:           request.Header.Values("DPoP"),
	})
	if err != nil {
		fakeApiExchangeFailure(writer, err)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	fakeApiWriteJson(writer, http.StatusOK, result)
}

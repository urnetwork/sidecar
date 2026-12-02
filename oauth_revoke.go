//go:build !ios_extension && !sidecar_http

// A connection's tokens ended at their provider (DESIGN-COMPUTE §25.7's Disconnect, A lost device and A member who leaves
// rows, §25.4's revocation; R-CONN-10, R-CONN-12, D-CONN-8, D-CONN-13, I-7; RFC 7009; CONN-M13-09), as Disconnect and
// Replace (oauth_disconnect.go) and a member's leaving (oauth_leave.go) end them, each token from this device's own copy:
//
//	own copy   a token entry of a platform this device is of, opened from the copy sealed to this device by a ReaderKey it
//	           keeps, whatever consent says now, since a device that was removed opens its own copy still; held opened for
//	           the one request, in the secret matcher's custody, and cleared. No device opens another's, so a token of
//	           another platform's devices, or one not sealed to this device yet, is elsewhere: a device that holds it ends it
//	rfc7009    POST token, token_type_hint=refresh_token and the client's id, with a person's own client's secret or the
//	           definition's where either has one, to the definition's revocation endpoint, else the one the record kept at
//	           connect or the issuer's discovery gives, on the definition's hosts alone, through the connection's own route
//	           and exit. A 200, which RFC 7009 section 2.2 answers for an unknown token too, or any other 2xx, is ended, and
//	           so is Google's 400 invalid_token, which it answers for a token it no longer knows (§25.3). Anything else is failed, its OAuth code
//	           kept and its description never read. Nothing is tried twice here: the caller's person, or the leaving's next
//	           try, asks again, since ending an ended token changes nothing
//	android    AuthorizationClient's revokeAccess() through the host (ConnectAccessRevoker), which ends every scope the
//	           account granted URnetwork's Android client; a phone keeps no Google token, so there is none to send
//	none       nothing is sent: the pages where the person removes the app, the token valid at the provider until it is
//	           removed there or lapses (Microsoft, whose rotation leaves old tokens valid)
//
// A token reaches no error, log line or event here; testHookSecret sees each opened. Safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// RFC 7009's token type hint, and the error Google answers for a token it no longer knows (§25.3): identifiers.
const (
	connectTokenTypeHintRefresh = "refresh_token"
	connectErrorInvalidToken    = "invalid_token"
)

// What AuthorizationClient's revokeAccess() is asked on an Android phone (§25.7's Disconnect).
type ConnectRevokeAccessRequest struct {
	Service  string
	ClientId string
	// The account whose grant ends, the record's.
	Account string
	// The scopes the connection's features ask for, which the account granted.
	Scopes []string
}

// Google's revokeAccess() behind the host (CONN-M13-10's SidecarConnectHost), which an installed ConnectAuthorizer may
// implement beside Authorize: every scope the account granted the Android client ended. A grant that does not stand is
// no error. Implementations are safe for concurrent use.
type ConnectAccessRevoker interface {
	RevokeAccess(ctx context.Context, request *ConnectRevokeAccessRequest) error
}

// The installed host's revoker, nil for none.
func (self *Connector) accessRevoker() ConnectAccessRevoker {
	revoker, ok := self.authorizer().(ConnectAccessRevoker)
	if !ok {
		return nil
	}
	return revoker
}

// What became of one of a connection's tokens: identifiers.
type ConnectionRevokeOutcome string

const (
	// Ended at the provider, or no longer known there.
	ConnectionRevokeEnded ConnectionRevokeOutcome = "ended"
	// The provider ends no single token: the person removes the app on its page, and the token is valid there until then
	// or until it lapses.
	ConnectionRevokePage ConnectionRevokeOutcome = "page"
	// Sealed to devices of another platform, or not to this one yet, or a phone that holds no such account: a device that
	// holds it ends it.
	ConnectionRevokeElsewhere ConnectionRevokeOutcome = "elsewhere"
	// Not ended: the provider did not answer, or refused.
	ConnectionRevokeFailed ConnectionRevokeOutcome = "failed"
)

// One of a connection's tokens and what became of it at its provider; never the token.
type ConnectionTokenRevocation struct {
	// The platform whose devices use it: desktop, ios or any; android for the grant AuthorizationClient holds.
	Platform DeviceSealPlatform      `json:"platform"`
	Outcome  ConnectionRevokeOutcome `json:"outcome"`
	// failed: the provider's OAuth error or a refusal's code; never a description.
	Code string `json:"code,omitempty"`

	err error
}

// Why a failed one failed; nil for any other.
func (self *ConnectionTokenRevocation) Err() error {
	return self.err
}

// Sets what became of it from a try's error: nil ended, an entry this device cannot open elsewhere, else failed with its
// code.
func (self *ConnectionTokenRevocation) settle(err error) {
	var refusal *connectTokenRefusal
	switch {
	case err == nil:
		self.Outcome, self.Code, self.err = ConnectionRevokeEnded, "", nil
		return
	case errors.Is(err, ErrDeviceSealNoEntry), errors.Is(err, ErrDeviceSealPlatform), errors.Is(err, ErrConnectAccountMissing):
		self.Outcome, self.Code, self.err = ConnectionRevokeElsewhere, "", nil
		return
	case errors.As(err, &refusal):
		self.Code = refusal.code
		if !connectRefusalCodePattern.MatchString(self.Code) {
			self.Code = connectRefusalUnshownCode
		}
	default:
		self.Code = string(ServiceErrorCodeOf(err))
		if self.Code == "" {
			self.Code = string(ServiceCodeUnreachable)
		}
	}
	self.Outcome, self.err = ConnectionRevokeFailed, err
}

// Whether any of revocations failed.
func connectionRevokeFailed(revocations []*ConnectionTokenRevocation) bool {
	for _, revocation := range revocations {
		if revocation.Outcome == ConnectionRevokeFailed {
			return true
		}
	}
	return false
}

// The entry of connection a device of platform uses, opened from the copy sealed to sidecarId, this device, with a
// person's own client's secret where the record holds one (see the file header's own copy row): ErrDeviceSealNoEntry where
// no copy of either opens here. The caller clears it.
func (self *ConnectionStore) openOwn(repoId Id, connection *Connection, sidecarId Id, platform DeviceSealPlatform) (*ConnectionOpened, error) {
	opened := &ConnectionOpened{RepoId: repoId, Connection: connection, Entry: connection.TokenFor(platform)}
	if opened.Entry == nil {
		return nil, ErrDeviceSealNoEntry
	}
	open := func(secret *DeviceSealedSecret) ([]byte, error) {
		if secret == nil {
			return nil, nil
		}
		sealed := secret.Entry(sidecarId)
		if sealed == nil {
			return nil, ErrDeviceSealNoEntry
		}
		value, err := self.sealer.openEntry(repoId, secret.Purpose, sealed)
		if err != nil {
			return nil, err
		}
		testHookSecret(connectionCredentialSecretKind, value)
		return value, nil
	}
	var err error
	if opened.refreshToken, err = open(opened.Entry.RefreshToken); err != nil {
		return nil, err
	}
	if opened.clientSecret, err = open(connection.ClientSecret); err != nil {
		clear(opened.refreshToken)
		return nil, err
	}
	opened.store = self
	func() {
		self.openedLock.Lock()
		defer self.openedLock.Unlock()
		self.opened[opened] = true
	}()
	return opened, nil
}

// What ending a connection's tokens takes.
type connectionRevokeArgs struct {
	RepoId     Id
	Connection *Connection
	// This device, whose copies are opened, and its platform.
	SidecarId Id
	Platform  DeviceSealPlatform
	// The network's route; nil reads the connect key as it stands.
	Policy *ComputeRoutePolicy
	// The record's own choice of route and its exit; nil takes the record's.
	Route *ServiceRoute
	// The record's conditional write of a replaced exit; nil follows the next exit for this request alone, where the record
	// cannot be written.
	KeepExit func(ctx context.Context, previous *ServiceExit, next *ServiceExit) (*ServiceExit, error)
	// AuthorizationClient's grant on this phone ends too.
	Android bool
}

// A session on the route args give, for the definition's endpoint hosts.
func (self *ConnectionClient) revokeSession(args *connectionRevokeArgs, definition *ServiceDefinition) (*ServiceEgressSession, error) {
	policy := args.Policy
	if policy == nil {
		connect, err := self.connector.connectPolicy()
		if err != nil {
			return nil, err
		}
		policy = &connect.ComputeRoutePolicy
	}
	route := args.Route
	if route == nil {
		route = &ServiceRoute{Egress: args.Connection.Egress, Exit: args.Connection.Exit}
	}
	keepExit := args.KeepExit
	if keepExit == nil {
		keepExit = func(ctx context.Context, previous *ServiceExit, next *ServiceExit) (*ServiceExit, error) {
			return next, nil
		}
	}
	egress, err := self.connector.egress()
	if err != nil {
		return nil, err
	}
	return egress.Session(&ServiceEgressSessionArgs{
		Policy:   policy,
		Route:    route,
		Hosts:    definition.EgressHosts(definition.Hosts),
		KeepExit: keepExit,
	})
}

// Ends what this device can of a connection's tokens at their provider, by its definition as it reads now (see the file
// header): one answer a token entry, and one for the phone's grant where args ask for it. The error is the definition's
// that cannot be read, where nothing was sent.
func (self *ConnectionClient) revokeOwn(ctx context.Context, store *ConnectionStore, args *connectionRevokeArgs) ([]*ConnectionTokenRevocation, error) {
	definition, err := store.Definition(args.Connection)
	if err != nil {
		return nil, err
	}
	revocations := []*ConnectionTokenRevocation{}
	for _, entry := range args.Connection.Tokens {
		revocation := &ConnectionTokenRevocation{Platform: entry.Platform}
		revocations = append(revocations, revocation)
		switch {
		case definition.Revocation.Kind == ServiceRevocationNone:
			revocation.Outcome = ConnectionRevokePage
		case !entry.Platform.Serves(args.Platform):
			revocation.Outcome = ConnectionRevokeElsewhere
		default:
			revocation.settle(self.revokeEntry(ctx, store, args, definition))
		}
	}
	if args.Android && args.Platform == DeviceSealPlatformAndroid {
		if client := definition.Client(ServicePlatformAndroid); client != nil && client.Revocation == ServiceRevocationAndroidRevokeAccess {
			revocation := &ConnectionTokenRevocation{Platform: DeviceSealPlatformAndroid}
			revocations = append(revocations, revocation)
			revocation.settle(self.revokeAndroid(ctx, args.Connection, definition, client))
		}
	}
	return revocations, nil
}

// Ends AuthorizationClient's grant for connection's account on this phone.
func (self *ConnectionClient) revokeAndroid(ctx context.Context, connection *Connection, definition *ServiceDefinition, client *ServiceDefinitionClient) error {
	revoker := self.connector.accessRevoker()
	if revoker == nil {
		return fmt.Errorf("%w: %s", connectionOnDeviceRefusal(), connectAuthorizerUnsetMessage)
	}
	scopes, err := definition.Scopes(definition.Narrow(connection.ApiHosts, connection.FeatureNames()).Features)
	if err != nil {
		return err
	}
	request := &ConnectRevokeAccessRequest{Service: definition.Id, ClientId: client.ClientId, Scopes: scopes}
	if connection.Account != nil {
		request.Account = connection.Account.Name
	}
	return revoker.RevokeAccess(ctx, request)
}

// Ends the token entry a device of this platform uses at the definition's revocation endpoint: nil once ended.
func (self *ConnectionClient) revokeEntry(ctx context.Context, store *ConnectionStore, args *connectionRevokeArgs, definition *ServiceDefinition) error {
	opened, err := store.openOwn(args.RepoId, args.Connection, args.SidecarId, args.Platform)
	if err != nil {
		return err
	}
	defer opened.Clear()
	session, err := self.revokeSession(args, definition)
	if err != nil {
		return err
	}
	defer session.Close()
	endpoint := definition.Revocation.Endpoint
	if endpoint == "" {
		endpoints, err := self.endpoints(ctx, session, &ConnectionEntry{RepoId: args.RepoId, Connection: args.Connection}, definition)
		if err != nil {
			return err
		}
		endpoint = endpoints.Revocation
	}
	if endpoint == "" {
		return serviceRefusal(ServiceCodeRefused, nil, "the issuer names no revocation endpoint")
	}
	form := url.Values{}
	form.Set("token", string(opened.RefreshToken()))
	form.Set("token_type_hint", connectTokenTypeHintRefresh)
	form.Set("client_id", opened.Entry.ClientId)
	if secret := opened.ClientSecret(); 0 < len(secret) {
		form.Set("client_secret", string(secret))
	} else if client := connectionClientById(definition, opened.Entry.ClientId); client != nil && client.ClientSecret != "" {
		form.Set("client_secret", client.ClientSecret)
	}
	return connectRevokePost(ctx, session, endpoint, form, self.settings, self.clock)
}

// POSTs form to endpoint through session (RFC 7009 section 2.1): nil where the provider ended the token or no longer knows
// it, a 2xx or invalid_token; a *connectTokenRefusal where it refused; else errConnectTokenLost, the token standing for all
// the answer says.
func connectRevokePost(ctx context.Context, session *ServiceEgressSession, endpoint string, form url.Values, settings *OauthSettings, clock Clock) error {
	requestCtx, timedOut, end := connectRequestContext(ctx, settings, clock)
	defer end()
	request, err := http.NewRequestWithContext(requestCtx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return serviceRefusal(ServiceCodeRefused, nil, "a revocation endpoint that is no URL")
	}
	request.Header.Set("Content-Type", connectFormContentType)
	request.Header.Set("Accept", connectJsonContentType)
	request.Header.Set("User-Agent", connectUserAgent())
	response, err := session.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if timedOut() {
			return connectTokenLost(err, "no answer within %s", settings.TokenRequestTimeout)
		}
		return connectTokenLost(err, "the request did not complete")
	}
	defer response.Body.Close()
	if http.StatusOK <= response.StatusCode && response.StatusCode < http.StatusMultipleChoices {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, int64(settings.TokenResponseMaxByteCount)))
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return connectTokenLost(err, "the answer did not arrive whole")
	}
	read := &struct {
		Error string `json:"error"`
	}{}
	if response.StatusCode < http.StatusBadRequest || http.StatusInternalServerError <= response.StatusCode ||
		json.Unmarshal(body, read) != nil || read.Error == "" {
		return connectTokenLost(errors.New("no OAuth error"), "the revocation endpoint answered %d", response.StatusCode)
	}
	if read.Error == connectErrorInvalidToken {
		return nil
	}
	return &connectTokenRefusal{status: response.StatusCode, code: read.Error}
}

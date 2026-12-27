//go:build !ios_extension && !sidecar_http

// A connection's requests to its provider's token and userinfo endpoints (DESIGN-COMPUTE §25.5's exchange and ID token
// rows, §25.7's refresh, §25.8; RFC 6749 sections 4.1.3, 5 and 6, RFC 7636; CONN-M13-05, -06), each through the
// connection's egress session, from the exit the connection keeps, never from the person's browser:
//
//	exchange   grant_type authorization_code with the code, the PKCE verifier and the redirect the request named;
//	           no client secret but a definition's own client's or a person's own client's (§25.4)
//	refresh    grant_type refresh_token with the token the device opened for it
//	userinfo   a GET with the access token as a bearer, for Android's Google path, which has no ID token, and an
//	           issuer that sends none
//
// Every request names the product and the build in its User-Agent (ur-connect/<version>), asks for JSON, carries no
// cookie, follows no redirect and is bounded by TokenRequestTimeout on the device's clock, its answer by
// TokenResponseMaxByteCount. What comes back is one of three:
//
//	answered   a 200 whose JSON holds an access token: the tokens, the scopes granted (the request's where the
//	           answer names none, RFC 6749 section 5.1), the lifetime and the ID token where one came
//	refused    a 4xx whose JSON names an OAuth error (*connectTokenRefusal): the provider did not apply the request, so
//	           a strict definition's token was not spent. Its code and Entra's AADSTS code are kept; its description is
//	           never read past Entra's code
//	lost       anything else (errConnectTokenLost): no answer within the bound, a broken connection, a 5xx, a redirect,
//	           an answer past its bound or one that does not read, any of which the provider may have applied first,
//	           so a strict definition's refresh treats its token as spent (§25.7). Where the request got no connection to
//	           leave by, an outage of the provider's, the exit's or this device's, it is errConnectTokenUnsent too:
//	           nothing of it left the device, and its token is as good as before
//
// A token, a code or a verifier reaches no error, log line or event here; testHookSecret sees each value received.
// Safe for concurrent use: nothing here keeps state.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

// The grant types, the token type and the form's names (RFC 6749): identifiers.
const (
	connectGrantAuthorizationCode = "authorization_code"
	connectGrantRefreshToken      = "refresh_token"
	connectTokenTypeBearer        = "bearer"
	connectFormContentType        = "application/x-www-form-urlencoded"
	connectJsonContentType        = "application/json"
	connectBearerPrefix           = "Bearer "
	// The kinds testHookSecret names a sign-in's values by.
	connectCodeSecretKind         = "connect_code"
	connectVerifierSecretKind     = "connect_pkce_verifier"
	connectAccessTokenSecretKind  = "connect_access_token"
	connectRefreshTokenSecretKind = "connect_refresh_token"
)

// An answer that may have been applied and did not arrive (see the file header).
var errConnectTokenLost = errors.New("connect: the provider's answer was lost")

// A request that never left this device (see the file header), which errConnectTokenLost wraps too.
var errConnectTokenUnsent = errors.New("the request did not leave this device")

// What a token request leaves by: a connection's egress session (ServiceEgressSession), or a plan's client over the
// exit its person chose (plan_renew.go), each following no redirect.
type connectHttpDoer interface {
	Do(request *http.Request) (*http.Response, error)
}

// A token endpoint's answer, as read: its values copies the caller clears.
type connectTokenAnswer struct {
	accessToken  []byte
	refreshToken []byte
	// The lifetime the answer names; 0 where it names none.
	expiresIn time.Duration
	// The scopes granted, the request's where the answer names none.
	scopes  []string
	idToken string
}

// Zeroes the answer's tokens.
func (self *connectTokenAnswer) clear() {
	if self == nil {
		return
	}
	clear(self.accessToken)
	clear(self.refreshToken)
	self.accessToken, self.refreshToken, self.idToken = nil, nil, ""
}

// The provider refused the request without applying it: its OAuth error, Entra's code, and the status.
type connectTokenRefusal struct {
	status    int
	code      string
	entraCode int
}

// The status and the code, never a description.
func (self *connectTokenRefusal) Error() string {
	text := fmt.Sprintf("connect: the provider refused the request (%d %s", self.status, self.code)
	if 0 < self.entraCode {
		text += fmt.Sprintf(", AADSTS%d", self.entraCode)
	}
	return text + ")"
}

// A lost answer wrapping its cause, nil for none, which names no value.
func connectTokenLost(cause error, format string, args ...any) error {
	if cause == nil {
		return fmt.Errorf("%w: %s", errConnectTokenLost, fmt.Sprintf(format, args...))
	}
	return fmt.Errorf("%w: %s: %w", errConnectTokenLost, fmt.Sprintf(format, args...), cause)
}

// The User-Agent every request names: ur-connect, and the build where it has a version.
func connectUserAgent() string {
	if Version == "" {
		return ServiceUserAgentProduct
	}
	return ServiceUserAgentProduct + "/" + Version
}

// A context ended by TokenRequestTimeout on clock, and whether that bound ended it.
func connectRequestContext(ctx context.Context, settings *OauthSettings, clock Clock) (context.Context, func() bool, func()) {
	requestCtx, cancel := context.WithCancel(ctx)
	fired := make(chan struct{})
	stop := clock.AfterFunc(settings.TokenRequestTimeout, func() {
		close(fired)
		cancel()
	})
	timedOut := func() bool {
		select {
		case <-fired:
			return true
		default:
			return false
		}
	}
	return requestCtx, timedOut, func() {
		stop()
		cancel()
	}
}

// The JSON members of a token endpoint's answer this build reads.
type connectTokenJson struct {
	AccessToken  string  `json:"access_token"`
	TokenType    string  `json:"token_type"`
	ExpiresIn    *int64  `json:"expires_in"`
	RefreshToken string  `json:"refresh_token"`
	Scope        *string `json:"scope"`
	IdToken      string  `json:"id_token"`
	// An error's members (RFC 6749 section 5.2, Entra's error_codes).
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
	ErrorCodes       []int  `json:"error_codes"`
}

// POSTs form to endpoint through session and reads the answer (see the file header); asked are the scopes the request
// asked for, which stand where the answer names none.
func connectTokenPost(ctx context.Context, session connectHttpDoer, endpoint string, form url.Values, asked []string, settings *OauthSettings, clock Clock) (*connectTokenAnswer, error) {
	requestCtx, timedOut, end := connectRequestContext(ctx, settings, clock)
	defer end()
	// a request writes nothing before it has a connection: one that asked for a connection and got none never left
	var sought, left atomic.Bool
	requestCtx = httptrace.WithClientTrace(requestCtx, &httptrace.ClientTrace{
		GetConn: func(hostPort string) { sought.Store(true) },
		GotConn: func(info httptrace.GotConnInfo) { left.Store(true) },
	})
	request, err := http.NewRequestWithContext(requestCtx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, serviceRefusal(ServiceCodeRefused, nil, "a token endpoint that is no URL")
	}
	request.Header.Set("Content-Type", connectFormContentType)
	request.Header.Set("Accept", connectJsonContentType)
	request.Header.Set("User-Agent", connectUserAgent())
	response, err := session.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if code := ServiceErrorCodeOf(err); !left.Load() && (sought.Load() || code == ServiceCodeHostRefused || code == ServiceCodeRefused) {
			// no connection, or the egress refused the request itself, before it dialed
			return nil, connectTokenLost(fmt.Errorf("%w: %w", errConnectTokenUnsent, err), "the provider was not reached")
		}
		if timedOut() {
			return nil, connectTokenLost(err, "no answer within %s", settings.TokenRequestTimeout)
		}
		return nil, connectTokenLost(err, "the request did not complete")
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, int64(settings.TokenResponseMaxByteCount)+1))
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, connectTokenLost(err, "the answer did not arrive whole")
	}
	if settings.TokenResponseMaxByteCount < len(body) {
		return nil, connectTokenLost(nil, "an answer past %d bytes", settings.TokenResponseMaxByteCount)
	}
	read := &connectTokenJson{}
	readErr := json.Unmarshal(body, read)
	clear(body)
	switch {
	case response.StatusCode == http.StatusOK:
	case http.StatusBadRequest <= response.StatusCode && response.StatusCode < http.StatusInternalServerError &&
		readErr == nil && read.Error != "":
		return nil, &connectTokenRefusal{
			status:    response.StatusCode,
			code:      read.Error,
			entraCode: connectEntraCode(read.ErrorDescription, read.ErrorCodes),
		}
	default:
		return nil, connectTokenLost(nil, "the token endpoint answered %d", response.StatusCode)
	}
	if readErr != nil || read.AccessToken == "" {
		return nil, connectTokenLost(nil, "an answer that holds no access token")
	}
	if read.TokenType != "" && !strings.EqualFold(read.TokenType, connectTokenTypeBearer) {
		return nil, connectTokenLost(nil, "an answer whose token is not a bearer token")
	}
	answer := &connectTokenAnswer{
		accessToken: []byte(read.AccessToken),
		idToken:     read.IdToken,
		scopes:      append([]string{}, asked...),
	}
	testHookSecret(connectAccessTokenSecretKind, answer.accessToken)
	if read.RefreshToken != "" {
		answer.refreshToken = []byte(read.RefreshToken)
		testHookSecret(connectRefreshTokenSecretKind, answer.refreshToken)
	}
	if read.ExpiresIn != nil && 0 < *read.ExpiresIn {
		answer.expiresIn = time.Duration(*read.ExpiresIn) * time.Second
	}
	if read.Scope != nil {
		answer.scopes = strings.Fields(*read.Scope)
	}
	return answer, nil
}

// The claims a userinfo endpoint names, the two this build reads.
type connectUserinfo struct {
	Sub   string `json:"sub"`
	Email string `json:"email"`
}

// The account an access token names at endpoint, through session (OIDC Core section 5.3): its sub, and its email where
// the scopes allow it. A refusal, a redirect or an answer that does not read is unreachable; the token reaches nothing
// but the request's Authorization header.
func connectUserinfoGet(ctx context.Context, session *ServiceEgressSession, endpoint string, accessToken []byte, settings *OauthSettings, clock Clock) (*connectUserinfo, error) {
	if endpoint == "" {
		return nil, serviceRefusal(ServiceCodeRefused, nil, "the issuer has no userinfo endpoint to name the account")
	}
	requestCtx, _, end := connectRequestContext(ctx, settings, clock)
	defer end()
	request, err := http.NewRequestWithContext(requestCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, serviceRefusal(ServiceCodeRefused, nil, "a userinfo endpoint that is no URL")
	}
	request.Header.Set("Authorization", connectBearerPrefix+string(accessToken))
	request.Header.Set("Accept", connectJsonContentType)
	request.Header.Set("User-Agent", connectUserAgent())
	response, err := session.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, serviceRefusal(ServiceCodeUnreachable, nil, "userinfo did not answer")
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusUnauthorized {
		return nil, serviceRefusal(ServiceCodeConnectionRejected, nil, "userinfo refused the access token")
	}
	if response.StatusCode != http.StatusOK {
		return nil, serviceRefusal(ServiceCodeUnreachable, nil, "userinfo answered %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, int64(settings.TokenResponseMaxByteCount)+1))
	if err != nil || settings.TokenResponseMaxByteCount < len(body) {
		return nil, serviceRefusal(ServiceCodeUnreachable, nil, "userinfo's answer did not arrive whole within %d bytes", settings.TokenResponseMaxByteCount)
	}
	userinfo := &connectUserinfo{}
	if err := json.Unmarshal(body, userinfo); err != nil || userinfo.Sub == "" ||
		!connectionTextValid(userinfo.Sub, settings.DefinitionStringMaxByteCount) ||
		!connectionTextValid(userinfo.Email, settings.DefinitionStringMaxByteCount) {
		return nil, serviceRefusal(ServiceCodeUnreachable, nil, "userinfo named no account this build reads")
	}
	return userinfo, nil
}

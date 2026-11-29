// FakeOauthIssuer's google mode (DESIGN-COMPUTE §25.3, §25.4's google column, §25.5's Android row, §25.7): Google's
// OAuth 2.0 and OpenID Connect for installed applications, on .example hosts that stand for Google's own:
//
//	accounts.google.example           the issuer, its discovery and the authorization endpoint (/o/oauth2/v2/auth)
//	oauth2.googleapis.example         the token endpoint (/token) and RFC 7009's revocation (/revoke)
//	openidconnect.googleapis.example  userinfo (/v1/userinfo)
//	www.googleapis.example            the JWKS (/oauth2/v3/certs)
//
// Three clients in one project, one per platform, as Google's policies ask ("a separate OAuth client for each
// platform"): desktop, redirecting to the loopback (FakeGoogleDesktopRedirect, any port); ios, redirecting to its
// reversed client id's scheme; and android, with no redirect, reached only through AuthorizeAndroid, Google Play
// services' AuthorizationClient, which answers access tokens alone: no refresh token, no ID token, no account named
// (CO-35, Q-MAILCAL-13). A refresh token serves only the client that minted it (§25.4's per_platform binding), is never
// rotated, lapses after GoogleRefreshTokenIdleLife unused, and the GoogleRefreshTokenMaxCount+1st an account and client
// hold ends the oldest without warning. ID tokens carry azp, the client, and the account's sub, the same at every
// client; authorization responses carry RFC 9207's iss, errors included. Revocation of a token Google does not know
// answers 400 invalid_token, as Google documents, where RFC 7009 has 200.

package computetest

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"slices"
	"time"
)

// Google's hosts, as the fake serves them, and the desktop client's loopback redirect (identifiers).
const (
	FakeGoogleAccountsHost    = "accounts.google.example"
	FakeGoogleOauthHost       = "oauth2.googleapis.example"
	FakeGoogleUserinfoHost    = "openidconnect.googleapis.example"
	FakeGoogleCertsHost       = "www.googleapis.example"
	FakeGoogleDesktopRedirect = "http://127.0.0.1/cb/google"

	fakeGoogleAuthorizationPath = "/o/oauth2/v2/auth"
	fakeGoogleTokenPath         = "/token"
	fakeGoogleRevocationPath    = "/revoke"
	fakeGoogleUserinfoPath      = "/v1/userinfo"
	fakeGoogleCertsPath         = "/oauth2/v3/certs"
	fakeGoogleClientIdSuffix    = ".apps.googleusercontent.example"
	fakeGoogleIosSchemePrefix   = "example.googleusercontent.apps."
)

// The hosts google mode serves.
func fakeGoogleHosts() []string {
	return []string{FakeGoogleAccountsHost, FakeGoogleOauthHost, FakeGoogleUserinfoHost, FakeGoogleCertsHost}
}

// The endpoint a host and path reach.
func fakeGoogleRoute(host string, path string) FakeOauthEndpoint {
	switch {
	case host == FakeGoogleAccountsHost && path == fakeOauthDiscoveryPath:
		return FakeOauthEndpointDiscovery
	case host == FakeGoogleAccountsHost && path == fakeGoogleAuthorizationPath:
		return FakeOauthEndpointAuthorization
	case host == FakeGoogleOauthHost && path == fakeGoogleTokenPath:
		return FakeOauthEndpointToken
	case host == FakeGoogleOauthHost && path == fakeGoogleRevocationPath:
		return FakeOauthEndpointRevocation
	case host == FakeGoogleUserinfoHost && path == fakeGoogleUserinfoPath:
		return FakeOauthEndpointUserinfo
	case host == FakeGoogleCertsHost && path == fakeGoogleCertsPath:
		return FakeOauthEndpointJwks
	}
	return FakeOauthEndpointUnserved
}

// An endpoint's URL; empty for one google mode does not serve.
func fakeGoogleEndpointUrl(endpoint FakeOauthEndpoint) string {
	switch endpoint {
	case FakeOauthEndpointAuthorization:
		return "https://" + FakeGoogleAccountsHost + fakeGoogleAuthorizationPath
	case FakeOauthEndpointToken:
		return "https://" + FakeGoogleOauthHost + fakeGoogleTokenPath
	case FakeOauthEndpointRevocation:
		return "https://" + FakeGoogleOauthHost + fakeGoogleRevocationPath
	case FakeOauthEndpointUserinfo:
		return "https://" + FakeGoogleUserinfoHost + fakeGoogleUserinfoPath
	case FakeOauthEndpointJwks:
		return "https://" + FakeGoogleCertsHost + fakeGoogleCertsPath
	}
	return ""
}

// Discovery as Google's reads, the members a client checks: its endpoints, S256 alone (the fake refuses plain, where
// Google's lists both), and RFC 9207's flag.
func (self *FakeOauthIssuer) googleDiscovery() map[string]any {
	return map[string]any{
		"issuer":                                         self.Issuer(),
		"authorization_endpoint":                         fakeGoogleEndpointUrl(FakeOauthEndpointAuthorization),
		"token_endpoint":                                 fakeGoogleEndpointUrl(FakeOauthEndpointToken),
		"userinfo_endpoint":                              fakeGoogleEndpointUrl(FakeOauthEndpointUserinfo),
		"revocation_endpoint":                            fakeGoogleEndpointUrl(FakeOauthEndpointRevocation),
		"jwks_uri":                                       fakeGoogleEndpointUrl(FakeOauthEndpointJwks),
		"response_types_supported":                       []string{"code"},
		"subject_types_supported":                        []string{"public"},
		"id_token_signing_alg_values_supported":          []string{"ES256"},
		"scopes_supported":                               []string{"openid", "email", "profile"},
		"token_endpoint_auth_methods_supported":          []string{"client_secret_post", "client_secret_basic"},
		"claims_supported":                               []string{"aud", "azp", "at_hash", "email", "email_verified", "exp", "iat", "iss", "name", "nonce", "sub"},
		"code_challenge_methods_supported":               []string{"S256"},
		"grant_types_supported":                          []string{FakeOauthGrantAuthorizationCode, FakeOauthGrantRefreshToken},
		"authorization_response_iss_parameter_supported": true,
	}
}

// The project's three clients, each id drawn from the seed in Google's shape; the desktop one carries a secret only
// under GoogleDesktopSecretRequired.
func (self *FakeOauthIssuer) googleClients() []*FakeOauthClientArgs {
	clientId := func(platform FakeOauthPlatform) string {
		number := new(big.Int).SetBytes(fakeBytes(self.seed, "oauth google project", 8))
		number.Mod(number, big.NewInt(1000000000000))
		return fmt.Sprintf("%012d-%s%s", number, hex.EncodeToString(fakeBytes(self.seed, "oauth google client "+string(platform), 8)), fakeGoogleClientIdSuffix)
	}
	desktop := &FakeOauthClientArgs{
		Id:           clientId(FakeOauthPlatformDesktop),
		Platform:     FakeOauthPlatformDesktop,
		RedirectUris: []string{FakeGoogleDesktopRedirect},
	}
	if self.settings.GoogleDesktopSecretRequired {
		desktop.Secret = "computetest-secret-" + hex.EncodeToString(fakeBytes(self.seed, "oauth google desktop secret", 12))
	}
	iosId := clientId(FakeOauthPlatformIos)
	iosPrefix := iosId[:len(iosId)-len(fakeGoogleClientIdSuffix)]
	return []*FakeOauthClientArgs{
		desktop,
		{
			Id:           iosId,
			Platform:     FakeOauthPlatformIos,
			RedirectUris: []string{fakeGoogleIosSchemePrefix + iosPrefix + ":/cb/google"},
		},
		{
			Id:       clientId(FakeOauthPlatformAndroid),
			Platform: FakeOauthPlatformAndroid,
		},
	}
}

// Ends the oldest live grants of grant's account and client past GoogleRefreshTokenMaxCount, as a new refresh token
// past Google's limit ends the oldest without warning.
func (self *FakeOauthIssuer) googleLimitWithLock(grant *fakeOauthGrant) {
	maxCount := self.settings.GoogleRefreshTokenMaxCount
	if maxCount <= 0 {
		return
	}
	live := []*fakeOauthGrant{}
	for _, other := range self.grantOrder {
		if !other.ended && other.current != nil && other.user == grant.user && other.clientId == grant.clientId {
			live = append(live, other)
		}
	}
	for maxCount < len(live) {
		self.endGrantWithLock(live[0], FakeOauthGrantTokenLimit)
		live = live[1:]
	}
}

// What Google Play services' AuthorizationClient is asked on an Android phone (AuthorizeAndroid).
type FakeGoogleAndroidRequest struct {
	// The Google account on the phone (AddUser's name).
	User string
	// The scopes asked: the features' and the identity scopes.
	Scopes []string
	// What the person does at Google's consent, which shows only for scopes the account has not yet granted the
	// android client: allows (true), or backs out, granting nothing.
	Consent bool
	// Scopes the person leaves off at that consent.
	Withheld []string
}

// What AuthorizationClient answered: an access token for the phone, with no refresh token and no account named.
type FakeGoogleAndroidAuthorization struct {
	// Google's consent showed.
	ConsentShown bool
	// False where the consent showed and the person backed out, or every scope asked was left off.
	Granted     bool
	AccessToken string
	// The scopes the token holds: those asked that the account has granted the android client.
	Scopes    []string
	ExpiresAt time.Time
}

// google: AuthorizationClient's authorize() for the android client, as CONN's Android path and the sdk's host make it
// (§25.5, §25.7's Use on this device). The account's grant to the android client gathers the scopes the person allows,
// so a later ask for them shows no consent; each answer is a fresh access token, AccessTokenLife long, which userinfo
// and CheckAccessToken take. Logged as an authorization with Android set.
func (self *FakeOauthIssuer) AuthorizeAndroid(request *FakeGoogleAndroidRequest) (*FakeGoogleAndroidAuthorization, error) {
	if self.mode != FakeOauthIssuerGoogle {
		return nil, fmt.Errorf("%w: AuthorizationClient is google's", ErrFakeOauthMode)
	}
	if request == nil {
		return nil, fmt.Errorf("%w: no request", ErrFakeOauthArgs)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if _, ok := self.users[request.User]; !ok {
		return nil, fmt.Errorf("%w: user %q", ErrFakeOauthUnknown, request.User)
	}
	var client *fakeOauthClient
	for _, clientId := range self.clientIds {
		if candidate := self.clients[clientId]; candidate.args.Platform == FakeOauthPlatformAndroid {
			client = candidate
			break
		}
	}
	if client == nil {
		return nil, fmt.Errorf("%w: no android client", ErrFakeOauthUnknown)
	}
	asked := []string{}
	for _, scope := range request.Scopes {
		if !slices.Contains(asked, scope) {
			asked = append(asked, scope)
		}
	}
	authorization := &FakeOauthAuthorization{
		Index:    len(self.authorizations),
		At:       self.now(),
		ClientId: client.args.Id,
		Scopes:   slices.Clone(asked),
		User:     request.User,
		Android:  true,
	}
	self.authorizations = append(self.authorizations, authorization)
	if client.refusal != "" {
		authorization.Error = client.refusal
		return nil, fmt.Errorf("%w: the android client answers %s", ErrFakeOauthRefused, client.refusal)
	}
	grant := self.androidGrants[request.User]
	if grant == nil || grant.ended {
		grant = self.newGrantWithLock(request.User, client, nil, false)
		self.androidGrants[request.User] = grant
	}
	answer := &FakeGoogleAndroidAuthorization{}
	missing := []string{}
	for _, scope := range asked {
		if !slices.Contains(grant.scopes, scope) {
			missing = append(missing, scope)
		}
	}
	if 0 < len(missing) {
		answer.ConsentShown = true
		if !request.Consent {
			authorization.Error = FakeOauthAccessDenied
			return answer, nil
		}
		for _, scope := range missing {
			if !slices.Contains(request.Withheld, scope) {
				grant.scopes = append(grant.scopes, scope)
			}
		}
	}
	tokenScopes := []string{}
	for _, scope := range asked {
		if slices.Contains(grant.scopes, scope) {
			tokenScopes = append(tokenScopes, scope)
		}
	}
	if len(tokenScopes) == 0 {
		authorization.Error = FakeOauthAccessDenied
		return answer, nil
	}
	accessToken := self.mintAccessWithLock(grant, tokenScopes)
	authorization.Granted = slices.Clone(tokenScopes)
	answer.Granted = true
	answer.AccessToken = accessToken.token
	answer.Scopes = tokenScopes
	answer.ExpiresAt = accessToken.expires
	return answer, nil
}

// google: AuthorizationClient's revokeAccess(), which "revokes all scopes previously granted" to the android client
// for the account: its grant ends, its access tokens with it, and the next authorize() shows the consent again.
func (self *FakeOauthIssuer) RevokeAndroidAccess(user string) error {
	if self.mode != FakeOauthIssuerGoogle {
		return fmt.Errorf("%w: revokeAccess() is google's", ErrFakeOauthMode)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	grant, ok := self.androidGrants[user]
	if !ok {
		return fmt.Errorf("%w: no android grant for %q", ErrFakeOauthUnknown, user)
	}
	self.endGrantWithLock(grant, FakeOauthGrantRevoked)
	delete(self.androidGrants, user)
	return nil
}

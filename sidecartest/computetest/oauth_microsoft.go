// FakeOauthIssuer's microsoft mode (DESIGN-COMPUTE §25.3's Microsoft rows, §25.4's microsoft column, §25.5's
// organizations' refusals, §25.7): the Microsoft identity platform's v2.0 endpoints, on login.microsoftonline.example,
// which stands for Microsoft's own, every path under a tenant segment (common, organizations, consumers or a tenant
// id):
//
//	/{tenant}/v2.0/.well-known/openid-configuration   discovery: under common and organizations its issuer is the
//	                                                    template FakeMicrosoftIssuerTemplate, {tenantid} unfilled, as
//	                                                    Microsoft's is, so a client must fill it from each token's tid;
//	                                                    under consumers or a tenant id, that tenant's issuer
//	/{tenant}/oauth2/v2.0/authorize                    authorization, its responses carrying no iss (Microsoft sends
//	                                                    none, §25.3's RFC 9207 row)
//	/{tenant}/oauth2/v2.0/token                        tokens: a refresh token only with offline_access, rotated at
//	                                                    every refresh, each valid MicrosoftRefreshTokenLife from its own
//	                                                    issue whatever was issued after it, past which it answers
//	                                                    invalid_grant with AADSTS700082
//	/{tenant}/discovery/v2.0/keys                      the JWKS
//	/oidc/userinfo                                     userinfo, which Microsoft serves on Graph's host: here on the
//	                                                    login host, so FakeCalendarServer keeps graph.microsoft.example
//	                                                    and one dialer may route both fakes (a reading)
//
// There is no revocation endpoint (§25.3: a person removes the app in My Apps or the account's settings), so a test
// ends a grant with EndGrant. One public client for work, school and personal accounts serves every platform
// (§25.4's per_client binding), with the loopback redirect (port ignored), an iOS private-use scheme, the Android App
// Link on oauth.ur.example and an Android private-use scheme. ID tokens carry iss filled with the user's tid, tid,
// oid, ver 2.0 and, with profile, name and preferred_username; no azp. Every error carries Entra's members:
// error_description opening with its AADSTS code, error_codes, timestamp, trace_id and correlation_id
// (FakeMicrosoftRefusal for the refusals §25.5 maps to texts). The tenant segment of an authorization or token request
// is not judged against the account's tenant (organizations taking a personal account, say): a reading the design's
// tests do not reach.

package computetest

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Microsoft's login host and the issuer template its discovery names, the tenant segments, and the client's
// redirects (identifiers).
const (
	FakeMicrosoftLoginHost      = "login.microsoftonline.example"
	FakeMicrosoftIssuerTemplate = "https://login.microsoftonline.example/{tenantid}/v2.0"

	fakeMicrosoftTenantCommon        = "common"
	fakeMicrosoftTenantOrganizations = "organizations"
	fakeMicrosoftTenantConsumers     = "consumers"

	FakeMicrosoftDesktopRedirect       = "http://127.0.0.1/cb/microsoft"
	FakeMicrosoftIosRedirect           = "example.urnetwork:/cb/microsoft"
	FakeMicrosoftAppLinkRedirect       = "https://oauth.ur.example/cb/microsoft"
	FakeMicrosoftAndroidSchemeRedirect = "example.urnetwork.android:/cb/microsoft"
)

// Entra's error codes the fake answers (§25.3's Microsoft refusals row), with the OAuth error each comes with and
// Entra's name for it (identifiers).
var fakeMicrosoftEntraErrors = map[int]struct {
	oauthError string
	name       string
}{
	65001:   {oauthError: FakeOauthConsentRequired, name: "DelegationDoesNotExist"},
	90094:   {oauthError: FakeOauthAccessDenied, name: "AdminConsentRequired"},
	90095:   {oauthError: FakeOauthAccessDenied, name: "AdminConsentRequiredRequestAccess"},
	65004:   {oauthError: FakeOauthAccessDenied, name: "UserDeclinedConsent"},
	50105:   {oauthError: FakeOauthAccessDenied, name: "EntitlementGrantsNotFound"},
	53000:   {oauthError: FakeOauthInteractionRequired, name: "DeviceNotCompliant"},
	53001:   {oauthError: FakeOauthInteractionRequired, name: "DeviceNotDomainJoined"},
	53003:   {oauthError: FakeOauthAccessDenied, name: "BlockedByConditionalAccess"},
	50131:   {oauthError: FakeOauthAccessDenied, name: "ConditionalAccessFailed"},
	50076:   {oauthError: FakeOauthInteractionRequired, name: "UserStrongAuthClientAuthNRequired"},
	50079:   {oauthError: FakeOauthInteractionRequired, name: "UserStrongAuthEnrollmentRequired"},
	7000112: {oauthError: FakeOauthUnauthorizedClient, name: "UnauthorizedClientApplicationDisabled"},
	700082:  {oauthError: FakeOauthInvalidGrant, name: "ExpiredOrRevokedGrantInactiveToken"},
	70043:   {oauthError: FakeOauthInvalidGrant, name: "BadTokenDueToSignInFrequency"},
	50173:   {oauthError: FakeOauthInvalidGrant, name: "FreshTokenNeeded"},
}

var fakeMicrosoftTenantIdPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Entra's refusal by its AADSTS code, as a consent's Refusal (at the authorization endpoint) or a failure's (at the
// token endpoint, a refresh's 700082, 70043 or 50173 among them): the OAuth error Entra pairs it with, a synthetic
// description opening with the code as Entra's do, and, for 65004, the cancel subcode. A code outside §25.3's list
// answers access_denied.
func FakeMicrosoftRefusal(code int) *FakeOauthRefusal {
	entry, ok := fakeMicrosoftEntraErrors[code]
	if !ok {
		entry.oauthError = FakeOauthAccessDenied
		entry.name = "Unlisted"
	}
	refusal := &FakeOauthRefusal{
		Error:       entry.oauthError,
		Description: fmt.Sprintf("AADSTS%d: %s. computetest's synthetic description.", code, entry.name),
		EntraCode:   code,
	}
	if code == 65004 {
		refusal.Subcode = "cancel"
	}
	return refusal
}

// The hosts microsoft mode serves.
func fakeMicrosoftHosts() []string {
	return []string{FakeMicrosoftLoginHost}
}

// The login host's base for a tenant segment.
func fakeMicrosoftTenantBase(tenant string) string {
	return "https://" + FakeMicrosoftLoginHost + "/" + tenant
}

// Whether a path's tenant segment is one Microsoft takes: common, organizations, consumers or a tenant id.
func fakeMicrosoftTenantValid(tenant string) bool {
	switch tenant {
	case fakeMicrosoftTenantCommon, fakeMicrosoftTenantOrganizations, fakeMicrosoftTenantConsumers:
		return true
	}
	return fakeMicrosoftTenantIdPattern.MatchString(tenant)
}

// The endpoint a host and path reach, and the path's tenant segment.
func fakeMicrosoftRoute(host string, path string) (FakeOauthEndpoint, string) {
	if host != FakeMicrosoftLoginHost {
		return FakeOauthEndpointUnserved, ""
	}
	if path == "/oidc/userinfo" {
		return FakeOauthEndpointUserinfo, ""
	}
	tenant, rest, ok := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	if !ok || !fakeMicrosoftTenantValid(tenant) {
		return FakeOauthEndpointUnserved, ""
	}
	switch "/" + rest {
	case "/v2.0" + fakeOauthDiscoveryPath:
		return FakeOauthEndpointDiscovery, tenant
	case "/oauth2/v2.0/authorize":
		return FakeOauthEndpointAuthorization, tenant
	case "/oauth2/v2.0/token":
		return FakeOauthEndpointToken, tenant
	case "/discovery/v2.0/keys":
		return FakeOauthEndpointJwks, tenant
	}
	return FakeOauthEndpointUnserved, ""
}

// An endpoint's URL under tenant; empty for one microsoft mode does not serve (revocation).
func fakeMicrosoftEndpointUrl(endpoint FakeOauthEndpoint, tenant string) string {
	switch endpoint {
	case FakeOauthEndpointAuthorization:
		return fakeMicrosoftTenantBase(tenant) + "/oauth2/v2.0/authorize"
	case FakeOauthEndpointToken:
		return fakeMicrosoftTenantBase(tenant) + "/oauth2/v2.0/token"
	case FakeOauthEndpointJwks:
		return fakeMicrosoftTenantBase(tenant) + "/discovery/v2.0/keys"
	case FakeOauthEndpointUserinfo:
		return "https://" + FakeMicrosoftLoginHost + "/oidc/userinfo"
	}
	return ""
}

// microsoft: the work tenant a user takes when its args name none, and the personal accounts' tenant.
func (self *FakeOauthIssuer) MicrosoftTenants() (string, string) {
	return self.workTenantId, self.personalTenantId
}

// Discovery as Microsoft's reads under tenant: the template for common and organizations, a tenant's own issuer
// otherwise; no revocation endpoint and no code_challenge_methods_supported, as Microsoft's has none.
func (self *FakeOauthIssuer) microsoftDiscovery(tenant string) map[string]any {
	issuer := FakeMicrosoftIssuerTemplate
	switch tenant {
	case fakeMicrosoftTenantCommon, fakeMicrosoftTenantOrganizations:
	case fakeMicrosoftTenantConsumers:
		issuer = strings.Replace(FakeMicrosoftIssuerTemplate, "{tenantid}", self.personalTenantId, 1)
	default:
		issuer = strings.Replace(FakeMicrosoftIssuerTemplate, "{tenantid}", tenant, 1)
	}
	return map[string]any{
		"issuer":                                issuer,
		"authorization_endpoint":                fakeMicrosoftEndpointUrl(FakeOauthEndpointAuthorization, tenant),
		"token_endpoint":                        fakeMicrosoftEndpointUrl(FakeOauthEndpointToken, tenant),
		"jwks_uri":                              fakeMicrosoftEndpointUrl(FakeOauthEndpointJwks, tenant),
		"userinfo_endpoint":                     fakeMicrosoftEndpointUrl(FakeOauthEndpointUserinfo, tenant),
		"end_session_endpoint":                  fakeMicrosoftTenantBase(tenant) + "/oauth2/v2.0/logout",
		"response_modes_supported":              []string{"query", "fragment"},
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"pairwise"},
		"id_token_signing_alg_values_supported": []string{"ES256"},
		"scopes_supported":                      []string{"openid", "profile", "email", "offline_access"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_post", "client_secret_basic"},
		"claims_supported":                      []string{"sub", "iss", "aud", "exp", "iat", "nbf", "nonce", "name", "preferred_username", "email", "oid", "tid", "ver"},
		"request_uri_parameter_supported":       false,
		"cloud_instance_name":                   "microsoftonline.example",
		"msgraph_host":                          "graph.microsoft.example",
	}
}

// The one app registration: a public client for work, school and personal accounts, its id a GUID drawn from the seed.
func (self *FakeOauthIssuer) microsoftClients() []*FakeOauthClientArgs {
	return []*FakeOauthClientArgs{{
		Id:       fakeOauthGuid(fakeBytes(self.seed, "oauth microsoft client", 16)),
		Platform: FakeOauthPlatformAny,
		RedirectUris: []string{
			FakeMicrosoftDesktopRedirect,
			FakeMicrosoftIosRedirect,
			FakeMicrosoftAppLinkRedirect,
			FakeMicrosoftAndroidSchemeRedirect,
		},
	}}
}

// The AADSTS code an error carries: its own, or Entra's usual one for its OAuth error.
func fakeMicrosoftEntraCode(oauthError *fakeOauthError) int {
	if oauthError.entraCode != 0 {
		return oauthError.entraCode
	}
	switch oauthError.code {
	case FakeOauthInvalidGrant:
		return 70000
	case FakeOauthInvalidClient:
		return 700016
	case FakeOauthUnauthorizedClient:
		return 7000112
	case FakeOauthInvalidScope:
		return 70011
	case FakeOauthInvalidRequest:
		return 900144
	case FakeOauthUnsupportedGrantType:
		return 70003
	case FakeOauthAccessDenied:
		return 65004
	case FakeOauthTemporarilyUnavailable:
		return 90033
	}
	return 50000
}

// error_description as Entra writes it: opening with "AADSTS<code>: ".
func fakeMicrosoftDescription(oauthError *fakeOauthError) string {
	if strings.HasPrefix(oauthError.description, "AADSTS") {
		return oauthError.description
	}
	return fmt.Sprintf("AADSTS%d: %s", fakeMicrosoftEntraCode(oauthError), oauthError.description)
}

// A token endpoint's error with Entra's members; the trace and correlation ids drawn from the seed, the time and the
// error, so one script makes the same bytes.
func (self *FakeOauthIssuer) microsoftErrorBody(oauthError *fakeOauthError) map[string]any {
	entraCode := fakeMicrosoftEntraCode(oauthError)
	timestamp := self.now().Format("2006-01-02 15:04:05Z")
	label := fmt.Sprintf("oauth microsoft error %s %d %s", timestamp, entraCode, oauthError.description)
	return map[string]any{
		"error":             oauthError.code,
		"error_description": fakeMicrosoftDescription(oauthError),
		"error_codes":       []int{entraCode},
		"timestamp":         timestamp,
		"trace_id":          fakeOauthGuid(fakeBytes(self.seed, label+" trace", 16)),
		"correlation_id":    fakeOauthGuid(fakeBytes(self.seed, label+" correlation", 16)),
		"error_uri":         "https://" + FakeMicrosoftLoginHost + "/error?code=" + strconv.Itoa(entraCode),
	}
}

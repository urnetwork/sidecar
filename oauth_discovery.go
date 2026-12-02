//go:build !ios_extension && !sidecar_http

// An issuer's metadata (DESIGN-COMPUTE §25.4; OIDC Discovery 1.0, RFC 8414; CONN-M13-03), read two ways:
//
//	a definition's  ServiceDefinition.ReadDiscovery: the endpoints a policy definition's issuer publishes, its issuer
//	                member equal to the definition's issuer, or to its iss_template where the issuer names a tenant
//	                (Microsoft's common), and every endpoint on a host the definition lists, else refused; where the
//	                metadata lists its PKCE methods, S256 among them. Endpoints the definition names itself stand in place
//	                of discovery's
//	a person's own  ServiceDefinitionDiscover (Q-CONN-2, CO-41): on a desktop, from the issuer the person typed, its OIDC
//	                discovery, else RFC 8414's /.well-known/oauth-authorization-server; refusing an issuer that is not
//	                https, does not offer S256 PKCE or is no OpenID provider (QD-1584, below); its identity scope openid;
//	                its endpoints' hosts taken as the definition's hosts, which ur connect --issuer shows on /dev/tty
//	                before the flow (CONN-M13-10); its API hosts and scopes the person's; its rules the defaults alone, so
//	                every call but a GET or HEAD is a send; strict without grace until a refresh answers without a new
//	                refresh token; model rule any; disclosure connect:custom; no client secret, which only its
//	                connection's record keeps (§25.6)
//
// A person's own issuer must be an OpenID provider (QD-1584): a connection's identity is the (iss, sub) its ID token
// names, which every check of §25.5 and §25.7 rests on, so an issuer that answers none names no account. One with OIDC
// discovery is an OpenID provider. RFC 8414's metadata may be any OAuth server's, so the fallback takes only metadata
// whose scopes_supported lists openid, which it then asks for, and refuses any other here, before the browser, so that
// no code is redeemed for nothing. An issuer that lists openid and answers no ID token is refused at its sign-in
// (oauth_flow.go), the second guard.
//
// Each document is fetched through the egress by the caller's fetch (ServiceDiscoveryFetch over a session of the
// definition's hosts), at most DiscoveryMaxByteCount, and read leniently, since a provider's metadata carries many
// members this build has no use for; only the members it reads are held to their form.
//
// Safe for concurrent use: nothing here keeps state.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// A discovery document that is not there (a 404 or 410): the next well-known path is tried.
var ErrServiceDiscoveryNotFound = errors.New("connected service: no discovery document at the issuer")

// The well-known paths (OIDC Discovery 1.0 section 4, RFC 8414 section 3) and the PKCE method (RFC 7636): identifiers.
const (
	serviceOidcWellKnown    = "/.well-known/openid-configuration"
	serviceRfc8414WellKnown = "/.well-known/oauth-authorization-server"
	servicePkceS256         = "S256"
	// The scope that asks for a refresh token where a provider takes one (OIDC Core 11).
	serviceOfflineAccessScope = "offline_access"
	// A person's own definition's one feature.
	serviceCustomFeature = "access"
)

// The members of an issuer's metadata this build reads.
type serviceDiscoveryDocument struct {
	Issuer                        string   `json:"issuer"`
	AuthorizationEndpoint         string   `json:"authorization_endpoint"`
	TokenEndpoint                 string   `json:"token_endpoint"`
	RevocationEndpoint            string   `json:"revocation_endpoint"`
	UserinfoEndpoint              string   `json:"userinfo_endpoint"`
	CodeChallengeMethodsSupported []string `json:"code_challenge_methods_supported"`
	ScopesSupported               []string `json:"scopes_supported"`
}

// A document's members, bounded and decoded; unknown members are a provider's own.
func parseServiceDiscovery(document []byte, settings *OauthSettings) (*serviceDiscoveryDocument, error) {
	if settings.DiscoveryMaxByteCount < len(document) {
		return nil, serviceDefinitionRefusal("a discovery document larger than %d bytes", settings.DiscoveryMaxByteCount)
	}
	metadata := &serviceDiscoveryDocument{}
	if err := json.Unmarshal(document, metadata); err != nil {
		return nil, serviceDefinitionRefusal("a discovery document that does not decode")
	}
	return metadata, nil
}

// The URL its metadata is at by kind: OIDC's appended to the issuer, RFC 8414's inserted between its host and its path.
func serviceDiscoveryUrl(issuer string, kind ServiceDiscoveryKind) (string, error) {
	parsed, err := url.Parse(issuer)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return "", serviceDefinitionRefusal("an issuer that is not an https URL")
	}
	path := strings.TrimSuffix(parsed.EscapedPath(), "/")
	switch kind {
	case ServiceDiscoveryOidc:
		return "https://" + parsed.Host + path + serviceOidcWellKnown, nil
	case ServiceDiscoveryRfc8414:
		return "https://" + parsed.Host + serviceRfc8414WellKnown + path, nil
	}
	return "", serviceDefinitionRefusal("an issuer whose endpoints no discovery gives")
}

// Where this definition's issuer publishes its metadata; empty for an explicit issuer, which publishes none this
// build reads.
func (self *ServiceDefinition) DiscoveryUrl() string {
	if self.Issuer.Discovery == ServiceDiscoveryExplicit {
		return ""
	}
	discoveryUrl, _ := serviceDiscoveryUrl(self.Issuer.Url, self.Issuer.Discovery)
	return discoveryUrl
}

// The endpoints this definition's sign-in and calls use, from document, its issuer's metadata (see the file header);
// for an explicit issuer, document is ignored and its own endpoints answer.
func (self *ServiceDefinition) ReadDiscovery(document []byte, settings *OauthSettings) (*ServiceEndpoints, error) {
	if settings == nil {
		settings = DefaultOauthSettings()
	}
	named := self.Issuer.Endpoints
	if self.Issuer.Discovery == ServiceDiscoveryExplicit {
		endpoints := *named
		if self.Revocation.Endpoint != "" {
			endpoints.Revocation = self.Revocation.Endpoint
		}
		return &endpoints, nil
	}
	metadata, err := parseServiceDiscovery(document, settings)
	if err != nil {
		return nil, err
	}
	if metadata.Issuer != self.Issuer.Url && (self.Issuer.IssTemplate == "" || metadata.Issuer != self.Issuer.IssTemplate) {
		return nil, serviceDefinitionRefusal("discovery whose issuer is not the definition's")
	}
	if metadata.CodeChallengeMethodsSupported != nil && !slices.Contains(metadata.CodeChallengeMethodsSupported, servicePkceS256) {
		return nil, serviceDefinitionRefusal("discovery that offers no S256 PKCE")
	}
	endpoints := &ServiceEndpoints{
		Authorization: metadata.AuthorizationEndpoint,
		Token:         metadata.TokenEndpoint,
		Revocation:    metadata.RevocationEndpoint,
		Userinfo:      metadata.UserinfoEndpoint,
	}
	if named != nil {
		for _, pair := range []struct {
			field *string
			value string
		}{
			{field: &endpoints.Authorization, value: named.Authorization},
			{field: &endpoints.Token, value: named.Token},
			{field: &endpoints.Revocation, value: named.Revocation},
			{field: &endpoints.Userinfo, value: named.Userinfo},
		} {
			if pair.value != "" {
				*pair.field = pair.value
			}
		}
	}
	if self.Revocation.Endpoint != "" {
		endpoints.Revocation = self.Revocation.Endpoint
	}
	if err := self.checkEndpoints(endpoints); err != nil {
		return nil, serviceDefinitionRefusal("discovery naming an endpoint the definition does not take: %v", err)
	}
	return endpoints, nil
}

// What ServiceDefinitionDiscover builds a person's own definition from: what they typed on ur connect --issuer.
type ServiceDefinitionDiscoverArgs struct {
	// The issuer, an https URL.
	Issuer string
	// The client the person registered at their provider, with http://127.0.0.1/cb/custom its redirect.
	ClientId string
	// The hosts the tools may call, the first the default. At least one.
	ApiHosts []string
	// The scopes to ask for; those beyond the identity's are the definition's one feature.
	Scopes []string
	// Those of the issuer's and API hosts that are private names of the network, each with its key pinned at save.
	PrivateHosts []*ServicePrivateHost
	// Fetches one document by its URL through the egress, answering ErrServiceDiscoveryNotFound where it is not there.
	// Required; ServiceDiscoveryFetch builds one over an egress session.
	Fetch func(ctx context.Context, documentUrl string) ([]byte, error)
	// Nil takes DefaultOauthSettings.
	Settings *OauthSettings
}

// A person's own definition from their issuer's metadata (see the file header), checked as its record will be read.
func ServiceDefinitionDiscover(ctx context.Context, args *ServiceDefinitionDiscoverArgs) (*ServiceDefinition, error) {
	if args == nil || args.Fetch == nil {
		return nil, errors.New("service discovery: the person's issuer and a fetch")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultOauthSettings()
	}
	issuer, err := url.Parse(args.Issuer)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.User != nil || issuer.RawQuery != "" || issuer.Fragment != "" {
		return nil, serviceDefinitionRefusal("an issuer that is not an https URL")
	}
	var metadata *serviceDiscoveryDocument
	kind := ServiceDiscoveryOidc
	var firstErr error
	for _, candidate := range []ServiceDiscoveryKind{ServiceDiscoveryOidc, ServiceDiscoveryRfc8414} {
		documentUrl, err := serviceDiscoveryUrl(args.Issuer, candidate)
		if err != nil {
			return nil, err
		}
		document, err := args.Fetch(ctx, documentUrl)
		if err == nil {
			metadata, err = parseServiceDiscovery(document, settings)
		}
		if err == nil {
			kind = candidate
			break
		}
		if firstErr == nil {
			firstErr = err
		}
		if !errors.Is(err, ErrServiceDiscoveryNotFound) {
			return nil, err
		}
	}
	if metadata == nil {
		return nil, fmt.Errorf("the issuer publishes no discovery document: %w", firstErr)
	}
	if metadata.Issuer != args.Issuer {
		return nil, serviceDefinitionRefusal("discovery whose issuer is not the one typed")
	}
	if !slices.Contains(metadata.CodeChallengeMethodsSupported, servicePkceS256) {
		return nil, serviceDefinitionRefusal("an issuer that does not offer S256 PKCE")
	}
	// RFC 8414's metadata may be any OAuth server's, and an OpenID provider's lists openid (see the file header)
	if kind == ServiceDiscoveryRfc8414 && !slices.Contains(metadata.ScopesSupported, serviceOpenIdScope) {
		return nil, serviceDefinitionRefusal("the issuer must be an OpenID provider, and its metadata lists no openid in scopes_supported")
	}
	hosts := []string{issuer.Hostname()}
	for _, endpoint := range []string{metadata.AuthorizationEndpoint, metadata.TokenEndpoint, metadata.RevocationEndpoint, metadata.UserinfoEndpoint} {
		if endpoint == "" {
			continue
		}
		parsed, err := url.Parse(endpoint)
		if err != nil || parsed.Scheme != "https" {
			return nil, serviceDefinitionRefusal("discovery naming an endpoint that is not https")
		}
		if host := parsed.Hostname(); !slices.Contains(hosts, host) {
			hosts = append(hosts, host)
		}
	}
	identity := &ServiceIdentity{Scopes: []string{serviceOpenIdScope}, Claim: "sub"}
	offline := &ServiceOffline{Kind: ServiceOfflineImplicit}
	if slices.Contains(metadata.ScopesSupported, serviceOfflineAccessScope) {
		offline = &ServiceOffline{Kind: ServiceOfflineScope, Scope: serviceOfflineAccessScope}
	}
	featureScopes := []string{}
	for _, scope := range args.Scopes {
		if !slices.Contains(identity.Scopes, scope) && scope != offline.Scope && !slices.Contains(featureScopes, scope) {
			featureScopes = append(featureScopes, scope)
		}
	}
	if len(featureScopes) == 0 {
		return nil, serviceDefinitionRefusal("no scope beyond the identity's to call the service with")
	}
	if len(args.ApiHosts) == 0 {
		return nil, serviceDefinitionRefusal("no API host")
	}
	revocation := &ServiceRevocation{Kind: ServiceRevocationNone}
	if metadata.RevocationEndpoint != "" {
		revocation = &ServiceRevocation{Kind: ServiceRevocationRfc7009}
	}
	definition := &ServiceDefinition{
		Id:   ServiceCustomId,
		Name: issuer.Hostname(),
		Issuer: &ServiceIssuer{
			Url:       args.Issuer,
			Discovery: ServiceDiscoveryExplicit,
			Endpoints: &ServiceEndpoints{
				Authorization: metadata.AuthorizationEndpoint,
				Token:         metadata.TokenEndpoint,
				Revocation:    metadata.RevocationEndpoint,
				Userinfo:      metadata.UserinfoEndpoint,
			},
		},
		Hosts: hosts,
		Clients: []*ServiceDefinitionClient{{
			Platform: ServicePlatformDesktop,
			ClientId: args.ClientId,
			Redirect: &ServiceRedirect{Kind: ServiceRedirectLoopback, Path: serviceRedirectPathPrefix + ServiceCustomId},
		}},
		Binding:  ServiceBindingPerClient,
		Offline:  offline,
		Identity: identity,
		Features: []*ServiceFeature{{
			Name:   serviceCustomFeature,
			Scopes: featureScopes,
			Tools:  []string{},
			Words: []*ServiceFeatureWord{{
				Locale: serviceEnglishLocale,
				Text:   "Call " + strings.Join(args.ApiHosts, ", ") + " as you, with the scopes " + strings.Join(featureScopes, " "),
			}},
		}},
		ApiHosts:     &ServiceApiHosts{Hosts: slices.Clone(args.ApiHosts), Default: args.ApiHosts[0]},
		Rules:        []*ServiceRule{},
		Mask:         []string{},
		Rotation:     &ServiceRotation{Kind: ServiceRotationStrict},
		Revocation:   revocation,
		ModelRule:    ServiceModelAny,
		Egress:       AclComputeEgressAuto,
		Disclosure:   ServiceCustomDisclosure,
		PrivateHosts: args.PrivateHosts,
	}
	// the form its record keeps, read back as the record will be
	data, err := definition.Json()
	if err != nil {
		return nil, err
	}
	return ParseServiceOwnDefinition(data, settings)
}

// A fetch of one discovery document through session, which must list the document's host: a GET for JSON, 200 alone
// taken, at most DiscoveryMaxByteCount within DiscoveryTimeout; ErrServiceDiscoveryNotFound for a 404 or 410, and a
// refusal for any other status, a redirect among them, which no discovery follows. version is what the User-Agent
// names after ur-connect/ (§25.8's Request row), empty for none.
func ServiceDiscoveryFetch(session *ServiceEgressSession, version string, settings *OauthSettings) func(ctx context.Context, documentUrl string) ([]byte, error) {
	if settings == nil {
		settings = DefaultOauthSettings()
	}
	userAgent := ServiceUserAgentProduct
	if version != "" {
		userAgent += "/" + version
	}
	return func(ctx context.Context, documentUrl string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(ctx, settings.DiscoveryTimeout)
		defer cancel()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, documentUrl, nil)
		if err != nil {
			return nil, serviceDefinitionRefusal("a discovery URL that does not read")
		}
		request.Header.Set("Accept", "application/json")
		request.Header.Set("User-Agent", userAgent)
		response, err := session.Do(request)
		if err != nil {
			return nil, err
		}
		defer response.Body.Close()
		switch response.StatusCode {
		case http.StatusOK:
		case http.StatusNotFound, http.StatusGone:
			return nil, ErrServiceDiscoveryNotFound
		default:
			return nil, serviceDefinitionRefusal("the issuer's discovery answered %d", response.StatusCode)
		}
		document, err := io.ReadAll(io.LimitReader(response.Body, int64(settings.DiscoveryMaxByteCount)+1))
		if err != nil {
			return nil, serviceRefusal(ServiceCodeUnreachable, err, "the issuer's discovery did not finish")
		}
		if settings.DiscoveryMaxByteCount < len(document) {
			return nil, serviceDefinitionRefusal("a discovery document larger than %d bytes", settings.DiscoveryMaxByteCount)
		}
		return document, nil
	}
}
